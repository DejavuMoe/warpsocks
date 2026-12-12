/*
 * util_io.c - cancellation tokens, deadline-bound socket I/O, files and
 * the OS (include/ws_util.h).
 */
#include "ws_util.h"
#include "util_priv.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* ============================================================ cancellation */

/*
 * ws_stop_trigger runs in signal handlers: the flag must be a lock-free
 * atomic, otherwise atomic_exchange could take a lock the interrupted code
 * already holds.
 */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "ws_stop_t.flag (atomic_int) must be always lock-free");

int ws_stop_init(ws_stop_t *s) {
    int fds[2];

    s->rfd = -1;
    s->wfd = -1;
    atomic_store(&s->flag, 0);
    if (pipe2(fds, O_CLOEXEC | O_NONBLOCK) != 0) {
        return -1;
    }
    s->rfd = fds[0];
    s->wfd = fds[1];
    return 0;
}

void ws_stop_close(ws_stop_t *s) {
    if (s == NULL) {
        return;
    }
    if (s->rfd >= 0) {
        (void)close(s->rfd);
    }
    if (s->wfd >= 0) {
        (void)close(s->wfd);
    }
    s->rfd = -1;
    s->wfd = -1;
}

void ws_stop_trigger(ws_stop_t *s) {
    int saved = errno;

    if (s != NULL && atomic_exchange(&s->flag, 1) == 0 && s->wfd >= 0) {
        ssize_t r = write(s->wfd, "x", 1);

        (void)r;
    }
    errno = saved;
}

bool ws_stop_is_set(const ws_stop_t *s) {
    return s != NULL && atomic_load(&s->flag) != 0;
}

int ws_stop_fd(const ws_stop_t *s) {
    return s == NULL ? -1 : s->rfd;
}

/* Milliseconds until deadline_ns, rounded up and clamped to what poll() takes; 0 when it has passed. */
static int poll_timeout_ms(int64_t deadline_ns) {
    int64_t now = ws_time_now_ns();
    int64_t rem;
    int64_t ms;

    /* Compare before subtracting: a negative deadline must not overflow. now is >= 0. */
    if (deadline_ns <= now) {
        return 0;
    }
    rem = deadline_ns - now;
    ms = rem / 1000000 + (rem % 1000000 != 0 ? 1 : 0);
    return ms > INT_MAX ? INT_MAX : (int)ms;
}

int ws_io_wait(int fd, short events, int64_t deadline_ns, const ws_stop_t *stop) {
    for (;;) {
        struct pollfd pfd[2];
        nfds_t n = 1;
        int timeout = -1, r;

        if (ws_stop_is_set(stop)) {
            return WS_ERR_STOPPED;
        }
        memset(pfd, 0, sizeof pfd);
        pfd[0].fd = fd;
        pfd[0].events = events;
        if (stop != NULL && stop->rfd >= 0) {
            pfd[1].fd = stop->rfd;
            pfd[1].events = POLLIN;
            n = 2;
        }
        if (deadline_ns != 0) {
            timeout = poll_timeout_ms(deadline_ns);
            if (timeout == 0) {
                return WS_ERR_TIMEOUT;
            }
        }
        if (stop != NULL && stop->rfd < 0 && (timeout < 0 || timeout > 100)) {
            timeout = 100; /* no pipe to wake us: re-check the flag regularly */
        }
        r = poll(pfd, n, timeout);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return WS_ERR;
        }
        if (r == 0) {
            continue; /* the deadline is evaluated at the top of the loop */
        }
        if (n == 2 && pfd[1].revents != 0) {
            return WS_ERR_STOPPED;
        }
        if ((pfd[0].revents & POLLNVAL) != 0) {
            errno = EBADF;
            return WS_ERR;
        }
        if (pfd[0].revents != 0) {
            return WS_OK;
        }
    }
}

int ws_stop_wait(const ws_stop_t *s, int64_t timeout_ms) {
    int64_t deadline = ws_deadline_after_ms(timeout_ms);

    for (;;) {
        struct pollfd pfd;
        int timeout, r;

        if (ws_stop_is_set(s)) {
            return WS_ERR_STOPPED;
        }
        timeout = poll_timeout_ms(deadline);
        if (timeout == 0) {
            return WS_OK;
        }
        memset(&pfd, 0, sizeof pfd);
        pfd.fd = s == NULL ? -1 : s->rfd; /* poll ignores negative descriptors */
        pfd.events = POLLIN;
        if (s != NULL && s->rfd < 0 && timeout > 100) {
            timeout = 100;
        }
        r = poll(&pfd, 1, timeout);
        if (r < 0 && errno != EINTR) {
            return WS_ERR;
        }
    }
}

/* ====================================================== deadline-bound I/O */

static int io_fail(int rc, int errnum, const char *what, char *err, size_t err_cap) {
    char ebuf[128];

    if (rc == WS_ERR_TIMEOUT) {
        (void)ws_err_set(err, err_cap, "%s: i/o timeout", what);
    } else if (rc == WS_ERR_STOPPED) {
        (void)ws_err_set(err, err_cap, "%s: operation canceled", what);
    } else {
        (void)ws_err_set(err, err_cap, "%s: %s", what, ws_strerror(errnum, ebuf, sizeof ebuf));
        rc = WS_ERR;
    }
    return rc;
}

/* Connects one address. On failure *errnum holds the cause for WS_ERR. */
static int dial_one(const struct sockaddr *sa, socklen_t slen, int64_t deadline_ns, const ws_stop_t *stop,
                    int *fd_out, int *errnum) {
    int one = 1;
    int fd = socket(sa->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);

    *errnum = 0;
    if (fd < 0) {
        *errnum = errno;
        return WS_ERR;
    }
    if (connect(fd, sa, slen) != 0) {
        int rc, soerr = 0;
        socklen_t l = sizeof soerr;

        if (errno != EINPROGRESS && errno != EINTR) {
            *errnum = errno;
            (void)close(fd);
            return WS_ERR;
        }
        rc = ws_io_wait(fd, POLLOUT, deadline_ns, stop);
        if (rc != 0) {
            *errnum = errno;
            (void)close(fd);
            return rc;
        }
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &l) != 0) {
            soerr = errno;
        }
        if (soerr != 0) {
            *errnum = soerr;
            (void)close(fd);
            return WS_ERR;
        }
    }
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    *fd_out = fd;
    return WS_OK;
}

int ws_tcp_dial(const char *host, uint16_t port, int64_t deadline_ns, const ws_stop_t *stop, int *fd_out, char *err,
                size_t err_cap) {
    char what[320];
    ws_endpoint_t ep;
    int rc = WS_ERR, errnum = 0;

    if (fd_out == NULL) {
        return ws_err_set(err, err_cap, "dial tcp: invalid argument");
    }
    *fd_out = -1;
    if (host == NULL || host[0] == '\0') {
        return ws_err_set(err, err_cap, "dial tcp: missing address");
    }
    memset(&ep, 0, sizeof ep);
    if (ws_ip_parse(host, &ep.ip) == 0) {
        struct sockaddr_storage ss;
        socklen_t slen = 0;
        char text[WS_ENDPOINT_STR_MAX];

        ep.port = port;
        (void)ws_endpoint_format(&ep, text, sizeof text);
        (void)snprintf(what, sizeof what, "dial tcp %s", text);
        if (ws_endpoint_to_sockaddr(&ep, &ss, &slen) != 0) {
            return ws_err_set(err, err_cap, "%s: invalid address", what);
        }
        rc = dial_one((const struct sockaddr *)&ss, slen, deadline_ns, stop, fd_out, &errnum);
    } else {
        struct addrinfo hints, *res = NULL, *ai;
        char portstr[8];
        int gai;

        (void)snprintf(what, sizeof what, "dial tcp %.255s:%u", host, (unsigned)port);
        (void)snprintf(portstr, sizeof portstr, "%u", (unsigned)port);
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        gai = getaddrinfo(host, portstr, &hints, &res);
        if (gai != 0 || res == NULL) {
            if (res != NULL) {
                freeaddrinfo(res);
            }
            return ws_err_set(err, err_cap, "%s: lookup failed: %s", what, gai_strerror(gai));
        }
        for (ai = res; ai != NULL; ai = ai->ai_next) {
            rc = dial_one(ai->ai_addr, ai->ai_addrlen, deadline_ns, stop, fd_out, &errnum);
            if (rc == WS_OK || rc == WS_ERR_TIMEOUT || rc == WS_ERR_STOPPED) {
                break;
            }
        }
        freeaddrinfo(res);
    }
    if (rc != WS_OK) {
        return io_fail(rc, errnum, what, err, err_cap);
    }
    return WS_OK;
}

/* WS_OK, or WS_ERR_STOPPED / WS_ERR_TIMEOUT once the token fired or the deadline passed. */
static int io_check(int64_t deadline_ns, const ws_stop_t *stop) {
    if (ws_stop_is_set(stop)) {
        return WS_ERR_STOPPED;
    }
    if (deadline_ns != 0 && ws_time_now_ns() >= deadline_ns) {
        return WS_ERR_TIMEOUT;
    }
    return WS_OK;
}

ssize_t ws_fd_read(int fd, void *buf, size_t cap, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                   size_t err_cap) {
    for (;;) {
        ssize_t n = read(fd, buf, cap);
        int rc;

        if (n >= 0) {
            return n;
        }
        if (errno == EINTR) {
            /* A signal storm must not keep us past the deadline or a stop request. */
            rc = io_check(deadline_ns, stop);
            if (rc != WS_OK) {
                return io_fail(rc, 0, "read", err, err_cap);
            }
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return io_fail(WS_ERR, errno, "read", err, err_cap);
        }
        rc = ws_io_wait(fd, POLLIN, deadline_ns, stop);
        if (rc != 0) {
            return io_fail(rc, errno, "read", err, err_cap);
        }
    }
}

int ws_fd_read_full(int fd, void *buf, size_t len, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                    size_t err_cap) {
    size_t got = 0;

    while (got < len) {
        ssize_t n;

        if (got > 0) {
            int rc = io_check(deadline_ns, stop);

            if (rc != WS_OK) {
                return io_fail(rc, 0, "read", err, err_cap);
            }
        }
        n = ws_fd_read(fd, (char *)buf + got, len - got, deadline_ns, stop, err, err_cap);

        if (n < 0) {
            return (int)n;
        }
        if (n == 0) {
            return ws_err_set(err, err_cap, "read: unexpected EOF");
        }
        got += (size_t)n;
    }
    return WS_OK;
}

int ws_fd_write_full(int fd, const void *buf, size_t len, int64_t deadline_ns, const ws_stop_t *stop, char *err,
                     size_t err_cap) {
    size_t done = 0;
    bool is_socket = true;
    bool retry = false;

    while (done < len) {
        const char *p = (const char *)buf + done;
        ssize_t n;
        int rc;

        if (retry) {
            /* Every retry (after EINTR, a short write or a wait) honours the deadline and the token. */
            rc = io_check(deadline_ns, stop);
            if (rc != WS_OK) {
                return io_fail(rc, 0, "write", err, err_cap);
            }
        }
        retry = true;
        n = is_socket ? send(fd, p, len - done, MSG_NOSIGNAL) : write(fd, p, len - done);
        if (n > 0) {
            done += (size_t)n;
            continue;
        }
        if (n == 0) {
            /* No progress and no error: retrying would spin forever. */
            return io_fail(WS_ERR, EIO, "write", err, err_cap);
        }
        if (errno == ENOTSOCK && is_socket) {
            is_socket = false;
            retry = done > 0; /* switching to write(2) is not a retry */
            continue;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return io_fail(WS_ERR, errno, "write", err, err_cap);
        }
        rc = ws_io_wait(fd, POLLOUT, deadline_ns, stop);
        if (rc != 0) {
            return io_fail(rc, errno, "write", err, err_cap);
        }
    }
    return WS_OK;
}

/* ============================================================ files and OS */

int ws_random_bytes(uint8_t *buf, size_t len) {
    size_t got = 0;

    if (buf == NULL && len > 0) {
        return -1;
    }
    while (got < len) {
        ssize_t n = getrandom(buf + got, len - got, 0);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

int ws_read_file(const char *path, size_t max_bytes, ws_buf_t *out, char *err, size_t err_cap) {
    char chunk[4096];
    char ebuf[128];
    size_t start;
    bool was_oom;
    int fd, saved = 0;

    if (path == NULL || out == NULL) {
        errno = EINVAL;
        return ws_err_set(err, err_cap, "read file: invalid argument");
    }
    start = out->len;
    was_oom = out->oom;
    /*
     * O_NONBLOCK: a FIFO without a writer would block open() forever (a
     * *_FILE secret is read before any signal handler is installed).
     * O_NOCTTY: a terminal never becomes the controlling one. Only regular
     * files are read; for those O_NONBLOCK changes nothing.
     */
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);
    if (fd < 0) {
        saved = errno;
        (void)ws_err_set(err, err_cap, "open %s: %s", path, ws_strerror(saved, ebuf, sizeof ebuf));
        errno = saved;
        return WS_ERR;
    }
    {
        struct stat st;

        if (fstat(fd, &st) != 0) {
            saved = errno;
            (void)ws_err_set(err, err_cap, "stat %s: %s", path, ws_strerror(saved, ebuf, sizeof ebuf));
        } else if (!S_ISREG(st.st_mode)) {
            saved = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
            (void)ws_err_set(err, err_cap, "read %s: not a regular file", path);
        }
        if (saved != 0) {
            (void)close(fd);
            errno = saved;
            return WS_ERR;
        }
    }
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            saved = errno;
            (void)ws_err_set(err, err_cap, "read %s: %s", path, ws_strerror(saved, ebuf, sizeof ebuf));
            break;
        }
        if (n == 0) {
            break;
        }
        if ((size_t)n > max_bytes - (out->len - start)) {
            saved = EFBIG;
            (void)ws_err_set(err, err_cap, "read %s: file is larger than %zu bytes", path, max_bytes);
            break;
        }
        if (ws_buf_append(out, chunk, (size_t)n) != 0) {
            saved = out->len + (size_t)n > ws_buf_limit(out) ? EFBIG : ENOMEM;
            (void)ws_err_set(err, err_cap, "read %s: %s", path,
                             saved == EFBIG ? "file is too large" : "out of memory");
            break;
        }
    }
    ws_zeroize(chunk, sizeof chunk);
    (void)close(fd);
    if (saved != 0) {
        if (out->data != NULL && out->len >= start) {
            ws_zeroize(out->data + start, out->len - start);
            out->len = start;
            out->data[start] = '\0';
        }
        out->oom = was_oom;
        errno = saved;
        return WS_ERR;
    }
    return WS_OK;
}

int ws_write_all(int fd, const void *buf, size_t len) {
    size_t done = 0;

    while (done < len) {
        ssize_t n = write(fd, (const char *)buf + done, len - done);

        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO; /* no progress: do not spin */
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

int ws_mkdir_p(const char *path, mode_t mode) {
    char tmp[WS_PATH_MAX];
    struct stat st;
    size_t len, i;

    if (path == NULL || path[0] == '\0') {
        errno = ENOENT;
        return -1;
    }
    len = strlen(path);
    if (len >= sizeof tmp) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(tmp, path, len + 1);
    for (i = 1; i <= len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\0') {
            char saved = tmp[i];

            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                return -1;
            }
            tmp[i] = saved;
        }
    }
    if (stat(path, &st) != 0) {
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return 0;
}
