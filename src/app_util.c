/*
 * app_util.c - pure helpers of the CLI: ws_mask_passwords and ws_short_err
 * (Go: maskPasswords and shortErr in internal/app/cli.go).
 */
#include "ws_app.h"

#include <stdio.h>
#include <string.h>

#define SHORT_ERR_MAX 120

/* The first occurrence of needle[0..nlen) in hay[0..hlen), or NULL (memmem without _GNU_SOURCE reliance). */
static const char *find_bytes(const char *hay, size_t hlen, const char *needle, size_t nlen) {
    size_t i;

    if (nlen == 0 || hlen < nlen) {
        return NULL;
    }
    for (i = 0; i + nlen <= hlen; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) {
            return hay + i;
        }
    }
    return NULL;
}

int ws_mask_passwords(const char *conf, size_t len, ws_buf_t *out) {
    static const char key[] = "password:";
    static const char masked[] = "password: '***'\n";
    size_t pos = 0;

    if (conf == NULL && len > 0) {
        return -1;
    }
    /* Go: for line := range bytes.Lines(conf) - every line keeps its '\n', the last one may lack it. */
    while (pos < len) {
        const char *line = conf + pos;
        const char *nl = memchr(line, '\n', len - pos);
        size_t line_len = nl != NULL ? (size_t)(nl - line) + 1 : len - pos;
        const char *hit = find_bytes(line, line_len, key, sizeof key - 1);

        if (hit != NULL) {
            size_t indent_len = (size_t)(hit - line), trimmed_len;

            (void)ws_trim_span(line, indent_len, &trimmed_len);
            if (trimmed_len == 0) {
                (void)ws_buf_append(out, line, indent_len);
                (void)ws_buf_append(out, masked, sizeof masked - 1);
                pos += line_len;
                continue;
            }
        }
        (void)ws_buf_append(out, line, line_len);
        pos += line_len;
    }
    return out->oom ? -1 : 0;
}

void ws_short_err(int rc, const char *err, char *out, size_t out_cap) {
    size_t n;

    if (out == NULL || out_cap == 0) {
        return;
    }
    if (rc == WS_ERR_TIMEOUT) {
        (void)ws_str_copy(out, out_cap, "timeout");
        return;
    }
    if (err == NULL) {
        err = "";
    }
    n = strlen(err);
    if (n > SHORT_ERR_MAX) {
        (void)snprintf(out, out_cap, "%.*s...", SHORT_ERR_MAX, err);
        return;
    }
    (void)ws_str_copy(out, out_cap, err);
}
