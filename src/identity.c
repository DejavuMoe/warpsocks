#include "ws_identity.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define GO_ZERO_TIME (-INT64_C(62135596800))

void ws_identity_free(ws_identity_t *id)
{
    ws_zeroize(id, sizeof(*id));
}

int ws_wg_parse_key(const char *b64, uint8_t key[WS_WG_KEY_LEN])
{
    size_t n;
    if (ws_b64_decode(b64, strlen(b64), WS_B64_STD, key, WS_WG_KEY_LEN, &n) < 0 || n != WS_WG_KEY_LEN) {
        ws_zeroize(key, WS_WG_KEY_LEN);
        return -1;
    }
    return 0;
}

int ws_identity_parse_key(const ws_identity_t *id, uint8_t key[WS_WG_KEY_LEN])
{
    return ws_wg_parse_key(id->private_key, key);
}

int ws_wg_generate_keypair(uint8_t priv[WS_WG_KEY_LEN], uint8_t pub[WS_WG_KEY_LEN],
                           char priv_b64[WS_WG_KEY_B64_LEN], char pub_b64[WS_WG_KEY_B64_LEN])
{
    uint8_t sk[WS_WG_KEY_LEN] = {0}, pk[WS_WG_KEY_LEN] = {0};
    int rc = WS_ERR;
    EVP_PKEY *key = NULL;
    if (ws_random_bytes(sk, sizeof(sk)) < 0) goto done;
    sk[0] &= 248;
    sk[31] = (sk[31] & 127) | 64;
    key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, sk, sizeof(sk));
    size_t n = sizeof(pk);
    if (!key || EVP_PKEY_get_raw_public_key(key, pk, &n) != 1 || n != sizeof(pk)) goto done;
    if ((priv_b64 && ws_b64_encode(sk, sizeof(sk), WS_B64_STD, priv_b64, WS_WG_KEY_B64_LEN) < 0) ||
        (pub_b64 && ws_b64_encode(pk, sizeof(pk), WS_B64_STD, pub_b64, WS_WG_KEY_B64_LEN) < 0))
        goto done;
    if (priv) memcpy(priv, sk, sizeof(sk));
    if (pub) memcpy(pub, pk, sizeof(pk));
    rc = 0;
done:
    EVP_PKEY_free(key);
    ws_zeroize(sk, sizeof(sk));
    ws_zeroize(pk, sizeof(pk));
    if (rc < 0) {
        if (priv) ws_zeroize(priv, WS_WG_KEY_LEN);
        if (pub) ws_zeroize(pub, WS_WG_KEY_LEN);
        if (priv_b64) ws_zeroize(priv_b64, WS_WG_KEY_B64_LEN);
        if (pub_b64) ws_zeroize(pub_b64, WS_WG_KEY_B64_LEN);
    }
    return rc;
}

#define ID_STR(obj, id, field) ws_json_obj_set_str(obj, #field, (id)->field)
#define ID_FIELD(obj, id, field) ws_json_field_str(obj, #field, (id)->field, sizeof((id)->field))

int ws_identity_to_json(const ws_identity_t *id, ws_buf_t *out)
{
    char created[WS_RFC3339_MAX], refreshed[WS_RFC3339_MAX];
    if (ws_time_format_rfc3339(id->created_at, created, sizeof(created)) < 0 ||
        ws_time_format_rfc3339(id->refreshed_at, refreshed, sizeof(refreshed)) < 0)
        return -1;
    ws_json_t *obj = ws_json_new_obj();
    int rc = ws_json_obj_set_i64(obj, "version", id->version);
    rc |= ID_STR(obj, id, source);
    rc |= ID_STR(obj, id, private_key);
    rc |= ID_STR(obj, id, device_id);
    rc |= ID_STR(obj, id, token);
    if (id->account_id[0]) rc |= ID_STR(obj, id, account_id);
    if (id->license[0]) rc |= ID_STR(obj, id, license);
    rc |= ws_json_obj_set(obj, "account", ws_cf_account_to_json(&id->account));
    rc |= ws_json_obj_set(obj, "config", ws_cf_config_to_json(&id->config));
    rc |= ws_json_obj_set_str(obj, "created_at", created);
    rc |= ws_json_obj_set_str(obj, "refreshed_at", refreshed);
    if (!rc) rc = ws_json_stringify(obj, true, out);
    ws_json_free(obj);
    return rc;
}

static int time_field(const ws_json_t *obj, const char *key, int64_t *out)
{
    char text[WS_RFC3339_MAX];
    int rc = ws_json_field_str(obj, key, text, sizeof(text));
    *out = GO_ZERO_TIME;
    return rc == 1 ? ws_time_parse_rfc3339(text, out) : rc;
}

int ws_identity_from_json(const char *src, size_t len, ws_identity_t *out, char *err, size_t cap)
{
    ws_identity_free(out);
    ws_json_t *obj;
    if (ws_json_parse(src, len, &obj, err, cap) < 0) return WS_ERR;
    int rc = 0;
    int64_t version = 0;
    if ((!ws_json_is_null(obj) && ws_json_type(obj) != WS_JSON_OBJECT) ||
        ws_json_field_i64(obj, "version", &version) < 0 || version < INT_MIN || version > INT_MAX ||
        ID_FIELD(obj, out, source) < 0 || ID_FIELD(obj, out, private_key) < 0 ||
        ID_FIELD(obj, out, device_id) < 0 || ID_FIELD(obj, out, token) < 0 ||
        ID_FIELD(obj, out, account_id) < 0 || ID_FIELD(obj, out, license) < 0 ||
        time_field(obj, "created_at", &out->created_at) < 0 ||
        time_field(obj, "refreshed_at", &out->refreshed_at) < 0) {
        rc = ws_err_set(err, cap, "invalid identity field");
    } else if (ws_cf_account_from_json(ws_json_obj_get(obj, "account"), &out->account, err, cap) < 0 ||
               ws_cf_config_from_json(ws_json_obj_get(obj, "config"), &out->config, err, cap) < 0) {
        rc = WS_ERR;
    } else {
        out->version = (int)version;
    }
    ws_json_free(obj);
    if (rc < 0) ws_identity_free(out);
    return rc;
}

int ws_id_store_init(ws_id_store_t *s, const char *dir)
{
    size_t len = strlen(dir);
    while (len > 1 && dir[len - 1] == '/') --len;
    if (len >= sizeof(s->path)) {
        s->path[0] = '\0';
        return -1;
    }
    const char *sep = len && dir[len - 1] != '/' ? "/" : "";
    int n = snprintf(s->path, sizeof(s->path), "%.*s%s" WS_IDENTITY_FILE, (int)len, dir, sep);
    if (n < 0 || (size_t)n >= sizeof(s->path)) {
        s->path[0] = '\0';
        return -1;
    }
    return 0;
}

/*
 * Reads the identity file into *out (a secret buffer). The file is opened
 * without following a final symlink and without blocking on a FIFO, and
 * must be a regular file: a planted symlink, FIFO or device is refused
 * instead of being followed or hanging startup. It must not be accessible
 * to group or others (mode 0600 or tighter, like ws_id_store_save writes
 * it). On failure errno keeps the cause (ENOENT for a missing file).
 */
static int read_identity_file(const char *path, ws_buf_t *out, char *err, size_t cap)
{
    char chunk[4096], reason[128];
    int saved = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        saved = errno;
        (void)ws_err_set(err, cap, "open %s: %s", path, ws_strerror(saved, reason, sizeof(reason)));
        errno = saved;
        return WS_ERR;
    }
    struct stat st;
    if (fstat(fd, &st) < 0) {
        saved = errno;
        (void)ws_err_set(err, cap, "stat %s: %s", path, ws_strerror(saved, reason, sizeof(reason)));
    } else if (!S_ISREG(st.st_mode)) {
        saved = EINVAL;
        (void)ws_err_set(err, cap, "open %s: not a regular file", path);
    } else if ((st.st_mode & 0077) != 0) {
        /* It holds the private key and the API token: refuse it instead of using a readable copy. */
        saved = EPERM;
        (void)ws_err_set(err, cap, "open %s: mode %04o gives access to group or others; run chmod 600 %s", path,
                         (unsigned)(st.st_mode & 07777), path);
    }
    while (!saved) {
        ssize_t n = read(fd, chunk, sizeof(chunk));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            saved = errno;
            (void)ws_err_set(err, cap, "read %s: %s", path, ws_strerror(saved, reason, sizeof(reason)));
        } else if (n == 0) {
            break;
        } else if ((size_t)n > WS_IDENTITY_MAX_SIZE - out->len) {
            saved = EFBIG;
            (void)ws_err_set(err, cap, "read %s: file is larger than %zu bytes", path, WS_IDENTITY_MAX_SIZE);
        } else if (ws_buf_append(out, chunk, (size_t)n) < 0) {
            saved = ENOMEM;
            (void)ws_err_set(err, cap, "read %s: out of memory", path);
        }
    }
    ws_zeroize(chunk, sizeof(chunk));
    (void)close(fd);
    if (saved) {
        errno = saved;
        return WS_ERR;
    }
    return WS_OK;
}

int ws_id_store_load(const ws_id_store_t *s, ws_identity_t *out, char *err, size_t cap)
{
    ws_identity_free(out);
    ws_buf_t data;
    ws_buf_init_secret(&data, WS_IDENTITY_MAX_SIZE);
    int rc = read_identity_file(s->path, &data, err, cap);
    if (rc < 0) {
        if (errno == ENOENT) {
            if (err && cap) err[0] = '\0';
            rc = 0;
        }
    } else {
        rc = ws_identity_from_json(ws_buf_cstr(&data), data.len, out, err, cap);
        if (rc < 0) rc = ws_err_prefix(err, cap, "parse %s", s->path);
        else rc = 1;
    }
    ws_buf_free_zero(&data);
    return rc;
}

static int store_error(char *err, size_t cap, const char *op, const char *path, int saved)
{
    char reason[128];
    return ws_err_set(err, cap, "%s %s: %s", op, path, ws_strerror(saved, reason, sizeof(reason)));
}

#define ID_TMP_SIZE (WS_PATH_MAX + sizeof(".XXXXXX.tmp"))

static int identity_temp(const ws_id_store_t *s, char tmp[ID_TMP_SIZE])
{
    (void)snprintf(tmp, ID_TMP_SIZE, "%s.XXXXXX.tmp", s->path);
    /* A concurrent fork+exec must not inherit the private key's file. */
    return mkostemps(tmp, 4, O_CLOEXEC);
}

int ws_id_store_probe(const ws_id_store_t *s, char *err, size_t cap)
{
    char tmp[ID_TMP_SIZE];
    int fd = identity_temp(s, tmp);
    if (fd < 0) return store_error(err, cap, "check DATA_DIR ownership and write access for", s->path, errno);
    int saved = close(fd) < 0 ? errno : 0;
    if (unlink(tmp) < 0) saved = errno;
    return saved ? store_error(err, cap, "clean up identity probe", tmp, saved) : WS_OK;
}

int ws_id_store_save(const ws_id_store_t *s, const ws_identity_t *id, char *err, size_t cap)
{
    char dir[WS_PATH_MAX], tmp[ID_TMP_SIZE];
    const char *slash = strrchr(s->path, '/');
    size_t parent = slash ? (size_t)(slash - s->path) : 0;
    if (!slash) (void)ws_str_copy(dir, sizeof(dir), ".");
    else (void)ws_str_copyn(dir, sizeof(dir), s->path, parent ? parent : 1);
    if (ws_mkdir_p(dir, 0700) < 0) return store_error(err, cap, "mkdir", dir, errno);

    ws_buf_t json;
    ws_buf_init_secret(&json, WS_IDENTITY_MAX_SIZE);
    int rc = ws_identity_to_json(id, &json);
    if (rc < 0) {
        rc = ws_err_set(err, cap, "encode identity");
    } else {
        int fd = identity_temp(s, tmp);
        if (fd < 0) {
            rc = store_error(err, cap, "create temporary identity", s->path, errno);
        } else {
            int saved = 0;
            if (fchmod(fd, 0600) < 0 || ws_write_all(fd, json.data, json.len) < 0 || fsync(fd) < 0)
                saved = errno;
            if (close(fd) < 0 && !saved) saved = errno;
            if (!saved && rename(tmp, s->path) < 0) saved = errno;
            if (saved) {
                (void)unlink(tmp);
                rc = store_error(err, cap, "save", s->path, saved);
            }
        }
    }
    ws_buf_free_zero(&json);
    return rc;
}

int ws_id_store_backup(const ws_id_store_t *s, char *bak, size_t bak_cap, char *err, size_t cap)
{
    char stamp[WS_RFC3339_MAX];
    if (ws_time_format_compact_utc(ws_wall_now_sec(), stamp, sizeof(stamp)) < 0)
        return ws_err_set(err, cap, "format identity backup time");
    int n = snprintf(bak, bak_cap, "%s.%s.bak", s->path, stamp);
    if (n < 0 || (size_t)n >= bak_cap) return ws_err_set(err, cap, "identity backup path is too long");
    if (rename(s->path, bak) < 0) return store_error(err, cap, "rename", s->path, errno);
    return 0;
}

int ws_id_store_remove(const ws_id_store_t *s, char *err, size_t cap)
{
    if (unlink(s->path) < 0 && errno != ENOENT) return store_error(err, cap, "remove", s->path, errno);
    return 0;
}

int ws_id_manager_init(ws_id_manager_t *m, const ws_config_t *cfg, const ws_stop_t *stop)
{
    m->cfg = cfg;
    ws_cfapi_client_init(&m->api);
    m->api.stop = stop;
    return ws_id_store_init(&m->store, cfg->data_dir);
}

/*
 * Whether a stored identity can actually run a tunnel: the registration
 * fields are present and the private key decodes to a 32-byte WireGuard
 * key. The decoded key is scratch and is wiped on every path.
 */
static int identity_usable(const ws_identity_t *id, char *err, size_t cap)
{
    uint8_t key[WS_WG_KEY_LEN];
    int rc = ws_identity_parse_key(id, key);
    ws_zeroize(key, sizeof(key));
    if (rc < 0) return ws_err_set(err, cap, "private key: invalid WireGuard key");
    if (!id->device_id[0] || !id->token[0]) return ws_err_set(err, cap, "device id or token missing");
    return 0;
}

static bool service_token(const ws_config_t *cfg)
{
    return cfg->zt_client_id[0] && cfg->zt_client_secret[0];
}

static int register_zt(ws_id_manager_t *m, ws_identity_t *id, const char *pub, ws_cf_device_t *dev,
                       ws_cf_api_err_t *ae, char *err, size_t cap)
{
    const ws_config_t *cfg = m->cfg;
    ws_buf_t jwt;
    ws_buf_init_secret(&jwt, WS_ZT_JWT_MAX);
    const char *token = cfg->zt_jwt;
    int rc = 0;
    if (service_token(cfg)) {
        rc = ws_cfapi_fetch_access_jwt(&m->api, cfg->zt_team, cfg->zt_client_id, cfg->zt_client_secret,
                                       &jwt, err, cap);
        token = ws_buf_cstr(&jwt);
    } else if (!*token) {
        rc = ws_err_set(err, cap, "no Zero Trust credentials");
    }
    if (!rc) rc = ws_cfapi_jwt_account_id(token, id->account_id, sizeof(id->account_id), err, cap);
    if (!rc) {
        ws_cf_zt_reg_req_t req = {.type = "linux", .model = "warpsocks"};
        char host[256] = {0};
        (void)gethostname(host, sizeof(host) - 1);
        (void)snprintf(req.name, sizeof(req.name), "warpsocks-%.90s", host);
        (void)ws_str_copy(req.key, sizeof(req.key), pub);
        ws_log(WS_LOG_INFO, "enrolling Zero Trust device", "team=%s", cfg->zt_team);
        rc = ws_cfapi_register_zt(&m->api, token, &req, dev, ae, err, cap);
    }
    ws_buf_free_zero(&jwt);
    return rc;
}

static int register_device(ws_id_manager_t *m, ws_identity_t *id, ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_identity_free(id);
    id->version = WS_IDENTITY_VERSION;
    char pub[WS_WG_KEY_B64_LEN];
    if (ws_config_source(m->cfg, id->source, sizeof(id->source)) < 0 ||
        ws_wg_generate_keypair(NULL, NULL, id->private_key, pub) < 0) {
        ws_identity_free(id);
        return ws_err_set(err, cap, "prepare registration: cannot create source or WireGuard key");
    }
    ws_cf_device_t dev = {0};
    int rc;
    if (m->cfg->mode == WS_MODE_ZEROTRUST) {
        rc = register_zt(m, id, pub, &dev, ae, err, cap);
    } else {
        ws_log(WS_LOG_INFO, "registering consumer WARP device", NULL);
        rc = ws_cfapi_register_consumer(&m->api, pub, &dev, ae, err, cap);
    }

    if (rc < 0) {
        ws_err_prefix(err, cap, "register");
    } else if (!dev.token[0]) {
        rc = ws_err_set(err, cap, "register: response has no token");
    } else if (ws_cf_config_validate(&dev.config, err, cap) < 0) {
        rc = ws_err_prefix(err, cap, "register");
    } else {
        if (m->cfg->mode == WS_MODE_ZEROTRUST && dev.has_policy && dev.policy.tunnel_protocol[0])
            ws_log(WS_LOG_INFO, "device profile tunnel protocol is ignored, using WireGuard",
                   "profile=%s", dev.policy.tunnel_protocol);
        memcpy(id->device_id, dev.id, sizeof(id->device_id));
        memcpy(id->token, dev.token, sizeof(id->token));
        id->account = dev.account;
        id->config = dev.config;
        id->created_at = id->refreshed_at = ws_wall_now_sec();
        rc = ws_id_store_save(&m->store, id, err, cap);
        if (rc < 0) ws_err_prefix(err, cap, "save identity");
        else ws_log(WS_LOG_INFO, "registered", "device=%s account_type=%s", id->device_id, id->account.account_type);
    }

    ws_cf_device_free(&dev);
    ws_zeroize(pub, sizeof(pub));
    if (rc < 0) ws_identity_free(id);
    return rc;
}

static void apply_license(ws_id_manager_t *m, ws_identity_t *id, const char *failure)
{
    const char *lic = m->cfg->license;
    if (m->cfg->mode != WS_MODE_CONSUMER || !*lic || !strcmp(lic, id->license)) return;
    ws_log(WS_LOG_INFO, "binding WARP+ license", NULL);
    char err[WS_ERR_MAX] = {0};
    if (ws_id_manager_set_license(m, id, lic, NULL, err, sizeof(err)) < 0)
        ws_log(WS_LOG_ERROR, failure, "err=%s", err);
    else
        ws_log(WS_LOG_INFO, "license bound", "account_type=%s", id->account.account_type);
    ws_zeroize(err, sizeof(err));
}

int ws_id_manager_ensure(ws_id_manager_t *m, ws_identity_t *out, ws_cf_api_err_t *ae, char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    if (ws_mkdir_p(m->cfg->data_dir, 0700) < 0)
        return store_error(err, cap, "mkdir", m->cfg->data_dir, errno);
    if (ws_id_store_probe(&m->store, err, cap) < 0) return WS_ERR;
    int rc = ws_id_store_load(&m->store, out, err, cap);
    if (rc < 0) return rc;
    if (rc == 1) {
        char source[WS_CONFIG_SOURCE_MAX];
        if (ws_config_source(m->cfg, source, sizeof(source)) < 0) {
            ws_identity_free(out);
            return ws_err_set(err, cap, "registration source is too long");
        }
        if (strcmp(out->source, source)) {
            char backup[WS_PATH_MAX + WS_RFC3339_MAX + 5];
            if (ws_id_store_backup(&m->store, backup, sizeof(backup), err, cap) < 0) {
                ws_identity_free(out);
                return ws_err_prefix(err, cap, "backup identity");
            }
            ws_log(WS_LOG_WARN, "registration source changed, registering a new device",
                   "old=%s new=%s backup=%s", out->source, source, backup);
            rc = 0;
        } else {
            ws_log(WS_LOG_INFO, "loaded identity", "device=%s account_type=%s",
                   out->device_id, out->account.account_type);
        }
    }
    if (!rc) {
        rc = register_device(m, out, ae, err, cap);
        if (rc < 0) return rc;
    }
    apply_license(m, out, "binding WARP+ license failed, continuing with current account");
    if (identity_usable(out, err, cap) < 0 || ws_cf_config_validate(&out->config, err, cap) < 0) {
        ws_identity_free(out);
        return ws_err_prefix(err, cap, "stored registration unusable");
    }
    return 0;
}

bool ws_id_manager_can_reregister(const ws_id_manager_t *m)
{
    return m->cfg->mode == WS_MODE_CONSUMER || service_token(m->cfg);
}

int ws_id_manager_fetch(ws_id_manager_t *m, const ws_identity_t *id, ws_cf_device_t *out,
                        ws_cf_api_err_t *ae, char *err, size_t cap)
{
    if (m->cfg->mode == WS_MODE_ZEROTRUST)
        return ws_cfapi_get_zt(&m->api, id->account_id, id->device_id, id->token, out, ae, err, cap);
    return ws_cfapi_get_consumer(&m->api, id->device_id, id->token, out, ae, err, cap);
}

int ws_id_manager_refresh(ws_id_manager_t *m, ws_identity_t *id, bool *changed, ws_cf_api_err_t *ae,
                          char *err, size_t cap)
{
    ws_cf_api_err_t local;
    *changed = false;
    ws_cf_device_t dev = {0};
    int rc = ws_id_manager_fetch(m, id, &dev, &local, err, cap);
    bool revoked = rc < 0 && ws_cf_is_unauthorized(&local);
    if (ae) *ae = local;
    ws_zeroize(&local, sizeof(local));
    if (revoked) {
        if (!ws_id_manager_can_reregister(m)) {
            rc = ws_err_prefix(err, cap, "registration was revoked and cannot be renewed without a service token");
        } else {
            ws_log(WS_LOG_WARN, "registration revoked or deleted, registering again", NULL);
            ws_cf_api_err_clear(ae);
            ws_identity_t next;
            rc = register_device(m, &next, ae, err, cap);
            if (!rc) {
                apply_license(m, &next, "binding WARP+ license failed");
                *id = next;
                *changed = true;
                if (err && cap) err[0] = '\0';
            }
            ws_identity_free(&next);
        }
    } else if (!rc) {
        if (ws_cf_config_validate(&dev.config, err, cap) < 0) {
            rc = ws_err_prefix(err, cap, "refreshed config unusable");
        } else {
            /*
             * Update a copy and adopt it only once it is on disk: if the save
             * fails, *id keeps the old config, so the next refresh still sees
             * the change (and reports *changed) instead of comparing the new
             * config with itself.
             */
            ws_identity_t *cand = malloc(sizeof(*cand));
            if (!cand) {
                rc = ws_err_set(err, cap, "refresh: out of memory");
            } else {
                *cand = *id;
                cand->config = dev.config;
                if (dev.account.id[0]) cand->account = dev.account;
                cand->refreshed_at = ws_wall_now_sec();
                rc = ws_id_store_save(&m->store, cand, err, cap);
                if (!rc) {
                    *changed = !ws_cf_config_equal(&id->config, &cand->config);
                    *id = *cand;
                }
                ws_identity_free(cand);
                free(cand);
            }
        }
    }
    ws_cf_device_free(&dev);
    return rc;
}

int ws_id_manager_set_license(ws_id_manager_t *m, ws_identity_t *id, const char *license, ws_cf_api_err_t *ae,
                              char *err, size_t cap)
{
    ws_cf_api_err_clear(ae);
    if (m->cfg->mode != WS_MODE_CONSUMER)
        return ws_err_set(err, cap, "licenses only apply to consumer WARP");
    char value[WS_CF_LICENSE_MAX];
    /* Measure before copying: a truncated copy of an overlong license would linger on the stack. */
    if (!license || strnlen(license, sizeof(value)) >= sizeof(value))
        return ws_err_set(err, cap, "license is too long");
    (void)ws_str_copy(value, sizeof(value), license);
    int rc = ws_cfapi_set_license(&m->api, id->device_id, id->token, value, &id->account, ae, err, cap);
    if (!rc) {
        (void)ws_str_copy(id->license, sizeof(id->license), value);
        ws_cf_device_t dev = {0};
        if (ws_cfapi_get_consumer(&m->api, id->device_id, id->token, &dev, NULL, NULL, 0) == 0 &&
            ws_cf_config_validate(&dev.config, NULL, 0) == 0)
            id->config = dev.config;
        ws_cf_device_free(&dev);
        rc = ws_id_store_save(&m->store, id, err, cap);
    }
    ws_zeroize(value, sizeof(value));
    return rc;
}

int ws_id_manager_delete_reg(ws_id_manager_t *m, const ws_identity_t *id, ws_cf_api_err_t *ae,
                             char *err, size_t cap)
{
    ws_cf_api_err_t local;
    int rc = id->account_id[0] ?
        ws_cfapi_delete_zt(&m->api, id->account_id, id->device_id, id->token, &local, err, cap) :
        ws_cfapi_delete_consumer(&m->api, id->device_id, id->token, &local, err, cap);
    if (rc < 0 && ws_cf_is_unauthorized(&local)) {
        rc = 0;
        ws_cf_api_err_clear(&local);
        if (err && cap) err[0] = '\0';
    }
    if (ae) *ae = local;
    ws_zeroize(&local, sizeof(local));
    return rc < 0 ? rc : ws_id_store_remove(&m->store, err, cap);
}
