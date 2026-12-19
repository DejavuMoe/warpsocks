/*
 * ws_identity.h - the persisted WARP registration (identity.json) and the
 * manager that registers, refreshes and deletes it.
 *
 * Implemented in src/identity.c, which uses OpenSSL only for the X25519
 * key pair.
 *
 * File format - must stay readable and writable by v0.1.x (the Go
 * implementation) too, so a downgrade keeps the registration:
 *
 *   {
 *     "version": 1,
 *     "source": "consumer",
 *     "private_key": "<base64>",
 *     "device_id": "...",
 *     "token": "...",
 *     "account_id": "...",          only when not empty (Zero Trust)
 *     "license": "...",             only when not empty
 *     "account": { ... },           ws_cf_account_to_json
 *     "config": { ... },            ws_cf_config_to_json
 *     "created_at": "2026-11-29T12:00:00Z",
 *     "refreshed_at": "2026-11-29T12:00:00Z"
 *   }
 *
 * written with two-space indentation and no trailing newline. Timestamps
 * are RFC 3339 in UTC. Files written by v0.1.x carry fractional seconds
 * and possibly unknown members; both are accepted on load and dropped on
 * the next save.
 */
#ifndef WS_IDENTITY_H
#define WS_IDENTITY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ws_cfapi.h"
#include "ws_config.h"
#include "ws_util.h"

#define WS_IDENTITY_FILE "identity.json"
#define WS_IDENTITY_VERSION 1
#define WS_IDENTITY_MAX_SIZE ((size_t)1 << 20) /* largest identity.json accepted */

#define WS_WG_KEY_LEN 32
#define WS_WG_KEY_B64_LEN 45 /* 44 base64 characters + NUL */

_Static_assert(WS_CF_LICENSE_MAX == WS_LICENSE_MAX, "license fields must have the same size");

/* The persisted registration. */
typedef struct ws_identity {
    int version;
    char source[WS_CONFIG_SOURCE_MAX];  /* ws_config_source() at registration time */
    char private_key[WS_CF_KEY_MAX];    /* secret */
    char device_id[WS_CF_ID_MAX];
    char token[WS_CF_TOKEN_MAX];        /* secret */
    char account_id[WS_CF_ID_MAX];      /* Zero Trust account tag; "" for consumer */
    char license[WS_CF_LICENSE_MAX];    /* license applied by us; secret */
    ws_cf_account_t account;
    ws_cf_config_t config;
    int64_t created_at;   /* UTC epoch seconds */
    int64_t refreshed_at; /* UTC epoch seconds */
} ws_identity_t;

/* Wipes the structure (private key, token, license). */
void ws_identity_free(ws_identity_t *id);

/*
 * Decodes a WireGuard key: standard padded base64 of exactly 32 bytes.
 * On failure key is wiped.
 */
int ws_wg_parse_key(const char *b64, uint8_t key[WS_WG_KEY_LEN]);
/* ws_wg_parse_key(id->private_key). */
int ws_identity_parse_key(const ws_identity_t *id, uint8_t key[WS_WG_KEY_LEN]);

/*
 * Generates a Curve25519 key pair (the private key is clamped, as
 * wgtypes.GeneratePrivateKey does). Any output pointer may be NULL.
 */
int ws_wg_generate_keypair(uint8_t priv[WS_WG_KEY_LEN], uint8_t pub[WS_WG_KEY_LEN],
                           char priv_b64[WS_WG_KEY_B64_LEN], char pub_b64[WS_WG_KEY_B64_LEN]);

/* Serializes to the file format above. *out should be a secret buffer. */
int ws_identity_to_json(const ws_identity_t *id, ws_buf_t *out);
/* Parses the file format. On failure *out is wiped. */
int ws_identity_from_json(const char *src, size_t len, ws_identity_t *out, char *err, size_t err_cap);

/* ------------------------------------------------------------------ store */

/* Reads and writes <data_dir>/identity.json. */
typedef struct ws_id_store {
    char path[WS_PATH_MAX];
} ws_id_store_t;

/* Sets path to "<data_dir>/identity.json". -1 when it does not fit. */
int ws_id_store_init(ws_id_store_t *s, const char *data_dir);

/*
 * Returns 1 when an identity was loaded into *out, 0 when the file does
 * not exist (*out is zeroed), -1 on any other error ("parse <path>: ...").
 */
int ws_id_store_load(const ws_id_store_t *s, ws_identity_t *out, char *err, size_t err_cap);

/* Create and remove an empty temporary file beside the identity. */
int ws_id_store_probe(const ws_id_store_t *s, char *err, size_t cap);

/*
 * Writes atomically: creates the directory (0700) if needed, writes a new
 * mkstemps() file "identity.json.XXXXXX.tmp" (always 0600, so a stale or
 * planted temporary file can neither widen the mode nor redirect the
 * write), fsync()s it and rename()s it over the target. On failure the
 * temporary file is removed and the old identity is untouched.
 */
int ws_id_store_save(const ws_id_store_t *s, const ws_identity_t *id, char *err, size_t err_cap);

/*
 * Moves the file aside to "<path>.<YYYYMMDDTHHMMSSZ>.bak" and writes the
 * new name to bak_path.
 */
int ws_id_store_backup(const ws_id_store_t *s, char *bak_path, size_t bak_cap, char *err, size_t err_cap);

/* Deletes the file; a missing file is not an error. */
int ws_id_store_remove(const ws_id_store_t *s, char *err, size_t err_cap);

/* ---------------------------------------------------------------- manager */

/*
 * Combines the configuration, the store and the API client. cfg is
 * borrowed and must outlive the manager. Log lines go through ws_log().
 *
 * Every function that talks to the API takes an optional
 * `ws_cf_api_err_t *api_err` (see ws_cfapi.h) and returns WS_OK, WS_ERR,
 * WS_ERR_TIMEOUT or WS_ERR_STOPPED.
 */
typedef struct ws_id_manager {
    const ws_config_t *cfg;
    ws_id_store_t store;
    ws_cfapi_client_t api;
} ws_id_manager_t;

/* Sets up the store for cfg->data_dir and a production API client. */
int ws_id_manager_init(ws_id_manager_t *m, const ws_config_t *cfg, const ws_stop_t *stop);

/*
 * Returns a usable identity in *out: loads it; when its source differs
 * from ws_config_source() the file is backed up and a new device is
 * registered; registers when there is no file; binds WARP_LICENSE if it
 * is set and differs from the bound one (a failure there is logged, not
 * returned); finally validates the config ("stored registration unusable:
 * ...").
 */
int ws_id_manager_ensure(ws_id_manager_t *m, ws_identity_t *out, ws_cf_api_err_t *api_err, char *err,
                         size_t err_cap);

/*
 * Whether a lost registration can be recreated without the operator:
 * consumer mode, or Zero Trust with a service token (not a one-off JWT).
 */
bool ws_id_manager_can_reregister(const ws_id_manager_t *m);

/* The current server-side registration of id. */
int ws_id_manager_fetch(ws_id_manager_t *m, const ws_identity_t *id, ws_cf_device_t *out, ws_cf_api_err_t *api_err,
                        char *err, size_t err_cap);

/*
 * Pulls the current config from the API into *id and saves it.
 * *changed tells whether the tunnel config differs from before. When the
 * API says the registration is gone (ws_cf_is_unauthorized):
 *   - if ws_id_manager_can_reregister(), a new device is registered, *id is
 *     replaced by it and *changed is true;
 *   - otherwise the call fails with "registration was revoked and cannot
 *     be renewed without a service token: ...".
 * On any failure *id is unchanged (the candidate is persisted before
 * replacing *id) and *changed is set to false.
 */
int ws_id_manager_refresh(ws_id_manager_t *m, ws_identity_t *id, bool *changed, ws_cf_api_err_t *api_err, char *err,
                          size_t err_cap);

/*
 * Binds a WARP+ license now (CLI). Consumer mode only: otherwise
 * "licenses only apply to consumer WARP". Updates id->license, id->account
 * and, when the follow-up fetch works, id->config; then saves.
 */
int ws_id_manager_set_license(ws_id_manager_t *m, ws_identity_t *id, const char *license, ws_cf_api_err_t *api_err,
                              char *err, size_t err_cap);

/*
 * Deletes the registration at Cloudflare (Zero Trust API when
 * id->account_id is set) and then the local file. A registration that is
 * already gone server-side is not an error.
 */
int ws_id_manager_delete_reg(ws_id_manager_t *m, const ws_identity_t *id, ws_cf_api_err_t *api_err, char *err,
                             size_t err_cap);

#endif /* WS_IDENTITY_H */
