#include "ws_identity.h"

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- test harness interface (tests/test_main.c); copy this block into a new test file ---- */
typedef void (*ws_test_fn)(void);
void ws_test_register(const char *file, const char *name, ws_test_fn fn);
void ws_test_failf(const char *file, int line, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
const char *ws_test_tmpdir(void);

#define TEST(name) \
    static void test_##name(void); \
    __attribute__((constructor)) static void register_##name(void) { \
        ws_test_register(__FILE__, #name, test_##name); \
    } \
    static void test_##name(void)
#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            ws_test_failf(__FILE__, __LINE__, "CHECK failed: %s", #cond); \
        } \
    } while (0)
#define REQUIRE(cond) \
    do { \
        if (!(cond)) { \
            ws_test_failf(__FILE__, __LINE__, "REQUIRE failed: %s", #cond); \
            return; \
        } \
    } while (0)
#define CHECK_INT(got, want) \
    do { \
        long long got_ = (long long)(got), want_ = (long long)(want); \
        if (got_ != want_) { \
            ws_test_failf(__FILE__, __LINE__, "%s = %lld, want %lld", #got, got_, want_); \
        } \
    } while (0)
#define CHECK_STR(got, want) \
    do { \
        const char *got_ = (got), *want_ = (want); \
        if (got_ == NULL || strcmp(got_, want_) != 0) { \
            ws_test_failf(__FILE__, __LINE__, "%s = \"%s\", want \"%s\"", #got, got_ == NULL ? "(null)" : got_, want_); \
        } \
    } while (0)


typedef struct test_cf_server test_cf_server_t;
test_cf_server_t *ws_test_cf_server_start(ws_cfapi_client_t *client);
unsigned ws_test_cf_server_stop(test_cf_server_t *server);

/*
 * Identity fixtures are private like the files the store writes (0600):
 * ws_id_store_load refuses an identity that group or others can access.
 */
static int write_text(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int rc = fchmod(fd, 0600) < 0 || ws_write_all(fd, text, strlen(text)) < 0 ? -1 : 0;
    if (close(fd) < 0) rc = -1;
    return rc;
}

static size_t dir_count(const char *path, const char *suffix)
{
    DIR *dir = opendir(path);
    if (!dir) return SIZE_MAX;
    size_t n = 0;
    struct dirent *e;
    while ((e = readdir(dir))) {
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..") && ws_str_has_suffix(e->d_name, suffix)) ++n;
    }
    (void)closedir(dir);
    return n;
}

TEST(store_probe_preserves_identity)
{
    const char *dir = ws_test_tmpdir();
    ws_id_store_t s;
    ws_identity_t id = {.version = 1, .device_id = "existing"};
    REQUIRE(ws_id_store_init(&s, dir) == 0);
    REQUIRE(ws_id_store_save(&s, &id, NULL, 0) == 0);
    REQUIRE(chmod(dir, 0500) == 0);
    int rc = ws_id_store_probe(&s, NULL, 0);
    REQUIRE(chmod(dir, 0700) == 0);
    if (geteuid() != 0) CHECK(rc < 0);
    REQUIRE(ws_id_store_probe(&s, NULL, 0) == 0);
    CHECK_INT(dir_count(dir, ""), 1);
    REQUIRE(ws_id_store_load(&s, &id, NULL, 0) == 1);
    CHECK_STR(id.device_id, "existing");
    ws_identity_free(&id);
}

TEST(store_round_trip)
{
    const char *dir = ws_test_tmpdir();
    ws_id_store_t s;
    REQUIRE(ws_id_store_init(&s, dir) == 0);
    ws_identity_t got, want = {.version = 1, .source = "consumer", .private_key = "k", .device_id = "d",
                               .token = "t", .created_at = 1, .config.client_id = "XRIH"};
    CHECK_INT(ws_id_store_load(&s, &got, NULL, 0), 0);
    CHECK(!got.device_id[0]);
    REQUIRE(ws_id_store_save(&s, &want, NULL, 0) == 0);
    struct stat st;
    REQUIRE(stat(s.path, &st) == 0);
    CHECK_INT(st.st_mode & 0777, 0600);
    REQUIRE(ws_id_store_load(&s, &got, NULL, 0) == 1);
    CHECK_STR(got.device_id, "d");
    CHECK_STR(got.config.client_id, "XRIH");
    CHECK_INT(got.created_at, want.created_at);
    CHECK_INT(dir_count(dir, ""), 1);
    ws_identity_free(&got);
    ws_identity_free(&want);
}

TEST(store_save_tightens_mode)
{
    ws_id_store_t s;
    REQUIRE(ws_id_store_init(&s, ws_test_tmpdir()) == 0);
    char leftover[WS_PATH_MAX + 5];
    (void)snprintf(leftover, sizeof(leftover), "%s.tmp", s.path);
    REQUIRE(write_text(s.path, "{}") == 0 && write_text(leftover, "{}") == 0);
    REQUIRE(chmod(s.path, 0644) == 0 && chmod(leftover, 0644) == 0);
    ws_identity_t id = {.device_id = "d"};
    REQUIRE(ws_id_store_save(&s, &id, NULL, 0) == 0);
    struct stat st;
    REQUIRE(stat(s.path, &st) == 0);
    CHECK_INT(st.st_mode & 0777, 0600);
    REQUIRE(stat(leftover, &st) == 0);
    CHECK_INT(st.st_mode & 0777, 0644);
}

TEST(store_backup_and_remove)
{
    const char *dir = ws_test_tmpdir();
    ws_id_store_t s;
    REQUIRE(ws_id_store_init(&s, dir) == 0);
    ws_identity_t id = {.device_id = "old"}, loaded;
    REQUIRE(ws_id_store_save(&s, &id, NULL, 0) == 0);
    char backup[WS_PATH_MAX + WS_RFC3339_MAX + 5];
    REQUIRE(ws_id_store_backup(&s, backup, sizeof(backup), NULL, 0) == 0);
    CHECK(!strncmp(backup, s.path, strlen(s.path)));
    CHECK(ws_str_has_suffix(backup, "Z.bak"));
    CHECK_INT(dir_count(dir, ".bak"), 1);
    CHECK_INT(ws_id_store_load(&s, &loaded, NULL, 0), 0);
    CHECK_INT(ws_id_store_remove(&s, NULL, 0), 0);
}

TEST(store_rejects_corrupt_file)
{
    ws_id_store_t s;
    REQUIRE(ws_id_store_init(&s, ws_test_tmpdir()) == 0);
    REQUIRE(write_text(s.path, "{") == 0);
    ws_identity_t id;
    char err[WS_ERR_MAX];
    CHECK_INT(ws_id_store_load(&s, &id, err, sizeof(err)), -1);
    CHECK(!strncmp(err, "parse ", 6));
    CHECK(!id.device_id[0]);
}

TEST(config_equal)
{
    ws_cf_config_t a = {.client_id = "x", .peers = {{.public_key = "k"}}, .peer_count = 1}, b = a;
    CHECK(ws_cf_config_equal(&a, &b));
    CHECK(ws_str_copy(b.addr_v6, sizeof(b.addr_v6), "2606:4700::1") == 0);
    CHECK(!ws_cf_config_equal(&a, &b));
}

TEST(go_generated_identity)
{
    /* encoding/json MarshalIndent of the Go Identity and cfapi types. */
    static const char original[] =
        "{\n"
        "  \"version\": 1,\n"
        "  \"source\": \"zerotrust:team\",\n"
        "  \"private_key\": \"k\",\n"
        "  \"device_id\": \"d\",\n"
        "  \"token\": \"\\u003ct\\u003e\",\n"
        "  \"account_id\": \"tag\",\n"
        "  \"license\": \"applied\",\n"
        "  \"account\": {\n"
        "    \"id\": \"acct\",\n"
        "    \"account_type\": \"team\",\n"
        "    \"warp_plus\": true,\n"
        "    \"license\": \"returned\",\n"
        "    \"premium_data\": 123,\n"
        "    \"quota\": 999,\n"
        "    \"organization\": \"team\"\n"
        "  },\n"
        "  \"config\": {\n"
        "    \"client_id\": \"AAEC\",\n"
        "    \"interface\": {\n"
        "      \"addresses\": {\n"
        "        \"v4\": \"172.16.0.2\",\n"
        "        \"v6\": \"\"\n"
        "      }\n"
        "    },\n"
        "    \"peers\": [\n"
        "      {\n"
        "        \"public_key\": \"p\",\n"
        "        \"endpoint\": {\n"
        "          \"host\": \"host\",\n"
        "          \"v4\": \"1.1.1.1:0\",\n"
        "          \"v6\": \"\",\n"
        "          \"ports\": [\n"
        "            2408,\n"
        "            500\n"
        "          ]\n"
        "        }\n"
        "      }\n"
        "    ]\n"
        "  },\n"
        "  \"created_at\": \"1970-01-01T00:00:01.123456789Z\",\n"
        "  \"refreshed_at\": \"1970-01-01T00:00:02.987654321Z\",\n"
        "  \"unknown\": {\n"
        "    \"foo\": 1\n"
        "  }\n"
        "}";
    static const char expected[] =
        "{\n"
        "  \"version\": 1,\n"
        "  \"source\": \"zerotrust:team\",\n"
        "  \"private_key\": \"k\",\n"
        "  \"device_id\": \"d\",\n"
        "  \"token\": \"\\u003ct\\u003e\",\n"
        "  \"account_id\": \"tag\",\n"
        "  \"license\": \"applied\",\n"
        "  \"account\": {\n"
        "    \"id\": \"acct\",\n"
        "    \"account_type\": \"team\",\n"
        "    \"warp_plus\": true,\n"
        "    \"license\": \"returned\",\n"
        "    \"premium_data\": 123,\n"
        "    \"quota\": 999,\n"
        "    \"organization\": \"team\"\n"
        "  },\n"
        "  \"config\": {\n"
        "    \"client_id\": \"AAEC\",\n"
        "    \"interface\": {\n"
        "      \"addresses\": {\n"
        "        \"v4\": \"172.16.0.2\",\n"
        "        \"v6\": \"\"\n"
        "      }\n"
        "    },\n"
        "    \"peers\": [\n"
        "      {\n"
        "        \"public_key\": \"p\",\n"
        "        \"endpoint\": {\n"
        "          \"host\": \"host\",\n"
        "          \"v4\": \"1.1.1.1:0\",\n"
        "          \"v6\": \"\",\n"
        "          \"ports\": [\n"
        "            2408,\n"
        "            500\n"
        "          ]\n"
        "        }\n"
        "      }\n"
        "    ]\n"
        "  },\n"
        "  \"created_at\": \"1970-01-01T00:00:01Z\",\n"
        "  \"refreshed_at\": \"1970-01-01T00:00:02Z\"\n"
        "}";

    ws_id_store_t s;
    REQUIRE(ws_id_store_init(&s, ws_test_tmpdir()) == 0);
    REQUIRE(write_text(s.path, original) == 0);
    ws_identity_t id;
    REQUIRE(ws_id_store_load(&s, &id, NULL, 0) == 1);
    CHECK_INT(id.created_at, 1);
    CHECK_INT(id.refreshed_at, 2);
    CHECK_STR(id.token, "<t>");
    CHECK_STR(id.account.license, "returned");
    CHECK_STR(id.license, "applied");
    REQUIRE(ws_id_store_save(&s, &id, NULL, 0) == 0);
    ws_buf_t serialized;
    ws_buf_init_secret(&serialized, WS_IDENTITY_MAX_SIZE);
    CHECK(ws_read_file(s.path, WS_IDENTITY_MAX_SIZE, &serialized, NULL, 0) == 0);
    CHECK_INT(serialized.len, sizeof(expected) - 1);
    CHECK_STR(ws_buf_cstr(&serialized), expected);
    ws_buf_free_zero(&serialized);
    ws_identity_free(&id);
}

TEST(wireguard_keypair)
{
    ws_identity_t id = {0};
    uint8_t priv[WS_WG_KEY_LEN], pub[WS_WG_KEY_LEN], parsed[WS_WG_KEY_LEN];
    char encoded_pub[WS_WG_KEY_B64_LEN];
    REQUIRE(ws_wg_generate_keypair(priv, pub, id.private_key, encoded_pub) == 0);
    CHECK_INT(priv[0] & 7, 0);
    CHECK_INT(priv[31] & 192, 64);
    CHECK(ws_identity_parse_key(&id, parsed) == 0);
    CHECK(!memcmp(priv, parsed, sizeof(priv)));
    CHECK(ws_wg_parse_key(encoded_pub, parsed) == 0);
    CHECK(!memcmp(pub, parsed, sizeof(pub)));
    CHECK(memcmp(pub, priv, sizeof(pub)));
    CHECK(ws_wg_parse_key("invalid key", parsed) < 0);
    CHECK(!memcmp(parsed, (uint8_t[WS_WG_KEY_LEN]){0}, sizeof(parsed)));
    CHECK(ws_wg_generate_keypair(NULL, NULL, NULL, NULL) == 0);
    ws_zeroize(priv, sizeof(priv));
    ws_zeroize(parsed, sizeof(parsed));
    ws_identity_free(&id);
}

static test_cf_server_t *zt_manager(ws_id_manager_t *m, ws_config_t *cfg, bool with_secret)
{
    ws_config_init(cfg);
    cfg->mode = WS_MODE_ZEROTRUST;
    if (ws_str_copy(cfg->data_dir, sizeof(cfg->data_dir), ws_test_tmpdir()) < 0 ||
        ws_str_copy(cfg->zt_team, sizeof(cfg->zt_team), "team") < 0)
        return NULL;
    if (with_secret) {
        (void)ws_str_copy(cfg->zt_client_id, sizeof(cfg->zt_client_id), "0123456789abcdef.access");
        (void)ws_str_copy(cfg->zt_client_secret, sizeof(cfg->zt_client_secret), "secret");
    } else {
        (void)ws_str_copy(cfg->zt_jwt, sizeof(cfg->zt_jwt),
                          "eyJhbGciOiJub25lIn0.eyJhY2NvdW50X2lkIjoiYWNjdDAxMjMifQ.sig");
    }
    if (ws_id_manager_init(m, cfg, NULL) < 0) return NULL;
    return ws_test_cf_server_start(&m->api);
}

static bool ensure_id(ws_id_manager_t *m, ws_identity_t *id)
{
    char err[WS_ERR_MAX];
    if (ws_id_manager_ensure(m, id, NULL, err, sizeof(err)) == 0) return true;
    ws_test_failf(__FILE__, __LINE__, "%s", err);
    return false;
}

TEST(ensure_registers_once_and_persists)
{
    ws_id_manager_t m;
    ws_config_t cfg;
    test_cf_server_t *server = zt_manager(&m, &cfg, true);
    REQUIRE(server);
    ws_identity_t id, again;
    if (ensure_id(&m, &id)) {
        CHECK_STR(id.source, "zerotrust:team");
        CHECK_STR(id.account_id, "acct0123");
        if (ensure_id(&m, &again)) {
            CHECK_STR(again.device_id, id.device_id);
            CHECK_STR(again.private_key, id.private_key);
        }
    }
    CHECK_INT(ws_test_cf_server_stop(server), 1);
    ws_identity_free(&id);
    ws_identity_free(&again);
    ws_config_free(&cfg);
}

TEST(refresh_reregisters_deleted_device)
{
    ws_id_manager_t m;
    ws_config_t cfg;
    test_cf_server_t *server = zt_manager(&m, &cfg, true);
    REQUIRE(server);
    ws_identity_t id;
    if (ensure_id(&m, &id)) {
        bool changed = true;
        CHECK(ws_id_manager_can_reregister(&m));
        CHECK(ws_id_manager_refresh(&m, &id, &changed, NULL, NULL, 0) == 0);
        CHECK(!changed);
        char old[WS_CF_ID_MAX];
        (void)ws_str_copy(old, sizeof(old), id.device_id);
        CHECK(ws_cfapi_delete_zt(&m.api, id.account_id, id.device_id, id.token, NULL, NULL, 0) == 0);
        ws_cf_api_err_t ae;
        CHECK(ws_id_manager_refresh(&m, &id, &changed, &ae, NULL, 0) == 0);
        CHECK(changed);
        CHECK(!ae.is_api_err);
        CHECK(strcmp(id.device_id, old));
        ws_identity_t stored;
        CHECK_INT(ws_id_store_load(&m.store, &stored, NULL, 0), 1);
        CHECK_STR(stored.device_id, id.device_id);
        ws_identity_free(&stored);
    }
    CHECK_INT(ws_test_cf_server_stop(server), 2);
    ws_identity_free(&id);
    ws_config_free(&cfg);
}

TEST(refresh_without_service_token_reports_revocation)
{
    ws_id_manager_t m;
    ws_config_t cfg;
    test_cf_server_t *server = zt_manager(&m, &cfg, false);
    REQUIRE(server);
    ws_identity_t id;
    if (ensure_id(&m, &id)) {
        CHECK(!ws_id_manager_can_reregister(&m));
        CHECK(ws_cfapi_delete_zt(&m.api, id.account_id, id.device_id, id.token, NULL, NULL, 0) == 0);
        char err[WS_ERR_MAX] = {0};
        ws_cf_api_err_t ae;
        bool changed = true;
        CHECK(ws_id_manager_refresh(&m, &id, &changed, &ae, err, sizeof(err)) < 0);
        CHECK(!changed);
        CHECK(ws_cf_is_unauthorized(&ae));
        CHECK(strstr(err, "cannot be renewed without a service token") != NULL);
        CHECK_STR(id.device_id, "t.1");
    }
    CHECK_INT(ws_test_cf_server_stop(server), 1);
    ws_identity_free(&id);
    ws_config_free(&cfg);
}

TEST(ensure_source_change_backs_up)
{
    ws_id_manager_t m;
    ws_config_t cfg;
    test_cf_server_t *server = zt_manager(&m, &cfg, true);
    REQUIRE(server);
    ws_identity_t old, id;
    if (ensure_id(&m, &old)) {
        (void)ws_str_copy(cfg.zt_team, sizeof(cfg.zt_team), "other");
        if (ensure_id(&m, &id)) {
            CHECK_STR(id.source, "zerotrust:other");
            CHECK(strcmp(id.device_id, old.device_id));
            CHECK_INT(dir_count(cfg.data_dir, ".bak"), 1);
        }
    }
    CHECK_INT(ws_test_cf_server_stop(server), 2);
    ws_identity_free(&old);
    ws_identity_free(&id);
    ws_config_free(&cfg);
}

TEST(delete_removes_local_identity)
{
    ws_id_manager_t m;
    ws_config_t cfg;
    test_cf_server_t *server = zt_manager(&m, &cfg, true);
    REQUIRE(server);
    ws_identity_t id;
    if (ensure_id(&m, &id)) {
        ws_identity_t stored;
        CHECK(ws_id_manager_delete_reg(&m, &id, NULL, NULL, 0) == 0);
        CHECK_INT(ws_id_store_load(&m.store, &stored, NULL, 0), 0);
        CHECK(ws_id_manager_delete_reg(&m, &id, NULL, NULL, 0) == 0);
        ws_identity_free(&stored);
    }
    CHECK_INT(ws_test_cf_server_stop(server), 1);
    ws_identity_free(&id);
    ws_config_free(&cfg);
}

TEST(store_load_rejects_non_regular_files)
{
    const char *dir = ws_test_tmpdir();
    ws_id_store_t s;
    REQUIRE(ws_id_store_init(&s, dir) == 0);
    ws_identity_t id;
    char err[WS_ERR_MAX];

    /* A FIFO must be refused at once instead of blocking startup. */
    REQUIRE(mkfifo(s.path, 0600) == 0);
    CHECK_INT(ws_id_store_load(&s, &id, err, sizeof(err)), -1);
    CHECK(strstr(err, "not a regular file") != NULL);
    CHECK(!id.device_id[0]);
    REQUIRE(unlink(s.path) == 0);

    /* A symlink is not followed, even to a valid identity. */
    ws_id_store_t real;
    char real_dir[WS_PATH_MAX];
    (void)snprintf(real_dir, sizeof(real_dir), "%s/real", dir);
    REQUIRE(ws_id_store_init(&real, real_dir) == 0);
    ws_identity_t want = {.version = 1, .source = "consumer", .device_id = "planted"};
    REQUIRE(ws_id_store_save(&real, &want, NULL, 0) == 0);
    REQUIRE(ws_id_store_load(&real, &id, NULL, 0) == 1);
    REQUIRE(symlink(real.path, s.path) == 0);
    CHECK_INT(ws_id_store_load(&s, &id, err, sizeof(err)), -1);
    CHECK(!strncmp(err, "open ", 5));
    CHECK(!id.device_id[0]);
    REQUIRE(unlink(s.path) == 0);

    /* Neither is a directory. */
    REQUIRE(mkdir(s.path, 0700) == 0);
    CHECK_INT(ws_id_store_load(&s, &id, err, sizeof(err)), -1);
    CHECK(strstr(err, "not a regular file") != NULL);
    REQUIRE(rmdir(s.path) == 0);
    ws_identity_free(&id);
}

TEST(refresh_keeps_identity_when_save_fails)
{
    ws_id_manager_t m;
    ws_config_t cfg;
    test_cf_server_t *server = zt_manager(&m, &cfg, true);
    REQUIRE(server);
    ws_identity_t id;
    if (ensure_id(&m, &id)) {
        static const char stale[] = "2001:db8::99";
        char err[WS_ERR_MAX] = {0};
        bool changed = true;
        /* Pretend the server-side config moved on since the last save. */
        REQUIRE(ws_str_copy(id.config.addr_v6, sizeof(id.config.addr_v6), stale) == 0);
        int64_t refreshed = id.refreshed_at;
        /* A directory in place of identity.json makes the final rename fail, even for root. */
        REQUIRE(unlink(m.store.path) == 0);
        REQUIRE(mkdir(m.store.path, 0700) == 0);
        CHECK(ws_id_manager_refresh(&m, &id, &changed, NULL, err, sizeof(err)) < 0);
        CHECK(strstr(err, "save ") != NULL);
        CHECK(!changed);
        CHECK_STR(id.config.addr_v6, stale);
        CHECK_INT(id.refreshed_at, refreshed);
        CHECK_INT(dir_count(cfg.data_dir, ".tmp"), 0);
        /* Once saving works again the retry must still report the change. */
        REQUIRE(rmdir(m.store.path) == 0);
        changed = false;
        CHECK(ws_id_manager_refresh(&m, &id, &changed, NULL, err, sizeof(err)) == 0);
        CHECK(changed);
        CHECK(strcmp(id.config.addr_v6, stale) != 0);
        ws_identity_t stored;
        CHECK_INT(ws_id_store_load(&m.store, &stored, NULL, 0), 1);
        CHECK(ws_cf_config_equal(&stored.config, &id.config));
        ws_identity_free(&stored);
    }
    CHECK_INT(ws_test_cf_server_stop(server), 1);
    ws_identity_free(&id);
    ws_config_free(&cfg);
}

/* Audit #5: an identity that group or others can access is refused, with the fix in the message. */
TEST(store_load_rejects_group_or_other_access)
{
    ws_id_store_t s;
    REQUIRE(ws_id_store_init(&s, ws_test_tmpdir()) == 0);
    ws_identity_t want = {.version = 1, .source = "consumer", .device_id = "d"}, id;
    char err[WS_ERR_MAX];
    REQUIRE(ws_id_store_save(&s, &want, NULL, 0) == 0);
    REQUIRE(ws_id_store_load(&s, &id, NULL, 0) == 1);
    static const mode_t loose[] = {0644, 0640, 0604, 0660, 0606};
    for (size_t i = 0; i < sizeof(loose) / sizeof(loose[0]); ++i) {
        REQUIRE(chmod(s.path, loose[i]) == 0);
        err[0] = '\0';
        CHECK_INT(ws_id_store_load(&s, &id, err, sizeof(err)), -1);
        CHECK(strstr(err, "chmod 600") != NULL);
        CHECK(!id.device_id[0]);
    }
    REQUIRE(chmod(s.path, 0400) == 0); /* tighter than 0600 is fine */
    CHECK_INT(ws_id_store_load(&s, &id, NULL, 0), 1);
    REQUIRE(chmod(s.path, 0600) == 0);
    CHECK_INT(ws_id_store_load(&s, &id, NULL, 0), 1);
    CHECK_STR(id.device_id, "d");
    ws_identity_free(&id);
    ws_identity_free(&want);
}

/* Audit #7: a matching identity whose private key does not decode to 32 bytes is not usable. */
TEST(ensure_rejects_unusable_private_key)
{
    ws_id_manager_t m;
    ws_config_t cfg;
    test_cf_server_t *server = zt_manager(&m, &cfg, true);
    REQUIRE(server);
    ws_identity_t id, again;
    memset(&again, 0, sizeof(again));
    if (ensure_id(&m, &id)) {
        static const char *const bad[] = {"AAAA", "not base64!", ""};
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
            char err[WS_ERR_MAX] = {0};
            REQUIRE(ws_str_copy(id.private_key, sizeof(id.private_key), bad[i]) == 0);
            REQUIRE(ws_id_store_save(&m.store, &id, NULL, 0) == 0);
            CHECK(ws_id_manager_ensure(&m, &again, NULL, err, sizeof(err)) < 0);
            CHECK(strstr(err, "stored registration unusable") != NULL);
            CHECK(strstr(err, "private key") != NULL);
            CHECK(!again.device_id[0]);
        }
    }
    CHECK_INT(ws_test_cf_server_stop(server), 1); /* refused, not silently re-registered */
    ws_identity_free(&id);
    ws_identity_free(&again);
    ws_config_free(&cfg);
}

/* Audit #15: an overlong license is refused before any copy is made. */
TEST(set_license_rejects_overlong_license)
{
    ws_config_t cfg;
    ws_id_manager_t m;
    ws_identity_t id = {0};
    char lic[WS_CF_LICENSE_MAX + 8], err[WS_ERR_MAX] = {0};
    ws_config_init(&cfg);
    cfg.mode = WS_MODE_CONSUMER;
    REQUIRE(ws_str_copy(cfg.data_dir, sizeof(cfg.data_dir), ws_test_tmpdir()) == 0);
    REQUIRE(ws_id_manager_init(&m, &cfg, NULL) == 0);
    memset(lic, 'k', sizeof(lic) - 1);
    lic[sizeof(lic) - 1] = '\0';
    CHECK(ws_id_manager_set_license(&m, &id, lic, NULL, err, sizeof(err)) < 0);
    CHECK_STR(err, "license is too long");
    CHECK(!id.license[0]);
    lic[WS_CF_LICENSE_MAX] = '\0'; /* exactly one byte too long */
    CHECK(ws_id_manager_set_license(&m, &id, lic, NULL, err, sizeof(err)) < 0);
    CHECK_STR(err, "license is too long");
    ws_config_free(&cfg);
}
