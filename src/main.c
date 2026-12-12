/*
 * main.c - the command line.
 *
 * The command names, the result lines scripts read ("ok warp=...",
 * "status --json") and the exit status are part of the Docker image
 * interface.
 */
#include "ws_app.h"
#include "ws_app_util.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ws_config.h"
#include "ws_util.h"

/* Triggered by SIGINT/SIGTERM. ws_stop_trigger is async-signal-safe (one write to a non-blocking pipe). */
static ws_stop_t g_stop = WS_STOP_UNSET;

static void on_signal(int sig) {
    (void)sig;
    ws_stop_trigger(&g_stop);
}

static int install_signals(void) {
    struct sigaction sa;

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = SIG_IGN;
    (void)sigemptyset(&sa.sa_mask);
    if (sigaction(SIGPIPE, &sa, NULL) != 0) {
        return -1;
    }
    if (ws_stop_init(&g_stop) != 0) {
        return -1;
    }
    sa.sa_handler = on_signal;
    if (sigaction(SIGINT, &sa, NULL) != 0 || sigaction(SIGTERM, &sa, NULL) != 0) {
        return -1;
    }
    return 0;
}

static void restore_signals(void) {
    struct sigaction sa;

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = SIG_DFL;
    (void)sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    ws_stop_close(&g_stop);
}

/* "error: <err>" on stderr and status 1 for a failure. */
static int report(int rc, const char *err) {
    if (rc != WS_OK) {
        fprintf(stderr, "error: %s\n", err);
        return WS_EXIT_ERROR;
    }
    return WS_EXIT_OK;
}

static void print_unknown(const char *cmd) {
    ws_buf_t q;

    ws_buf_init(&q, 0);
    (void)ws_buf_append_quoted(&q, cmd, strlen(cmd));
    fprintf(stderr, "unknown command %s\n\n%s", q.oom ? "\"?\"" : ws_buf_cstr(&q), WS_USAGE_TEXT);
    ws_buf_free(&q);
}

static bool is_help(const char *arg) {
    return strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0 || strcmp(arg, "help") == 0;
}

/*
 * The most operands a known command takes after its name, or -1 for an
 * unknown command.
 */
static int command_operands(const char *cmd) {
    static const char *const none[] = {"run", "healthcheck", "register", "unregister", "diag", "version"};
    size_t i;

    for (i = 0; i < sizeof none / sizeof none[0]; i++) {
        if (strcmp(cmd, none[i]) == 0) {
            return 0;
        }
    }
    return strcmp(cmd, "license") == 0 || strcmp(cmd, "status") == 0 ? 1 : -1;
}

/*
 * Whether arg is acceptable as an operand of cmd: the key (or "-" for
 * standard input) for license, the --json flag for status. Anything else
 * starting with '-' is a mistyped flag, not a license key, and is refused
 * before it can be sent anywhere.
 */
static bool operand_ok(const char *cmd, const char *arg) {
    if (strcmp(cmd, "status") == 0) {
        return strcmp(arg, "--json") == 0;
    }
    return arg[0] != '-' || strcmp(arg, "-") == 0;
}

/*
 * Checks the operands of a known command before anything runs. A
 * destructive command such as unregister must never act on
 * "unregister --help" or a mistyped flag. Returns -1 when the arguments are
 * fine; otherwise the exit status (help was printed, or the error was).
 */
static int check_operands(const char *cmd, int argc, char **argv) {
    int want = command_operands(cmd), i;

    if (want < 0) {
        return -1;
    }
    for (i = 2; i < argc; i++) {
        if (argv[i] != NULL && (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0)) {
            fputs(WS_USAGE_TEXT, stdout);
            return WS_EXIT_OK;
        }
    }
    /* Operand values are never echoed: on "license" they may be a key. */
    for (i = 2; i < 2 + want && i < argc; i++) {
        if (argv[i] != NULL && !operand_ok(cmd, argv[i])) {
            fprintf(stderr, "%s for %s\n\n%s", argv[i][0] == '-' ? "unknown option" : "unexpected argument", cmd,
                    WS_USAGE_TEXT);
            return WS_EXIT_CONFIG;
        }
    }
    if (argc - 2 <= want) {
        return -1; /* license without its key keeps its own message */
    }
    fprintf(stderr, "unexpected extra argument(s) for %s\n\n%s", cmd, WS_USAGE_TEXT);
    return WS_EXIT_CONFIG;
}

static int run_command(const char *cmd, int argc, char **argv, const ws_config_t *cfg) {
    char err[WS_ERR_MAX];
    int rc;

    err[0] = '\0';
    if (strcmp(cmd, "run") == 0) {
        ws_info("starting warpsocks", "version=%s mode=%s", WARPSOCKS_VERSION, ws_mode_str(cfg->mode));
        rc = ws_app_run(cfg, &g_stop, err, sizeof err);
        if (rc != WS_OK && rc != WS_ERR_STOPPED) {
            ws_error("fatal", "err=%s", err);
            return WS_EXIT_ERROR;
        }
        return WS_EXIT_OK;
    }
    if (strcmp(cmd, "healthcheck") == 0) {
        rc = ws_app_healthcheck(cfg, &g_stop, stdout, err, sizeof err);
        if (rc != WS_OK) {
            fprintf(stderr, "unhealthy: %s\n", err);
            return WS_EXIT_ERROR;
        }
        return WS_EXIT_OK;
    }
    if (strcmp(cmd, "status") == 0) {
        bool healthy = false;

        rc = ws_app_status(cfg, &g_stop, argc > 2, stdout, &healthy, err, sizeof err);
        if (rc != WS_OK) {
            return report(rc, err);
        }
        return healthy ? WS_EXIT_OK : WS_EXIT_ERROR; /* the reason is the "health:" line / "problem" */
    }
    if (strcmp(cmd, "register") == 0) {
        return report(ws_app_register(cfg, &g_stop, stdout, err, sizeof err), err);
    }
    if (strcmp(cmd, "license") == 0) {
        char key[WS_LICENSE_MAX];

        if (argc < 3) {
            return report(WS_ERR, "usage: warpsocks license <key> | warpsocks license -");
        }
        if (strcmp(argv[2], "-") != 0) {
            return report(ws_app_set_license(cfg, &g_stop, argv[2], stdout, err, sizeof err), err);
        }
        rc = ws_read_license_key(STDIN_FILENO, &g_stop, key, sizeof key, err, sizeof err);
        if (rc == WS_OK) {
            rc = ws_app_set_license(cfg, &g_stop, key, stdout, err, sizeof err);
        }
        ws_zeroize(key, sizeof key);
        return report(rc, err);
    }
    if (strcmp(cmd, "unregister") == 0) {
        return report(ws_app_unregister(cfg, &g_stop, stdout, err, sizeof err), err);
    }
    print_unknown(cmd);
    return WS_EXIT_CONFIG;
}

int ws_app_main(int argc, char **argv) {
    const char *cmd = argc > 1 && argv[1] != NULL ? argv[1] : "run";
    char *cerr;
    ws_config_t *cfg;
    int status;

    if (is_help(cmd)) {
        fputs(WS_USAGE_TEXT, stdout);
        return WS_EXIT_OK;
    }
    status = check_operands(cmd, argc, argv);
    if (status >= 0) {
        return status;
    }
    if (strcmp(cmd, "version") == 0 || strcmp(cmd, "--version") == 0) {
        fputs(WARPSOCKS_VERSION "\n", stdout);
        return WS_EXIT_OK;
    }
    if (command_operands(cmd) < 0) {
        /* Before the configuration: a typo must not surface as a configuration error. */
        print_unknown(cmd);
        return WS_EXIT_CONFIG;
    }
    if (strcmp(cmd, "diag") == 0) {
        char err[WS_ERR_MAX];

        err[0] = '\0';
        return report(ws_app_diag(stdout, err, sizeof err), err);
    }

    /* ws_config_t is ~17 KiB and holds secrets: keep it off the stack and wipe it on every path. */
    cfg = calloc(1, sizeof *cfg);
    cerr = calloc(1, WS_CONFIG_ERR_MAX);
    if (cfg == NULL || cerr == NULL) {
        free(cfg);
        free(cerr);
        fputs("error: out of memory\n", stderr);
        return WS_EXIT_ERROR;
    }
    if (ws_config_load(cfg, cerr, WS_CONFIG_ERR_MAX) != 0) {
        fprintf(stderr, "configuration error:\n%s\n", cerr);
        ws_config_free(cfg);
        free(cfg);
        free(cerr);
        return WS_EXIT_CONFIG;
    }
    free(cerr);
    ws_log_set_level(cfg->log_level);
    if (install_signals() != 0) {
        fputs("error: cannot install signal handlers\n", stderr);
        restore_signals();
        ws_config_free(cfg);
        free(cfg);
        return WS_EXIT_ERROR;
    }

    status = run_command(cmd, argc, argv, cfg);

    restore_signals();
    ws_config_free(cfg);
    free(cfg);
    (void)fflush(stdout);
    return status;
}

int main(int argc, char **argv) {
    return ws_app_main(argc, argv);
}
