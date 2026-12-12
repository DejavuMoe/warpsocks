# warpsocks - C11 (POSIX/Linux) build.
#
#   make                     dynamic binary            $(BUILD_DIR)/warpsocks
#   make static              static binary (musl)      $(BUILD_DIR)/warpsocks-static
#   make test                every unit test suite, with ASan + UBSan
#   make test-foundation     util + json + config      (no OpenSSL)
#   make test-netsetup       netsetup plans            (no OpenSSL)
#   make test-hev            hev + health              (no OpenSSL)
#   make test-app            watchdog + app helpers    (no OpenSSL)
#   make bench               core hot-path micro-benchmarks (tests/bench_core.c), CSV on stdout
#   make test-cfapi          cfapi + identity          (needs OpenSSL)
#   make analyze             gcc -fanalyzer over src/*.c
#   make check-headers       every include/ws_*.h compiles on its own
#   make check-arch          architecture gates: check-banned check-layering check-policy
#                            (banned calls, module layering, tools/check_policy.py)
#   make clean
#
# Every target is safe under -j: `make -j"$(nproc)" check-headers analyze`
# runs one compiler per header and per source file at once. The checks leave
# stamps under $(BUILD_DIR)/checks and rerun when a source, a header it
# includes, the compiler or the flags change.
#
# Variables:
#   BUILD_DIR=build          output directory; give each parallel job its own
#                            (make test-netsetup BUILD_DIR=build/netsetup)
#   VERSION=dev              reported by `warpsocks version`
#   SANITIZE=1               0 builds the tests without sanitizers (musl has none)
#   REQUIRE_OPENSSL=0        1 makes test-cfapi fail instead of skip without OpenSSL
#   TEST_ARGS=               passed to the test binaries (a name filter)
#   ANALYZE_SRCS=            sources for `make analyze` (default: src/*.c)
#   EXTRA_CFLAGS= EXTRA_LDFLAGS=
#
# Source layout. A suite links the foundation, the modules listed here and
# every matching tests/test_<name>*.c; a suite without test sources is
# skipped, so the tree builds while modules are still being written.
#
#   foundation  src/util*.c src/json.c src/config.c           tests/test_util_json.c tests/test_config.c
#   cfapi       src/cfapi*.c src/identity*.c                  tests/test_cfapi*.c tests/test_identity*.c
#               (cfapi_types.c: pure codecs; cfapi_tls.c: TLS + HTTP; cfapi.c: API calls)
#   netsetup    src/netsetup*.c                               tests/test_netsetup*.c
#   hev         src/hev*.c src/health*.c - health_trace*.c    tests/test_hev*.c tests/test_health*.c
#   app         src/cfapi_types.c src/watchdog*.c             tests/test_watchdog*.c tests/test_app*.c
#               src/app_util*.c src/netsetup*.c src/health.c
#   binary      src/*.c (adds health_trace.c, app.c, app_cli.c, main.c)
#
# OpenSSL headers are included only by src/cfapi_tls.c and src/identity.c
# (enforced by `make check-layering`).
# tests/test_main.c is the shared harness: it runs every TEST() of the test
# files linked with it.

CC        ?= cc
BUILD_DIR ?= build
VERSION   ?= dev
SANITIZE  ?= 1
REQUIRE_OPENSSL ?= 0
OPENSSL_LIBS ?= -lssl -lcrypto
EXTRA_CFLAGS ?=
EXTRA_LDFLAGS ?=
TEST_ARGS ?=

STD   := -std=c11 -D_GNU_SOURCE
WARN  := -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wformat=2 \
         -Wstrict-prototypes -Wmissing-prototypes -Wnull-dereference -fno-strict-aliasing
DEFS  := -Iinclude
BASE_CFLAGS := $(STD) $(WARN) $(DEFS) $(EXTRA_CFLAGS)
# Only the sources that print the version get -DWARPSOCKS_VERSION (see
# "version" below), so a new VERSION recompiles those and nothing else.
VERSION_DEF := -DWARPSOCKS_VERSION=\"$(VERSION)\"

# Some toolchains predefine _FORTIFY_SOURCE; undefine it first to avoid a redefinition warning.
HARDEN_CFLAGS  := -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
                  -ffunction-sections -fdata-sections
HARDEN_LDFLAGS := -Wl,--gc-sections -Wl,-z,relro,-z,now -Wl,-z,noexecstack

REL_CFLAGS     := $(BASE_CFLAGS) -O2 $(HARDEN_CFLAGS) -fPIE
REL_LDFLAGS    := $(HARDEN_LDFLAGS) -pie $(EXTRA_LDFLAGS)
STATIC_CFLAGS  := $(BASE_CFLAGS) -Os $(HARDEN_CFLAGS)
STATIC_LDFLAGS := -static -s $(HARDEN_LDFLAGS) $(EXTRA_LDFLAGS)

ifeq ($(SANITIZE),1)
SAN_FLAGS    := -fsanitize=address,undefined -fno-sanitize-recover=all
TEST_VARIANT := test
TEST_ENV     := ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:strict_string_checks=1:detect_stack_use_after_return=1 \
                UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
else
SAN_FLAGS    :=
TEST_VARIANT := test-nosan
TEST_ENV     :=
endif
TEST_CFLAGS  := $(BASE_CFLAGS) -U_FORTIFY_SOURCE -g -O1 -fno-omit-frame-pointer $(SAN_FLAGS)
TEST_LDFLAGS := $(SAN_FLAGS) $(EXTRA_LDFLAGS)

REL_OBJ_DIR    := $(BUILD_DIR)/release
STATIC_OBJ_DIR := $(BUILD_DIR)/static
TEST_OBJ_DIR   := $(BUILD_DIR)/$(TEST_VARIANT)
TEST_BIN_DIR   := $(TEST_OBJ_DIR)/bin

# ---------------------------------------------------------------- sources

SRCS    := $(sort $(wildcard src/*.c))
HEADERS := $(sort $(wildcard include/ws_*.h))

FOUNDATION_SRCS := $(sort $(wildcard src/util*.c)) src/json.c src/config.c
CFAPI_SRCS      := $(sort $(wildcard src/cfapi*.c src/identity*.c))
NETSETUP_SRCS   := $(sort $(wildcard src/netsetup*.c))
HEV_SRCS        := $(sort $(filter-out src/health_trace%,$(wildcard src/hev*.c src/health*.c)))
APP_SRCS        := $(sort $(wildcard src/cfapi_types.c src/watchdog*.c src/app_util*.c src/health.c) $(NETSETUP_SRCS))

TEST_HARNESS          := tests/test_main.c
FOUNDATION_TEST_SRCS  := tests/test_util_json.c tests/test_config.c
CFAPI_TEST_SRCS       := $(sort $(wildcard tests/test_cfapi*.c tests/test_identity*.c))
NETSETUP_TEST_SRCS    := $(sort $(wildcard tests/test_netsetup*.c))
HEV_TEST_SRCS         := $(sort $(wildcard tests/test_hev*.c tests/test_health*.c))
APP_TEST_SRCS         := $(sort $(wildcard tests/test_watchdog*.c tests/test_app*.c))

# '\043' is '#', which make would take for a comment.
HAVE_OPENSSL := $(shell printf '\043include <openssl/ssl.h>\n' | $(CC) -E -x c - >/dev/null 2>&1 && echo 1)

# ------------------------------------------------------------------ stamps

# $(call stamp,<file>,<variable>): <file> holds the variable's value and is
# rewritten only when that value changes. Its recipe runs every time, but
# make compares the file's mtime before and after, so targets depending on it
# are remade only when the value really changed. The value must not contain a single quote.
define stamp
$(1): FORCE
	@mkdir -p $$(dir $$@)
	@if [ "$$$$(cat $$@ 2>/dev/null)" != '$$($(2))' ]; then printf '%s\n' '$$($(2))' >$$@; fi
endef

.PHONY: FORCE
FORCE:

# ----------------------------------------------------------------- version

# The objects whose source uses WARPSOCKS_VERSION depend on version.stamp, so
# `make VERSION=v1.2.3` after `make VERSION=v1.2.2` never links a stale string.
VERSION_STAMP := $(BUILD_DIR)/version.stamp
VERSION_SRCS  := $(shell grep -l WARPSOCKS_VERSION $(SRCS) 2>/dev/null)
VERSION_OBJS   = $(foreach d,$(REL_OBJ_DIR) $(STATIC_OBJ_DIR) $(TEST_OBJ_DIR),$(patsubst %.c,$(d)/%.o,$(VERSION_SRCS)))

$(eval $(call stamp,$(VERSION_STAMP),VERSION))
$(VERSION_OBJS): $(VERSION_STAMP)
$(VERSION_OBJS): OBJ_DEFS = $(VERSION_DEF)
OBJ_DEFS ?=

# ------------------------------------------------------------------ binary

.PHONY: all warpsocks static
all: warpsocks
warpsocks: $(BUILD_DIR)/warpsocks
static: $(BUILD_DIR)/warpsocks-static

ifeq ($(wildcard src/main.c),)
$(BUILD_DIR)/warpsocks $(BUILD_DIR)/warpsocks-static:
	@echo "error: src/main.c does not exist yet, there is no program to link" >&2
	@exit 1
else
$(BUILD_DIR)/warpsocks: $(patsubst %.c,$(REL_OBJ_DIR)/%.o,$(SRCS))
	@mkdir -p $(dir $@)
	$(CC) $(REL_LDFLAGS) -o $@ $^ $(OPENSSL_LIBS) -lpthread

$(BUILD_DIR)/warpsocks-static: $(patsubst %.c,$(STATIC_OBJ_DIR)/%.o,$(SRCS))
	@mkdir -p $(dir $@)
	$(CC) $(STATIC_LDFLAGS) -o $@ $^ $(OPENSSL_LIBS) -lpthread
endif

$(REL_OBJ_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(REL_CFLAGS) $(OBJ_DEFS) -MMD -MP -c $< -o $@

$(STATIC_OBJ_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(STATIC_CFLAGS) $(OBJ_DEFS) -MMD -MP -c $< -o $@

$(TEST_OBJ_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(TEST_CFLAGS) $(OBJ_DEFS) -MMD -MP -c $< -o $@

# ------------------------------------------------------------------- tests

# $(call suite,<name>,<module sources>,<test sources>,<libraries>,<1 if it needs OpenSSL>)
define suite
.PHONY: test-$(1)
ifeq ($$(strip $(3)),)
test-$(1):
	@echo "SKIP  test-$(1): no test sources yet"
else ifeq ($(5):$$(HAVE_OPENSSL),1:)
test-$(1):
	@echo "SKIP  test-$(1): OpenSSL headers not found (use the Alpine build image or install libssl-dev)"
	@test "$$(REQUIRE_OPENSSL)" != "1"
else
$$(TEST_BIN_DIR)/test-$(1): $$(patsubst %.c,$$(TEST_OBJ_DIR)/%.o,$$(sort $$(FOUNDATION_SRCS) $(2) $$(TEST_HARNESS) $(3)))
	@mkdir -p $$(dir $$@)
	$$(CC) $$(TEST_LDFLAGS) -o $$@ $$^ $(4) -lpthread
test-$(1): $$(TEST_BIN_DIR)/test-$(1)
	$$(TEST_ENV) $$< $$(TEST_ARGS)
endif
endef

$(eval $(call suite,foundation,,$(FOUNDATION_TEST_SRCS),,))
$(eval $(call suite,netsetup,$(NETSETUP_SRCS),$(NETSETUP_TEST_SRCS),,))
$(eval $(call suite,hev,$(HEV_SRCS),$(HEV_TEST_SRCS),,))
$(eval $(call suite,app,$(APP_SRCS),$(APP_TEST_SRCS),,))
$(eval $(call suite,cfapi,$(CFAPI_SRCS),$(CFAPI_TEST_SRCS),$(OPENSSL_LIBS),1))

.PHONY: test
test: test-foundation test-netsetup test-hev test-app test-cfapi

# -------------------------------------------------------------- benchmarks

# tests/bench_core.c: CPU/memory micro-benchmarks of the hot paths, built with
# the release flags (-O2, no sanitizers) and the release objects of the
# modules it exercises. No OpenSSL; health_trace.c is not linked (its pure
# parser, ws_trace_parse, is in health.c). Prints CSV on stdout.
BENCH_SRCS := $(FOUNDATION_SRCS) $(NETSETUP_SRCS) src/health.c tests/bench_core.c
BENCH_BIN  := $(BUILD_DIR)/bench-core

.PHONY: bench
$(BENCH_BIN): $(patsubst %.c,$(REL_OBJ_DIR)/%.o,$(sort $(BENCH_SRCS)))
	@mkdir -p $(dir $@)
	$(CC) $(REL_LDFLAGS) -o $@ $^ -lpthread

bench: $(BENCH_BIN)
	$<

# ---------------------------------------------------------- static checks

ANALYZE_SRCS ?= $(SRCS)

CHECK_DIR         := $(BUILD_DIR)/checks
CHECK_FLAGS_STAMP := $(CHECK_DIR)/flags.stamp
ANALYZE_STAMPS    := $(patsubst %,$(CHECK_DIR)/analyze/%.ok,$(ANALYZE_SRCS))
HEADER_STAMPS     := $(patsubst %,$(CHECK_DIR)/headers/%.ok,$(HEADERS))

# A new compiler or new flags rerun every check.
CHECK_FLAGS = $(CC) $(BASE_CFLAGS)
$(eval $(call stamp,$(CHECK_FLAGS_STAMP),CHECK_FLAGS))

.PHONY: analyze check-headers
analyze: $(ANALYZE_STAMPS)
check-headers: $(HEADER_STAMPS)

# One -fanalyzer run per source file: -j runs them side by side.
$(CHECK_DIR)/analyze/%.ok: % $(CHECK_FLAGS_STAMP)
	@mkdir -p $(dir $@)
	@echo "ANALYZE $<"
	@$(CC) $(BASE_CFLAGS) -O1 -fanalyzer -MMD -MP -MF $@.d -MT $@ -c $< -o /dev/null
	@touch $@

# Each header must compile alone, both as strict ISO C11 and with the project flags.
$(CHECK_DIR)/headers/%.ok: % $(CHECK_FLAGS_STAMP)
	@mkdir -p $(dir $@)
	@echo "HEADER  $<"
	@$(CC) -std=c11 -Wall -Wextra -Werror -Wpedantic -Iinclude -x c -fsyntax-only $<
	@$(CC) $(BASE_CFLAGS) -x c -fsyntax-only -MMD -MP -MF $@.d -MT $@ $<
	@touch $@

# ----------------------------------------------------- architecture gates

# `make check-arch` turns architecture rules into failing builds. Unlike the
# stamped checks above these are cheap greps and always rerun.
#
# $(call strip_c,<file>) leaves the file's C code in the shell variable $code,
# without comments (cc -fpreprocessed only removes them) and without
# string/character literals, so prose and messages such as "exec: no command"
# never trigger a rule. One alternation: the leftmost literal wins. -w keeps
# the compiler's #if/#else warnings out; a compiler failure aborts the check
# instead of letting it pass on empty input.
strip_c = code=$$($(CC) -w -fpreprocessed -dD -E -x c $(1)) || { echo "cannot preprocess $(1)" >&2; exit 1; }; \
          code=$$(printf '%s\n' "$$code" | sed -E "s/\"([^\"\\\\]|\\\\.)*\"|'([^'\\\\]|\\\\.)+'//g")

BANNED_CALLS := strcpy|strcat|sprintf|vsprintf|gets|atoi|strtok|system|popen
EXEC_CALLS   := execve|execl|execle|execlp|execv|execvp|execvpe|fexecve
# A call: the name as a whole identifier, optional blanks, then '('.
CALL_RE       = (^|[^[:alnum:]_])($(1))[[:space:]]*\(
EXEC_ALLOWED := src/hev.c
# Pure codec: no file, socket or process I/O.
PURE_SRCS    := src/cfapi_types.c
IO_CALLS     := open|read|write|connect|send|recv|socket
# Only these sources may include OpenSSL (the ones that link it).
OPENSSL_ALLOWED := src/cfapi_tls.c src/identity.c

.PHONY: check-banned check-layering check-policy check-arch
check-arch: check-banned check-layering check-policy

# Unsafe libc calls anywhere in src/, and exec* outside src/hev.c.
check-banned:
	@fail=0; \
	for f in $(SRCS); do \
	  $(call strip_c,$$f); \
	  hits=$$(printf '%s\n' "$$code" | grep -E '$(call CALL_RE,$(BANNED_CALLS))'); \
	  if [ -n "$$hits" ]; then printf 'BANNED  %s: %s\n' "$$f" "$$hits" >&2; fail=1; fi; \
	  case " $(EXEC_ALLOWED) " in *" $$f "*) continue;; esac; \
	  hits=$$(printf '%s\n' "$$code" | grep -E '$(call CALL_RE,$(EXEC_CALLS))'); \
	  if [ -n "$$hits" ]; then printf 'BANNED  %s: exec outside $(EXEC_ALLOWED): %s\n' "$$f" "$$hits" >&2; fail=1; fi; \
	done; \
	if [ $$fail -ne 0 ]; then echo "check-banned: FAILED" >&2; exit 1; fi; \
	echo "check-banned: ok ($(words $(SRCS)) sources)"

# OpenSSL is confined to the TLS and identity modules; the codec does no I/O.
check-layering:
	@fail=0; \
	for f in $(SRCS) $(HEADERS); do \
	  case " $(OPENSSL_ALLOWED) " in *" $$f "*) continue;; esac; \
	  $(call strip_c,$$f); \
	  if printf '%s\n' "$$code" | grep -Eq '^[[:space:]]*#[[:space:]]*include[[:space:]]*[<"]openssl/'; then \
	    echo "LAYERING $$f: includes <openssl/...>; only $(OPENSSL_ALLOWED) may" >&2; fail=1; fi; \
	done; \
	for f in $(PURE_SRCS); do \
	  $(call strip_c,$$f); \
	  hits=$$(printf '%s\n' "$$code" | grep -E '$(call CALL_RE,$(IO_CALLS))'); \
	  if [ -n "$$hits" ]; then printf 'LAYERING %s: pure codec performs I/O: %s\n' "$$f" "$$hits" >&2; fail=1; fi; \
	done; \
	if [ $$fail -ne 0 ]; then echo "check-layering: FAILED" >&2; exit 1; fi; \
	echo "check-layering: ok"

# Repository policy (.dockerignore, pins, compose hardening); see tools/check_policy.py.
check-policy:
	python3 tools/check_policy.py

.PHONY: clean
clean:
	rm -rf $(BUILD_DIR)

-include $(shell test -d $(BUILD_DIR) && find $(BUILD_DIR) -name '*.d' 2>/dev/null)
