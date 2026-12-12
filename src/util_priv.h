/*
 * util_priv.h - helpers shared by the src/util*.c files and nothing else.
 * The public foundation API is include/ws_util.h.
 */
#ifndef WS_UTIL_PRIV_H
#define WS_UTIL_PRIV_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ws_util.h"

/* The effective cap of b: max_cap, WS_BUF_DEFAULT_MAX for 0, at most WS_BUF_HARD_MAX. */
size_t ws_buf_limit(const ws_buf_t *b);

/*
 * Whether Go's %q escapes this non-ASCII code point (strconv.IsPrint is
 * false): ws_buf_append_quoted and the logger quote the same way.
 */
bool ws_quote_must_escape(uint32_t cp);

/* Exactly `width` decimal digits, zero-padded (v < 10^width); no NUL. */
void ws_put_dec_fixed(char *p, uint32_t v, size_t width);

/*
 * Copies src[0..n) into buf with ws_str_copy semantics: on truncation the
 * longest prefix that fits is kept and -1 is returned.
 */
int ws_copy_out(char *buf, size_t cap, const char *src, size_t n);

#endif /* WS_UTIL_PRIV_H */
