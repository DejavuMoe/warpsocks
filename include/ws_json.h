/*
 * ws_json.h - strict RFC 8259 JSON: DOM parser, accessors, builder, writer.
 *
 * The parser accepts exactly the RFC 8259 grammar: no comments, no trailing
 * commas, no leading zeros, no NaN/Infinity, no byte order mark, no control
 * characters inside strings. Input must be valid UTF-8 and \uXXXX escapes
 * must form valid code points (surrogate pairs are combined, lone
 * surrogates are rejected). Inputs are bounded by WS_JSON_MAX_SIZE,
 * WS_JSON_MAX_DEPTH and WS_JSON_MAX_NODES.
 *
 * Differences from Go's encoding/json that callers should know about:
 *   - object keys are matched exactly (Go also matches case-insensitively);
 *   - invalid UTF-8 and lone surrogates are errors (Go substitutes U+FFFD).
 * As in Go, the last one of duplicate keys wins.
 *
 * The writer produces the same bytes as Go's json.Marshal / MarshalIndent
 * for null, booleans, integers, strings (including Go's escaping of <, >, &
 * and U+2028/U+2029), arrays and objects. Non-integer numbers are written
 * in their shortest round-trip form, which can differ from Go's in notation
 * ("1e+20" for Go's "100000000000000000000"); warpsocks writes none.
 *
 * ws_json_free() wipes every string before releasing it, so a document that
 * carried secrets (identity.json, API responses) leaves nothing behind.
 * This module does not depend on OpenSSL.
 */
#ifndef WS_JSON_H
#define WS_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ws_util.h"

#define WS_JSON_MAX_DEPTH 32          /* nested arrays/objects */
#define WS_JSON_MAX_SIZE (1u << 20)   /* bytes of input, 1 MiB */
#define WS_JSON_MAX_NODES (1u << 16)  /* values in one document */

typedef enum ws_json_type {
    WS_JSON_NULL = 0,
    WS_JSON_BOOL,
    WS_JSON_NUMBER,
    WS_JSON_STRING,
    WS_JSON_ARRAY,
    WS_JSON_OBJECT
} ws_json_type_t;

typedef struct ws_json ws_json_t;

typedef struct ws_json_member {
    char *key; /* NUL-terminated; key_len excludes the NUL */
    size_t key_len;
    ws_json_t *value;
} ws_json_member_t;

/*
 * One JSON value. The fields are public for iteration and tests; create
 * and modify values only through the functions below.
 */
struct ws_json {
    ws_json_type_t type;
    union {
        bool boolean;
        struct {
            int64_t i64; /* the value when is_int */
            double f64;  /* always set (converted from i64 when is_int) */
            bool is_int; /* written without fraction/exponent and fits int64 */
        } num;
        struct {
            char *ptr; /* NUL-terminated; may contain NUL bytes from \u0000 */
            size_t len;
        } str;
        struct {
            ws_json_t **items;
            size_t len;
            size_t cap;
        } arr;
        struct {
            ws_json_member_t *members; /* in document order */
            size_t len;
            size_t cap;
        } obj;
    } u;
};

/* ------------------------------------------------------------------ parser */

/*
 * Parses src[0..len) into a new tree. Returns 0 and *out (release it with
 * ws_json_free), or -1 with *out = NULL and a message such as
 * "invalid JSON at offset 17: unexpected character". The message never
 * quotes the input.
 */
int ws_json_parse(const char *src, size_t len, ws_json_t **out, char *err, size_t err_cap);

/* Frees a value and everything below it. NULL is allowed. */
void ws_json_free(ws_json_t *v);

/* --------------------------------------------------------------- accessors */

ws_json_type_t ws_json_type(const ws_json_t *v); /* WS_JSON_NULL for NULL */
bool ws_json_is_null(const ws_json_t *v);        /* true for NULL and JSON null */

/* The member `key` of an object; NULL when v is not an object or has no such member. */
const ws_json_t *ws_json_obj_get(const ws_json_t *v, const char *key);

size_t ws_json_array_len(const ws_json_t *v); /* 0 when v is not an array */
const ws_json_t *ws_json_array_get(const ws_json_t *v, size_t index);

/*
 * Value accessors. Each returns 0 and stores the value, or -1 when v is
 * NULL or of another type. ws_json_as_str also fails for a string with an
 * embedded NUL, so its result is always a complete C string; len_out may be
 * NULL. ws_json_as_i64 requires an integer (is_int).
 */
int ws_json_as_str(const ws_json_t *v, const char **out, size_t *len_out);
int ws_json_as_i64(const ws_json_t *v, int64_t *out);
int ws_json_as_f64(const ws_json_t *v, double *out);
int ws_json_as_bool(const ws_json_t *v, bool *out);

/*
 * Lenient member lookups: the member's value, or `def` when the member is
 * missing, null or of another type.
 */
const char *ws_json_get_str(const ws_json_t *obj, const char *key, const char *def);
int64_t ws_json_get_i64(const ws_json_t *obj, const char *key, int64_t def);
bool ws_json_get_bool(const ws_json_t *obj, const char *key, bool def);

/*
 * Strict member lookups with the semantics of Go's json.Unmarshal into a
 * struct field. Return value:
 *    1  the member exists with the right type; *out is set
 *    0  the member is missing or null; *out is left untouched
 *   -1  the member has another type (Go: UnmarshalTypeError)
 * ws_json_field_str copies into dst[cap] and also returns -1 when the
 * string does not fit or contains a NUL byte; dst is "" in that case.
 */
int ws_json_field_str(const ws_json_t *obj, const char *key, char *dst, size_t cap);
int ws_json_field_i64(const ws_json_t *obj, const char *key, int64_t *out);
int ws_json_field_bool(const ws_json_t *obj, const char *key, bool *out);
/* *out is the object/array member itself (owned by obj). */
int ws_json_field_obj(const ws_json_t *obj, const char *key, const ws_json_t **out);
int ws_json_field_arr(const ws_json_t *obj, const char *key, const ws_json_t **out);

/* ----------------------------------------------------------------- builder */

/* Constructors return NULL when out of memory. */
ws_json_t *ws_json_new_null(void);
ws_json_t *ws_json_new_bool(bool b);
ws_json_t *ws_json_new_i64(int64_t n);
ws_json_t *ws_json_new_f64(double d);
ws_json_t *ws_json_new_str(const char *s); /* NULL is stored as "" */
ws_json_t *ws_json_new_strn(const char *s, size_t len);
ws_json_t *ws_json_new_obj(void);
ws_json_t *ws_json_new_arr(void);

/*
 * Adds or replaces a member / appends an element. These take ownership of
 * `value` in every case: on failure it is freed. A NULL value (a failed
 * constructor) is a failure too, so calls can be nested without leaking:
 *
 *   rc |= ws_json_obj_set(obj, "id", ws_json_new_str(id));
 *
 * A replaced member keeps its position.
 */
int ws_json_obj_set(ws_json_t *obj, const char *key, ws_json_t *value);
int ws_json_arr_push(ws_json_t *arr, ws_json_t *value);

/* Shorthands for ws_json_obj_set(obj, key, ws_json_new_*(...)). */
int ws_json_obj_set_str(ws_json_t *obj, const char *key, const char *s);
int ws_json_obj_set_i64(ws_json_t *obj, const char *key, int64_t n);
int ws_json_obj_set_bool(ws_json_t *obj, const char *key, bool b);
int ws_json_obj_set_null(ws_json_t *obj, const char *key);

/* ------------------------------------------------------------------ writer */

/* Appends s[0..len) as a JSON string literal, quotes included. */
int ws_json_write_string(ws_buf_t *out, const char *s, size_t len);

/*
 * Appends the text of v. pretty = false gives Go's json.Marshal output
 * ({"a":1,"b":[true]}); pretty = true gives json.MarshalIndent(v, "", "  ")
 * (two-space indent, "key": value, empty containers as {} and [], no
 * trailing newline). Returns -1 when the buffer overflows or v contains a
 * non-finite number.
 */
int ws_json_stringify(const ws_json_t *v, bool pretty, ws_buf_t *out);

#endif /* WS_JSON_H */
