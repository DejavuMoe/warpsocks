/* json.c - strict RFC 8259 JSON. See include/ws_json.h for the contracts. */
#include "ws_json.h"

#include <errno.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =============================================================== tree basics */

static ws_json_t *node_new(ws_json_type_t type) {
    ws_json_t *v = calloc(1, sizeof *v);

    if (v != NULL) {
        v->type = type;
    }
    return v;
}

/* Wipes and frees a heap string of `len` bytes (plus NUL). */
static void str_free(char *s, size_t len) {
    if (s != NULL) {
        ws_zeroize(s, len);
        free(s);
    }
}

static char *str_dup(const char *s, size_t len) {
    char *p;

    if (len == SIZE_MAX) {
        return NULL;
    }
    p = malloc(len + 1);
    if (p == NULL) {
        return NULL;
    }
    if (len > 0) {
        memcpy(p, s, len);
    }
    p[len] = '\0';
    return p;
}

void ws_json_free(ws_json_t *v) {
    size_t i;

    if (v == NULL) {
        return;
    }
    switch (v->type) {
    case WS_JSON_STRING:
        str_free(v->u.str.ptr, v->u.str.len);
        break;
    case WS_JSON_ARRAY:
        for (i = 0; i < v->u.arr.len; i++) {
            ws_json_free(v->u.arr.items[i]);
        }
        free(v->u.arr.items);
        break;
    case WS_JSON_OBJECT:
        for (i = 0; i < v->u.obj.len; i++) {
            str_free(v->u.obj.members[i].key, v->u.obj.members[i].key_len);
            ws_json_free(v->u.obj.members[i].value);
        }
        free(v->u.obj.members);
        break;
    case WS_JSON_NULL:
    case WS_JSON_BOOL:
    case WS_JSON_NUMBER:
    default:
        break;
    }
    ws_zeroize(v, sizeof *v);
    free(v);
}

/* Appends an element; the array does not take ownership on failure. */
static int arr_append(ws_json_t *arr, ws_json_t *value) {
    if (arr->u.arr.len == arr->u.arr.cap) {
        size_t ncap = arr->u.arr.cap == 0 ? 4 : arr->u.arr.cap * 2;
        ws_json_t **items;

        if (ncap < arr->u.arr.cap || ncap > SIZE_MAX / sizeof *items) {
            return -1;
        }
        items = realloc(arr->u.arr.items, ncap * sizeof *items);
        if (items == NULL) {
            return -1;
        }
        arr->u.arr.items = items;
        arr->u.arr.cap = ncap;
    }
    arr->u.arr.items[arr->u.arr.len++] = value;
    return 0;
}

/* Appends a member, taking ownership of key and value on success only. */
static int obj_append(ws_json_t *obj, char *key, size_t key_len, ws_json_t *value) {
    if (obj->u.obj.len == obj->u.obj.cap) {
        size_t ncap = obj->u.obj.cap == 0 ? 4 : obj->u.obj.cap * 2;
        ws_json_member_t *members;

        if (ncap < obj->u.obj.cap || ncap > SIZE_MAX / sizeof *members) {
            return -1;
        }
        members = realloc(obj->u.obj.members, ncap * sizeof *members);
        if (members == NULL) {
            return -1;
        }
        obj->u.obj.members = members;
        obj->u.obj.cap = ncap;
    }
    obj->u.obj.members[obj->u.obj.len].key = key;
    obj->u.obj.members[obj->u.obj.len].key_len = key_len;
    obj->u.obj.members[obj->u.obj.len].value = value;
    obj->u.obj.len++;
    return 0;
}

/* ==================================================================== parser */

typedef struct parser {
    const char *src;
    size_t len;
    size_t pos;
    size_t nodes;
    const char *reason; /* first error */
    size_t err_pos;
} parser_t;

static ws_json_t *parse_value(parser_t *ps, int depth);

static void fail_at(parser_t *ps, size_t pos, const char *reason) {
    if (ps->reason == NULL) {
        ps->reason = reason;
        ps->err_pos = pos;
    }
}

static void skip_ws(parser_t *ps) {
    while (ps->pos < ps->len) {
        char c = ps->src[ps->pos];

        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
            break;
        }
        ps->pos++;
    }
}

static int hex4(const char *s, uint32_t *out) {
    uint32_t v = 0;
    int i;

    for (i = 0; i < 4; i++) {
        char c = s[i];
        uint32_t d;

        if (c >= '0' && c <= '9') {
            d = (uint32_t)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            d = (uint32_t)(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            d = (uint32_t)(c - 'A' + 10);
        } else {
            return -1;
        }
        v = (v << 4) | d;
    }
    *out = v;
    return 0;
}

/*
 * Parses the string literal at ps->pos (which holds the opening quote) into
 * a new heap string. The decoded text is never longer than the literal, so
 * one allocation of the literal's size is enough and nothing is reallocated.
 */
static int parse_string(parser_t *ps, char **out, size_t *out_len) {
    const char *src = ps->src;
    size_t i = ps->pos + 1, end, o = 0;
    char *buf;

    /*
     * Find the closing quote in one forward pass: every byte is visited at
     * most once, and a backslash skips the character it escapes.
     */
    end = i;
    for (;;) {
        if (end >= ps->len) {
            fail_at(ps, ps->len, "unterminated string");
            return -1;
        }
        if (src[end] == '"') {
            break;
        }
        end += src[end] == '\\' ? 2 : 1; /* the escaped character cannot close the string */
    }
    buf = malloc(end - i + 1);
    if (buf == NULL) {
        fail_at(ps, ps->pos, "out of memory");
        return -1;
    }
    while (i < end) {
        unsigned char c = (unsigned char)src[i];

        if (c < 0x20) {
            fail_at(ps, i, "control character in string");
            goto fail;
        }
        if (c == '\\') {
            /* The first pass guarantees i + 1 < end. */
            char e = src[i + 1];
            uint32_t cp, lo;
            size_t n;

            switch (e) {
            case '"':
            case '\\':
            case '/':
                buf[o++] = e;
                i += 2;
                continue;
            case 'b':
                buf[o++] = '\b';
                i += 2;
                continue;
            case 'f':
                buf[o++] = '\f';
                i += 2;
                continue;
            case 'n':
                buf[o++] = '\n';
                i += 2;
                continue;
            case 'r':
                buf[o++] = '\r';
                i += 2;
                continue;
            case 't':
                buf[o++] = '\t';
                i += 2;
                continue;
            case 'u':
                break;
            default:
                fail_at(ps, i, "invalid escape sequence");
                goto fail;
            }
            if (end - i < 6 || hex4(src + i + 2, &cp) != 0) {
                fail_at(ps, i, "invalid \\u escape");
                goto fail;
            }
            if (cp >= 0xdc00 && cp <= 0xdfff) {
                fail_at(ps, i, "unpaired surrogate in \\u escape");
                goto fail;
            }
            if (cp >= 0xd800 && cp <= 0xdbff) {
                if (end - i < 12 || src[i + 6] != '\\' || src[i + 7] != 'u' || hex4(src + i + 8, &lo) != 0 ||
                    lo < 0xdc00 || lo > 0xdfff) {
                    fail_at(ps, i, "unpaired surrogate in \\u escape");
                    goto fail;
                }
                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                i += 6;
            }
            i += 6;
            n = ws_utf8_encode(cp, buf + o);
            if (n == 0) {
                fail_at(ps, i, "invalid \\u escape");
                goto fail;
            }
            o += n;
        } else if (c < 0x80) {
            /* Copy the whole run of plain ASCII at once. */
            size_t run = i + 1;

            while (run < end) {
                unsigned char r = (unsigned char)src[run];

                if (r < 0x20 || r >= 0x80 || r == '\\') {
                    break;
                }
                run++;
            }
            memcpy(buf + o, src + i, run - i);
            o += run - i;
            i = run;
        } else {
            size_t n = ws_utf8_decode(src + i, end - i, NULL);

            if (n == 0) {
                fail_at(ps, i, "invalid UTF-8 in string");
                goto fail;
            }
            memcpy(buf + o, src + i, n);
            o += n;
            i += n;
        }
    }
    buf[o] = '\0';
    *out = buf;
    *out_len = o;
    ps->pos = end + 1;
    return 0;

fail:
    ws_zeroize(buf, o);
    free(buf);
    return -1;
}

static bool is_digit(char c) {
    return c >= '0' && c <= '9';
}

static int parse_number(parser_t *ps, ws_json_t *node) {
    const char *src = ps->src;
    size_t start = ps->pos, i = start, tlen;
    bool is_int = true;
    char tmp[64];
    char *endp = NULL;
    int64_t iv;
    double d;

    if (i < ps->len && src[i] == '-') {
        i++;
    }
    if (i >= ps->len || !is_digit(src[i])) {
        fail_at(ps, i, "invalid number");
        return -1;
    }
    if (src[i] == '0') {
        i++; /* a leading zero stands alone */
    } else {
        while (i < ps->len && is_digit(src[i])) {
            i++;
        }
    }
    if (i < ps->len && src[i] == '.') {
        is_int = false;
        i++;
        if (i >= ps->len || !is_digit(src[i])) {
            fail_at(ps, i, "invalid number");
            return -1;
        }
        while (i < ps->len && is_digit(src[i])) {
            i++;
        }
    }
    if (i < ps->len && (src[i] == 'e' || src[i] == 'E')) {
        is_int = false;
        i++;
        if (i < ps->len && (src[i] == '+' || src[i] == '-')) {
            i++;
        }
        if (i >= ps->len || !is_digit(src[i])) {
            fail_at(ps, i, "invalid number");
            return -1;
        }
        while (i < ps->len && is_digit(src[i])) {
            i++;
        }
    }
    tlen = i - start;
    if (is_int && ws_parse_i64(src + start, tlen, &iv) == 0) {
        node->u.num.i64 = iv;
        node->u.num.f64 = (double)iv;
        node->u.num.is_int = true;
        ps->pos = i;
        return 0;
    }
    /* A fraction, an exponent, or an integer beyond int64: keep it as a double. */
    if (tlen >= sizeof tmp) {
        fail_at(ps, start, "number too long");
        return -1;
    }
    memcpy(tmp, src + start, tlen);
    tmp[tlen] = '\0';
    errno = 0;
    d = strtod(tmp, &endp);
    if (endp != tmp + tlen || !isfinite(d)) {
        fail_at(ps, start, "number out of range");
        return -1;
    }
    node->u.num.i64 = 0;
    node->u.num.f64 = d;
    node->u.num.is_int = false;
    ps->pos = i;
    return 0;
}

static int expect_literal(parser_t *ps, const char *word) {
    size_t n = strlen(word);

    if (ps->len - ps->pos < n || memcmp(ps->src + ps->pos, word, n) != 0) {
        fail_at(ps, ps->pos, "unexpected character");
        return -1;
    }
    ps->pos += n;
    return 0;
}

static ws_json_t *parse_array(parser_t *ps, int depth) {
    ws_json_t *arr;

    if (depth >= WS_JSON_MAX_DEPTH) {
        fail_at(ps, ps->pos, "nesting too deep");
        return NULL;
    }
    arr = node_new(WS_JSON_ARRAY);
    if (arr == NULL) {
        fail_at(ps, ps->pos, "out of memory");
        return NULL;
    }
    ps->pos++; /* '[' */
    skip_ws(ps);
    if (ps->pos < ps->len && ps->src[ps->pos] == ']') {
        ps->pos++;
        return arr;
    }
    for (;;) {
        ws_json_t *item = parse_value(ps, depth + 1);

        if (item == NULL) {
            goto fail;
        }
        if (arr_append(arr, item) != 0) {
            ws_json_free(item);
            fail_at(ps, ps->pos, "out of memory");
            goto fail;
        }
        skip_ws(ps);
        if (ps->pos >= ps->len) {
            fail_at(ps, ps->pos, "unexpected end of input");
            goto fail;
        }
        if (ps->src[ps->pos] == ',') {
            ps->pos++;
            continue;
        }
        if (ps->src[ps->pos] == ']') {
            ps->pos++;
            return arr;
        }
        fail_at(ps, ps->pos, "expected ',' or ']'");
        goto fail;
    }

fail:
    ws_json_free(arr);
    return NULL;
}

static ws_json_t *parse_object(parser_t *ps, int depth) {
    ws_json_t *obj;

    if (depth >= WS_JSON_MAX_DEPTH) {
        fail_at(ps, ps->pos, "nesting too deep");
        return NULL;
    }
    obj = node_new(WS_JSON_OBJECT);
    if (obj == NULL) {
        fail_at(ps, ps->pos, "out of memory");
        return NULL;
    }
    ps->pos++; /* '{' */
    skip_ws(ps);
    if (ps->pos < ps->len && ps->src[ps->pos] == '}') {
        ps->pos++;
        return obj;
    }
    for (;;) {
        char *key = NULL;
        size_t key_len = 0;
        ws_json_t *value;

        skip_ws(ps);
        if (ps->pos >= ps->len) {
            fail_at(ps, ps->pos, "unexpected end of input");
            goto fail;
        }
        if (ps->src[ps->pos] != '"') {
            fail_at(ps, ps->pos, "expected a string key");
            goto fail;
        }
        if (parse_string(ps, &key, &key_len) != 0) {
            goto fail;
        }
        skip_ws(ps);
        if (ps->pos >= ps->len || ps->src[ps->pos] != ':') {
            fail_at(ps, ps->pos, "expected ':'");
            str_free(key, key_len);
            goto fail;
        }
        ps->pos++;
        value = parse_value(ps, depth + 1);
        if (value == NULL) {
            str_free(key, key_len);
            goto fail;
        }
        if (obj_append(obj, key, key_len, value) != 0) {
            str_free(key, key_len);
            ws_json_free(value);
            fail_at(ps, ps->pos, "out of memory");
            goto fail;
        }
        skip_ws(ps);
        if (ps->pos >= ps->len) {
            fail_at(ps, ps->pos, "unexpected end of input");
            goto fail;
        }
        if (ps->src[ps->pos] == ',') {
            ps->pos++;
            continue;
        }
        if (ps->src[ps->pos] == '}') {
            ps->pos++;
            return obj;
        }
        fail_at(ps, ps->pos, "expected ',' or '}'");
        goto fail;
    }

fail:
    ws_json_free(obj);
    return NULL;
}

static ws_json_t *parse_value(parser_t *ps, int depth) {
    ws_json_t *node;
    char c;

    skip_ws(ps);
    if (ps->pos >= ps->len) {
        fail_at(ps, ps->pos, "unexpected end of input");
        return NULL;
    }
    if (ps->nodes >= WS_JSON_MAX_NODES) {
        fail_at(ps, ps->pos, "too many values");
        return NULL;
    }
    ps->nodes++;
    c = ps->src[ps->pos];
    if (c == '{') {
        return parse_object(ps, depth);
    }
    if (c == '[') {
        return parse_array(ps, depth);
    }
    node = node_new(WS_JSON_NULL);
    if (node == NULL) {
        fail_at(ps, ps->pos, "out of memory");
        return NULL;
    }
    if (c == '"') {
        node->type = WS_JSON_STRING;
        if (parse_string(ps, &node->u.str.ptr, &node->u.str.len) != 0) {
            goto fail;
        }
    } else if (c == 't') {
        if (expect_literal(ps, "true") != 0) {
            goto fail;
        }
        node->type = WS_JSON_BOOL;
        node->u.boolean = true;
    } else if (c == 'f') {
        if (expect_literal(ps, "false") != 0) {
            goto fail;
        }
        node->type = WS_JSON_BOOL;
        node->u.boolean = false;
    } else if (c == 'n') {
        if (expect_literal(ps, "null") != 0) {
            goto fail;
        }
    } else if (c == '-' || is_digit(c)) {
        node->type = WS_JSON_NUMBER;
        if (parse_number(ps, node) != 0) {
            goto fail;
        }
    } else {
        fail_at(ps, ps->pos, "unexpected character");
        goto fail;
    }
    return node;

fail:
    node->type = WS_JSON_NULL; /* nothing below it was attached */
    ws_json_free(node);
    return NULL;
}

int ws_json_parse(const char *src, size_t len, ws_json_t **out, char *err, size_t err_cap) {
    parser_t ps;
    ws_json_t *root;

    if (out == NULL) {
        return ws_err_set(err, err_cap, "invalid JSON: no output");
    }
    *out = NULL;
    if (src == NULL && len > 0) {
        return ws_err_set(err, err_cap, "invalid JSON: no input");
    }
    if (len > WS_JSON_MAX_SIZE) {
        return ws_err_set(err, err_cap, "invalid JSON: document is larger than %u bytes", WS_JSON_MAX_SIZE);
    }
    memset(&ps, 0, sizeof ps);
    ps.src = src;
    ps.len = len;
    root = parse_value(&ps, 0);
    if (root != NULL) {
        skip_ws(&ps);
        if (ps.pos != ps.len) {
            fail_at(&ps, ps.pos, "unexpected data after the value");
            ws_json_free(root);
            root = NULL;
        }
    }
    if (root == NULL) {
        return ws_err_set(err, err_cap, "invalid JSON at offset %zu: %s", ps.err_pos,
                          ps.reason == NULL ? "syntax error" : ps.reason);
    }
    *out = root;
    return 0;
}

/* ================================================================= accessors */

ws_json_type_t ws_json_type(const ws_json_t *v) {
    return v == NULL ? WS_JSON_NULL : v->type;
}

bool ws_json_is_null(const ws_json_t *v) {
    return v == NULL || v->type == WS_JSON_NULL;
}

static ws_json_member_t *obj_find(const ws_json_t *v, const char *key) {
    size_t klen, i;

    if (v == NULL || v->type != WS_JSON_OBJECT || key == NULL) {
        return NULL;
    }
    klen = strlen(key);
    for (i = v->u.obj.len; i > 0; i--) { /* the last duplicate wins */
        ws_json_member_t *m = &v->u.obj.members[i - 1];

        if (m->key_len == klen && memcmp(m->key, key, klen) == 0) {
            return m;
        }
    }
    return NULL;
}

const ws_json_t *ws_json_obj_get(const ws_json_t *v, const char *key) {
    ws_json_member_t *m = obj_find(v, key);

    return m == NULL ? NULL : m->value;
}

size_t ws_json_array_len(const ws_json_t *v) {
    return (v == NULL || v->type != WS_JSON_ARRAY) ? 0 : v->u.arr.len;
}

const ws_json_t *ws_json_array_get(const ws_json_t *v, size_t index) {
    if (v == NULL || v->type != WS_JSON_ARRAY || index >= v->u.arr.len) {
        return NULL;
    }
    return v->u.arr.items[index];
}

int ws_json_as_str(const ws_json_t *v, const char **out, size_t *len_out) {
    if (v == NULL || v->type != WS_JSON_STRING || v->u.str.ptr == NULL ||
        memchr(v->u.str.ptr, '\0', v->u.str.len) != NULL) {
        return -1;
    }
    if (out != NULL) {
        *out = v->u.str.ptr;
    }
    if (len_out != NULL) {
        *len_out = v->u.str.len;
    }
    return 0;
}

int ws_json_as_i64(const ws_json_t *v, int64_t *out) {
    if (v == NULL || v->type != WS_JSON_NUMBER || !v->u.num.is_int) {
        return -1;
    }
    if (out != NULL) {
        *out = v->u.num.i64;
    }
    return 0;
}

int ws_json_as_f64(const ws_json_t *v, double *out) {
    if (v == NULL || v->type != WS_JSON_NUMBER) {
        return -1;
    }
    if (out != NULL) {
        *out = v->u.num.f64;
    }
    return 0;
}

int ws_json_as_bool(const ws_json_t *v, bool *out) {
    if (v == NULL || v->type != WS_JSON_BOOL) {
        return -1;
    }
    if (out != NULL) {
        *out = v->u.boolean;
    }
    return 0;
}

const char *ws_json_get_str(const ws_json_t *obj, const char *key, const char *def) {
    const char *s = NULL;

    return ws_json_as_str(ws_json_obj_get(obj, key), &s, NULL) == 0 ? s : def;
}

int64_t ws_json_get_i64(const ws_json_t *obj, const char *key, int64_t def) {
    int64_t n = 0;

    return ws_json_as_i64(ws_json_obj_get(obj, key), &n) == 0 ? n : def;
}

bool ws_json_get_bool(const ws_json_t *obj, const char *key, bool def) {
    bool b = false;

    return ws_json_as_bool(ws_json_obj_get(obj, key), &b) == 0 ? b : def;
}

int ws_json_field_str(const ws_json_t *obj, const char *key, char *dst, size_t cap) {
    const ws_json_t *v = ws_json_obj_get(obj, key);
    const char *s = NULL;
    size_t len = 0;

    if (ws_json_is_null(v)) {
        return 0;
    }
    if (dst != NULL && cap > 0) {
        dst[0] = '\0';
    }
    if (ws_json_as_str(v, &s, &len) != 0 || ws_str_copyn(dst, cap, s, len) != 0) {
        return -1;
    }
    return 1;
}

int ws_json_field_i64(const ws_json_t *obj, const char *key, int64_t *out) {
    const ws_json_t *v = ws_json_obj_get(obj, key);

    if (ws_json_is_null(v)) {
        return 0;
    }
    return ws_json_as_i64(v, out) == 0 ? 1 : -1;
}

int ws_json_field_bool(const ws_json_t *obj, const char *key, bool *out) {
    const ws_json_t *v = ws_json_obj_get(obj, key);

    if (ws_json_is_null(v)) {
        return 0;
    }
    return ws_json_as_bool(v, out) == 0 ? 1 : -1;
}

static int field_container(const ws_json_t *obj, const char *key, ws_json_type_t type, const ws_json_t **out) {
    const ws_json_t *v = ws_json_obj_get(obj, key);

    if (ws_json_is_null(v)) {
        return 0;
    }
    if (v->type != type) {
        return -1;
    }
    if (out != NULL) {
        *out = v;
    }
    return 1;
}

int ws_json_field_obj(const ws_json_t *obj, const char *key, const ws_json_t **out) {
    return field_container(obj, key, WS_JSON_OBJECT, out);
}

int ws_json_field_arr(const ws_json_t *obj, const char *key, const ws_json_t **out) {
    return field_container(obj, key, WS_JSON_ARRAY, out);
}

/* =================================================================== builder */

ws_json_t *ws_json_new_null(void) {
    return node_new(WS_JSON_NULL);
}

ws_json_t *ws_json_new_bool(bool b) {
    ws_json_t *v = node_new(WS_JSON_BOOL);

    if (v != NULL) {
        v->u.boolean = b;
    }
    return v;
}

ws_json_t *ws_json_new_i64(int64_t n) {
    ws_json_t *v = node_new(WS_JSON_NUMBER);

    if (v != NULL) {
        v->u.num.i64 = n;
        v->u.num.f64 = (double)n;
        v->u.num.is_int = true;
    }
    return v;
}

ws_json_t *ws_json_new_f64(double d) {
    ws_json_t *v = node_new(WS_JSON_NUMBER);

    if (v != NULL) {
        v->u.num.f64 = d;
        v->u.num.is_int = false;
    }
    return v;
}

ws_json_t *ws_json_new_strn(const char *s, size_t len) {
    ws_json_t *v;

    if (s == NULL) {
        len = 0;
    }
    v = node_new(WS_JSON_STRING);
    if (v == NULL) {
        return NULL;
    }
    v->u.str.ptr = str_dup(s, len);
    if (v->u.str.ptr == NULL) {
        free(v);
        return NULL;
    }
    v->u.str.len = len;
    return v;
}

ws_json_t *ws_json_new_str(const char *s) {
    return ws_json_new_strn(s, s == NULL ? 0 : strlen(s));
}

ws_json_t *ws_json_new_obj(void) {
    return node_new(WS_JSON_OBJECT);
}

ws_json_t *ws_json_new_arr(void) {
    return node_new(WS_JSON_ARRAY);
}

int ws_json_obj_set(ws_json_t *obj, const char *key, ws_json_t *value) {
    ws_json_member_t *m;
    char *kdup;
    size_t klen;

    if (obj == NULL || obj->type != WS_JSON_OBJECT || key == NULL || value == NULL || value == obj) {
        if (value != obj) {
            ws_json_free(value);
        }
        return -1;
    }
    m = obj_find(obj, key);
    if (m != NULL) {
        ws_json_free(m->value);
        m->value = value;
        return 0;
    }
    klen = strlen(key);
    kdup = str_dup(key, klen);
    if (kdup == NULL || obj_append(obj, kdup, klen, value) != 0) {
        str_free(kdup, klen);
        ws_json_free(value);
        return -1;
    }
    return 0;
}

int ws_json_arr_push(ws_json_t *arr, ws_json_t *value) {
    if (arr == NULL || arr->type != WS_JSON_ARRAY || value == NULL || value == arr) {
        if (value != arr) {
            ws_json_free(value);
        }
        return -1;
    }
    if (arr_append(arr, value) != 0) {
        ws_json_free(value);
        return -1;
    }
    return 0;
}

int ws_json_obj_set_str(ws_json_t *obj, const char *key, const char *s) {
    return ws_json_obj_set(obj, key, ws_json_new_str(s));
}

int ws_json_obj_set_i64(ws_json_t *obj, const char *key, int64_t n) {
    return ws_json_obj_set(obj, key, ws_json_new_i64(n));
}

int ws_json_obj_set_bool(ws_json_t *obj, const char *key, bool b) {
    return ws_json_obj_set(obj, key, ws_json_new_bool(b));
}

int ws_json_obj_set_null(ws_json_t *obj, const char *key) {
    return ws_json_obj_set(obj, key, ws_json_new_null());
}

/* ==================================================================== writer */

/*
 * Bytes that ws_json_write_string copies verbatim: printable ASCII except
 * '"', '\\' and the HTML-sensitive '<', '>', '&'.
 */
static bool json_plain_byte(unsigned char c) {
    return c >= 0x20 && c < 0x80 && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&';
}

/* Bytes still available before the buffer reaches its cap. */
static size_t buf_room(const ws_buf_t *out) {
    size_t limit = out->max_cap == 0 ? WS_BUF_DEFAULT_MAX : out->max_cap;

    if (limit > WS_BUF_HARD_MAX) {
        limit = WS_BUF_HARD_MAX;
    }
    return out->len >= limit ? 0 : limit - out->len;
}

/* Go's encoding/json string encoder with its default HTML escaping. */
int ws_json_write_string(ws_buf_t *out, const char *s, size_t len) {
    static const char hex[] = "0123456789abcdef";
    size_t i = 0;

    /*
     * The output is never shorter than the input plus the quotes, so one
     * reservation covers the common all-plain string. It is only a hint:
     * when it would not fit, the appends below fail exactly where they
     * would have without it.
     */
    if (!out->oom && len <= SIZE_MAX - 2 && len + 2 <= buf_room(out)) {
        (void)ws_buf_reserve(out, len + 2);
    }
    (void)ws_buf_append(out, "\"", 1);
    while (i < len && !out->oom) {
        unsigned char c = (unsigned char)s[i];
        const char *named = NULL;

        if (json_plain_byte(c)) {
            size_t run = i + 1;

            while (run < len && json_plain_byte((unsigned char)s[run])) {
                run++;
            }
            (void)ws_buf_append(out, s + i, run - i);
            i = run;
            continue;
        }
        if (c >= 0x80) {
            uint32_t cp = 0;
            size_t n = ws_utf8_decode(s + i, len - i, &cp);

            if (n == 0) {
                (void)ws_buf_append(out, "\\ufffd", 6);
                i++;
            } else if (cp == 0x2028 || cp == 0x2029) {
                (void)ws_buf_append(out, cp == 0x2028 ? "\\u2028" : "\\u2029", 6);
                i += n;
            } else {
                (void)ws_buf_append(out, s + i, n);
                i += n;
            }
            continue;
        }
        switch (c) {
        case '"':
            named = "\\\"";
            break;
        case '\\':
            named = "\\\\";
            break;
        case '\b':
            named = "\\b";
            break;
        case '\f':
            named = "\\f";
            break;
        case '\n':
            named = "\\n";
            break;
        case '\r':
            named = "\\r";
            break;
        case '\t':
            named = "\\t";
            break;
        default:
            break;
        }
        if (named != NULL) {
            (void)ws_buf_append(out, named, 2);
        } else {
            /* A control character or one of '<', '>', '&'. */
            char esc[6] = {'\\', 'u', '0', '0', hex[c >> 4], hex[c & 0x0f]};

            (void)ws_buf_append(out, esc, sizeof esc);
        }
        i++;
    }
    (void)ws_buf_append(out, "\"", 1);
    return out->oom ? -1 : 0;
}

/* Decimal text of v, like "%lld", without printf. */
static int write_i64(ws_buf_t *out, int64_t v) {
    char tmp[20];
    size_t n = sizeof tmp;
    /* Negate in unsigned arithmetic so INT64_MIN does not overflow. */
    uint64_t u = v < 0 ? (uint64_t)0 - (uint64_t)v : (uint64_t)v;

    do {
        tmp[--n] = (char)('0' + u % 10);
        u /= 10;
    } while (u != 0);
    if (v < 0) {
        tmp[--n] = '-';
    }
    return ws_buf_append(out, tmp + n, sizeof tmp - n);
}

static bool dbl_roundtrips(const char *tmp, double d) {
    double parsed = strtod(tmp, NULL);

    return memcmp(&parsed, &d, sizeof d) == 0;
}

/*
 * The shortest "%.*g" text (precision 1..17, the first that reads back as
 * the same double). For a normal double, DBL_DIG (15) guarantees that if any
 * precision p <= 15 round-trips, "%.14e" does too and its mantissa is the
 * p-digit text padded with zeros, so p is 15 minus those trailing zeros.
 * That finds the answer with one or two formatting rounds instead of up to
 * 17. Subnormals have less precision; they take the exhaustive search.
 */
static int write_double(ws_buf_t *out, double d) {
    char tmp[40];
    int prec, n;

    if (!isfinite(d)) {
        return -1;
    }
    if (d == 0.0 || fabs(d) >= DBL_MIN) {
        n = snprintf(tmp, sizeof tmp, "%.14e", d);
        if (n < 0 || (size_t)n >= sizeof tmp) {
            return -1;
        }
        if (dbl_roundtrips(tmp, d)) {
            const char *e = strchr(tmp, 'e');
            const char *q = e;

            prec = 15;
            while (q != NULL && q > tmp && q[-1] == '0') {
                q--;
                prec--;
            }
            /* prec >= 1: the leading digit of a nonzero mantissa is not 0; zero gives "0.000..." -> 1. */
            if (prec < 1) {
                prec = 1;
            }
        } else {
            prec = 16;
        }
    } else {
        prec = 1;
    }
    for (; prec <= 17; prec++) {
        n = snprintf(tmp, sizeof tmp, "%.*g", prec, d);
        if (n < 0 || (size_t)n >= sizeof tmp) {
            return -1;
        }
        if (prec == 17 || dbl_roundtrips(tmp, d)) {
            break;
        }
    }
    return ws_buf_append(out, tmp, (size_t)n);
}

/* '\n' and 2*level spaces in one append. */
static void write_newline(ws_buf_t *out, int level) {
    size_t n = 1 + 2 * (size_t)level;
    char *p;

    if (ws_buf_reserve(out, n) != 0) {
        return;
    }
    p = out->data + out->len;
    p[0] = '\n';
    memset(p + 1, ' ', n - 1);
    out->len += n;
    out->data[out->len] = '\0';
}

static int write_value(const ws_json_t *v, bool pretty, int level, ws_buf_t *out) {
    size_t i;

    if (v == NULL) {
        return ws_buf_append(out, "null", 4);
    }
    switch (v->type) {
    case WS_JSON_NULL:
        return ws_buf_append(out, "null", 4);
    case WS_JSON_BOOL:
        return v->u.boolean ? ws_buf_append(out, "true", 4) : ws_buf_append(out, "false", 5);
    case WS_JSON_NUMBER:
        if (v->u.num.is_int) {
            return write_i64(out, v->u.num.i64);
        }
        return write_double(out, v->u.num.f64);
    case WS_JSON_STRING:
        return ws_json_write_string(out, v->u.str.ptr == NULL ? "" : v->u.str.ptr, v->u.str.len);
    case WS_JSON_ARRAY:
        if (v->u.arr.len == 0) {
            return ws_buf_append(out, "[]", 2);
        }
        (void)ws_buf_append_char(out, '[');
        for (i = 0; i < v->u.arr.len; i++) {
            if (i > 0) {
                (void)ws_buf_append_char(out, ',');
            }
            if (pretty) {
                write_newline(out, level + 1);
            }
            if (write_value(v->u.arr.items[i], pretty, level + 1, out) != 0) {
                return -1;
            }
        }
        if (pretty) {
            write_newline(out, level);
        }
        return ws_buf_append_char(out, ']');
    case WS_JSON_OBJECT:
        if (v->u.obj.len == 0) {
            return ws_buf_append(out, "{}", 2);
        }
        (void)ws_buf_append_char(out, '{');
        for (i = 0; i < v->u.obj.len; i++) {
            const ws_json_member_t *m = &v->u.obj.members[i];

            if (i > 0) {
                (void)ws_buf_append_char(out, ',');
            }
            if (pretty) {
                write_newline(out, level + 1);
            }
            (void)ws_json_write_string(out, m->key, m->key_len);
            (void)ws_buf_append(out, ": ", pretty ? 2 : 1);
            if (write_value(m->value, pretty, level + 1, out) != 0) {
                return -1;
            }
        }
        if (pretty) {
            write_newline(out, level);
        }
        return ws_buf_append_char(out, '}');
    default:
        return -1;
    }
}

int ws_json_stringify(const ws_json_t *v, bool pretty, ws_buf_t *out) {
    if (out == NULL) {
        return -1;
    }
    if (write_value(v, pretty, 0, out) != 0 || out->oom) {
        return -1;
    }
    return 0;
}
