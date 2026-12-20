#ifndef JSON_MINI_H
#define JSON_MINI_H

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/*
 * Minimal zero-allocation JSON scanner for trusted/untrusted node & stratum payloads.
 * Extracts top-level fields by key or array elements by index.
 */

static inline const char *jm_skip_ws(const char *p, const char *end) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    return p;
}

static inline const char *jm_skip_val(const char *p, const char *end);

static inline const char *jm_skip_str(const char *p, const char *end) {
    if (p >= end || *p != '"') return NULL;
    p++;
    while (p < end) {
        if (*p == '\\') {
            p += 2;
            continue;
        }
        if (*p == '"') return p + 1;
        p++;
    }
    return NULL;
}

static inline const char *jm_skip_val(const char *p, const char *end) {
    p = jm_skip_ws(p, end);
    if (p >= end) return NULL;
    if (*p == '"') return jm_skip_str(p, end);
    if (*p == '{' || *p == '[') {
        char open = *p, close = (open == '{') ? '}' : ']';
        int depth = 1;
        p++;
        while (p < end && depth > 0) {
            if (*p == '"') {
                p = jm_skip_str(p, end);
                if (!p) return NULL;
                continue;
            }
            if (*p == open) depth++;
            else if (*p == close) depth--;
            p++;
        }
        return (depth == 0) ? p : NULL;
    }
    while (p < end && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    return p;
}

/* Find value pointer (start..val_end) for top-level `key` in JSON object `json`. */
static inline bool jm_find_key(const char *json, size_t len, const char *key,
                               const char **val_start, size_t *val_len) {
    const char *p = jm_skip_ws(json, json + len);
    const char *end = json + len;
    if (!p || p >= end || *p != '{') return false;
    p++;
    size_t klen = strlen(key);
    while (p < end) {
        p = jm_skip_ws(p, end);
        if (p >= end || *p == '}') return false;
        if (*p == ',') { p++; continue; }
        if (*p != '"') return false;
        const char *ks = p + 1;
        const char *ke = jm_skip_str(p, end);
        if (!ke) return false;
        size_t cur_klen = (size_t)(ke - 1 - ks);
        p = jm_skip_ws(ke, end);
        if (p >= end || *p != ':') return false;
        p = jm_skip_ws(p + 1, end);
        const char *ve = jm_skip_val(p, end);
        if (!ve) return false;
        if (cur_klen == klen && memcmp(ks, key, klen) == 0) {
            *val_start = p;
            *val_len = (size_t)(ve - p);
            return true;
        }
        p = ve;
    }
    return false;
}

static inline bool jm_get_str(const char *json, size_t len, const char *key, char *out, size_t out_sz) {
    const char *vs; size_t vl;
    if (!jm_find_key(json, len, key, &vs, &vl)) return false;
    if (vl < 2 || vs[0] != '"' || vs[vl - 1] != '"') return false;
    size_t copy = vl - 2;
    if (copy >= out_sz) return false;
    memcpy(out, vs + 1, copy);
    out[copy] = '\0';
    return true;
}

static inline bool jm_get_u64(const char *json, size_t len, const char *key, uint64_t *out) {
    const char *vs; size_t vl;
    if (!jm_find_key(json, len, key, &vs, &vl)) return false;
    if (vl >= 2 && vs[0] == '"' && vs[vl - 1] == '"') {
        vs++; vl -= 2;
    }
    if (vl == 0 || vl > 20) return false;
    uint64_t acc = 0;
    for (size_t i = 0; i < vl; i++) {
        if (vs[i] < '0' || vs[i] > '9') return false;
        uint64_t d = (uint64_t)(vs[i] - '0');
        if (acc > (UINT64_MAX - d) / 10ULL) return false;
        acc = acc * 10ULL + d;
    }
    *out = acc;
    return true;
}

static inline bool jm_get_u128(const char *json, size_t len, const char *key, uint64_t *lo, uint64_t *hi) {
    const char *vs; size_t vl;
    if (!jm_find_key(json, len, key, &vs, &vl)) return false;
    if (vl >= 2 && vs[0] == '"' && vs[vl - 1] == '"') {
        vs++; vl -= 2;
    }
    if (vl == 0 || vl > 39) return false;
    __uint128_t acc = 0;
    for (size_t i = 0; i < vl; i++) {
        if (vs[i] < '0' || vs[i] > '9') return false;
        acc = acc * 10 + (unsigned)(vs[i] - '0');
    }
    *lo = (uint64_t)acc;
    *hi = (uint64_t)(acc >> 64);
    return true;
}

static inline bool jm_get_bool(const char *json, size_t len, const char *key, bool *out) {
    const char *vs; size_t vl;
    if (!jm_find_key(json, len, key, &vs, &vl)) return false;
    if (vl == 4 && memcmp(vs, "true", 4) == 0) { *out = true; return true; }
    if (vl == 5 && memcmp(vs, "false", 5) == 0) { *out = false; return true; }
    return false;
}

/* Extract element `idx` (0-based) from JSON array `arr`. */
static inline bool jm_array_get(const char *arr, size_t len, size_t idx,
                                const char **elem_start, size_t *elem_len) {
    const char *p = jm_skip_ws(arr, arr + len);
    const char *end = arr + len;
    if (!p || p >= end || *p != '[') return false;
    p++;
    size_t cur = 0;
    while (p < end) {
        p = jm_skip_ws(p, end);
        if (p >= end || *p == ']') return false;
        if (*p == ',') { p++; continue; }
        const char *ve = jm_skip_val(p, end);
        if (!ve) return false;
        if (cur == idx) {
            *elem_start = p;
            *elem_len = (size_t)(ve - p);
            return true;
        }
        cur++;
        p = ve;
    }
    return false;
}

static inline bool jm_elem_str(const char *elem, size_t len, char *out, size_t out_sz) {
    if (len < 2 || elem[0] != '"' || elem[len - 1] != '"') return false;
    size_t copy = len - 2;
    if (copy >= out_sz) return false;
    memcpy(out, elem + 1, copy);
    out[copy] = '\0';
    return true;
}

#endif /* JSON_MINI_H */
