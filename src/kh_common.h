#ifndef KH_COMMON_H
#define KH_COMMON_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KH_EPOCH_LENGTH     16384ULL
#define KH_ACCESSES         64u
#define KH_DATASET_PARENTS  64u
#define KH_CACHE_ROUNDS     3u
#define KH_FNV_PRIME        0x01000193u
#define KH_MIX_TWEAK        0x9E3779B9u
#define KH_MAX_RESULTS      64u

typedef struct {
    uint32_t cache_items;
    uint64_t dataset_init_bytes;
    uint64_t dataset_growth_bytes;
    uint64_t dataset_max_bytes;
} KhParams;

static const KhParams KH_PARAMS_STANDARD = {
    1u << 18,
    2ULL << 30,
    4ULL << 20,
    12ULL << 30
};

static const KhParams KH_PARAMS_DEVNET = {
    1u << 12,
    8ULL << 20,
    1ULL << 20,
    32ULL << 20
};

/*
 * Fast exact 32-bit unsigned modulo by `pairs`:
 *   mode 0: pairs is power of 2 -> x & (pairs - 1)
 *   mode 1: pairs = M << shift with (2^(32 - shift) - 1) * (M - 1) < 2^32
 *           -> q = umulhi(x >> shift, mul); rem = x - q * pairs
 *   mode 2: general 32-bit unsigned division by invariant multiplication:
 *           if mul_hi_overflow (flag == 1):
 *             t = umulhi(x, mul); q = (t + ((x - t) >> 1)) >> shift; rem = x - q * pairs
 *           else (flag == 0):
 *             q = umulhi(x, mul) >> shift; rem = x - q * pairs
 */
typedef struct {
    uint32_t pairs;
    uint32_t shift;
    uint32_t mul;
    uint32_t mode;
    uint32_t flag;
} KhDivParams;

typedef struct {
    uint32_t header[8];
    uint32_t target[8];
    uint64_t start_nonce;
    KhDivParams div;
} KhWork;

typedef struct {
    uint32_t count;
    uint32_t pad;
    uint64_t nonces[KH_MAX_RESULTS];
} KhResults;

#ifdef __cplusplus
}
#endif

#endif /* KH_COMMON_H */
