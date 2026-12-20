#ifndef KH_REF_H
#define KH_REF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "kh_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t epoch;
    uint8_t seed[32];
    uint32_t num_items;
    uint32_t *words; /* num_items * 16 u32 words */
} KhCache;

typedef struct {
    uint64_t epoch;
    uint32_t pairs;
    uint32_t num_items;
    uint32_t *words; /* num_items * 16 u32 words */
} KhDataset;

/* Parameter helpers */
uint64_t kh_epoch_of(uint64_t height);
uint64_t kh_dataset_items(const KhParams *params, uint64_t epoch);
uint32_t kh_dataset_pairs(const KhParams *params, uint64_t epoch);
KhDivParams kh_make_div_params(uint32_t pairs);

/* SHA3-256 domain-separated helpers (consensus-v1.md 1.1) */
void kh_sha3_256(const uint8_t *data, size_t len, uint8_t out[32]);
void kh_tagged(const char *tag, const uint8_t *data, size_t len, uint8_t out[32]);
void kh_tagged_parts(const char *tag, const uint8_t *const *parts, const size_t *lens, size_t nparts, uint8_t out[32]);
void kh_epoch_seed(const uint8_t chain_seed[32], uint64_t epoch, uint8_t out[32]);

/* Minimal BLAKE3 primitives used by KryptoHash */
void kh_blake3_b64(const uint32_t block[16], uint32_t len, uint32_t out[16]);
void kh_blake3_hash96(const uint32_t first[16], const uint32_t second[8], uint32_t out[8]);

/* Cache & Dataset lifecycle */
void kh_cache_init(KhCache *cache, const KhParams *params, const uint8_t chain_seed[32], uint64_t epoch);
void kh_cache_free(KhCache *cache);
void kh_cache_item(const KhCache *cache, uint32_t idx, uint32_t out[16]);

void kh_dataset_init(KhDataset *ds, const KhParams *params, const KhCache *cache, int threads);
void kh_dataset_free(KhDataset *ds);

/* KryptoHash v1 evaluation */
void kh_header_words(const uint8_t header_hash[32], uint32_t out[8]);
void kh_hash_full(const KhDataset *ds, const uint32_t hdr[8], uint64_t nonce, uint8_t out[32]);
void kh_hash_light(const KhCache *cache, uint32_t pairs, const uint32_t hdr[8], uint64_t nonce, uint8_t out[32]);

/* Difficulty & target arithmetic (little-endian 256-bit) */
bool kh_meets_difficulty(const uint8_t hash[32], uint64_t diff_lo, uint64_t diff_hi);
void kh_target_from_difficulty(uint64_t diff_lo, uint64_t diff_hi, uint32_t target_words[8]);
bool kh_hash_le_target(const uint8_t hash[32], const uint32_t target_words[8]);

#ifdef __cplusplus
}
#endif

#endif /* KH_REF_H */
