#include "kh_ref.h"
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Bitwise & Endian Helpers
 * ========================================================================= */

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (n == 0u) ? x : ((x >> n) | (x << (32u - n)));
}

static inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (n == 0u) ? x : ((x << n) | (x >> (32u - n)));
}

static inline uint32_t load_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t load_le64(const uint8_t *p) {
    return (uint64_t)load_le32(p) | ((uint64_t)load_le32(p + 4) << 32);
}

static inline void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline uint32_t fnv(uint32_t a, uint32_t b) {
    return (a * KH_FNV_PRIME) ^ b;
}

/* =========================================================================
 * SHA3-256 (FIPS 202, rate = 136 bytes)
 * ========================================================================= */

static void keccakf1600(uint64_t st[25]) {
    static const uint64_t RNDC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
    };

    for (int round = 0; round < 24; ++round) {
        uint64_t bc0, bc1, bc2, bc3, bc4, t;

        bc0 = st[0] ^ st[5] ^ st[10] ^ st[15] ^ st[20];
        bc1 = st[1] ^ st[6] ^ st[11] ^ st[16] ^ st[21];
        bc2 = st[2] ^ st[7] ^ st[12] ^ st[17] ^ st[22];
        bc3 = st[3] ^ st[8] ^ st[13] ^ st[18] ^ st[23];
        bc4 = st[4] ^ st[9] ^ st[14] ^ st[19] ^ st[24];
        t = bc4 ^ ((bc1 << 1) | (bc1 >> 63)); st[0] ^= t; st[5] ^= t; st[10] ^= t; st[15] ^= t; st[20] ^= t;
        t = bc0 ^ ((bc2 << 1) | (bc2 >> 63)); st[1] ^= t; st[6] ^= t; st[11] ^= t; st[16] ^= t; st[21] ^= t;
        t = bc1 ^ ((bc3 << 1) | (bc3 >> 63)); st[2] ^= t; st[7] ^= t; st[12] ^= t; st[17] ^= t; st[22] ^= t;
        t = bc2 ^ ((bc4 << 1) | (bc4 >> 63)); st[3] ^= t; st[8] ^= t; st[13] ^= t; st[18] ^= t; st[23] ^= t;
        t = bc3 ^ ((bc0 << 1) | (bc0 >> 63)); st[4] ^= t; st[9] ^= t; st[14] ^= t; st[19] ^= t; st[24] ^= t;

        t = st[1];
        bc0 = st[10]; st[10] = (t << 1)  | (t >> 63); t = bc0;
        bc0 = st[7];  st[7]  = (t << 3)  | (t >> 61); t = bc0;
        bc0 = st[11]; st[11] = (t << 6)  | (t >> 58); t = bc0;
        bc0 = st[17]; st[17] = (t << 10) | (t >> 54); t = bc0;
        bc0 = st[18]; st[18] = (t << 15) | (t >> 49); t = bc0;
        bc0 = st[3];  st[3]  = (t << 21) | (t >> 43); t = bc0;
        bc0 = st[5];  st[5]  = (t << 28) | (t >> 36); t = bc0;
        bc0 = st[16]; st[16] = (t << 36) | (t >> 28); t = bc0;
        bc0 = st[8];  st[8]  = (t << 45) | (t >> 19); t = bc0;
        bc0 = st[21]; st[21] = (t << 55) | (t >> 9);  t = bc0;
        bc0 = st[24]; st[24] = (t << 2)  | (t >> 62); t = bc0;
        bc0 = st[4];  st[4]  = (t << 14) | (t >> 50); t = bc0;
        bc0 = st[15]; st[15] = (t << 27) | (t >> 37); t = bc0;
        bc0 = st[23]; st[23] = (t << 41) | (t >> 23); t = bc0;
        bc0 = st[19]; st[19] = (t << 56) | (t >> 8);  t = bc0;
        bc0 = st[13]; st[13] = (t << 8)  | (t >> 56); t = bc0;
        bc0 = st[12]; st[12] = (t << 25) | (t >> 39); t = bc0;
        bc0 = st[2];  st[2]  = (t << 43) | (t >> 21); t = bc0;
        bc0 = st[20]; st[20] = (t << 62) | (t >> 2);  t = bc0;
        bc0 = st[14]; st[14] = (t << 18) | (t >> 46); t = bc0;
        bc0 = st[22]; st[22] = (t << 39) | (t >> 25); t = bc0;
        bc0 = st[9];  st[9]  = (t << 61) | (t >> 3);  t = bc0;
        bc0 = st[6];  st[6]  = (t << 20) | (t >> 44); t = bc0;
        st[1] = (t << 44) | (t >> 20);

        for (int row = 0; row < 25; row += 5) {
            bc0 = st[row + 0]; bc1 = st[row + 1]; bc2 = st[row + 2]; bc3 = st[row + 3]; bc4 = st[row + 4];
            st[row + 0] = bc0 ^ ((~bc1) & bc2);
            st[row + 1] = bc1 ^ ((~bc2) & bc3);
            st[row + 2] = bc2 ^ ((~bc3) & bc4);
            st[row + 3] = bc3 ^ ((~bc4) & bc0);
            st[row + 4] = bc4 ^ ((~bc0) & bc1);
        }
        st[0] ^= RNDC[round];
    }
}

typedef struct {
    uint64_t st[25];
    uint8_t buf[136];
    size_t pos;
} Sha3Ctx;

static void sha3_init(Sha3Ctx *ctx) {
    memset(ctx, 0, sizeof(*ctx));
}

static void sha3_update(Sha3Ctx *ctx, const uint8_t *data, size_t len) {
    while (len > 0) {
        size_t take = 136u - ctx->pos;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->pos, data, take);
        ctx->pos += take;
        data += take;
        len -= take;
        if (ctx->pos == 136u) {
            for (size_t i = 0; i < 17u; i++) {
                ctx->st[i] ^= load_le64(ctx->buf + i * 8u);
            }
            keccakf1600(ctx->st);
            ctx->pos = 0;
        }
    }
}

static void sha3_final(Sha3Ctx *ctx, uint8_t out[32]) {
    memset(ctx->buf + ctx->pos, 0, 136u - ctx->pos);
    ctx->buf[ctx->pos] ^= 0x06u;
    ctx->buf[135] ^= 0x80u;
    for (size_t i = 0; i < 17u; i++) {
        ctx->st[i] ^= load_le64(ctx->buf + i * 8u);
    }
    keccakf1600(ctx->st);
    for (size_t i = 0; i < 4u; i++) {
        uint64_t w = ctx->st[i];
        store_le32(out + i * 8u + 0u, (uint32_t)(w & 0xffffffffu));
        store_le32(out + i * 8u + 4u, (uint32_t)(w >> 32));
    }
}

void kh_sha3_256(const uint8_t *data, size_t len, uint8_t out[32]) {
    Sha3Ctx ctx;
    sha3_init(&ctx);
    sha3_update(&ctx, data, len);
    sha3_final(&ctx, out);
}

void kh_tagged(const char *tag, const uint8_t *data, size_t len, uint8_t out[32]) {
    Sha3Ctx ctx;
    sha3_init(&ctx);
    size_t tlen = strlen(tag);
    uint8_t tlen_le[2] = { (uint8_t)(tlen & 0xffu), (uint8_t)((tlen >> 8) & 0xffu) };
    sha3_update(&ctx, tlen_le, 2u);
    sha3_update(&ctx, (const uint8_t *)tag, tlen);
    if (len > 0u) {
        sha3_update(&ctx, data, len);
    }
    sha3_final(&ctx, out);
}

void kh_tagged_parts(const char *tag, const uint8_t *const *parts, const size_t *lens, size_t nparts, uint8_t out[32]) {
    Sha3Ctx ctx;
    sha3_init(&ctx);
    size_t tlen = strlen(tag);
    uint8_t tlen_le[2] = { (uint8_t)(tlen & 0xffu), (uint8_t)((tlen >> 8) & 0xffu) };
    sha3_update(&ctx, tlen_le, 2u);
    sha3_update(&ctx, (const uint8_t *)tag, tlen);
    for (size_t i = 0; i < nparts; i++) {
        uint64_t plen = (uint64_t)lens[i];
        uint8_t plen_le[8];
        store_le32(plen_le + 0u, (uint32_t)(plen & 0xffffffffu));
        store_le32(plen_le + 4u, (uint32_t)(plen >> 32));
        sha3_update(&ctx, plen_le, 8u);
        if (lens[i] > 0u) {
            sha3_update(&ctx, parts[i], lens[i]);
        }
    }
    sha3_final(&ctx, out);
}

void kh_epoch_seed(const uint8_t chain_seed[32], uint64_t epoch, uint8_t out[32]) {
    uint8_t epoch_le[8];
    store_le32(epoch_le + 0u, (uint32_t)(epoch & 0xffffffffu));
    store_le32(epoch_le + 4u, (uint32_t)(epoch >> 32));
    const uint8_t *parts[2] = { chain_seed, epoch_le };
    const size_t lens[2] = { 32u, 8u };
    kh_tagged_parts("KryptoHash/v1/epoch-seed", parts, lens, 2u, out);
}

/* =========================================================================
 * Minimal BLAKE3 Compression
 * ========================================================================= */

static const uint32_t BLAKE3_IV[8] = {
    0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
    0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u
};

static const uint8_t BLAKE3_PERM[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

#define BLAKE3_CHUNK_START 1u
#define BLAKE3_CHUNK_END   2u
#define BLAKE3_ROOT        8u

static inline void blake3_g(uint32_t s[16], int a, int b, int c, int d, uint32_t x, uint32_t y) {
    s[a] = s[a] + s[b] + x;
    s[d] = rotr32(s[d] ^ s[a], 16u);
    s[c] = s[c] + s[d];
    s[b] = rotr32(s[b] ^ s[c], 12u);
    s[a] = s[a] + s[b] + y;
    s[d] = rotr32(s[d] ^ s[a], 8u);
    s[c] = s[c] + s[d];
    s[b] = rotr32(s[b] ^ s[c], 7u);
}

static void blake3_compress(const uint32_t cv[8], const uint32_t block[16], uint32_t block_len, uint32_t flags, uint32_t out[16]) {
    uint32_t s[16] = {
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        BLAKE3_IV[0], BLAKE3_IV[1], BLAKE3_IV[2], BLAKE3_IV[3],
        0u, 0u, block_len, flags
    };
    uint32_t m[16];
    memcpy(m, block, sizeof(m));

    for (int r = 0; r < 7; r++) {
        blake3_g(s, 0, 4,  8, 12, m[0],  m[1]);
        blake3_g(s, 1, 5,  9, 13, m[2],  m[3]);
        blake3_g(s, 2, 6, 10, 14, m[4],  m[5]);
        blake3_g(s, 3, 7, 11, 15, m[6],  m[7]);
        blake3_g(s, 0, 5, 10, 15, m[8],  m[9]);
        blake3_g(s, 1, 6, 11, 12, m[10], m[11]);
        blake3_g(s, 2, 7,  8, 13, m[12], m[13]);
        blake3_g(s, 3, 4,  9, 14, m[14], m[15]);
        if (r < 6) {
            uint32_t old[16];
            memcpy(old, m, sizeof(old));
            for (int i = 0; i < 16; i++) {
                m[i] = old[BLAKE3_PERM[i]];
            }
        }
    }
    for (int i = 0; i < 8; i++) {
        out[i]     = s[i] ^ s[i + 8];
        out[i + 8] = s[i + 8] ^ cv[i];
    }
}

void kh_blake3_b64(const uint32_t block[16], uint32_t len, uint32_t out[16]) {
    blake3_compress(BLAKE3_IV, block, len, BLAKE3_CHUNK_START | BLAKE3_CHUNK_END | BLAKE3_ROOT, out);
}

void kh_blake3_hash96(const uint32_t first[16], const uint32_t second[8], uint32_t out[8]) {
    uint32_t o[16];
    blake3_compress(BLAKE3_IV, first, 64u, BLAKE3_CHUNK_START, o);
    uint32_t cv[8];
    memcpy(cv, o, sizeof(cv));
    uint32_t blk[16];
    memset(blk, 0, sizeof(blk));
    memcpy(blk, second, 8u * sizeof(uint32_t));
    blake3_compress(cv, blk, 32u, BLAKE3_CHUNK_END | BLAKE3_ROOT, o);
    memcpy(out, o, 8u * sizeof(uint32_t));
}

/* =========================================================================
 * Parameters & Fast Modulo Helpers
 * ========================================================================= */

uint64_t kh_epoch_of(uint64_t height) {
    return height / KH_EPOCH_LENGTH;
}

uint64_t kh_dataset_items(const KhParams *params, uint64_t epoch) {
    uint64_t growth = epoch * params->dataset_growth_bytes;
    uint64_t bytes = params->dataset_init_bytes + growth;
    if (bytes < params->dataset_init_bytes || bytes > params->dataset_max_bytes) {
        bytes = params->dataset_max_bytes;
    }
    return (bytes / 128ULL) * 2ULL;
}

uint32_t kh_dataset_pairs(const KhParams *params, uint64_t epoch) {
    return (uint32_t)(kh_dataset_items(params, epoch) / 2ULL);
}

static uint32_t ctz32(uint32_t v) {
    uint32_t c = 0u;
    while ((v & 1u) == 0u) {
        v >>= 1u;
        c++;
    }
    return c;
}

KhDivParams kh_make_div_params(uint32_t pairs) {
    KhDivParams d;
    memset(&d, 0, sizeof(d));
    d.pairs = pairs;
    if (pairs <= 1u) {
        d.mode = 0u;
        return d;
    }
    if ((pairs & (pairs - 1u)) == 0u) {
        d.mode = 0u;
        d.shift = ctz32(pairs);
        return d;
    }
    uint32_t s = ctz32(pairs);
    uint32_t m_odd = pairs >> s;
    uint64_t max_a = (1ULL << (32u - s)) - 1ULL;
    if (max_a * (uint64_t)(m_odd - 1u) < 0x100000000ULL) {
        d.mode = 1u;
        d.shift = s;
        d.mul = (uint32_t)((0x100000000ULL + (uint64_t)m_odd - 1ULL) / (uint64_t)m_odd);
        d.flag = 0u;
        return d;
    }

    /* General 32-bit unsigned division by invariant multiplication (Hacker's Delight) */
    uint64_t d64 = (uint64_t)pairs;
    uint64_t nc = ((0x100000000ULL / d64) * d64) - 1ULL;
    for (uint32_t p = 32u; p <= 64u; p++) {
        /* Use 128-bit arithmetic to compute 2^p / nc and 2^p % d */
        __uint128_t two_p = (__uint128_t)1 << p;
        __uint128_t q1 = two_p / nc;
        __uint128_t r1 = two_p % nc;
        __uint128_t q2 = two_p / d64;
        __uint128_t r2 = two_p % d64;
        __uint128_t delta = d64 - r2;
        if (q1 < delta || (q1 == delta && r1 == 0)) {
            continue;
        }
        __uint128_t m = q2 + 1;
        d.mode = 2u;
        if (m < ((__uint128_t)1 << 32)) {
            d.flag = 0u;
            d.mul = (uint32_t)m;
            d.shift = p - 32u;
        } else {
            d.flag = 1u;
            d.mul = (uint32_t)(m - ((__uint128_t)1 << 32));
            d.shift = p - 33u;
        }
        return d;
    }
    return d;
}

/* =========================================================================
 * Cache & Dataset
 * ========================================================================= */

void kh_cache_init(KhCache *cache, const KhParams *params, const uint8_t chain_seed[32], uint64_t epoch) {
    memset(cache, 0, sizeof(*cache));
    cache->epoch = epoch;
    kh_epoch_seed(chain_seed, epoch, cache->seed);
    cache->num_items = params->cache_items;
    cache->words = (uint32_t *)malloc((size_t)cache->num_items * 16u * sizeof(uint32_t));
    if (!cache->words) {
        abort();
    }

    uint32_t blk[16];
    memset(blk, 0, sizeof(blk));
    for (int i = 0; i < 8; i++) {
        blk[i] = load_le32(cache->seed + (size_t)i * 4u);
    }
    kh_blake3_b64(blk, 32u, cache->words);

    uint32_t n = cache->num_items;
    for (uint32_t k = 1u; k < n; k++) {
        kh_blake3_b64(cache->words + (size_t)(k - 1u) * 16u, 64u, cache->words + (size_t)k * 16u);
    }

    for (uint32_t r = 0u; r < KH_CACHE_ROUNDS; r++) {
        for (uint32_t k = 0u; k < n; k++) {
            uint32_t v = cache->words[(size_t)k * 16u] % n;
            uint32_t prev_idx = (k + n - 1u) % n;
            const uint32_t *prev = cache->words + (size_t)prev_idx * 16u;
            const uint32_t *other = cache->words + (size_t)v * 16u;
            uint32_t x[16];
            for (int w = 0; w < 16; w++) {
                x[w] = prev[w] ^ other[w];
            }
            kh_blake3_b64(x, 64u, cache->words + (size_t)k * 16u);
        }
    }
}

void kh_cache_free(KhCache *cache) {
    free(cache->words);
    cache->words = NULL;
    cache->num_items = 0u;
}

void kh_cache_item(const KhCache *cache, uint32_t idx, uint32_t out[16]) {
    uint32_t n = cache->num_items;
    uint32_t mix[16];
    memcpy(mix, cache->words + (size_t)(idx % n) * 16u, sizeof(mix));
    mix[0] ^= idx;
    uint32_t t[16];
    kh_blake3_b64(mix, 64u, t);
    for (uint32_t j = 0u; j < KH_DATASET_PARENTS; j++) {
        uint32_t p = fnv(idx ^ j, t[j & 15u]) % n;
        const uint32_t *cp = cache->words + (size_t)p * 16u;
        for (int w = 0; w < 16; w++) {
            t[w] = fnv(t[w], cp[w]);
        }
    }
    kh_blake3_b64(t, 64u, out);
}

void kh_dataset_init(KhDataset *ds, const KhParams *params, const KhCache *cache, int threads) {
    (void)threads;
    memset(ds, 0, sizeof(*ds));
    ds->epoch = cache->epoch;
    ds->num_items = (uint32_t)kh_dataset_items(params, cache->epoch);
    ds->pairs = ds->num_items / 2u;
    ds->words = (uint32_t *)malloc((size_t)ds->num_items * 16u * sizeof(uint32_t));
    if (!ds->words) {
        abort();
    }
    for (uint32_t i = 0u; i < ds->num_items; i++) {
        kh_cache_item(cache, i, ds->words + (size_t)i * 16u);
    }
}

void kh_dataset_free(KhDataset *ds) {
    free(ds->words);
    ds->words = NULL;
    ds->num_items = 0u;
    ds->pairs = 0u;
}

/* =========================================================================
 * KryptoHash v1 Evaluation
 * ========================================================================= */

void kh_header_words(const uint8_t header_hash[32], uint32_t out[8]) {
    for (int i = 0; i < 8; i++) {
        out[i] = load_le32(header_hash + (size_t)i * 4u);
    }
}

static void seed_state(const uint32_t hdr[8], uint64_t nonce, uint32_t s[16], uint32_t mix[32]) {
    uint32_t blk[16];
    memset(blk, 0, sizeof(blk));
    memcpy(blk, hdr, 8u * sizeof(uint32_t));
    blk[8] = (uint32_t)(nonce & 0xffffffffu);
    blk[9] = (uint32_t)(nonce >> 32);
    kh_blake3_b64(blk, 40u, s);
    for (int w = 0; w < 16; w++) {
        mix[w]      = s[w];
        mix[w + 16] = s[w] ^ KH_MIX_TWEAK;
    }
}

static void mix_in(uint32_t a, uint32_t mix[32], const uint32_t lo[16], const uint32_t hi[16]) {
    uint32_t rot = (a & 15u) + 1u;
    for (int w = 0; w < 16; w++) {
        mix[w]      = rotl32(fnv(mix[w], lo[w]), rot);
        mix[w + 16] = rotl32(fnv(mix[w + 16], hi[w]), rot);
    }
}

static void finish_hash(const uint32_t s[16], const uint32_t mix[32], uint8_t out[32]) {
    uint32_t c[8];
    for (int k = 0; k < 8; k++) {
        c[k] = fnv(fnv(fnv(mix[4 * k], mix[4 * k + 1]), mix[4 * k + 2]), mix[4 * k + 3]);
    }
    uint32_t o[8];
    kh_blake3_hash96(s, c, o);
    for (int i = 0; i < 8; i++) {
        store_le32(out + (size_t)i * 4u, o[i]);
    }
}

void kh_hash_full(const KhDataset *ds, const uint32_t hdr[8], uint64_t nonce, uint8_t out[32]) {
    uint32_t s[16], mix[32];
    seed_state(hdr, nonce, s, mix);
    for (uint32_t a = 0u; a < KH_ACCESSES; a++) {
        uint32_t p = fnv(a ^ s[0], mix[a & 31u]) % ds->pairs;
        const uint32_t *lo = ds->words + (size_t)p * 32u;
        const uint32_t *hi = lo + 16u;
        mix_in(a, mix, lo, hi);
    }
    finish_hash(s, mix, out);
}

void kh_hash_light(const KhCache *cache, uint32_t pairs, const uint32_t hdr[8], uint64_t nonce, uint8_t out[32]) {
    uint32_t s[16], mix[32];
    seed_state(hdr, nonce, s, mix);
    for (uint32_t a = 0u; a < KH_ACCESSES; a++) {
        uint32_t p = fnv(a ^ s[0], mix[a & 31u]) % pairs;
        uint32_t lo[16], hi[16];
        kh_cache_item(cache, 2u * p, lo);
        kh_cache_item(cache, 2u * p + 1u, hi);
        mix_in(a, mix, lo, hi);
    }
    finish_hash(s, mix, out);
}

/* =========================================================================
 * Difficulty & Target Arithmetic
 * ========================================================================= */

bool kh_meets_difficulty(const uint8_t hash[32], uint64_t diff_lo, uint64_t diff_hi) {
    if (diff_lo == 0u && diff_hi == 0u) {
        return false;
    }
    uint64_t d[2] = { diff_lo, diff_hi };
    uint64_t out[6] = { 0, 0, 0, 0, 0, 0 };
    for (int i = 0; i < 4; i++) {
        __uint128_t l = (__uint128_t)load_le64(hash + (size_t)i * 8u);
        __uint128_t carry = 0;
        for (int j = 0; j < 2; j++) {
            __uint128_t t = l * (__uint128_t)d[j] + (__uint128_t)out[i + j] + carry;
            out[i + j] = (uint64_t)t;
            carry = t >> 64;
        }
        int k = i + 2;
        while (carry != 0 && k < 6) {
            __uint128_t t = (__uint128_t)out[k] + carry;
            out[k] = (uint64_t)t;
            carry = t >> 64;
            k++;
        }
    }
    return out[4] == 0u && out[5] == 0u;
}

void kh_target_from_difficulty(uint64_t diff_lo, uint64_t diff_hi, uint32_t target_words[8]) {
    __uint128_t d = ((__uint128_t)diff_hi << 64) | (__uint128_t)diff_lo;
    uint64_t q[4] = { 0, 0, 0, 0 };
    __uint128_t rem = 0;
    for (int bit = 255; bit >= 0; bit--) {
        __uint128_t top = rem >> 127;
        rem = (rem << 1) | 1;
        if (top == 1 || rem >= d) {
            rem -= d;
            q[bit / 64] |= 1ULL << (bit % 64);
        }
    }
    for (int i = 0; i < 4; i++) {
        target_words[i * 2 + 0] = (uint32_t)(q[i] & 0xffffffffu);
        target_words[i * 2 + 1] = (uint32_t)(q[i] >> 32);
    }
}

bool kh_hash_le_target(const uint8_t hash[32], const uint32_t target_words[8]) {
    for (int i = 7; i >= 0; i--) {
        uint32_t h = load_le32(hash + (size_t)i * 4u);
        if (h != target_words[i]) {
            return h < target_words[i];
        }
    }
    return true;
}
