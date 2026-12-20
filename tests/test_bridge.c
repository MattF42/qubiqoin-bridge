#include <stdio.h>
#include <string.h>
#include "json_mini.h"
#include "kh_ref.h"
#include "qbq_addr.h"

int main(void) {
    /* 1. Verify Bech32m decode of mainnet address */
    const char *addr = "qbq1q0lf6dn3yfn6grwvygf28cfv9a8evf2uzr4sj7fedtd9nrz4qgaes2t5uu7";
    QbqNetwork net = 0;
    uint8_t comm[32];
    if (!qbq_address_decode(addr, &net, comm) || net != QBQ_NET_MAINNET) {
        fprintf(stderr, "FAIL: qbq_address_decode mainnet\n");
        return 1;
    }

    /* Corrupt checksum must fail */
    char bad[128];
    strcpy(bad, addr);
    bad[strlen(bad) - 1] ^= 1;
    if (qbq_address_decode(bad, &net, comm)) {
        fprintf(stderr, "FAIL: corrupted address accepted\n");
        return 1;
    }

    /* 2. Verify H("test", "vector") known answer */
    uint8_t tag_out[32], tag_exp[32];
    const char *exp_hex = "5b1940d701232344cf40bb3d8f758de6573c4e83e3ecdff4bf87e2e57a6fca59";
    for (int i = 0; i < 32; i++) {
        unsigned int b = 0;
        sscanf(exp_hex + 2 * i, "%02x", &b);
        tag_exp[i] = (uint8_t)b;
    }
    kh_tagged("test", (const uint8_t *)"vector", 6u, tag_out);
    if (memcmp(tag_out, tag_exp, 32u) != 0) {
        fprintf(stderr, "FAIL: kh_tagged known-answer vector\n");
        return 1;
    }

    /* 3. Verify JSON scanner on sample node template */
    const char *sample = "{\"job_id\":4209332307249860,\"difficulty\":\"91159571173\",\"accepted\":true}";
    uint64_t jid = 0, d_lo = 0, d_hi = 0;
    bool acc = false;
    if (!jm_get_u64(sample, strlen(sample), "job_id", &jid) || jid != 4209332307249860ULL ||
        !jm_get_u128(sample, strlen(sample), "difficulty", &d_lo, &d_hi) || d_lo != 91159571173ULL ||
        !jm_get_bool(sample, strlen(sample), "accepted", &acc) || !acc) {
        fprintf(stderr, "FAIL: json_mini\n");
        return 1;
    }

    printf("All qubiqoin-bridge unit tests PASSED\n");
    return 0;
}
