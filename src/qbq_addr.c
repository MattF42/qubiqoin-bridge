#include "qbq_addr.h"
#include <ctype.h>
#include <string.h>

static const char BECH32_CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static const uint32_t BECH32M_CONST = 0x2bc830a3u;

static uint32_t bech32_polymod(const uint8_t *values, size_t len) {
    static const uint32_t GEN[5] = {
        0x3b6a57b2u, 0x26508e6du, 0x1ea119fau, 0x3d4233ddu, 0x2a1462b3u
    };
    uint32_t chk = 1u;
    for (size_t i = 0; i < len; i++) {
        uint32_t b = chk >> 25;
        chk = ((chk & 0x1ffffffu) << 5) ^ values[i];
        for (int j = 0; j < 5; j++) {
            if ((b >> j) & 1u) {
                chk ^= GEN[j];
            }
        }
    }
    return chk;
}

static int charset_rev(char c) {
    for (int i = 0; i < 32; i++) {
        if (BECH32_CHARSET[i] == c) return i;
    }
    return -1;
}

bool qbq_address_decode(const char *addr, QbqNetwork *network_out, uint8_t commitment_out[32]) {
    if (!addr) return false;
    size_t len = strlen(addr);
    if (len < 8u || len > 90u) return false;

    bool has_lower = false, has_upper = false;
    size_t sep = 0;
    bool found_sep = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)addr[i];
        if (ch < 33 || ch > 126) return false;
        if (ch >= 'a' && ch <= 'z') has_lower = true;
        if (ch >= 'A' && ch <= 'Z') has_upper = true;
        if (ch == '1') {
            sep = i;
            found_sep = true;
        }
    }
    if (!found_sep || (has_lower && has_upper)) return false;
    if (sep == 0u || sep + 7u > len) return false;

    char hrp[8];
    if (sep >= sizeof(hrp)) return false;
    for (size_t i = 0; i < sep; i++) {
        hrp[i] = (char)tolower((unsigned char)addr[i]);
    }
    hrp[sep] = '\0';

    QbqNetwork net;
    if (strcmp(hrp, "qbq") == 0) net = QBQ_NET_MAINNET;
    else if (strcmp(hrp, "tqbq") == 0) net = QBQ_NET_TESTNET;
    else if (strcmp(hrp, "dqbq") == 0) net = QBQ_NET_DEVNET;
    else return false;

    size_t data_len = len - sep - 1u;
    if (data_len > 80u) return false;
    uint8_t data[80];
    for (size_t i = 0; i < data_len; i++) {
        int v = charset_rev((char)tolower((unsigned char)addr[sep + 1u + i]));
        if (v < 0) return false;
        data[i] = (uint8_t)v;
    }

    /* Verify Bech32m checksum */
    uint8_t expand[100];
    size_t epos = 0;
    for (size_t i = 0; i < sep; i++) expand[epos++] = (uint8_t)((unsigned char)hrp[i] >> 5);
    expand[epos++] = 0u;
    for (size_t i = 0; i < sep; i++) expand[epos++] = (uint8_t)((unsigned char)hrp[i] & 31u);
    for (size_t i = 0; i < data_len; i++) expand[epos++] = data[i];
    if (bech32_polymod(expand, epos) != BECH32M_CONST) return false;

    /* Payload without 6-char checksum */
    size_t plen = data_len - 6u;
    if (plen < 1u || data[0] != 0u) return false; /* witness/program type must be 0 */

    /* Convert 5-bit groups (data[1..plen]) to 8-bit bytes (must be exactly 32 bytes) */
    uint32_t acc = 0u;
    int bits = 0;
    size_t out_pos = 0;
    uint8_t tmp[32];
    for (size_t i = 1u; i < plen; i++) {
        acc = (acc << 5) | data[i];
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (out_pos >= 32u) return false;
            tmp[out_pos++] = (uint8_t)((acc >> bits) & 0xffu);
        }
    }
    if (out_pos != 32u || bits >= 5 || ((acc << (8 - bits)) & 0xffu) != 0u) {
        return false;
    }

    if (network_out) *network_out = net;
    if (commitment_out) memcpy(commitment_out, tmp, 32u);
    return true;
}

void qbq_network_genesis(QbqNetwork net, uint8_t genesis_out[32]) {
    if (net == QBQ_NET_MAINNET) {
        /* 35c24199af6d1cb24224ef879f74d78bd8e28cbbc908db5694a7d89c57fd413d */
        static const uint8_t MAINNET_GENESIS[32] = {
            0x35, 0xc2, 0x41, 0x99, 0xaf, 0x6d, 0x1c, 0xb2,
            0x42, 0x24, 0xef, 0x87, 0x9f, 0x74, 0xd7, 0x8b,
            0xd8, 0xe2, 0x8c, 0xbb, 0xc9, 0x08, 0xdb, 0x56,
            0x94, 0xa7, 0xd8, 0x9c, 0x57, 0xfd, 0x41, 0x3d
        };
        memcpy(genesis_out, MAINNET_GENESIS, 32u);
    } else {
        memset(genesis_out, 0, 32u);
    }
}
