#ifndef QBQ_ADDR_H
#define QBQ_ADDR_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    QBQ_NET_MAINNET = 1,
    QBQ_NET_TESTNET = 2,
    QBQ_NET_DEVNET  = 3
} QbqNetwork;

/*
 * Decode a QUBIQOIN Bech32m address (qbq1..., tqbq1..., dqbq1...).
 * Returns true on valid address and fills network_out and commitment_out[32].
 */
bool qbq_address_decode(const char *addr, QbqNetwork *network_out, uint8_t commitment_out[32]);

/* Return canonical genesis block hash (chain_seed) for the network. */
void qbq_network_genesis(QbqNetwork net, uint8_t genesis_out[32]);

#ifdef __cplusplus
}
#endif

#endif /* QBQ_ADDR_H */
