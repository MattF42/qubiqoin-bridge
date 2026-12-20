# qubiqoin-bridge

Lightweight, zero-dependency C11 Stratum bridge for solo mining **QUBIQOIN (QBQ)** against your own `qubiqoind` node.

## Features
- Connects directly to `qubiqoind` REST (`/v1/mining/template`, `/v1/mining/submit`) and WebSocket (`/v1/ws`) for instant tip-change notifications.
- Validates every template against your configured Bech32m payout address (`header.miner`), height, epoch seed, and share difficulty before serving work.
- Computes `pow_hash = H("Qubiqoin/header/pow", header[0..292])` once per job.
- Assigns unique 16-bit `extranonce1` prefixes to each connected miner/rig so multiple rigs never collide on nonces.
- Pre-verifies submitted shares locally on CPU (`kh_hash_light`) before forwarding to `qubiqoind`.

## Build
```sh
make
```

## Run
```sh
./qubiqoin-bridge \
  --node 192.168.1.11:40334 \
  --address qbq1q0lf6dn3yfn6grwvygf28cfv9a8evf2uzr4sj7fedtd9nrz4qgaes2t5uu7 \
  --listen 0.0.0.0:3333
```

## Stratum Protocol
- `mining.subscribe` -> `[[["mining.notify", "<id>"]], "<extranonce1_4hex>", 6]`
- `mining.authorize` -> sends `mining.set_target` (`64-char LE hex`) and `mining.notify`:
  `[job_id, pow_hash_hex, seed_hex, height, epoch, share_target_hex, clean_jobs]`
- `mining.submit` -> `[worker, job_id, nonce_16hex_or_extranonce2_12hex]`
