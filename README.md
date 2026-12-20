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
**WARNING: Change the default payout address before mining.** If you use
the supplied address, rewards go to that wallet.

**Change the node IP too.** `192.168.1.11` is an example LAN address.
Use `node: 127.0.0.1:40334` if `qubiqoind` runs on the bridge machine.
Otherwise use the node machine's reachable IP and configured API port.

Edit `settings.yaml` in the working directory. Set `address` to **your own QBQ
payout address** and `node` to your qubiqoind API endpoint, then run
`./qubiqoin-bridge`. There is no bridge developer fee.

The file supports five flat YAML keys: `node` (host:port), `address`,
`listen` (IPv4:port), `poll_ms` (positive milliseconds) and `devnet`
(`true` or `false`, for devnet KryptoHash parameters). Use `--config PATH`
to select another file. Command-line options override file values:

```sh
./qubiqoin-bridge \
  --node 192.168.1.11:40334 \
  --address "$QBQ_ADDRESS" \
  --listen 0.0.0.0:3333
```

## Terminal dashboard
The dashboard shows node and job status, connected workers, estimated
hashrates, share counts, blocks and recent events. Use **L** for the log,
arrow keys to scroll, **Esc** for home and **Q**, **Y** to quit.

Press **S** to view file settings, **Up/Down** to select, **Enter** to
replace a value or toggle devnet, and **W** to rewrite the five settings.
Restart to apply changes. Command-line overrides are never saved.
Set `NO_COLOR=1` to disable colors. Use `--no-tui` for plain logs, which
are also automatic when input or output is redirected.

## Stratum Protocol
- `mining.subscribe` -> `[[["mining.notify", "<id>"]], "<extranonce1_4hex>", 6]`
- `mining.authorize` -> sends `mining.set_target` (`64-char LE hex`) and `mining.notify`:
  `[job_id, pow_hash_hex, seed_hex, height, epoch, share_target_hex, clean_jobs]`
- `mining.submit` -> `[worker, job_id, nonce_16hex_or_extranonce2_12hex]`
