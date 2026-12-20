# qubiqoin-bridge

Lightweight, zero-dependency C11 Stratum bridge for solo mining **QUBIQOIN (QBQ)** against your own `qubiqoind` node.

## Features
- Connects directly to `qubiqoind` REST (`/v1/mining/template`, `/v1/mining/submit`) and WebSocket (`/v1/ws`) for instant tip-change notifications.
- Validates every template against the connecting miner's Bech32m payout address (`header.miner`), height, epoch seed, and share difficulty before serving work.
- Computes `pow_hash = H("Qubiqoin/header/pow", header[0..292])` once per job.
- Assigns unique 16-bit `extranonce1` prefixes to each connected miner/rig so multiple rigs never collide on nonces.
- Pre-verifies submitted shares locally on CPU (`kh_hash_light`) before forwarding to `qubiqoind`.

## Build
```sh
make
```
Run `make check` for the unit tests and multi-wallet Stratum integration test
(Python 3, no live node required).

## Run
Set each miner's Stratum username to `wallet.worker` (or just `wallet`).
For hooXpu, set `QBQ_WALLET`, `WORKER` and `QBQ_URL1` in `wallets.conf`.
The address in the login receives the full solo payout. There is no bridge
fee or fallback wallet. Workers using one wallet share a template history;
workers on different wallets cannot submit each other's jobs. Invalid or
wrong-network logins are rejected. Only expose the listener to intended miners.

**Change the node IP.** `192.168.1.11` is an example LAN address.
Use `node: 127.0.0.1:40334` if `qubiqoind` runs on the bridge machine.
Otherwise use the node machine's reachable IP and configured API port.

From the extracted release directory, edit `config.yaml` and run
`./qubiqoin-bridge`. Source builds use `settings.yaml`, which takes precedence
if both files exist in the working directory. Run `./qubiqoin-bridge --version`
to check the installed version.
Remove any old `address` key (ignored with a warning) and `--address` argument.
Mainnet is the default; use `--testnet` for testnet or `devnet: true` for devnet.

The file supports four flat YAML keys: `node` (host:port),
`listen` (IPv4:port), `poll_ms` (positive milliseconds) and `devnet`
(`true` or `false`, for devnet KryptoHash parameters). Use `--config PATH`
to select another file. Command-line options override file values:

```sh
./qubiqoin-bridge \
  --node 192.168.1.11:40334 \
  --listen 0.0.0.0:3333
```

## Releases
`make release` builds and tests the bridge, then packages the executable and
sample `config.yaml` in `dist/qubiqoin-bridge-<version>-linux-<arch>.tar.gz`.
To publish, commit the version in `VERSION` and push the matching Git tag
(for example, `v0.0.4`). GitHub Actions publishes the Linux x86-64 archive
on the repository's Releases page.

## Terminal dashboard
The dashboard shows node and job status, connected workers, estimated
hashrates, share counts, blocks and recent events. Each worker row includes
its payout wallet. Narrow terminals show the beginning and end of the address.
Use **L** for the log,
arrow keys to scroll, **Esc** for home and **Q**, **Y** to quit.

Press **S** to view file settings, **Up/Down** to select, **Enter** to
replace a value or toggle devnet, and **W** to rewrite the four settings.
Restart to apply changes. Command-line overrides are never saved.
Set `NO_COLOR=1` to disable colors. Use `--no-tui` for plain logs, which
are also automatic when input or output is redirected.

## Stratum Protocol
- `mining.subscribe` -> `[[["mining.notify", "<id>"]], "<extranonce1_4hex>", 6]`
- `mining.authorize` -> sends `mining.set_target` (`64-char LE hex`) and `mining.notify`:
  `[job_id, pow_hash_hex, seed_hex, height, epoch, share_target_hex, clean_jobs]`
- `mining.submit` -> `[worker, job_id, nonce_16hex_or_extranonce2_12hex]`
