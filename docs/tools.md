<!--
SPDX-FileCopyrightText: 2026 QuantX
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Tools

`./gradlew :tools:installDist` builds the batch provisioning CLI at
`tools/build/install/qntx-card/bin/qntx-card` (also in the `qntx-card-<version>.zip` release
artifact). Every subcommand takes exactly one transport — `--sim host:port` for a `card-sim.jar`
TCP endpoint or `--reader <name>` for a PC/SC terminal — and opens a GlobalPlatform secure
channel with `--scp 03` or `--scp 02-55`. Secrets come from the environment only, never
arguments or output: `QNTX_ISD_KEY` (the card's ISD key, hex) for every subcommand and
`QNTX_HSM_PIN` for `personalise --hsm-config`.

- `registry` prints the card's issuer security domain, applications and load files as sorted
  `<ISD|SSD|APP|PKG> <AID> <lifecycle>` lines — the baseline file format the other subcommands
  diff against. An empty card prints exactly `ISD A000000151000000 01`.
- `install --cap <file> --cap-sha256 <hex> --scp <s> --baseline <file> --ndef <hex>` checks the
  CAP hash before touching the card, loads it and installs both applets (the NDEF message is
  1–100 bytes, hex), asserts the registry is baseline + the package and the two
  applications, then drives the §4.3 initialisation (`SELECT` + `GET_IDENTITY` until not
  `6283`, bound 16) and prints each step's duration.
- `personalise --scp <s> --baseline <file> --batch-record <file> --test-ca <file> |
  --hsm-config <file> --hsm-key <label>` runs §14.3 steps 4–10: it accepts an uninitialised
  card and drives initialisation first, then CPLC and identity, certificate
  issued by the CA (`--test-ca` accepts only the pinned ca1/ca2 test anchors; HSM mode accepts
  only production anchors), the read-back short ID to type, and independent replacement ISD keys.
  Each card appends one JSON line
  `{"cardId":"…","shortId":"…","cplc":"…","cert":"…","loadFileHash":"…"}` to the batch record.
- `shell --test-anchors` opens a session REPL (`open`, `verify`, `inner`, `apdu`) for
  development against `--sim`.

Example against a fresh simulator:

```bash
java -jar sim/build/libs/card-sim.jar --cards 1 --state empty &
export QNTX_ISD_KEY=404142434445464748494a4b4c4d4e4f
qntx-card registry --sim 127.0.0.1:35963 > baseline.txt      # ISD A000000151000000 01
qntx-card install  --sim 127.0.0.1:35963 --cap applet/build/cap/qntx-card.cap \
                   --cap-sha256 $(sha256sum applet/build/cap/qntx-card.cap | cut -d' ' -f1) \
                   --scp 03 --baseline baseline.txt --ndef D1010C5402656E7178742063617264
qntx-card personalise --sim 127.0.0.1:35963 --scp 03 --baseline baseline.txt \
                      --batch-record batch.jsonl --test-ca spec/vectors/cert.json
```
