<!-- markdownlint-disable MD033 MD041 -->

# wallet-applet

The qntx card: an NFC Java Card applet that holds an HD wallet seed and signs for
[qntx/wallet](https://github.com/qntx/wallet). The card has no screen and no button; private keys
are generated on the card (or transferred once from another card of the same set) and no command
reveals a key, the seed or the access code.

[`spec/protocol.md`](spec/protocol.md) is the single normative specification (protocol 1, not yet
frozen); [`spec/vectors/`](spec/vectors/) holds its test vectors. [`AGENTS.md`](AGENTS.md) holds
the gate and the rules no check enforces.

## Status

Everything of qntx card protocol 1 is implemented: the wallet and NDEF applets (§5–§15), the
simulator, the host library, the provisioning tool and the vectors. The protocol is **not
frozen**: it freezes only after the external audit (`spec/protocol.md` §17). The real-card
suite below has run once on development card A (J3R180 hardware reporting JCOP build
`J3R3510236310400`); its multi-card flow, tearing and NVM-endurance rows report
`unavailable` until the hardware they need exists (a second card, a programmable reader, a
sacrificial card), and fault injection on silicon has not been done.

## Layout

| Path | Content | License |
| --- | --- | --- |
| `applet/` | The one CAP: package `org.qntx.card` (Java Card 3.0.5 Classic), wallet + NDEF applets | AGPL-3.0-or-later |
| `sim/` | jcardsim fork (`sim/jcardsim`, pinned upstream commit plus patches) with transactions, power-loss injection and memory accounting | Apache-2.0 (fork), AGPL-3.0-or-later |
| `host/` | Reference host library written from the specification | AGPL-3.0-or-later |
| `tests/` | Simulator, vector and mutation tests | AGPL-3.0-or-later |
| `tools/` | `qntx-card` installation and personalisation tool | AGPL-3.0-or-later |
| `spec/` | Protocol specification and vectors | MIT OR Apache-2.0 |
| `sdks/` | Oracle Java Card SDKs (submodule; the JCDK converter) | Oracle |

Identifiers: load file `F0716E747800`, wallet applet `F0716E74780101` (`spec/protocol.md` §2).

## Build

Requirements: JDK 25 (Gradle provisions it through the toolchain if missing), the submodule, and
Bun for the TypeScript vector generator.

```bash
git clone --recurse-submodules https://github.com/qntx/wallet-applet.git
cd wallet-applet
./gradlew build            # CAP, simulator and tests, memory report
./gradlew :tests:pitest    # mutation tests on the gate classes
spec/vectors/gen/check.sh  # both vector generators agree
```

The hand-written mutants in `tests/mutants/` are run one at a time in temporary repository
copies by `tools/mutants/run.sh` (fast mode uses each row's killer classes; full mode runs the
simulator, read-key and fault-gate suites). CI runs fast mode in eight `hand-mutants` shards.

The CAP is `applet/build/cap/qntx-card.cap`; two builds of the same sources have the same SHA-256.
Tests run the applet's JVM classes in the simulator with the `sim` agent (`-javaagent`), which
journals persistent writes, injects power loss and accounts transient memory with sizes measured on
card A (J3R180 hardware reporting JCOP build `J3R3510236310400`).

## Simulator (`card-sim.jar`)

`./gradlew :sim:shadowJar` builds `sim/build/libs/card-sim.jar`, a fat jar of the simulator,
applet and host classes. The manifest's `Launcher-Agent-Class` starts the bytecode agent that
makes persistent writes tearable; run it directly:

```bash
java -jar card-sim.jar [--cards N] [--port P] [--state empty|factory|blank]
```

- `--cards N`: simulated cards, 1–16 (default 3). Card `i` listens on `127.0.0.1:P+i`;
  `--port 0` gives every card an ephemeral port.
- `--port P`: first TCP port (default 35963, vpcd's port).
- `--state empty`: no package and no applets — only the issuer security domain (below).
- `--state factory`: install the wallet and NDEF applets, run the §4.3 initialisation and
  stop (life `FACTORY`).
- `--state blank` (default): also personalise each card under the `ca1` test CA of
  `spec/vectors/cert.json` (life `BLANK`).

In `factory` and `blank` states every card carries the wallet applet (`F0716E74780101`) and the
NDEF applet (`D2760000850101`, message "qntx card"). Startup prints one `card` line per card —
`empty` cards have no identity, so their lines end after the port — then, in `blank` state only,
a single `anchor` line, then `ready`:

```text
card <i> port <port> id <ID(A), 32 hex> short <XXXX-XXXX>
anchor <ca1 public key, 130 hex>
ready
```

Bad arguments print usage on stderr and exit 2; `--help` prints it on stdout and exits 0.

### Framing

Each card's TCP connection carries vpcd-style frames `u16(len) ‖ payload` (vsmartcard vpcd):

| `len` | Payload | Meaning | Reply |
| --- | --- | --- | --- |
| ≥ 4 | command APDU | transmit to the card | `u16(len) ‖ R-APDU` |
| 1 | `00` | power off | none |
| 1 | `01` | power on (a power cycle when unpowered; no-op when powered) | none |
| 1 | `02` | reset (power cycle) | none |
| 1 | `04` | get ATR | `u16(len) ‖ ATR` |
| 3 | `10 ‖ u16(N)` | arm power loss at the N-th persistent write of the next command that makes at least N writes | none |

A new connection powers the card on with a power cycle; closing it powers the card off. Card
state (persistent memory) lives as long as the server process; one connection per card at a time,
a second connection waits until the first closes. Anything else — `len` 0 or 2, a 3-byte payload
not starting with `10`, an unknown control byte, `N = 0` — closes the connection.

An APDU on an unpowered card, or an APDU during which the armed tear fired, is answered with the
empty frame `00 00` — no response, the field was lost. After a tear the card is unpowered until a
power-on or reset control. The armed tear is a per-command write count: it stays armed until it
fires or the card is power-cycled/powered off.

### Issuer security domain

Every card answers as a simulated GlobalPlatform issuer security domain, AID
`A000000151000000`, selected by default at power-up and answering SELECT-by-empty-AID with the
FCI `6F108408A000000151000000A5049F6501FF`. One AES-128 key set at KVN `0x30`, ENC = MAC = DEK =
`404142434445464748494A4B4C4D4E4F` (the GP test key). Emulated:

- SCP03 with `i = 0x00` (random card challenge, no sequence counter, no R-MAC/R-ENC, S8 MACs):
  INITIALIZE UPDATE (KVN `00` or `30`, else `6A88`), EXTERNAL AUTHENTICATE with security level
  `01` or `03`, and from then on only `84`-wrapped commands — a bad C-MAC closes the channel.
- GET DATA `9F 7F` returns the CPLC (fixed bytes except a per-card IC serial); unknown tags and
  other GET DATA → `6A88`.
- GET STATUS (`80 F2`) for the ISD, applications, load files and modules, in the card A formats.
- INSTALL [for load] + LOAD: the `C4` block must be a concatenation of components each
  byte-identical to the same-tagged component of the CAP embedded in the jar and covering all of
  them except Descriptor and Debug; an LFDBH, when present, must equal the block's SHA-256.
- INSTALL [for install and make selectable]: loaded package, class AID `F0716E74780101` or
  `F0716E74780201`, free instance AID, empty privileges, applet data from the `C9` TLV.
- PUT KEY `80 D8 kvn 81` replacing all three keys as `GPPro putKeys(keys, true)` encodes them —
  AES or DES entries encrypted under the static DEK, each KCV verified — after which the old keys
  no longer open a channel.

Not emulated: SCP02/SCP01 (INITIALIZE UPDATE with `i ≠ 00` gets `6A86`), key diversification,
sequence counters, R-MAC, DAP blocks, receipts, install tokens, delegated management, extradition
and DELETE — anything not listed answers `6D00`, and management commands outside a secure channel
answer `6982`.

## Real-card suite

`tests/src/realCard` implements the rows of `docs/architecture.md` §10: the nine silicon
admission items of `spec/protocol.md` §3 plus install/init, timing, the `Lc = 248` APDU
receive case, protocol cells, session, wallet lifecycle, signing and memory. It drives a card
through a PC/SC terminal (`javax.smartcardio`), installs the test-only probe CAP
(`javacard/probe`, package `F0716E7478FF`, → `tests/build/cap/qntx-probe.cap`) and the
memprobe CAP (`javacard/memprobe`, the production sources plus `MemProbe` applied by
`memprobe.patch` at build time → `tests/build/cap/qntx-memprobe.cap`) through the `gp`
wrapper, and deletes the qntx AIDs afterwards. Neither test CAP is a release artifact; a test
asserts `qntx-card.cap` contains no `MemProbe`.

```bash
./gradlew :tests:realCard                          # no reader: every test reports "not run"
./gradlew :tests:realCard -PrealCardList           # enumerate the suite as skipped
./gradlew :tests:realCard -PrealCard="ACS ACR"     # PC/SC terminal name
```

The suite never runs in CI and is not attached to `check` (`check` still builds both test CAPs
and the suite classes). Properties: `-PrealCard=<reader>` (required to run),
`-PrealCard{Cap,MemCap,ProbeCap}=<path>` (prebuilt CAPs; defaults are the in-tree builds,
sha256 printed), `-Pqntx.gp=<path>` (`gp` wrapper), `-PrealCardOut=<dir>` (evidence,
default `tests/build/realcard`), `-PrealCardKeep` (keep installed packages),
`-PrealCardDifferential=<n>` (default 1,000), `-PrealCardSequences=<n>` (admission 6's RNG
sequences of 10⁶ bits each; default 80 = the SP 800-22 §4.2 decision-rule size, `1` runs the
single-sequence p-value checks). The
flow, tearing and NVM-endurance rows report `unavailable` until their hardware requirements
exist (see §10); the card identity policy of `REALCARD.md` refuses anything that is not a
development card before the first install.

Every run leaves its evidence under `$realCardOut`: `apdu.log`, `gp-*.log`, `cplc.bin` and the
per-row `*.json`/`*.bin` reports (`init.json`, `install-journal.json`, `commit-capacity.json`,
`rng.json`, `memory.json`, `timing.json`/`timing.md`, `signatures.json`,
`primitives.json`/`primitives.md`), which feed the batch
record of §10. A run with a reader also writes `record.txt` (the `realCardRecord` task
finalizes `realCard`, and only on a clean `tests/` + `applet/` + `host/` + `sim/` +
`buildSrc/` tree with every input file stamped by that run): the `qntx-card real-card
record 3` format — CAP sha256, the commit, the five git trees, the effective run
parameters, date and reader, ATR/CPLC/IDENTIFY, totals and one `PASS`/`SKIP` line per
`suite.txt` class (SKIP only for the three rows hardware cannot host) — then the timing
table. It is copied to
[`realcard/<cap-sha256>.txt`](realcard/) and committed before a release tag —
`release.yml` refuses the tag without it.

Without `-PrealCard` every test still skips as "not run"; the table below is the suite's own
`timing.md` of the run recorded in
[`realcard/ba0fa1d59bcbb920fab9b7010e4209943eae190939a8141bc2c1742826b02baf.txt`](realcard/ba0fa1d59bcbb920fab9b7010e4209943eae190939a8141bc2c1742826b02baf.txt)
(2026-12-04 UTC, ACS ACR1552 1S CL Reader PICC, contactless; CAP sha256
`ba0fa1d59bcbb920fab9b7010e4209943eae190939a8141bc2c1742826b02baf`). EXPORT/IMPORT
are timed against a host-emulated member card (`EmuMember`, test CA) — only one card exists,
so the peer's crypto runs on the host, off the card's clock.

### Timings (measured on card A — J3R180 hardware reporting JCOP build `J3R3510236310400`)

| command | n | min | median | p95 | max | bound ms | ≤bound |
| --- | --- | --- | --- | --- | --- | --- | --- |
| INIT_STEP | 7 | 32.6 | 63.1 | 155.0 | 155.0 | 500 | yes |
| GET_IDENTITY | 1 | 32.6 | 32.6 | 32.6 | 32.6 | 1500 | yes |
| PERSONALIZE | 1 | 605.8 | 605.8 | 605.8 | 605.8 | 1500 | yes |
| OPEN | 20 | 390.5 | 393.1 | 394.1 | 394.9 | 1500 | yes |
| VERIFY wrong | 20 | 96.3 | 96.5 | 96.6 | 96.7 | 1500 | yes |
| VERIFY right | 20 | 232.6 | 233.1 | 233.7 | 234.7 | 1500 | yes |
| STATUS | 20 | 49.0 | 49.2 | 49.3 | 49.5 | 1500 | yes |
| CHANGE | 20 | 179.0 | 179.4 | 179.9 | 180.9 | 1500 | yes |
| PUBLIC_KEY secp depth3 cold | 20 | 256.8 | 257.7 | 258.0 | 258.0 | 1500 | yes |
| PUBLIC_KEY secp depth3 warm | 20 | 144.6 | 145.4 | 145.6 | 145.7 | 1500 | yes |
| PUBLIC_KEY secp depth5 cold | 20 | 433.7 | 434.0 | 434.4 | 434.4 | 1500 | yes |
| PUBLIC_KEY secp depth5 warm | 20 | 146.2 | 146.4 | 146.6 | 147.0 | 1500 | yes |
| PUBLIC_KEY ed25519 depth3 cold | 20 | 228.9 | 229.9 | 230.2 | 230.2 | 1500 | yes |
| PUBLIC_KEY ed25519 depth3 warm | 20 | 167.9 | 169.2 | 169.4 | 169.4 | 1500 | yes |
| PUBLIC_KEY ed25519 depth5 cold | 20 | 271.1 | 272.3 | 272.5 | 273.8 | 1500 | yes |
| PUBLIC_KEY ed25519 depth5 warm | 20 | 169.0 | 170.2 | 170.4 | 170.4 | 1500 | yes |
| SIGN_ECDSA depth5 cold | 20 | 623.3 | 624.7 | 625.2 | 628.2 | 1500 | yes |
| SIGN_ECDSA depth5 warm | 20 | 333.8 | 334.3 | 336.5 | 337.3 | 1500 | yes |
| SIGN_BIP340 untweaked cold | 20 | 971.8 | 974.4 | 975.1 | 975.1 | 1500 | yes |
| SIGN_BIP340 untweaked warm | 20 | 679.7 | 681.5 | 687.4 | 687.5 | 1500 | yes |
| SIGN_BIP340 tweak cold | 20 | 1028.8 | 1035.0 | 1036.0 | 1036.1 | 1500 | yes |
| SIGN_BIP340 tweak warm | 20 | 739.3 | 745.8 | 749.2 | 749.5 | 1500 | yes |
| PUBLIC_KEY secp max-depth worst cold | 10 | 653.2 | 653.9 | 654.3 | 654.3 | 1500 | yes |
| PUBLIC_KEY secp max-depth worst warm | 10 | 146.4 | 146.8 | 147.0 | 147.0 | 1500 | yes |
| PUBLIC_KEY ed25519 max-depth worst cold | 10 | 292.5 | 293.4 | 293.7 | 293.7 | 1500 | yes |
| PUBLIC_KEY ed25519 max-depth worst warm | 10 | 169.6 | 170.6 | 171.0 | 171.0 | 1500 | yes |
| SIGN_ECDSA max-depth worst cold | 10 | 839.3 | 840.6 | 841.6 | 841.6 | 1500 | yes |
| SIGN_ECDSA max-depth worst warm | 10 | 334.1 | 334.8 | 337.3 | 337.3 | 1500 | yes |
| SIGN_BIP340 max-depth t0 cold | 10 | 1199.3 | 1208.2 | 1208.9 | 1208.9 | 1500 | yes |
| SIGN_BIP340 max-depth t0 warm | 10 | 693.0 | 693.9 | 699.6 | 699.6 | 1500 | yes |
| SIGN_BIP340 max-depth tweak cold | 10 | 1247.7 | 1249.1 | 1255.8 | 1255.8 | 1500 | yes |
| SIGN_BIP340 max-depth tweak warm | 10 | 742.6 | 749.0 | 749.5 | 749.5 | 1500 | yes |
| SIGN_BIP340 max-depth oddodd cold | 10 | 1260.4 | 1261.6 | 1267.7 | 1267.7 | 1500 | yes |
| SIGN_BIP340 max-depth oddodd warm | 10 | 756.5 | 761.8 | 762.3 | 762.3 | 1500 | yes |
| SIGN_ED25519 begin max-depth cold | 10 | 590.9 | 591.4 | 591.9 | 591.9 | 1500 | yes |
| SIGN_ED25519 finish max-depth cold | 10 | 692.0 | 692.3 | 692.8 | 692.8 | 1500 | yes |
| SIGN_ED25519 64B total max-depth cold | 10 | 1283.0 | 1283.9 | 1284.3 | 1284.3 | — | — |
| SIGN_ED25519 begin cold | 60 | 543.4 | 550.6 | 551.0 | 551.2 | 1500 | yes |
| SIGN_ED25519 finish cold | 60 | 687.0 | 689.3 | 692.5 | 692.8 | 1500 | yes |
| SIGN_ED25519 64B total cold | 20 | 1232.6 | 1240.8 | 1243.3 | 1243.3 | — | — |
| SIGN_ED25519 begin warm | 60 | 466.8 | 467.7 | 468.1 | 469.0 | 1500 | yes |
| SIGN_ED25519 finish warm | 60 | 686.7 | 689.5 | 691.0 | 692.6 | 1500 | yes |
| SIGN_ED25519 64B total warm | 20 | 1155.9 | 1157.5 | 1159.3 | 1160.6 | — | — |
| SIGN_ED25519 update | 880 | 59.8 | 62.8 | 63.0 | 63.1 | 1500 | yes |
| SIGN_ED25519 1232B total cold | 20 | 1548.9 | 1551.8 | 1552.3 | 1552.7 | — | — |
| SIGN_ED25519 1232B total warm | 20 | 1465.1 | 1469.0 | 1470.6 | 1471.9 | — | — |
| SIGN_ED25519 4032B total cold | 20 | 2293.0 | 2299.9 | 2301.1 | 2301.3 | — | — |
| SIGN_ED25519 4032B total warm | 20 | 2212.8 | 2217.0 | 2217.9 | 2218.0 | — | — |
| WAIT | 20 | 986.4 | 986.5 | 986.7 | 986.7 | 1500 | yes |
| PUBLIC_KEY sweep secp d1 cold | 10 | 210.9 | 211.2 | 211.5 | 211.5 | 1500 | yes |
| PUBLIC_KEY sweep secp d1 warm | 10 | 210.8 | 211.2 | 211.6 | 211.6 | 1500 | yes |
| PUBLIC_KEY sweep ed d1 cold | 10 | 186.2 | 186.5 | 186.7 | 186.7 | 1500 | yes |
| PUBLIC_KEY sweep ed d1 warm | 10 | 183.4 | 183.8 | 184.3 | 184.3 | 1500 | yes |
| SIGN_ECDSA sweep d1 cold | 10 | 400.8 | 401.3 | 402.0 | 402.0 | 1500 | yes |
| SIGN_ECDSA sweep d1 warm | 10 | 397.9 | 398.4 | 399.2 | 399.2 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d1 cold | 10 | 819.4 | 822.5 | 824.7 | 824.7 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d1 warm | 10 | 819.6 | 821.3 | 823.4 | 823.4 | 1500 | yes |
| SIGN_BIP340 sweep tweak d1 cold | 10 | 807.1 | 807.6 | 814.5 | 814.5 | 1500 | yes |
| SIGN_BIP340 sweep tweak d1 warm | 10 | 807.5 | 813.3 | 814.6 | 814.6 | 1500 | yes |
| SIGN_BIP340 sweep t0 d1 cold | 10 | 747.9 | 748.8 | 754.9 | 754.9 | 1500 | yes |
| SIGN_BIP340 sweep t0 d1 warm | 10 | 748.2 | 751.6 | 755.6 | 755.6 | 1500 | yes |
| SIGN_ED25519 begin sweep d1 cold | 10 | 484.0 | 484.7 | 484.9 | 484.9 | 1500 | yes |
| SIGN_ED25519 finish sweep d1 cold | 10 | 692.0 | 692.7 | 693.2 | 693.2 | 1500 | yes |
| SIGN_ED25519 64B total sweep d1 cold | 10 | 1176.0 | 1177.4 | 1178.0 | 1178.0 | — | — |
| PUBLIC_KEY sweep secp d2 cold | 10 | 299.0 | 299.5 | 299.8 | 299.8 | 1500 | yes |
| PUBLIC_KEY sweep secp d2 warm | 10 | 144.4 | 144.5 | 144.8 | 144.8 | 1500 | yes |
| PUBLIC_KEY sweep ed d2 cold | 10 | 207.8 | 208.0 | 208.2 | 208.2 | 1500 | yes |
| PUBLIC_KEY sweep ed d2 warm | 10 | 167.9 | 167.9 | 168.3 | 168.3 | 1500 | yes |
| SIGN_ECDSA sweep d2 cold | 10 | 490.2 | 490.7 | 491.0 | 491.0 | 1500 | yes |
| SIGN_ECDSA sweep d2 warm | 10 | 332.4 | 332.8 | 333.2 | 333.2 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d2 cold | 10 | 908.1 | 909.0 | 915.6 | 915.6 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d2 warm | 10 | 753.1 | 753.9 | 760.3 | 760.3 | 1500 | yes |
| SIGN_BIP340 sweep tweak d2 cold | 10 | 883.0 | 883.5 | 890.6 | 890.6 | 1500 | yes |
| SIGN_BIP340 sweep tweak d2 warm | 10 | 728.8 | 734.8 | 735.2 | 735.2 | 1500 | yes |
| SIGN_BIP340 sweep t0 d2 cold | 10 | 834.2 | 837.7 | 841.1 | 841.1 | 1500 | yes |
| SIGN_BIP340 sweep t0 d2 warm | 10 | 679.8 | 685.8 | 686.4 | 686.4 | 1500 | yes |
| SIGN_ED25519 begin sweep d2 cold | 10 | 506.1 | 506.3 | 506.5 | 506.5 | 1500 | yes |
| SIGN_ED25519 finish sweep d2 cold | 10 | 692.5 | 692.9 | 693.1 | 693.1 | 1500 | yes |
| SIGN_ED25519 64B total sweep d2 cold | 10 | 1198.7 | 1199.3 | 1199.5 | 1199.5 | — | — |
| PUBLIC_KEY sweep secp d3 cold | 10 | 388.3 | 389.0 | 389.2 | 389.2 | 1500 | yes |
| PUBLIC_KEY sweep secp d3 warm | 10 | 145.4 | 145.7 | 145.9 | 145.9 | 1500 | yes |
| PUBLIC_KEY sweep ed d3 cold | 10 | 229.6 | 230.0 | 231.2 | 231.2 | 1500 | yes |
| PUBLIC_KEY sweep ed d3 warm | 10 | 169.0 | 169.3 | 169.4 | 169.4 | 1500 | yes |
| SIGN_ECDSA sweep d3 cold | 10 | 578.1 | 578.6 | 579.1 | 579.1 | 1500 | yes |
| SIGN_ECDSA sweep d3 warm | 10 | 332.7 | 333.5 | 334.2 | 334.2 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d3 cold | 10 | 993.8 | 994.4 | 1000.0 | 1000.0 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d3 warm | 10 | 754.1 | 761.0 | 761.7 | 761.7 | 1500 | yes |
| SIGN_BIP340 sweep tweak d3 cold | 10 | 993.6 | 997.1 | 1000.3 | 1000.3 | 1500 | yes |
| SIGN_BIP340 sweep tweak d3 warm | 10 | 754.2 | 754.9 | 761.6 | 761.6 | 1500 | yes |
| SIGN_BIP340 sweep t0 d3 cold | 10 | 941.9 | 942.5 | 943.2 | 943.2 | 1500 | yes |
| SIGN_BIP340 sweep t0 d3 warm | 10 | 692.1 | 697.7 | 698.5 | 698.5 | 1500 | yes |
| SIGN_ED25519 begin sweep d3 cold | 10 | 527.7 | 527.9 | 528.2 | 528.2 | 1500 | yes |
| SIGN_ED25519 finish sweep d3 cold | 10 | 690.3 | 692.9 | 693.0 | 693.0 | 1500 | yes |
| SIGN_ED25519 64B total sweep d3 cold | 10 | 1218.2 | 1220.7 | 1221.1 | 1221.1 | — | — |
| PUBLIC_KEY sweep secp d4 cold | 10 | 476.8 | 477.4 | 478.3 | 478.3 | 1500 | yes |
| PUBLIC_KEY sweep secp d4 warm | 10 | 145.9 | 146.2 | 146.4 | 146.4 | 1500 | yes |
| PUBLIC_KEY sweep ed d4 cold | 10 | 251.0 | 251.1 | 251.3 | 251.3 | 1500 | yes |
| PUBLIC_KEY sweep ed d4 warm | 10 | 169.5 | 169.8 | 170.0 | 170.0 | 1500 | yes |
| SIGN_ECDSA sweep d4 cold | 10 | 666.3 | 667.1 | 668.5 | 668.5 | 1500 | yes |
| SIGN_ECDSA sweep d4 warm | 10 | 333.7 | 333.9 | 334.4 | 334.4 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d4 cold | 10 | 1088.2 | 1089.2 | 1095.7 | 1095.7 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d4 warm | 10 | 754.3 | 758.3 | 762.0 | 762.0 | 1500 | yes |
| SIGN_BIP340 sweep tweak d4 cold | 10 | 1076.0 | 1082.3 | 1083.2 | 1083.2 | 1500 | yes |
| SIGN_BIP340 sweep tweak d4 warm | 10 | 741.7 | 742.7 | 748.8 | 748.8 | 1500 | yes |
| SIGN_BIP340 sweep t0 d4 cold | 10 | 1010.7 | 1014.5 | 1018.2 | 1018.2 | 1500 | yes |
| SIGN_BIP340 sweep t0 d4 warm | 10 | 680.5 | 683.9 | 687.1 | 687.1 | 1500 | yes |
| SIGN_ED25519 begin sweep d4 cold | 10 | 550.4 | 550.7 | 550.9 | 550.9 | 1500 | yes |
| SIGN_ED25519 finish sweep d4 cold | 10 | 692.3 | 692.7 | 693.1 | 693.1 | 1500 | yes |
| SIGN_ED25519 64B total sweep d4 cold | 10 | 1242.8 | 1243.4 | 1243.9 | 1243.9 | — | — |
| PUBLIC_KEY sweep secp d5 cold | 10 | 565.1 | 565.3 | 565.7 | 565.7 | 1500 | yes |
| PUBLIC_KEY sweep secp d5 warm | 10 | 146.3 | 146.5 | 146.7 | 146.7 | 1500 | yes |
| PUBLIC_KEY sweep ed d5 cold | 10 | 272.2 | 272.3 | 272.6 | 272.6 | 1500 | yes |
| PUBLIC_KEY sweep ed d5 warm | 10 | 170.0 | 170.2 | 170.3 | 170.3 | 1500 | yes |
| SIGN_ECDSA sweep d5 cold | 10 | 754.1 | 754.7 | 755.4 | 755.4 | 1500 | yes |
| SIGN_ECDSA sweep d5 warm | 10 | 333.9 | 334.5 | 335.4 | 335.4 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d5 cold | 10 | 1170.9 | 1177.6 | 1178.6 | 1178.6 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d5 warm | 10 | 754.9 | 758.4 | 762.2 | 762.2 | 1500 | yes |
| SIGN_BIP340 sweep tweak d5 cold | 10 | 1146.6 | 1152.1 | 1152.7 | 1152.7 | 1500 | yes |
| SIGN_BIP340 sweep tweak d5 warm | 10 | 727.8 | 733.3 | 737.9 | 737.9 | 1500 | yes |
| SIGN_BIP340 sweep t0 d5 cold | 10 | 1100.6 | 1101.7 | 1108.9 | 1108.9 | 1500 | yes |
| SIGN_BIP340 sweep t0 d5 warm | 10 | 680.9 | 681.4 | 687.4 | 687.4 | 1500 | yes |
| SIGN_ED25519 begin sweep d5 cold | 10 | 565.7 | 573.5 | 573.9 | 573.9 | 1500 | yes |
| SIGN_ED25519 finish sweep d5 cold | 10 | 692.1 | 692.8 | 693.3 | 693.3 | 1500 | yes |
| SIGN_ED25519 64B total sweep d5 cold | 10 | 1258.6 | 1266.2 | 1266.8 | 1266.8 | — | — |
| PUBLIC_KEY sweep secp d6 cold | 10 | 653.1 | 653.9 | 654.2 | 654.2 | 1500 | yes |
| PUBLIC_KEY sweep secp d6 warm | 10 | 146.8 | 146.9 | 147.1 | 147.1 | 1500 | yes |
| PUBLIC_KEY sweep ed d6 cold | 10 | 293.2 | 293.4 | 293.7 | 293.7 | 1500 | yes |
| PUBLIC_KEY sweep ed d6 warm | 10 | 170.5 | 170.7 | 170.9 | 170.9 | 1500 | yes |
| SIGN_ECDSA sweep d6 cold | 10 | 842.7 | 843.8 | 844.2 | 844.2 | 1500 | yes |
| SIGN_ECDSA sweep d6 warm | 10 | 334.6 | 334.8 | 335.7 | 335.7 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d6 cold | 10 | 1261.1 | 1261.8 | 1268.1 | 1268.1 | 1500 | yes |
| SIGN_BIP340 sweep oddodd d6 warm | 10 | 755.3 | 757.0 | 762.2 | 762.2 | 1500 | yes |
| SIGN_BIP340 sweep tweak d6 cold | 10 | 1260.7 | 1264.0 | 1268.2 | 1268.2 | 1500 | yes |
| SIGN_BIP340 sweep tweak d6 warm | 10 | 755.3 | 762.0 | 762.7 | 762.7 | 1500 | yes |
| SIGN_BIP340 sweep t0 d6 cold | 10 | 1201.2 | 1203.2 | 1209.2 | 1209.2 | 1500 | yes |
| SIGN_BIP340 sweep t0 d6 warm | 10 | 691.1 | 693.5 | 699.6 | 699.6 | 1500 | yes |
| SIGN_ED25519 begin sweep d6 cold | 10 | 591.1 | 591.5 | 591.7 | 591.7 | 1500 | yes |
| SIGN_ED25519 finish sweep d6 cold | 10 | 692.3 | 692.7 | 692.9 | 692.9 | 1500 | yes |
| SIGN_ED25519 64B total sweep d6 cold | 10 | 1283.4 | 1284.1 | 1284.5 | 1284.5 | — | — |
| CREATE P1=0 | 20 | 312.0 | 312.4 | 312.8 | 314.0 | 1500 | yes |
| ERASE | 40 | 70.1 | 70.3 | 70.4 | 70.4 | 1500 | yes |
| CREATE P1=1 | 20 | 295.1 | 295.4 | 295.8 | 296.6 | 1500 | yes |
| OFFER offer=NONE | 1 | 233.9 | 233.9 | 233.9 | 233.9 | 1500 | yes |
| OFFER offer=VALID | 20 | 179.3 | 179.8 | 180.1 | 180.2 | 1500 | yes |
| EXPORT P1=0 | 10 | 1136.2 | 1136.5 | 1143.2 | 1143.2 | 1500 | yes |
| EXPORT P1=1 | 10 | 114.8 | 114.9 | 115.0 | 115.0 | 1500 | yes |
| IMPORT P1=0 | 10 | 1202.5 | 1203.0 | 1208.5 | 1208.5 | 1500 | yes |
| IMPORT P1=1 | 10 | 352.0 | 352.4 | 354.8 | 354.8 | 1500 | yes |
| SELECT | 20 | 43.7 | 43.8 | 43.9 | 93.9 | 1500 | yes |
| SELECT after reset | 20 | 37.9 | 37.9 | 38.0 | 38.1 | 1500 | yes |
| NDEF SELECT | 20 | 8.2 | 8.3 | 8.5 | 21.7 | 1500 | yes |
| NDEF READ CC | 20 | 4.3 | 4.5 | 4.6 | 4.6 | 1500 | yes |
| NDEF READ FILE | 20 | 4.4 | 4.6 | 4.7 | 4.7 | 1500 | yes |

The `sweep … d1`–`d6` rows are the depth sweep (n = 10 per depth and command); maximum derivation
depth is 6 (`spec/protocol.md` §9.2). The `oddodd` rows use the worst-case BIP-340 parity inputs
(both negations taken), listed under the table in the record.

## Tools (`qntx-card`)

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

## Budgets

Measured on this tree (architecture §14.7 R6; the CI build job reports them again):

- **CAP**: `qntx-card.cap` is 152,785 B; the load-file components inside it
  (`org/qntx/card/javacard/*.cap`) total 32,628 B.
- **Transient**: the simulator's memory report ends `total 3441 / 3990 (budget 3590)` — 3,441 B
  of the 3,990 B JCAlgTest pool, inside the §5.1 acceptance budget of 3,590 B.
- **Persistent**: ≈ 7.1 KB of objects and arrays plus the ≈ 31 KB CAP against the 157,524 B
  NVM of card A's silicon (architecture §5.1). That is the architecture estimate — the
  simulator accounts transient bytes only, so it is not re-measured here.
- **Card time**: measured on card A — see the Timings table above and `spec/protocol.md`
  §16.6 (EXPORT/IMPORT are measured against a host-emulated member card).

## Hosts

- Reader transceive timeout must be at least 5,000 ms (§16.6); slower values drop WAIT replies.
- During a `VERIFY` when `STATUS` reports `tries = 1`, the card must stay in the field until the
  response arrives: T-FAIL is committed before the comparison, so losing the field mid-command
  erases the wallet at the next `VERIFY` even when the code was right (§9.5).

## Releases

Tag `v<version>` (the `version` in `gradle.properties`) runs `release.yml`. First the `gate`
job calls `ci.yml` as a workflow — REUSE lint, Spotless, build + all tests, the noble
differential, reproducible CAP and card-sim, PIT, the SBOM, `dist`, both vector generators,
the hand-mutant shards, and the single-fault gate sweep (its own job; `build` runs the woven
fault tests and the sweep's release-predicate self-checks via `faultGates`) must pass on the
tagged commit. Then
the `release` job checks the tag equals the version,
refuses the tag unless a committed real-card record
[`realcard/<cap-sha256>.txt`](realcard/) passes `./gradlew :tests:checkRealCardRecord`:
the record's `cap` is the released CAP's sha256, its `commit` an ancestor of the tag and
its five `tree-*` lines the tagged `tests`/`applet`/`host`/`sim`/`buildSrc` trees, its
`params` the release parameters, `failed 0`, every `suite.txt` class PASS or SKIP with
SKIP only for `Flow`/`Nvm`/`Tearing`, and `InstallRealCardTest` PASS. It rebuilds `build/dist/` with toolchain auto-download off (the
JDK comes only from setup-java), proves the rebuilt CAP is byte-identical to the released one,
verifies `SHA256SUMS`, attests build provenance and publishes a GitHub release:

- `qntx-card.cap` — the one CAP (package `F0716E747800`)
- `card-sim.jar` — the simulator
- `vectors.zip` — `spec/vectors` plus its MIT/Apache-2.0 licenses
- `qntx-card-<version>.zip` — the `qntx-card` tool distribution
- `qntx-card.cdx.json` — the aggregate CycloneDX SBOM
- `SHA256SUMS` — `<sha256>  <name>` for every other file

Verify a downloaded release:

```bash
cd dist
sha256sum -c SHA256SUMS
gh attestation verify qntx-card.cap --repo qntx/wallet-applet
```

qntx/wallet CI pins a release tag and the `card-sim.jar` SHA-256 from `SHA256SUMS`; the
simulator is not hardware evidence.

## License

The applet, simulator patches, host, tests and tools are licensed under the GNU Affero General
Public License v3.0 or later ([LICENSE](LICENSE)). The specification and vectors under `spec/` are
licensed under MIT OR Apache-2.0. The vendored jcardsim under `sim/jcardsim` remains Apache-2.0.
Every file carries REUSE metadata ([`REUSE.toml`](REUSE.toml), [`LICENSES/`](LICENSES/)).

---

<div align="center">

A **[QuantX](https://qntx.org)** project.

<a href="https://qntx.org"><img alt="QuantX" width="369" src="https://raw.githubusercontent.com/qntx/.github/main/profile/qntx.svg" /></a>

Code is law. We write both.

</div>
