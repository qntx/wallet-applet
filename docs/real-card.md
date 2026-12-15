<!--
SPDX-FileCopyrightText: 2026 QuantX
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Real-card suite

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
[`realcard/<cap-sha256>.txt`](../realcard/) and committed before a release tag —
`release.yml` refuses the tag without it.

Without `-PrealCard` every test still skips as "not run"; the table below is the suite's own
`timing.md` of the run recorded in
[`realcard/ba0fa1d59bcbb920fab9b7010e4209943eae190939a8141bc2c1742826b02baf.txt`](../realcard/ba0fa1d59bcbb920fab9b7010e4209943eae190939a8141bc2c1742826b02baf.txt)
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
