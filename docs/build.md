<!--
SPDX-FileCopyrightText: 2026 QuantX
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Build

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
