<!--
SPDX-FileCopyrightText: 2026 QuantX
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Budgets

Measured on this tree (architecture §14.7 R6; the CI build job reports them again):

- **CAP**: `qntx-card.cap` is 152,785 B; the load-file components inside it
  (`org/qntx/card/javacard/*.cap`) total 32,628 B.
- **Transient**: the simulator's memory report ends `total 3441 / 3990 (budget 3590)` — 3,441 B
  of the 3,990 B JCAlgTest pool, inside the §5.1 acceptance budget of 3,590 B.
- **Persistent**: ≈ 7.1 KB of objects and arrays plus the ≈ 31 KB CAP against the 157,524 B
  NVM of card A's silicon (architecture §5.1). That is the architecture estimate — the
  simulator accounts transient bytes only, so it is not re-measured here.
- **Card time**: measured on card A — see the timings table in [real-card.md](real-card.md)
  and `spec/protocol.md` §16.6 (EXPORT/IMPORT are measured against a host-emulated member card).
