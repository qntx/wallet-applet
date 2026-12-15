<!--
SPDX-FileCopyrightText: 2026 QuantX
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Hosts

- Reader transceive timeout must be at least 5,000 ms (§16.6); slower values drop WAIT replies.
- During a `VERIFY` when `STATUS` reports `tries = 1`, the card must stay in the field until the
  response arrives: T-FAIL is committed before the comparison, so losing the field mid-command
  erases the wallet at the next `VERIFY` even when the code was right (§9.5).
