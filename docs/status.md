<!--
SPDX-FileCopyrightText: 2026 QuantX
SPDX-License-Identifier: AGPL-3.0-or-later
-->

# Status

Everything of qntx card protocol 1 is implemented: the wallet and NDEF applets (§5–§15), the
simulator, the host library, the provisioning tool and the vectors. The protocol is **not
frozen**: it freezes only after the external audit (`spec/protocol.md` §17). The real-card
suite has run once on development card A (J3R180 hardware reporting JCOP build
`J3R3510236310400`); its multi-card flow, tearing and NVM-endurance rows report
`unavailable` until the hardware they need exists (a second card, a programmable reader, a
sacrificial card), and fault injection on silicon has not been done.
