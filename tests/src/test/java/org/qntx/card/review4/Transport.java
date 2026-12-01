// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

/** One APDU in, one raw R-APDU (data ‖ SW1 ‖ SW2) out (§3 transport). */
interface Transport {

    byte[] transmit(byte[] apdu);

    /** Restores a known card state: power-cycle-equivalent for the session layer (re-SELECT). */
    void reset();
}
