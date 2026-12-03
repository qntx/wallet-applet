// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.real;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.qntx.card.host.Paths;

/** Parity oracle of the BIP-340 worst-timing input search. */
final class Bip340ParityTest {
    @Test
    void depth7InputHasOddInternalAndTweakedY() {
        Bip340Parity.Input input = Bip340Parity.oddOddInput(Paths.MAX_DEPTH);
        assertTrue(Bip340Parity.internalYOdd(input), "y(P) must be odd");
        assertTrue(Bip340Parity.tweakedYOdd(input), "y(Q) must be odd");
    }
}
