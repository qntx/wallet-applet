// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.qntx.card.host.Paths;

/** The independent host oracle and the applet must agree on the §9.2 maximum depth. */
final class HostOracleTest {
    @Test
    void hostAndAppletMaximumDepthAgree() {
        assertEquals(Const.MAX_DEPTH, Paths.MAX_DEPTH);
    }
}
