// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.JCSystem;

/**
 * Public scratch of §16.2 item 13, owned by {@link Mem} and allocated once. No byte of these arrays
 * ever holds a secret: responses are copied only from here, from the APDU buffer an engine wrote,
 * or through the checked copies item 13 names.
 *
 * <p>{@code P} (195 B) holds up to two uncompressed public points at {@code [0..65)} and {@code
 * [65..130)}; {@code [130..195)} is the {@code EXPORT} {@code P1 = 0} ephemeral public key slot
 * ({@link Transfer#P_E}). {@code edPoints} (130 B) is the Ed25519 session's public point state
 * {@code R(65) ‖ A(65)}.
 */
final class Pub {
    final byte[] P;
    final byte[] edPoints;

    Pub() {
        P = JCSystem.makeTransientByteArray((short) 195, JCSystem.CLEAR_ON_DESELECT);
        edPoints = JCSystem.makeTransientByteArray((short) 130, JCSystem.CLEAR_ON_DESELECT);
    }
}
