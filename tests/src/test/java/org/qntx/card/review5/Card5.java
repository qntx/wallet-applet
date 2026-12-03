// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import java.util.Arrays;

/**
 * Outer-command level view of one card: SELECT, the §4.3/§14.3 factory initialisation, §14.1
 * GET_IDENTITY and §14.2 PERSONALIZE.
 */
final class Card5 {

    private final Transport5 transport;
    private byte[] identity; // compressed A learned at initialisation

    Card5(Transport5 transport) {
        this.transport = transport;
    }

    Transport5 transport() {
        return transport;
    }

    byte[] identity() {
        return identity == null ? null : identity.clone();
    }

    byte[] cardId() {
        return H5.cardId(identity);
    }

    /** §6: SELECT the wallet applet; returns the status word. */
    int select() {
        return sw(transport.transmit(SimTransport5.SELECT_WALLET));
    }

    /**
     * §4.3/§14.3 step 4: repeat GET_IDENTITY until it stops answering 6283 (bound 16). Returns the
     * card's compressed identity key A.
     */
    byte[] factoryInit() {
        byte[] r = new byte[0];
        for (int i = 0; i < 16; i++) {
            r = transport.transmit(H5.unhex("80E0000000"));
            if (sw(r) != 0x6283) {
                if (sw(r) != 0x9000 || r.length != 35) {
                    throw new IllegalStateException("GET_IDENTITY: " + H5.hex(r));
                }
                identity = Arrays.copyOf(r, 33);
                return identity();
            }
        }
        throw new IllegalStateException("initialisation did not finish in 16 steps");
    }

    /** §14.2 PERSONALIZE under {@code ca}; returns the status word. */
    int personalize(Ca5 ca) {
        if (identity == null) factoryInit();
        byte[] data = ca.personalizeData(identity);
        byte[] apdu = H5.cat(new byte[] {(byte) 0x80, (byte) 0xE2, 0x00, 0x00, (byte) 0xA2}, data);
        return sw(transport.transmit(apdu));
    }

    /** §14.1 GET_IDENTITY (FACTORY only); returns A or null on a non-9000 status. */
    byte[] getIdentity() {
        byte[] r = transport.transmit(H5.unhex("80E0000000"));
        if (sw(r) == 0x9000 && r.length == 35) {
            identity = Arrays.copyOf(r, 33);
            return identity();
        }
        return null;
    }

    static int sw(byte[] rapdu) {
        if (rapdu.length < 2) return -1;
        return ((rapdu[rapdu.length - 2] & 0xFF) << 8) | (rapdu[rapdu.length - 1] & 0xFF);
    }
}
