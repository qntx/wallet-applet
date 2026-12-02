// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import org.qntx.card.NdefApplet;
import org.qntx.card.WalletApplet;
import org.qntx.card.sim.Card;

/**
 * {@link Transport5} over the repository simulator's {@link Card}. Installs the wallet applet under
 * its instance AID and the NDEF applet under its Type 4 Tag AID (§2) with the spec's install data
 * (§15: the NDEF message as applet-specific install data).
 */
final class SimTransport5 implements Transport5 {

    static final byte[] WALLET_AID = H5.unhex("F0716E74780101"); // §2
    static final byte[] NDEF_AID = H5.unhex("D2760000850101"); // §2

    static final byte[] SELECT_WALLET =
            H5.cat(new byte[] {0x00, (byte) 0xA4, 0x04, 0x00, 0x07}, WALLET_AID, new byte[] {0x00});

    private final Card card;

    SimTransport5(byte[] ndefMessage) {
        card = new Card();
        card.install(WALLET_AID, WalletApplet.class);
        card.install(NDEF_AID, NdefApplet.class, ndefMessage);
    }

    /** The simulator card, for tear/receive hooks tests may arm between commands. */
    Card card() {
        return card;
    }

    @Override
    public byte[] transmit(byte[] apdu) {
        return card.transmit(apdu);
    }

    @Override
    public void reset() {
        transmit(SELECT_WALLET);
    }
}
