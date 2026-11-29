// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import java.util.ArrayList;
import java.util.List;
import javax.smartcardio.Card;
import javax.smartcardio.CardChannel;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CommandAPDU;
import javax.smartcardio.ResponseAPDU;
import javax.smartcardio.TerminalFactory;

/**
 * {@link Transport} over javax.smartcardio, T=1, against a named PC/SC reader (§3 transport).
 * {@link #reset} disconnects with reset and reconnects, then re-checks the ATR; every {@link
 * #transmit} records its wall time in nanoseconds.
 */
final class PcscTransport implements Transport {

    private static final byte[] EXPECTED_ATR = H4.unhex("3B8580018073C821100E"); // review card A

    private final String readerName;
    private final List<Long> nanos = new ArrayList<>();
    private Card card;
    private CardChannel channel;

    PcscTransport(String readerName) {
        this.readerName = readerName;
        connect();
    }

    private void connect() {
        try {
            for (CardTerminal t : TerminalFactory.getDefault().terminals().list()) {
                if (t.getName().equals(readerName)) {
                    card = t.connect("T=1");
                    byte[] atr = card.getATR().getBytes();
                    if (!java.util.Arrays.equals(atr, EXPECTED_ATR)) {
                        throw new IllegalStateException("unexpected ATR " + H4.hex(atr));
                    }
                    channel = card.getBasicChannel();
                    return;
                }
            }
            throw new IllegalStateException("reader not found: " + readerName);
        } catch (javax.smartcardio.CardException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public byte[] transmit(byte[] apdu) {
        try {
            long t0 = System.nanoTime();
            ResponseAPDU r = channel.transmit(new CommandAPDU(apdu));
            nanos.add(System.nanoTime() - t0);
            return r.getBytes();
        } catch (javax.smartcardio.CardException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public void reset() {
        try {
            card.disconnect(true);
        } catch (javax.smartcardio.CardException e) {
            throw new IllegalStateException(e);
        }
        connect();
    }

    /** Wall time of every {@link #transmit} so far, in nanoseconds, in order. */
    List<Long> nanos() {
        return nanos;
    }
}
