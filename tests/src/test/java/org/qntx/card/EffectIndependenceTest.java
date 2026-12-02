// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import javacard.framework.ISOException;
import org.junit.jupiter.api.Test;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * Rule-L effect independence: after a committed CREATE/IMPORT effect, every field is read back from
 * persistent state and compared with the independently staged values. Corrupt exactly one committed
 * field at a time; the post-commit check must refuse.
 */
final class EffectIndependenceTest {

    @Test
    void installedStateReadbacksRejectEachCorruptedField() throws Exception {
        Card card = Vecs.blankSelf();
        Vecs.loadWallet(card);
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        Wallet wallet = (Wallet) Internals.wallet(applet);
        State state = Internals.state(applet);
        byte[] members = new byte[49];
        state.read(State.OFF_MEMBERS, members, (short) 0, (short) 49);
        wallet.checkInstalledState(Const.ORIGIN_IMPORTED, members);

        state.setLife(Const.LIFE_BLANK);
        assertFault(wallet, Const.ORIGIN_IMPORTED, members);
        state.setLife(Const.LIFE_LOADED);

        state.writeFails((short) 1);
        assertFault(wallet, Const.ORIGIN_IMPORTED, members);
        state.writeFails((short) 0);

        state.setCoded(State.OFF_OFFER, Const.OFFER_VALID);
        assertFault(wallet, Const.ORIGIN_IMPORTED, members);
        state.setCoded(State.OFF_OFFER, Const.OFFER_NONE);

        state.setCoded(State.OFF_ORIGIN, Const.ORIGIN_GENERATED);
        assertFault(wallet, Const.ORIGIN_IMPORTED, members);
        state.setCoded(State.OFF_ORIGIN, Const.ORIGIN_IMPORTED);

        byte[] stateMembers = members.clone();
        stateMembers[0] ^= 1;
        state.write(State.OFF_MEMBERS, stateMembers, (short) 0, (short) 49);
        assertFault(wallet, Const.ORIGIN_IMPORTED, members);
        state.write(State.OFF_MEMBERS, members, (short) 0, (short) 49);
        wallet.checkInstalledState(Const.ORIGIN_IMPORTED, members);
    }

    @Test
    void installedStateRejectsOneFaultedIndependentRead() throws Exception {
        Card card = Vecs.blankSelf();
        Vecs.loadWallet(card);
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        Wallet wallet = (Wallet) Internals.wallet(applet);
        State state = Internals.state(applet);
        byte[] members = new byte[49];
        state.read(State.OFF_MEMBERS, members, (short) 0, (short) 49);
        try {
            for (int nth : new int[] {1, 2}) {
                Fault.arm("State.life", nth, Const.LIFE_BLANK);
                assertFault(wallet, Const.ORIGIN_IMPORTED, members);
                Fault.reset();
                Fault.arm("State.readFails", nth, (short) 1);
                assertFault(wallet, Const.ORIGIN_IMPORTED, members);
                Fault.reset();
                Fault.arm("State.offer", nth, Const.OFFER_VALID);
                assertFault(wallet, Const.ORIGIN_IMPORTED, members);
                Fault.reset();
                Fault.arm("State.origin", nth, Const.ORIGIN_GENERATED);
                assertFault(wallet, Const.ORIGIN_IMPORTED, members);
                Fault.reset();
            }
        } finally {
            Fault.reset();
        }
    }

    private static void assertFault(Wallet wallet, short origin, byte[] members) {
        ISOException e =
                assertThrows(ISOException.class, () -> wallet.checkInstalledState(origin, members));
        assertEquals(Const.SW_FAULT, e.getReason());
    }
}
