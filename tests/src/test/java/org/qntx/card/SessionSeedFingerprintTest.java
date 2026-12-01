// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import org.junit.jupiter.api.Test;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.sim.Card;
import org.qntx.card.tests.EmuMember;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * §16.2 item 12: a session seed altered in place after VERIFY is caught against the stored {@code
 * fp} on every path that persists or transfers it — CHANGE before T-CHANGE, EXPORT P1=0x01 before
 * the payload is encrypted. The corruption here is a host-side reflection write of one seed bit;
 * the applet never observes how it happened. On the pre-fix applet both faulted commands succeed
 * (the altered seed is re-sealed / transferred), so these tests pin the fix.
 */
final class SessionSeedFingerprintTest {
    private static final int INS_CREATE = 0x21;
    private static final int INS_VERIFY = 0x22;
    private static final int INS_CHANGE = 0x23;
    private static final int INS_EXPORT = 0x41;

    /** Flips one bit of the live session seed, as an in-place alteration fault would. */
    private static void corruptSessionSeed(Card card) {
        byte[] seed = (byte[]) Internals.memField(card.applet(Spec.WALLET_AID), "seed");
        seed[0] ^= 1;
    }

    /**
     * A LOADED card whose wallet has {@code member} in its members block, with a verified open
     * session — the export-source setup of the sweep scenarios.
     */
    private static Session verifiedWallet(Card card, EmuMember member) throws Exception {
        byte[] ids = member == null ? new byte[0] : member.cardId;
        byte[] data = new byte[96 + ids.length];
        System.arraycopy(Vecs.accessHash(), 0, data, 0, 32);
        System.arraycopy(Vecs.seed(), 0, data, 32, 64);
        System.arraycopy(ids, 0, data, 96, ids.length);
        Session session = Vecs.open(card);
        Response create = Vecs.roundtrip(card, session, INS_CREATE, 1, 0, data);
        if (create.sw() != 0x9000) {
            throw new IllegalStateException("CREATE " + Integer.toHexString(create.sw()));
        }
        session = Vecs.open(card);
        Response verify = Vecs.roundtrip(card, session, INS_VERIFY, 0, 0, Vecs.accessHash());
        if (verify.sw() != 0x9000) {
            throw new IllegalStateException("VERIFY " + Integer.toHexString(verify.sw()));
        }
        return session;
    }

    /** EXPORT P1=0x00 for {@code member} on the verified session; must succeed. */
    private static void exportHead(Card card, Session session, EmuMember member) throws Exception {
        Response head = Vecs.roundtrip(card, session, INS_EXPORT, 0, 0, member.exportRequest());
        if (head.sw() != 0x9000) {
            throw new IllegalStateException("EXPORT P1=0x00 " + Integer.toHexString(head.sw()));
        }
    }

    @Test
    void changeRefusesAnAlteredSessionSeed() throws Exception {
        Card card = Vecs.blankSelf();
        Session session = verifiedWallet(card, null);
        byte[] before = Internals.stateArray(card.applet(Spec.WALLET_AID)).clone();
        corruptSessionSeed(card);
        Response r = Vecs.roundtrip(card, session, INS_CHANGE, 0, 0, Vecs.accessHashNew());
        assertEquals(0x6F00, r.sw(), "CHANGE with an altered session seed");
        assertArrayEquals(
                before,
                Internals.stateArray(card.applet(Spec.WALLET_AID)),
                "persistent state mutated by the refused CHANGE");
    }

    @Test
    void changeUnalteredSessionSeedCommits() throws Exception {
        Card card = Vecs.blankSelf();
        Session session = verifiedWallet(card, null);
        Response r = Vecs.roundtrip(card, session, INS_CHANGE, 0, 0, Vecs.accessHashNew());
        assertEquals(0x9000, r.sw(), "honest CHANGE");
        Session probe = Vecs.open(card);
        assertEquals(
                0x9000,
                Vecs.roundtrip(card, probe, INS_VERIFY, 0, 0, Vecs.accessHashNew()).sw(),
                "new access hash opens the changed wallet");
    }

    @Test
    void exportRefusesAnAlteredSessionSeed() throws Exception {
        EmuMember member = new EmuMember();
        Card card = Vecs.blankSelf();
        Session session = verifiedWallet(card, member);
        exportHead(card, session, member);
        corruptSessionSeed(card);
        Response r = Vecs.roundtrip(card, session, INS_EXPORT, 1, 0, Vecs.accessHash());
        assertEquals(0x6F00, r.sw(), "EXPORT P1=0x01 with an altered session seed");
        assertEquals(0, r.data().length, "ciphertext bytes in the refused response");
    }

    @Test
    void exportUnalteredSessionSeedReleases() throws Exception {
        EmuMember member = new EmuMember();
        Card card = Vecs.blankSelf();
        Session session = verifiedWallet(card, member);
        exportHead(card, session, member);
        Response r = Vecs.roundtrip(card, session, INS_EXPORT, 1, 0, Vecs.accessHash());
        assertEquals(0x9000, r.sw(), "honest EXPORT P1=0x01");
        assertNotEquals(0, r.data().length, "the honest export carries the sealed record");
    }
}
