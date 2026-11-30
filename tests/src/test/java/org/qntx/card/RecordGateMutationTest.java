// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import javacard.framework.Applet;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Response;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * §16.2 item 10's record gate, pinned against the mutants of its parts: the rx authentication
 * word/length pair is the cleared code before each record, after each response and on teardown, and
 * the dispatcher's two re-checks tear the session down with {@code 6F00} when the pair does not
 * match what {@code unwrap} produced. The word assertions read the session's transient words back
 * through {@link Internals} rather than trusting the status alone.
 */
final class RecordGateMutationTest {

    private static final int O_RX_AUTH = 14;
    private static final int O_RX_LEN = 16;
    private static final int O_OPEN = 0;

    @AfterEach
    void disarm() {
        Fault.reset();
    }

    private static short wordAt(byte[] words, int off) {
        return (short) (((words[off] & 0xFF) << 8) | (words[off + 1] & 0xFF));
    }

    private static void pokeRx(byte[] words, short auth, short len) {
        words[O_RX_AUTH] = (byte) (auth >>> 8);
        words[O_RX_AUTH + 1] = (byte) auth;
        words[O_RX_LEN] = (byte) (len >>> 8);
        words[O_RX_LEN + 1] = (byte) len;
    }

    private static void assertCleared(byte[] words, String what) {
        assertEquals(0, wordAt(words, O_RX_AUTH), what + ": rxAuth");
        assertEquals((short) -1, wordAt(words, O_RX_LEN), what + ": rxLen");
    }

    /**
     * SW of an armed run: {@code 6F00} whether the card answered it or the fault tore the session
     * before a response record was produced.
     */
    private static int sw(Card card, org.qntx.card.host.Session session, byte[] data)
            throws Exception {
        try {
            return Vecs.roundtrip(card, session, 0x20, 0, 0, data).sw();
        } catch (org.qntx.card.host.SessionBrokenException torn) {
            return 0x6F00;
        }
    }

    private static Applet appletOf(Card card) {
        return card.applet(Spec.WALLET_AID);
    }

    /** {@code clearRx} writes both cleared codes, whatever the words held before. */
    @Test
    void clearRxWritesBothClearedCodes() throws Exception {
        Card card = Vecs.blankSelf();
        Vecs.open(card);
        byte[] words = Internals.words(appletOf(card));
        pokeRx(words, Const.RECORD_OK, (short) 42);
        Internals.session(appletOf(card)).clearRx();
        assertCleared(words, "clearRx");
    }

    /** {@code teardown} clears the rx pair along with the rest of the session. */
    @Test
    void teardownClearsTheRxWords() throws Exception {
        Card card = Vecs.blankSelf();
        Vecs.open(card);
        byte[] words = Internals.words(appletOf(card));
        pokeRx(words, Const.RECORD_OK, (short) 42);
        Internals.session(appletOf(card)).teardown();
        // a torn-down session reads back fully cleared: rxLen 0, not the between-records -1
        assertEquals(0, wordAt(words, O_RX_AUTH), "teardown: rxAuth");
        assertEquals(0, wordAt(words, O_RX_LEN), "teardown: rxLen");
    }

    /** After a passing command's response the pair is back at the cleared codes (§8.4). */
    @Test
    void afterResponseClearsTheRxWords() throws Exception {
        Card card = Vecs.blankSelf();
        org.qntx.card.host.Session session = Vecs.open(card);
        Response r = Vecs.roundtrip(card, session, 0x20, 0, 0, new byte[0]);
        assertEquals(0x9000, r.sw(), "STATUS");
        assertCleared(Internals.words(appletOf(card)), "after response");
    }

    /**
     * The dispatcher evaluates the use gate twice; forcing {@code rxAuth} of either evaluation to a
     * mismatch must tear the session down with {@code 6F00} — the inner plaintext is never
     * dispatched. The teardown is observable in the words: rx pair cleared, open word zero.
     */
    @Test
    void dispatcherRechecksFireOnForcedAuthMismatch() throws Exception {
        for (int occurrence = 1; occurrence <= 2; occurrence++) {
            Card card = Vecs.blankSelf();
            org.qntx.card.host.Session session = Vecs.open(card);
            Response control = Vecs.roundtrip(card, session, 0x20, 0, 0, new byte[0]);
            assertEquals(0x9000, control.sw(), "control STATUS");
            int status;
            try {
                Fault.arm("Session.rxAuth", occurrence, (short) 0);
                status = sw(card, session, new byte[0]);
            } finally {
                Fault.reset();
            }
            assertEquals(
                    0x6F00,
                    status,
                    "rxAuth occurrence " + occurrence + " forced: " + Integer.toHexString(status));
            byte[] words = Internals.words(appletOf(card));
            assertEquals(0, wordAt(words, O_RX_AUTH), "torn down: rxAuth");
            assertEquals(0, wordAt(words, O_RX_LEN), "torn down: rxLen");
            assertEquals(
                    0,
                    wordAt(words, O_OPEN),
                    "rxAuth occurrence " + occurrence + " forced: session open word");
        }
    }

    /** The same for the length half of each re-check: a forced {@code rxLen} mismatch faults. */
    @Test
    void dispatcherRechecksFireOnForcedLenMismatch() throws Exception {
        for (int occurrence = 1; occurrence <= 2; occurrence++) {
            Card card = Vecs.blankSelf();
            org.qntx.card.host.Session session = Vecs.open(card);
            Response control = Vecs.roundtrip(card, session, 0x20, 0, 0, new byte[0]);
            assertEquals(0x9000, control.sw(), "control STATUS");
            int status;
            try {
                Fault.arm("Session.rxLen", occurrence, (short) 0x5555);
                status = sw(card, session, new byte[0]);
            } finally {
                Fault.reset();
            }
            assertEquals(
                    0x6F00,
                    status,
                    "rxLen occurrence " + occurrence + " forced: " + Integer.toHexString(status));
        }
    }

    /**
     * The {@code clearRx} at the head of the dispatcher is what makes a skipped {@code unwrap}
     * observable: with it, stale words left by a corruption are gone before the re-checks read
     * them, so the forced skip faults instead of passing the stale pair off as authentic.
     */
    @Test
    void skippedUnwrapLeavesNoAuthenticWords() throws Exception {
        Card card = Vecs.blankSelf();
        org.qntx.card.host.Session session = Vecs.open(card);
        Response control = Vecs.roundtrip(card, session, 0x20, 0, 0, new byte[0]);
        assertEquals(0x9000, control.sw(), "control STATUS");
        byte[] words = Internals.words(appletOf(card));
        // a corruption leaves a stale, authentic-looking pair behind; the unwrap of the
        // next record is skipped outright (armed return), so nothing rewrites the pair
        pokeRx(words, Const.RECORD_OK, (short) 4);
        int status;
        try {
            Fault.arm("Session.unwrap", 1, (short) 4);
            status = sw(card, session, new byte[0]);
        } finally {
            Fault.reset();
        }
        assertEquals(
                0x6F00, status, "skipped unwrap with a stale pair: " + Integer.toHexString(status));
        assertNotEquals(
                Const.RECORD_OK,
                wordAt(words, O_RX_AUTH),
                "the stale pair is gone once the dispatcher is done");
    }
}
