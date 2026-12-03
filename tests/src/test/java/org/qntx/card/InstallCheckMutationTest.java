// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigInteger;
import java.util.Arrays;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Response;
import org.qntx.card.host.Transfer;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.EmuMember;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * The §16.2 item-4 staged-members comparisons of {@code Wallet.install} and the {@code wrapCheck}
 * key re-set, pinned in-process so PIT sees the kills: each {@code Bytes.equal}/{@code
 * Bytes.isZero} of the IMPORT P1=1 flow into a BLANK target is forced in turn and must fault with
 * the target still BLANK, and a skipped first key derivation must be caught by {@code wrapCheck}
 * re-setting the independently derived keys into the verify engines.
 */
final class InstallCheckMutationTest {

    @AfterEach
    void disarm() {
        Fault.reset();
    }

    /** A BLANK target with a pending import; the returned record installs on IMPORT P1=1. */
    private static Object[] pendingImport() throws Exception {
        EmuMember s = new EmuMember();
        Card y = Vecs.factory();
        byte[] aY = Vecs.cardA(y);
        Vecs.blankFor(y, aY);
        org.qntx.card.host.Session ys = Vecs.open(y);
        Response offer = Vecs.roundtrip(y, ys, 0x40, 0, 0, new byte[0]);
        assertEquals(0x9000, offer.sw(), "OFFER");
        byte[] lk = Arrays.copyOf(offer.data(), 65);
        byte[][] headE = s.importHead(aY, lk);
        assertEquals(0x9000, Vecs.roundtrip(y, ys, 0x42, 0, 0, headE[0]).sw(), "IMPORT P1=0");
        byte[] zY = EmuMember.ecdhX(new BigInteger(1, headE[1]), lk);
        byte[] mY = EmuMember.transcript(s.a, aY, lk, Arrays.copyOfRange(headE[0], 97, 162));
        byte[] pld =
                EmuMember.payload(
                        0x02, Vecs.seed(), Vecs.accessHashNew(), s.cardId, Ids.cardId(aY));
        byte[] record = EmuMember.sealRecord(zY, mY, pld);
        return new Object[] {y, ys, Transfer.import1(record), pld};
    }

    private static short lifeOf(Card card) {
        byte[] state = Internals.stateArray(card.applet(Spec.WALLET_AID));
        return (short) (((state[0] & 0xFF) << 8) | (state[1] & 0xFF));
    }

    /**
     * SW of an armed IMPORT P1=1: {@code 6F00} whether the card answered it or the fault tore the
     * session before a response record was produced.
     */
    private static int swImport1(Object[] f) throws Exception {
        try {
            return Vecs.roundtrip(
                            (Card) f[0],
                            (org.qntx.card.host.Session) f[1],
                            0x42,
                            1,
                            0,
                            (byte[]) f[2])
                    .sw();
        } catch (org.qntx.card.host.SessionBrokenException torn) {
            return 0x6F00;
        }
    }

    /** The calls of {@code method} in one unfaulted IMPORT P1=1, which must pass. */
    private static int calls(String method) throws Exception {
        Object[] f = pendingImport();
        try {
            Fault.countCalls();
            Response r =
                    Vecs.roundtrip(
                            (Card) f[0],
                            (org.qntx.card.host.Session) f[1],
                            0x42,
                            1,
                            0,
                            (byte[]) f[2]);
            assertEquals(0x9000, r.sw(), "control IMPORT P1=1");
            return Fault.calls(method);
        } finally {
            Fault.reset();
        }
    }

    /**
     * Every comparison of the IMPORT P1=1 flow into a BLANK target, armed to its refusing value in
     * turn: the command must answer {@code 6F00} and the target must stay BLANK — the staged
     * members block (count byte, member IDs, zero tail) is compared with its payload sources before
     * anything is committed (§16.2 item 4).
     */
    @Test
    void blankImportForcedComparesAreCaught() throws Exception {
        int equals = calls("Bytes.equal");
        int zeros = calls("Bytes.isZero");
        assertEquals(29, equals, "Bytes.equal calls per blank IMPORT P1=1");
        // +1 since F15-3: the wrapBuffer post-pad zero check of §16.2 item 14
        assertEquals(6, zeros, "Bytes.isZero calls per blank IMPORT P1=1");
        // the literal SW per armed occurrence: a removed or short-circuited guard shifts its
        // index's status, and every faulting refusal leaves the target BLANK while every
        // passing one installs — the compare the guard belongs to decides which (§16.2 item 4)
        int[] equalSw = {
            0, 0x6F00, 0x6F00, 0x6A80, 0x6F00, 0x6A80, 0x9000, 0x6A80, 0x6A80, 0x9000, 0x6F00,
            0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00,
            0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00
        };
        // position 6 is the wrapBuffer post-pad zero check of §16.2 item 14 — a corrupted
        // (non-codeword) result fails its != CHECK_OK comparison like every other guard
        int[] zeroSw = {0, 0x9000, 0x6F00, 0x6F00, 0x9000, 0x9000, 0x6F00};
        for (int i = 1; i <= equals; i++) {
            Object[] f = pendingImport();
            int status;
            try {
                Fault.arm("Bytes.equal", i, (short) 2);
                status = swImport1(f);
            } finally {
                Fault.reset();
            }
            assertEquals(
                    equalSw[i], status, "Bytes.equal " + i + ": " + Integer.toHexString(status));
            boolean installed = lifeOf((Card) f[0]) != Const.LIFE_BLANK;
            if (i <= 21) {
                assertEquals(
                        status == 0x9000,
                        installed,
                        "Bytes.equal " + i + ": BLANK exactly when refused");
            } else {
                // occurrence 17 is the pre-commit K.3 frameCheck (refuses before the commit); 18–25
                // are the post-commit frame check and K.2/WalletInfo instances after T-INSTALL
                // commit:
                // they still refuse the response, but cannot undo the committed install
                org.junit.jupiter.api.Assertions.assertTrue(
                        installed, "Bytes.equal " + i + ": post-commit install remains LOADED");
            }
        }
        for (int i = 1; i <= zeros; i++) {
            Object[] f = pendingImport();
            int status;
            try {
                Fault.arm("Bytes.isZero", i, (short) 2);
                status = swImport1(f);
            } finally {
                Fault.reset();
            }
            assertEquals(
                    zeroSw[i], status, "Bytes.isZero " + i + ": " + Integer.toHexString(status));
            if (i <= 5) {
                assertEquals(
                        status == 0x9000,
                        lifeOf((Card) f[0]) != Const.LIFE_BLANK,
                        "Bytes.isZero " + i + ": BLANK exactly when refused");
            } else {
                // position 6 is the wrapBuffer post-pad zero check — it runs after T-INSTALL
                // committed: the refusal cannot undo the install, like the post-commit frame
                // and K.2 positions of the equal scan above
                org.junit.jupiter.api.Assertions.assertTrue(
                        lifeOf((Card) f[0]) != Const.LIFE_BLANK,
                        "Bytes.isZero " + i + ": post-commit install remains LOADED");
            }
        }
    }

    /**
     * After an honest IMPORT P1=1 the committed members block of the persistent state is exactly
     * {@code c ‖ IDs ‖ 0^(48-16c)} of the payload layout (§9.13, §4.2), the expectation built from
     * the payload itself: a length fault in the staging — {@code c * 16} computed once, used by the
     * copy, the zeroing, the compare and the tail check together — commits a block of zeros instead
     * of the transferred IDs.
     */
    @Test
    void committedMembersBlockMatchesThePayload() throws Exception {
        Object[] f = pendingImport();
        Response r =
                Vecs.roundtrip(
                        (Card) f[0], (org.qntx.card.host.Session) f[1], 0x42, 1, 0, (byte[]) f[2]);
        assertEquals(0x9000, r.sw(), "IMPORT P1=1");
        byte[] payload = (byte[]) f[3];
        int c = payload[97] & 0xFF;
        byte[] expected = new byte[49];
        expected[0] = (byte) c;
        System.arraycopy(payload, 98, expected, 1, c * 16);
        byte[] state = Internals.stateArray(((Card) f[0]).applet(Spec.WALLET_AID));
        // §4.2: the members block at state offset 14 — c(1) ‖ IDs ‖ zero padding to 49
        byte[] committed = new byte[49];
        System.arraycopy(state, 14, committed, 0, 49);
        org.junit.jupiter.api.Assertions.assertArrayEquals(
                expected, committed, "committed members block is the payload's c ‖ IDs ‖ 0*");
    }

    /**
     * {@code Wallet.install} invoked directly, so the count byte of the staged members block can
     * disagree with the {@code c} parameter — a divergence no honest IMPORT produces, since both
     * are read from the same payload byte: the comparison exists for the fault that skipped or
     * garbled the staging (§16.2 item 4) and must fault, before anything is committed.
     */
    @Test
    void installCountByteMismatchFaults() throws Exception {
        Card card = Vecs.blankSelf();
        Wallet wallet = Internals.wallet(card.applet(Spec.WALLET_AID));
        byte[] buf = new byte[256];
        short off = (short) (javacard.framework.ISO7816.OFFSET_CDATA + 3);
        buf[off] = 0x02;
        System.arraycopy(Vecs.seed(), 0, buf, off + 1, 64);
        System.arraycopy(Vecs.accessHashNew(), 0, buf, off + 65, 32);
        buf[off + 97] = 2;
        for (int i = 0; i < 32; i++) {
            buf[off + 98 + i] = (byte) (0x30 + i);
        }
        // the honest, consistent invocation installs and answers the WalletInfo length
        short len =
                wallet.install(
                        buf, off, (short) 130, Const.ORIGIN_IMPORTED, (short) 2, Const.LIFE_BLANK);
        assertEquals(Const.COMPRESSED_LEN + 2 + 2 * 16, len, "consistent install: " + len);

        // a fresh card: c says 2 but the payload byte says 3 — the count comparison must fire
        Card mismatched = Vecs.blankSelf();
        Wallet w2 = Internals.wallet(mismatched.applet(Spec.WALLET_AID));
        buf[off + 97] = 3;
        javacard.framework.ISOException e =
                org.junit.jupiter.api.Assertions.assertThrows(
                        javacard.framework.ISOException.class,
                        () ->
                                w2.install(
                                        buf,
                                        off,
                                        (short) 130,
                                        Const.ORIGIN_IMPORTED,
                                        (short) 2,
                                        Const.LIFE_BLANK));
        assertEquals(Const.SW_FAULT, e.getReason(), "count byte mismatch");
        assertEquals(Const.LIFE_BLANK, lifeOf(mismatched), "count byte mismatch: stays BLANK");
    }

    /** The {@code Kdf.kdf108} calls of one unfaulted CREATE P1=1. */
    private static int kdfCalls(byte[] create) throws Exception {
        Card card = Vecs.blankSelf();
        org.qntx.card.host.Session session = Vecs.open(card);
        try {
            Fault.countCalls();
            Response r = Vecs.roundtrip(card, session, 0x21, 1, 0, create);
            assertEquals(0x9000, r.sw(), "control CREATE");
            return Fault.calls("Kdf.kdf108");
        } finally {
            Fault.reset();
        }
    }

    /** SW of an armed CREATE: {@code 6F00} whether answered or torn. */
    private static int swCreate(Card card, org.qntx.card.host.Session session, byte[] create)
            throws Exception {
        try {
            return Vecs.roundtrip(card, session, 0x21, 1, 0, create).sw();
        } catch (org.qntx.card.host.SessionBrokenException torn) {
            return 0x6F00;
        }
    }

    private static byte[] createData() {
        byte[] create = new byte[96];
        System.arraycopy(Vecs.accessHash(), 0, create, 0, 32);
        System.arraycopy(Vecs.seed(), 0, create, 32, 64);
        return create;
    }

    /**
     * {@code wrapCheck}'s {@code kEnc}/{@code kMac} re-set is what makes the verification
     * independent of the production keys (§16.2 item 10): with {@code wrap}'s derivation skipped
     * the produced seal is self-consistent under stale keys, and the key and tag comparisons are
     * forced past — then the re-set {@code kEnc} is the only thing standing between the stale
     * ciphertext and the seed comparison. The mutant without it decrypts the stale ciphertext back
     * to the seed and commits a seal no honest derivation opens; the original faults and the
     * persistent state is unchanged.
     */
    @Test
    void wrapCheckReSetEncCatchesStaleProductionKeys() throws Exception {
        byte[] create = createData();
        int kdfs = kdfCalls(create);
        assertEquals(4, kdfs, "kdf108 calls per CREATE");
        Card card = Vecs.blankSelf();
        org.qntx.card.host.Session session = Vecs.open(card);
        byte[] before = Internals.stateArray(card.applet(Spec.WALLET_AID)).clone();
        int status;
        try {
            // occurrence 1 of kdf108 is wrap's production derivation; occurrences 4 and 5 of
            // Bytes.equal in CREATE are wrapCheck's key and tag comparisons (measured: the
            // unfaulted key compare is the fourth)
            Fault.armSkip("Kdf.kdf108", 1);
            Fault.arm("Bytes.equal", 4, Const.CHECK_OK);
            Fault.arm("Bytes.equal", 5, Const.CHECK_OK);
            status = swCreate(card, session, create);
        } finally {
            Fault.reset();
        }
        assertEquals(0x6F00, status, "stale production keys: " + Integer.toHexString(status));
        org.junit.jupiter.api.Assertions.assertArrayEquals(
                before,
                Internals.stateArray(card.applet(Spec.WALLET_AID)),
                "persistent state unchanged");
    }

    /**
     * The mirror for {@code kMac}: the tag comparison is honest (not forced), so the original
     * faults there; the mutant with stale {@code kMac} passes it self-consistently and only the
     * seed comparison — forced past here — stands — exactly the inversion of the re-set test above,
     * so between them each single re-set removal is observable.
     */
    @Test
    void wrapCheckReSetMacCatchesStaleProductionKeys() throws Exception {
        byte[] create = createData();
        Card card = Vecs.blankSelf();
        org.qntx.card.host.Session session = Vecs.open(card);
        byte[] before = Internals.stateArray(card.applet(Spec.WALLET_AID)).clone();
        int status;
        try {
            // occurrences 4 and 6 of Bytes.equal in CREATE are wrapCheck's key and seed
            // comparisons; the tag comparison stays honest
            Fault.armSkip("Kdf.kdf108", 1);
            Fault.arm("Bytes.equal", 4, Const.CHECK_OK);
            Fault.arm("Bytes.equal", 6, Const.CHECK_OK);
            status = swCreate(card, session, create);
        } finally {
            Fault.reset();
        }
        assertEquals(0x6F00, status, "stale production keys: " + Integer.toHexString(status));
        org.junit.jupiter.api.Assertions.assertArrayEquals(
                before,
                Internals.stateArray(card.applet(Spec.WALLET_AID)),
                "persistent state unchanged");
    }
}
