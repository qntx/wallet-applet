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
        return new Object[] {y, ys, Transfer.import1(record)};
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
        assertEquals(16, equals, "Bytes.equal calls per blank IMPORT P1=1");
        assertEquals(3, zeros, "Bytes.isZero calls per blank IMPORT P1=1");
        // the literal SW per armed occurrence: a removed or short-circuited guard shifts its
        // index's status, and every faulting refusal leaves the target BLANK while every
        // passing one installs — the compare the guard belongs to decides which (§16.2 item 4)
        int[] equalSw = {
            0, 0x6F00, 0x6F00, 0x6A80, 0x6F00, 0x6A80, 0x9000, 0x6A80, 0x6A80, 0x9000, 0x6F00,
            0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00, 0x6F00
        };
        int[] zeroSw = {0, 0x9000, 0x6F00, 0x9000};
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
            assertEquals(
                    status == 0x9000,
                    lifeOf((Card) f[0]) != Const.LIFE_BLANK,
                    "Bytes.equal " + i + ": BLANK exactly when refused");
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
            assertEquals(
                    status == 0x9000,
                    lifeOf((Card) f[0]) != Const.LIFE_BLANK,
                    "Bytes.isZero " + i + ": BLANK exactly when refused");
        }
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
        buf[0] = 0x02;
        System.arraycopy(Vecs.seed(), 0, buf, 1, 64);
        System.arraycopy(Vecs.accessHashNew(), 0, buf, 65, 32);
        buf[97] = 2;
        for (int i = 0; i < 32; i++) {
            buf[98 + i] = (byte) (0x30 + i);
        }
        // the honest, consistent invocation installs and answers the WalletInfo length
        short len =
                wallet.install(
                        buf,
                        (short) 0,
                        (short) 130,
                        Const.ORIGIN_IMPORTED,
                        (short) 2,
                        Const.LIFE_BLANK);
        assertEquals(Const.COMPRESSED_LEN + 2 + 2 * 16, len, "consistent install: " + len);

        // a fresh card: c says 2 but the payload byte says 3 — the count comparison must fire
        Card mismatched = Vecs.blankSelf();
        Wallet w2 = Internals.wallet(mismatched.applet(Spec.WALLET_AID));
        buf[97] = 3;
        javacard.framework.ISOException e =
                org.junit.jupiter.api.Assertions.assertThrows(
                        javacard.framework.ISOException.class,
                        () ->
                                w2.install(
                                        buf,
                                        (short) 0,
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
     * {@code wrapCheck} re-derives the wrap keys with the VERIFY engines and re-sets them into
     * {@code kEnc}/{@code kMac} before re-computing the tag, decrypting the ciphertext and
     * re-hashing the fingerprint (§16.2 item 10). Skipping the first derivation — {@code wrap}'s —
     * leaves the produced seal self-consistent under wrong keys: the re-set keys are what make the
     * recomputation independent, so CREATE must fault rather than persist a seal no honest key
     * derivation can open.
     */
    @Test
    void wrapCheckCatchesASkippedFirstDerivation() throws Exception {
        byte[] create = createData();
        int kdfs = kdfCalls(create);
        boolean sawFault = false;
        for (int i = 1; i <= kdfs; i++) {
            Card card = Vecs.blankSelf();
            org.qntx.card.host.Session session = Vecs.open(card);
            int status;
            try {
                Fault.armSkip("Kdf.kdf108", i);
                status = swCreate(card, session, create);
            } finally {
                Fault.reset();
            }
            System.out.println(
                    "skip kdf108 " + i + "/" + kdfs + ": sw=" + Integer.toHexString(status));
            assertEquals(0x6F00, status, "skip kdf108 " + i + ": " + Integer.toHexString(status));
            sawFault |= status == 0x6F00;
        }
        assertEquals(true, sawFault, "at least the wrap derivation is caught");
    }
}
