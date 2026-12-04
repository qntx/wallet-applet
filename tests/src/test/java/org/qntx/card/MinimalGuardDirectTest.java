// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.Arrays;
import javacard.framework.Applet;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.sim.Rng;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/** In-process killers of the minimal output guards, written so PIT can run and mutate them. */
final class MinimalGuardDirectTest {
    private static final BigInteger ED_L =
            BigInteger.ONE
                    .shiftLeft(252)
                    .add(new BigInteger("27742317777372353535851937790883648493"));

    @AfterEach
    void disarm() {
        Fault.reset();
        Rng.reset();
    }

    @Test
    void bip340VerifyPointRejectsEachFalseTerm() throws Exception {
        Object bip340 = Internals.objectField(Vecs.blankSelf().applet(Spec.WALLET_AID), "bip340");
        byte[] p = new byte[195];
        byte[] buf = new byte[64];
        for (int i = 0; i < 32; i++) {
            p[66 + i] = (byte) (0x30 + i);
        }
        System.arraycopy(p, 66, buf, 0, 32);
        p[129] = 0;
        writeBe(BigInteger.ONE, buf, 32);

        short control = bip340VerifyPoint(bip340, p, buf);
        assertEquals(Const.CHECK_OK, control);
        writeBe(org.qntx.card.host.Crypto.N.add(BigInteger.ONE), buf, 32);
        assertEquals(Const.CHECK_FAIL, bip340VerifyPoint(bip340, p, buf));

        writeBe(BigInteger.ONE, buf, 32);
        p[66] ^= 1;
        assertEquals(Const.CHECK_FAIL, bip340VerifyPoint(bip340, p, buf));
        p[66] ^= 1;
        p[129] = 1;
        assertEquals(Const.CHECK_FAIL, bip340VerifyPoint(bip340, p, buf));
    }

    @Test
    void ed25519VerifyPointRejectsEachFalseTerm() throws Exception {
        Object ed25519 = Internals.objectField(Vecs.blankSelf().applet(Spec.WALLET_AID), "ed25519");
        byte[] p = new byte[195];
        byte[] points = new byte[130];
        byte[] scalar = new byte[32];
        for (int i = 0; i < 65; i++) {
            p[65 + i] = (byte) (0x20 + i);
            points[i] = (byte) (0x20 + i);
        }
        writeBe(BigInteger.ONE, scalar, 0);
        assertEquals(Const.CHECK_OK, ed25519VerifyPoint(ed25519, p, points, scalar));
        writeBe(ED_L.add(BigInteger.ONE), scalar, 0);
        assertEquals(Const.CHECK_FAIL, ed25519VerifyPoint(ed25519, p, points, scalar));
        writeBe(BigInteger.ONE, scalar, 0);
        points[0] ^= 1;
        assertEquals(Const.CHECK_FAIL, ed25519VerifyPoint(ed25519, p, points, scalar));
    }

    @Test
    void bip340ChallengeReduceFailureIsRefused() throws Exception {
        int reduce = countBip340Calls("ModArith.reduce");
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        verified(card, session);
        Fault.arm("ModArith.reduce", reduce, Const.CHECK_FAIL);
        Response r = Vecs.roundtrip(card, session, 0x32, 0, 0, bip340Data());
        assertEquals(0x6F00, r.sw());
    }

    @Test
    void publicKeyChainRecompareFailureIsRefused() throws Exception {
        int equal = countPublicKeyEquals();
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        verified(card, session);
        Fault.arm("Bytes.equal", equal, Const.CHECK_FAIL);
        Response r = Vecs.roundtrip(card, session, 0x30, 0, 0, Vecs.pathSecpEvm());
        assertEquals(0x6F00, r.sw());
    }

    @Test
    void exportDestinationWipeLeavesSkippedEZero() throws Exception {
        Card target = Vecs.factory();
        byte[] targetA = Vecs.cardA(target);
        Vecs.blankFor(target, targetA);
        Session targetSession = Vecs.open(target);
        Response offer = Vecs.roundtrip(target, targetSession, 0x40, 0, 0, new byte[0]);
        assertEquals(0x9000, offer.sw());

        Card source = Vecs.factory();
        byte[] sourceA = Vecs.cardA(source);
        Vecs.blankFor(source, sourceA);
        Session sourceSession = Vecs.open(source);
        byte[] create = new byte[112];
        System.arraycopy(Vecs.accessHash(), 0, create, 0, 32);
        System.arraycopy(Vecs.seed(), 0, create, 32, 64);
        System.arraycopy(Ids.cardId(targetA), 0, create, 96, 16);
        Response made = Vecs.roundtrip(source, sourceSession, 0x21, 1, 0, create);
        assertEquals(0x9000, made.sw());
        verified(source, sourceSession);

        byte[] export = new byte[226];
        System.arraycopy(Vecs.certFor(targetA), 0, export, 0, 97);
        System.arraycopy(offer.data(), 0, export, 97, 129);
        byte[] p = Internals.pBytes(source.applet(Spec.WALLET_AID));
        System.arraycopy(Secp256k1.G, 0, p, Transfer.P_E, Const.POINT_LEN);
        Fault.armAgreementSkip(1);
        Response r = Vecs.roundtrip(source, sourceSession, 0x41, 0, 0, export);
        assertEquals(0x9000, r.sw());
        assertTrue(r.data() != null && r.data().length >= 65);
        assertTrue(zero(Arrays.copyOf(r.data(), 65)));
    }

    @Test
    void stateClearZeroesPersistentBytes() throws Exception {
        Applet applet = Vecs.blankSelf().applet(Spec.WALLET_AID);
        Object state = Internals.objectField(applet, "state");
        byte[] bytes = Internals.stateArray(applet);
        Arrays.fill(bytes, 8, 48, (byte) 0x5a);
        Internals.invoke(
                state, "clear", new Class<?>[] {short.class, short.class}, (short) 8, (short) 40);
        assertTrue(zero(Arrays.copyOfRange(bytes, 8, 48)));
    }

    private static short bip340VerifyPoint(Object bip340, byte[] p, byte[] buf) throws Exception {
        return (short)
                Internals.invoke(
                        bip340, "verifyPoint", new Class<?>[] {byte[].class, byte[].class}, p, buf);
    }

    private static short ed25519VerifyPoint(Object ed25519, byte[] p, byte[] points, byte[] scalar)
            throws Exception {
        return (short)
                Internals.invoke(
                        ed25519,
                        "verifyPoint",
                        new Class<?>[] {byte[].class, byte[].class, byte[].class},
                        p,
                        points,
                        scalar);
    }

    private static int countBip340Calls(String method) throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        verified(card, session);
        Fault.countCalls();
        Response control = Vecs.roundtrip(card, session, 0x32, 0, 0, bip340Data());
        assertEquals(0x9000, control.sw());
        return Fault.calls(method);
    }

    private static int countPublicKeyEquals() throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        verified(card, session);
        Fault.countCalls();
        Response control = Vecs.roundtrip(card, session, 0x30, 0, 0, Vecs.pathSecpEvm());
        assertEquals(0x9000, control.sw());
        return Fault.calls("Bytes.equal");
    }

    private static byte[] bip340Data() {
        byte[] path = Vecs.pathSecpEvm();
        byte[] data = new byte[64 + path.length];
        System.arraycopy(Vecs.message(), 0, data, 0, 32);
        System.arraycopy(Vecs.tweakBip86(), 0, data, 32, 32);
        System.arraycopy(path, 0, data, 64, path.length);
        return data;
    }

    private static void verified(Card card, Session session) throws Exception {
        Response r = Vecs.roundtrip(card, session, 0x22, 0, 0, Vecs.accessHash());
        assertEquals(0x9000, r.sw());
    }

    private static void writeBe(BigInteger value, byte[] out, int off) {
        Arrays.fill(out, off, off + 32, (byte) 0);
        byte[] raw = value.toByteArray();
        int len = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - len, out, off + 32 - len, len);
    }

    private static boolean zero(byte[] bytes) {
        for (byte b : bytes) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }
}
