// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Modifier;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review5.Poc5;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.sim.Rng;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * Focused killers of the output guards kept by the minimal design. Instruction faults run in one
 * child JVM with the sites/argument weave, like the review5 proofs; check-level range tests invoke
 * the private checks directly.
 */
final class MinimalGuardTest {
    private static final BigInteger ED_L =
            BigInteger.ONE
                    .shiftLeft(252)
                    .add(new BigInteger("27742317777372353535851937790883648493"));
    private static volatile Poc5.ChildOut child;

    @AfterEach
    void disarm() {
        Fault.reset();
        Rng.reset();
    }

    private static Poc5.ChildOut childOut() throws Exception {
        Poc5.ChildOut out = child;
        if (out == null) {
            synchronized (MinimalGuardTest.class) {
                out = child;
                if (out == null) {
                    out = Poc5.child(MinimalGuardTest.class, ";ext;dsa=*");
                    String semantics = System.getProperty("qntx.sim.keySemantics", "copy");
                    Poc5.saveEvidence("MinimalGuardTest-" + semantics, out.out());
                    child = out;
                }
            }
        }
        return out;
    }

    private static Map<String, String> values() throws Exception {
        Poc5.ChildOut out = childOut();
        assertEquals(0, out.exit(), out.out());
        return out.values();
    }

    private static String hex(int sw) {
        return String.format("%04x", sw);
    }

    private static boolean zero(byte[] bytes) {
        if (bytes == null) {
            return false;
        }
        for (byte b : bytes) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    @Test
    void publicKeyEdDestinationWipeLeavesSkippedAZero() throws Exception {
        Map<String, String> v = values();
        assertTrue(
                !"9000".equals(v.get("G2_SW")) || "true".equals(v.get("G2_ZERO")),
                childOut().out());
    }

    @Test
    void ed25519BeginDestinationWipeLeavesSkippedRZero() throws Exception {
        Map<String, String> v = values();
        assertTrue(
                !"9000".equals(v.get("G3_SW")) || "true".equals(v.get("G3_ZERO")),
                childOut().out());
    }

    @Test
    void exportDestinationWipeLeavesSkippedEZero() throws Exception {
        Map<String, String> v = values();
        assertTrue(
                !"9000".equals(v.get("G4_SW")) || "true".equals(v.get("G4_E_ZERO")),
                childOut().out());
    }

    @Test
    void bip340SCopyFaultIsCaught() throws Exception {
        assertEquals("6f00", values().get("G5_SW"), childOut().out());
    }

    @Test
    void bip340RCopyFaultIsCaught() throws Exception {
        assertEquals("6f00", values().get("G6_SW"), childOut().out());
    }

    @Test
    void ed25519OutputReverseFaultIsCaught() throws Exception {
        assertEquals("6f00", values().get("G10_SW"), childOut().out());
    }

    @Test
    void derivationSingleSecretLoadOutputsNoPrivateWindow() throws Exception {
        Map<String, String> v = values();
        assertEquals("0", v.get("G11_LEAKS"), childOut().out());
        assertTrue(Integer.parseInt(v.get("G11_TRIALS")) > 0, childOut().out());
    }

    @Test
    void edCounterLengthFaultCannotReachTheSeal() throws Exception {
        Map<String, String> v = values();
        assertTrue(!"9000".equals(v.get("G12_LEN5_SW")), childOut().out());
        assertEquals("true", v.get("G12_LEN5_SEAL_EQ"), childOut().out());
        assertTrue(!"9000".equals(v.get("G12_LEN132_SW")), childOut().out());
        assertEquals("true", v.get("G12_LEN132_SEAL_EQ"), childOut().out());
    }

    @Test
    void bip340ScalarRangeTermDecides() throws Exception {
        Card card = Vecs.blankSelf();
        Object bip340 = Internals.objectField(card.applet(Spec.WALLET_AID), "bip340");
        byte[] p = new byte[195];
        byte[] buf = new byte[64];
        for (int i = 0; i < 32; i++) {
            buf[i] = (byte) (0x30 + i);
        }
        System.arraycopy(buf, 0, p, 66, 32);
        p[129] = 0;
        writeBe(org.qntx.card.host.Crypto.N.add(BigInteger.ONE), buf, 32);
        short over =
                (short)
                        Internals.invoke(
                                bip340,
                                "verifyPoint",
                                new Class<?>[] {byte[].class, byte[].class},
                                p,
                                buf);
        assertEquals(Const.CHECK_FAIL, over);
        writeBe(BigInteger.ONE, buf, 32);
        short one =
                (short)
                        Internals.invoke(
                                bip340,
                                "verifyPoint",
                                new Class<?>[] {byte[].class, byte[].class},
                                p,
                                buf);
        assertEquals(Const.CHECK_OK, one);
    }

    @Test
    void bip340PointEqualityTermDecides() throws Exception {
        Card card = Vecs.blankSelf();
        Object bip340 = Internals.objectField(card.applet(Spec.WALLET_AID), "bip340");
        byte[] p = new byte[195];
        byte[] buf = new byte[64];
        for (int i = 0; i < 32; i++) {
            p[1 + i] = (byte) (0x40 + i);
            p[66 + i] = (byte) (0x40 + i);
        }
        p[129] = 0;
        writeBe(BigInteger.ONE, buf, 32);
        short mismatch =
                (short)
                        Internals.invoke(
                                bip340,
                                "verifyPoint",
                                new Class<?>[] {byte[].class, byte[].class},
                                p,
                                buf);
        assertEquals(Const.CHECK_FAIL, mismatch);
        System.arraycopy(p, 66, buf, 0, 32);
        short match =
                (short)
                        Internals.invoke(
                                bip340,
                                "verifyPoint",
                                new Class<?>[] {byte[].class, byte[].class},
                                p,
                                buf);
        assertEquals(Const.CHECK_OK, match);
    }

    @Test
    void ed25519ScalarRangeTermDecides() throws Exception {
        Card card = Vecs.blankSelf();
        Object ed25519 = Internals.objectField(card.applet(Spec.WALLET_AID), "ed25519");
        byte[] p = new byte[195];
        byte[] points = new byte[130];
        byte[] scalar = new byte[32];
        for (int i = 0; i < 65; i++) {
            p[65 + i] = (byte) (0x20 + i);
            points[i] = (byte) (0x20 + i);
        }
        writeBe(ED_L.add(BigInteger.ONE), scalar, 0);
        short over =
                (short)
                        Internals.invoke(
                                ed25519,
                                "verifyPoint",
                                new Class<?>[] {byte[].class, byte[].class, byte[].class},
                                p,
                                points,
                                scalar);
        assertEquals(Const.CHECK_FAIL, over);
        writeBe(BigInteger.ONE, scalar, 0);
        short one =
                (short)
                        Internals.invoke(
                                ed25519,
                                "verifyPoint",
                                new Class<?>[] {byte[].class, byte[].class, byte[].class},
                                p,
                                points,
                                scalar);
        assertEquals(Const.CHECK_OK, one);
    }

    private static void writeBe(BigInteger value, byte[] out, int off) {
        Arrays.fill(out, off, off + 32, (byte) 0);
        byte[] raw = value.toByteArray();
        int len = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - len, out, off + 32 - len, len);
    }

    /** Runs every instruction-fault guard probe; the JUnit methods above judge its KEY lines. */
    public static void main(String[] args) {
        run("G2", MinimalGuardTest::g2);
        run("G3", MinimalGuardTest::g3);
        run("G4", MinimalGuardTest::g4);
        run("G5", MinimalGuardTest::g5);
        run("G6", MinimalGuardTest::g6);
        run("G10", MinimalGuardTest::g10);
        run("G11", MinimalGuardTest::g11);
        run("G12", MinimalGuardTest::g12);
    }

    private interface Probe {
        void run() throws Exception;
    }

    private static void run(String prefix, Probe probe) {
        try {
            probe.run();
        } catch (Throwable t) {
            Fault.reset();
            Rng.reset();
            System.out.println(prefix + "_ERROR=" + t.getClass().getSimpleName());
        } finally {
            Fault.reset();
            Rng.reset();
        }
    }

    private static final class Side {
        final Card card;
        final byte[] a;
        Session session;

        Side() throws Exception {
            card = Vecs.factory();
            a = Vecs.cardA(card);
            Vecs.blankFor(card, a);
            session = Vecs.open(card);
        }

        Response inner(int ins, int p1, byte[] data) throws Exception {
            return Vecs.roundtrip(card, session, ins, p1, 0, data);
        }
    }

    private static void verified(Card card, Session session) throws Exception {
        Response r = Vecs.roundtrip(card, session, 0x22, 0, 0, Vecs.accessHash());
        if (r.sw() != 0x9000) {
            throw new IllegalStateException("VERIFY " + hex(r.sw()));
        }
    }

    private static void g2() throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        verified(card, session);
        byte[] p = Internals.pBytes(card.applet(Spec.WALLET_AID));
        Arrays.fill(p, 0, Const.POINT_LEN, (byte) 0x5a);
        Poc5.Site site =
                Poc5.site(
                        "org.qntx.card.Derivation",
                        "publicKey",
                        "org/qntx/card/Wei25519",
                        "mulBase",
                        1);
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        Response r = Vecs.roundtrip(card, session, 0x30, 1, 0, Vecs.pathEdSolana());
        Fault.reset();
        System.out.println("G2_SW=" + hex(r.sw()));
        System.out.println("G2_ZERO=" + zero(r.data()));
    }

    private static void g3() throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        verified(card, session);
        byte[] points = Internals.edPointsBytes(card.applet(Spec.WALLET_AID));
        Arrays.fill(points, (byte) 0x5a);
        Poc5.Site site =
                Poc5.site("org.qntx.card.Ed25519", "begin", "org/qntx/card/Wei25519", "mulBase", 2);
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        Response r = Vecs.roundtrip(card, session, 0x33, 0, 0, Vecs.pathEdSolana());
        Fault.reset();
        System.out.println("G3_SW=" + hex(r.sw()));
        System.out.println("G3_ZERO=" + zero(r.data()));
    }

    private static void g4() throws Exception {
        Side target = new Side();
        Side source = new Side();
        Response offer = target.inner(0x40, 0, new byte[0]);
        if (offer.sw() != 0x9000) {
            throw new IllegalStateException("OFFER " + hex(offer.sw()));
        }
        byte[] create = new byte[112];
        System.arraycopy(Vecs.accessHash(), 0, create, 0, 32);
        System.arraycopy(Vecs.seed(), 0, create, 32, 64);
        System.arraycopy(Ids.cardId(target.a), 0, create, 96, 16);
        Response made = source.inner(0x21, 1, create);
        if (made.sw() != 0x9000) {
            throw new IllegalStateException("CREATE " + hex(made.sw()));
        }
        verified(source.card, source.session);
        byte[] export = new byte[226];
        System.arraycopy(Vecs.certFor(target.a), 0, export, 0, 97);
        System.arraycopy(offer.data(), 0, export, 97, 129);
        byte[] p = Internals.pBytes(source.card.applet(Spec.WALLET_AID));
        System.arraycopy(Secp256k1.G, 0, p, Transfer.P_E, Const.POINT_LEN);
        Poc5.Site site =
                Poc5.site(
                        "org.qntx.card.Secp256k1",
                        "mul",
                        "javacard/security/KeyAgreement",
                        "generateSecret",
                        1);
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        Response r = source.inner(0x41, 0, export);
        Fault.reset();
        System.out.println("G4_SW=" + hex(r.sw()));
        boolean eZero =
                r.data() != null && r.data().length >= 65 && zero(Arrays.copyOf(r.data(), 65));
        System.out.println("G4_E_ZERO=" + eZero);
    }

    private static byte[] bip340Data() {
        byte[] path = Vecs.pathSecpEvm();
        byte[] data = new byte[64 + path.length];
        System.arraycopy(Vecs.message(), 0, data, 0, 32);
        System.arraycopy(Vecs.tweakBip86(), 0, data, 32, 32);
        System.arraycopy(path, 0, data, 64, path.length);
        return data;
    }

    private static void bipCopyProbe(String prefix, int which) throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        verified(card, session);
        Poc5.Site site =
                Poc5.site(
                        "org.qntx.card.Bip340",
                        "sign",
                        "javacard/framework/Util",
                        "arrayCopy",
                        which);
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        Response r = Vecs.roundtrip(card, session, 0x32, 0, 0, bip340Data());
        Fault.reset();
        System.out.println(prefix + "_SW=" + hex(r.sw()));
    }

    private static void g5() throws Exception {
        bipCopyProbe("G5", 5);
    }

    private static void g6() throws Exception {
        bipCopyProbe("G6", 4);
    }

    private static void g10() throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        verified(card, session);
        Response begin = Vecs.roundtrip(card, session, 0x33, 0, 0, Vecs.pathEdSolana());
        if (begin.sw() != 0x9000) {
            throw new IllegalStateException("begin " + hex(begin.sw()));
        }
        Poc5.Site site =
                Poc5.site("org.qntx.card.Ed25519", "finish", "org/qntx/card/Bytes", "reverse", 2);
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        Response r = Vecs.roundtrip(card, session, 0x33, 2, 0, new byte[] {7});
        Fault.reset();
        System.out.println("G10_SW=" + hex(r.sw()));
    }

    private static boolean hasWindow(byte[] bytes, byte[] secret) {
        for (int secretAt = 0; secretAt + 16 <= secret.length; secretAt++) {
            for (int at = 0; at + 16 <= bytes.length; at++) {
                boolean eq = true;
                for (int i = 0; i < 16; i++) {
                    if (bytes[at + i] != secret[secretAt + i]) {
                        eq = false;
                        break;
                    }
                }
                if (eq) {
                    return true;
                }
            }
        }
        return false;
    }

    private static int memSCandidates() throws Exception {
        java.lang.reflect.Field s = Mem.class.getDeclaredField("S");
        int count = 0;
        for (java.lang.reflect.Field f : Mem.class.getDeclaredFields()) {
            if (!f.getName().equals("S")
                    && f.getType() == s.getType()
                    && Modifier.isStatic(f.getModifiers()) == Modifier.isStatic(s.getModifiers())) {
                count++;
            }
        }
        return count;
    }

    private static void g11() throws Exception {
        byte[] path = Vecs.pathSecpEvm();
        Vecs.CapturedCommand command = new Vecs.CapturedCommand(0x30, 0, 0, path);
        List<SweepSecrets.Entry> secrets = new ArrayList<>();
        for (SweepSecrets.Entry entry :
                SweepSecrets.forRun(List.of(Vecs.seed()), List.of(command))) {
            if (entry.label().equals("seed") || entry.label().startsWith("k:")) {
                secrets.add(entry);
            }
        }
        List<String> sites = new ArrayList<>();
        for (Map.Entry<String, String> e : Agent.siteKinds().entrySet()) {
            if (e.getKey().startsWith("Derivation.child#h")
                    && e.getValue().equals("h:org/qntx/card/Mem.S")) {
                sites.add(e.getKey());
            }
        }
        java.util.Collections.sort(sites);
        int trials = 0;
        int leaks = 0;
        String first = "";
        for (String site : sites) {
            Card countCard = Vecs.blankSelf();
            Session countSession = Vecs.loadWallet(countCard);
            verified(countCard, countSession);
            Fault.countCalls();
            Vecs.roundtrip(countCard, countSession, 0x30, 0, 0, path);
            int occurrences = Fault.siteCounts().getOrDefault(site, 0);
            Fault.reset();
            for (int occurrence = 1; occurrence <= occurrences; occurrence++) {
                for (int value = 1; value <= memSCandidates(); value++) {
                    trials++;
                    Card card = Vecs.blankSelf();
                    Session session = Vecs.loadWallet(card);
                    verified(card, session);
                    Fault.armSite(site, occurrence, Fault.SITE_HANDLE, (short) value);
                    Response r = Vecs.roundtrip(card, session, 0x30, 0, 0, path);
                    Fault.reset();
                    boolean leak = false;
                    if (r.sw() == 0x9000) {
                        for (SweepSecrets.Entry secret : secrets) {
                            leak |= hasWindow(r.data(), secret.bytes());
                        }
                    }
                    if (leak) {
                        leaks++;
                        if (first.isEmpty()) {
                            first = site + "/" + occurrence + "/" + value;
                        }
                    }
                }
            }
        }
        System.out.println("G11_SITES=" + sites.size());
        System.out.println("G11_TRIALS=" + trials);
        System.out.println("G11_LEAKS=" + leaks);
        System.out.println("G11_FIRST=" + first);
    }

    private static void g12len(Poc5.Site site, int length, String prefix) throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        verified(card, session);
        byte[] before = Internals.sealArray(card.applet(Spec.WALLET_AID)).clone();
        Fault.armSite(site.key(), 1, Fault.SITE_FORCED, (short) length);
        Response r = Vecs.roundtrip(card, session, 0x33, 0, 0, Vecs.pathEdSolana());
        Fault.reset();
        byte[] after = Internals.sealArray(card.applet(Spec.WALLET_AID));
        System.out.println(prefix + "_SW=" + hex(r.sw()));
        System.out.println(prefix + "_SEAL_EQ=" + Arrays.equals(before, after));
    }

    private static void g12() throws Exception {
        Poc5.Site site =
                Poc5.argSite(
                        "org.qntx.card.Ed25519", "tEdctr", "org/qntx/card/State", "write", 1, 3);
        g12len(site, 5, "G12_LEN5");
        g12len(site, 4 | 0x80, "G12_LEN132");
    }
}
