// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Bip32;
import org.qntx.card.host.Bip340;
import org.qntx.card.host.Crypto;
import org.qntx.card.host.Paths;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.sim.Rng;
import org.qntx.card.tests.EmuMember;
import org.qntx.card.tests.Vecs;

/** BIP-340 output independence rows exposed by the P-OUT sweep, including canonical s bytes. */
final class Bip340OutputIndependenceTest {
    private static final int INS_SIGN_BIP340 = 0x32;

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void sweepRowsAreRefused(String semantics) throws Exception {
        Poc4.ChildOut r =
                Poc4.child(Bip340OutputIndependenceTest.class, ";dsa=Bip340.sign", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("9000", v.get("CONTROL_SW"), r.out());
        assertEquals("6f00", v.get("B2_SW"), r.out());
        assertEquals("6f00", v.get("D25_SW"), r.out());
        assertEquals("6f00", v.get("Q5F_SW"), r.out());
        assertEquals("6f00", v.get("Q6F_SW"), r.out());
        assertEquals("6f00", v.get("CANONICAL_SW"), r.out());
        for (String name : new String[] {"B5", "D24", "K67", "S3"}) {
            // these rows faulted operands that are now independent: the outcome may be a refusal
            // or the unchanged correct signature, but never an invalid signature under 9000
            if (v.get(name + "_SW").equals("9000")) {
                assertEquals("true", v.get(name + "_VALID"), name + "\n" + r.out());
            } else {
                assertEquals("6f00", v.get(name + "_SW"), name + "\n" + r.out());
            }
        }
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        caseRun("CONTROL", null, 0, 0);
        caseRun("B2", "Bip340.sign#b2", 1, Fault.SITE_TAKE);
        caseRun("B5", "Bip340.sign#b5", 2, Fault.SITE_FALL);
        caseRun("D24", "Bip340.sign#d24", 2, Fault.SITE_ZERO);
        caseRun("D25", "Bip340.sign#d25", 1, Fault.SITE_ZERO);
        caseRun("K67", "Bip340.sign#k67", 2, Fault.SITE_SKIP);
        caseRun("S3", "Bip340.sign#s3", 1, Fault.SITE_SKIP);
        caseRun("CANONICAL", "ModArith.addMod#b3", 397, Fault.SITE_TAKE);
        caseRun("Q5T", "Bip340.sign#b5", 1, Fault.SITE_TAKE);
        caseRun("Q5F", "Bip340.sign#b5", 1, Fault.SITE_FALL);
        caseRun("Q6T", "Bip340.sign#b6", 1, Fault.SITE_TAKE);
        caseRun("Q6F", "Bip340.sign#b6", 1, Fault.SITE_FALL);
        System.out.println("COMPLETE=true");
    }

    private static void caseRun(String name, String site, int occurrence, int mode)
            throws Exception {
        Object[] f = GateSweepTest.loaded(new EmuMember());
        Card card = (Card) f[0];
        Session session = (Session) f[1];
        Rng.fix(rngBlock());
        byte[] m = Crypto.sha256("qntx-sweep4/m2".getBytes());
        byte[] data = cat(cat(m, Vecs.tweakBip86()), Paths.wire("m/44'/0'/0'/0/1"));
        if (site != null) {
            Fault.armSite(site, occurrence, mode);
        }
        int sw;
        try {
            Response r = Vecs.roundtrip(card, session, INS_SIGN_BIP340, 0, 0, data);
            sw = r.sw();
            System.out.println(name + "_SIG=" + hex(r.data()));
            System.out.println(name + "_VALID=" + Bip340.verify(outputKey(), m, r.data()));
        } finally {
            Fault.reset();
        }
        System.out.println(name + "_SW=" + String.format("%04x", sw));
    }

    private static String hex(byte[] x) {
        StringBuilder out = new StringBuilder();
        for (byte b : x) out.append(String.format("%02x", b));
        return out.toString();
    }

    private static byte[] outputKey() {
        java.math.BigInteger d0 =
                new java.math.BigInteger(
                        1, Bip32.derive(Vecs.seed(), "m/44'/0'/0'/0/1").privateKey());
        byte[] point = Crypto.publicKey(d0);
        if ((point[64] & 1) == 1) d0 = Crypto.N.subtract(d0);
        java.math.BigInteger d =
                d0.add(new java.math.BigInteger(1, Vecs.tweakBip86())).mod(Crypto.N);
        point = Crypto.publicKey(d);
        if ((point[64] & 1) == 1) d = Crypto.N.subtract(d);
        return Arrays.copyOfRange(Crypto.publicKey(d), 1, 33);
    }

    private static byte[] rngBlock() {
        byte[] r = new byte[256];
        for (int i = 0; i < r.length; i++) {
            r[i] = (byte) (i * 53 + 11);
        }
        return r;
    }

    private static byte[] cat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
