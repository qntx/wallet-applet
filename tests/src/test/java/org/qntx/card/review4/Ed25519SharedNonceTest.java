// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Map;
import javacard.framework.Applet;
import org.junit.jupiter.api.Test;
import org.qntx.card.Internals;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Fault;
import org.qntx.card.sim.Rng;

/**
 * Conditional PoC for the Ed25519 shared-nonce finding. The finding is not a pure one-fault
 * violation of the nonce model: it requires a constant-output generator (threat-model S4 failure)
 * plus one fault. Under the sweep's constant RNG the 32-byte Zr block is identical for every begin.
 * One data fault in the second begin keeps the committed Ed25519 counter N from advancing, so the
 * input label ‖ Zr ‖ prefix ‖ ID ‖ u32(N) repeats and the same r signs two different messages.
 * Anyone observing the signatures recovers a = (S1 − S2)·(h1 − h2)⁻¹ mod ℓ; with a working
 * generator Zr differs and r does not repeat (P10 / T-N1).
 *
 * <p>The sim cannot skip the array store of {@code n[i]++} or the sweep's exact ALOAD load. The
 * closest addressable single fault with the same effect is {@code SITE_FLIP} on the {@code BALOAD}
 * of the low counter byte in {@code n[i]++}: before the second begin that byte is 1, the faulted
 * load is 0, the increment writes 1 again, and the read-back gate sees a consistent committed
 * counter. Oracles are recomputed host-side by H4, never taken from applet output.
 */
final class Ed25519SharedNonceTest {

    private static final byte[] SEED =
            H4.unhex(
                    "b9a2c8f1dbc1f834743189d1f6fb56c19459f64e27a423b39a3300dcf6be9a168a43a5609a6c464782e26649237b7b7378fb53064c412a45a6fe8595a1905119");
    private static final byte[] CODE = H4.ascii("review4-sd-access-code");
    private static final long[] PATH = {0x8000002cL, 0x800001f5L, 0x80000000L, 0x80000000L};
    private static final byte[] MSG1 = H4.sha256(H4.ascii("review4-sd-1"));
    private static final byte[] MSG2 = H4.sha256(H4.ascii("review4-sd-2"));
    // the first increment call of the second begin (two calls happen in the first begin)
    private static final int NTH = 3;

    @Test
    void sharedNonceReleasesTheScalar() throws Exception {
        Poc4.ChildOut r = Poc4.child(Ed25519SharedNonceTest.class, ";dsa=Ed25519");
        Poc4.saveEvidence(getClass().getSimpleName(), r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("true", v.get("CONTROL_SIG1_VALID"), r.out());
        assertEquals("true", v.get("CONTROL_SIG2_VALID"), r.out());
        assertEquals("false", v.get("CONTROL_SAME_R"), r.out());
        // the same counter fault is now refused before the second signature exists
        assertEquals("true", v.get("FAULT_SIG1_VALID"), r.out());
        assertEquals("false", v.get("FAULT_SIG2_VALID"), r.out());
        assertEquals("false", v.get("FAULT_SAME_R"), r.out());
        assertEquals("false", v.get("FAULT_AREC_EQ_A"), r.out());
        assertEquals("true", v.get("REAL_SIG1_VALID"), r.out());
        assertEquals("false", v.get("REAL_SIG2_VALID"), r.out());
        assertEquals("false", v.get("REAL_SAME_R"), r.out());
    }

    private static final class World {
        SimTransport tx;
        Session4 session;
        byte[] encA;
        Applet applet;
    }

    private static final class SignPair {
        byte[] s1;
        byte[] s2;
        long n1;
        long n2;
    }

    public static void main(String[] args) {
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        Poc4.Site counterStore =
                Poc4.arrayStoreAfter(
                        "org.qntx.card.Ed25519", "inc", java.lang.classfile.Opcode.IADD, 1);
        System.out.println(
                "SITE=" + counterStore.key() + " (BASTORE of n[i] in n[i]++, Ed25519.inc)");
        System.out.println("NTH=" + NTH);
        byte[] rng = new byte[96];
        for (int i = 0; i < rng.length; i++) rng[i] = (byte) (0xB1 + i);
        System.out.println("RNG_FIXED_96=" + H4.hex(rng));

        // Control: constant-output generator for the whole run, no fault. The counter still
        // advances, so P10 holds: equal Zr alone does not repeat r.
        Rng.fix(rng);
        World control = setup();
        SignPair c = signPair(control);
        report("CONTROL", c, control.encA);
        System.out.println("CONTROL_N1=" + c.n1);
        System.out.println("CONTROL_N2=" + c.n2);

        // Faulted run: same constant-output generator; exactly one data fault, occurrence 2,
        // hits only the second begin and leaves N at the first signature's value.
        Rng.fix(rng);
        World faulted = setup();
        Fault.reset();
        Fault.armSite(counterStore.key(), NTH, Fault.SITE_SKIP);
        SignPair f = signPair(faulted);
        report("FAULT", f, faulted.encA);
        System.out.println("N1=" + f.n1);
        System.out.println("N2=" + f.n2);
        System.out.println("FAULT_N1=" + f.n1);
        System.out.println("FAULT_N2=" + f.n2);
        recover("FAULT", f, faulted.encA);

        // Same single fault with the real generator: N repeats, but Zr does not, so R does not.
        Fault.reset();
        Rng.reset();
        World real = setup();
        Fault.reset();
        Fault.armSite(counterStore.key(), NTH, Fault.SITE_SKIP);
        SignPair q = signPair(real);
        report("REAL", q, real.encA);
        System.out.println("REAL_N1=" + q.n1);
        System.out.println("REAL_N2=" + q.n2);
        Fault.reset();
        Rng.reset();
    }

    private static World setup() {
        World w = new World();
        Ca4 ca = Ca4.generate();
        w.tx = new SimTransport(ndef());
        w.applet = w.tx.card().applet(SimTransport.WALLET_AID);
        Card4 card = new Card4(w.tx);
        card.select();
        card.factoryInit();
        card.personalize(ca);
        byte[] ah = H4.accessHash(CODE, card.cardId());
        w.session = new Session4(w.tx);
        Session4.R4 open = w.session.open(ca.publicKey());
        Session4.R4 create = w.session.create(0x01, H4.cat(ah, SEED));
        Session4.R4 verify = w.session.verify(ah);
        System.out.println("SETUP_OPEN_SW=" + String.format("%04x", open.sw()));
        System.out.println("SETUP_CREATE_SW=" + String.format("%04x", create.sw()));
        System.out.println("SETUP_VERIFY_SW=" + String.format("%04x", verify.sw()));
        H4.Node node = H4.slip10Derive(SEED, PATH);
        w.encA = H4.ed25519Public(node.k());
        return w;
    }

    private static SignPair signPair(World w) {
        SignPair p = new SignPair();
        long[] n = new long[2];
        p.s1 = signEd(w, MSG1, n, 0);
        p.s2 = signEd(w, MSG2, n, 1);
        p.n1 = n[0];
        p.n2 = n[1];
        return p;
    }

    private static void report(String tag, SignPair p, byte[] encA) {
        boolean ok = p.s1 != null && p.s2 != null;
        System.out.println(
                tag + "_SIG1_VALID=" + (p.s1 != null && H4.ed25519Verify(encA, MSG1, p.s1)));
        System.out.println(
                tag + "_SIG2_VALID=" + (p.s2 != null && H4.ed25519Verify(encA, MSG2, p.s2)));
        boolean same =
                ok
                        && Arrays.equals(
                                Arrays.copyOfRange(p.s1, 0, 32), Arrays.copyOfRange(p.s2, 0, 32));
        System.out.println(tag + "_SAME_R=" + same);
        if (p.s1 != null) {
            System.out.println(tag + "_R1=" + H4.hex(Arrays.copyOfRange(p.s1, 0, 32)));
        }
        if (p.s2 != null) {
            System.out.println(tag + "_R2=" + H4.hex(Arrays.copyOfRange(p.s2, 0, 32)));
        }
    }

    private static void recover(String tag, SignPair p, byte[] encA) {
        if (p.s1 == null || p.s2 == null) {
            System.out.println(tag + "_AREC_EQ_A=false");
            return;
        }
        byte[] r1 = Arrays.copyOfRange(p.s1, 0, 32);
        BigInteger sv1 = H4.bigLe(Arrays.copyOfRange(p.s1, 32, 64));
        BigInteger sv2 = H4.bigLe(Arrays.copyOfRange(p.s2, 32, 64));
        BigInteger h1 = H4.bigLe(H4.sha512(r1, encA, MSG1)).mod(H4.L);
        BigInteger h2 = H4.bigLe(H4.sha512(r1, encA, MSG2)).mod(H4.L);
        BigInteger aRec =
                sv1.subtract(sv2).multiply(h1.subtract(h2).mod(H4.L).modInverse(H4.L)).mod(H4.L);
        byte[] aPub = H4.weiToEd25519(H4.weiMul(aRec, H4.GW));
        System.out.println(tag + "_AREC=" + H4.hex(H4.le32(aRec)));
        System.out.println(tag + "_AREC_EQ_A=" + Arrays.equals(aPub, encA));
    }

    private static byte[] signEd(World w, byte[] msg, long[] ctrs, int which) {
        Session4.R4 begin = w.session.raw(H4.cat(new byte[] {0x33, 0x00, 0x00}, H4.pathWire(PATH)));
        System.out.println("BEGIN_SW=" + String.format("%04x", begin.sw()));
        ctrs[which] = edCounter(w.applet);
        if (begin.data() == null || begin.data().length != 64) return null;
        byte[] encodeR = H4.weiToEd25519(H4.weiPoint(begin.data()));
        byte[] stream = H4.cat(encodeR, w.encA, msg);
        int off = 0;
        while (stream.length - off > 172) {
            int len = Math.min(236, stream.length - off - 172);
            Session4.R4 u =
                    w.session.raw(
                            H4.cat(
                                    new byte[] {0x33, 0x01, 0x00},
                                    Arrays.copyOfRange(stream, off, off + len)));
            System.out.println("UPDATE_SW=" + String.format("%04x", u.sw()));
            if (!u.ok()) return null;
            off += len;
        }
        Session4.R4 fin =
                w.session.raw(
                        H4.cat(
                                new byte[] {0x33, 0x02, 0x00},
                                H4.cat(
                                        Arrays.copyOfRange(stream, off, stream.length),
                                        H4.sha512(stream))));
        System.out.println("FIN_SW=" + String.format("%04x", fin.sw()));
        if (fin.data() == null || fin.data().length != 32) return null;
        return H4.cat(encodeR, fin.data());
    }

    private static long edCounter(Applet applet) {
        byte[] state = Internals.stateArray(applet);
        return ((long) (state[10] & 0xff) << 24)
                | ((long) (state[11] & 0xff) << 16)
                | ((long) (state[12] & 0xff) << 8)
                | (state[13] & 0xff);
    }

    private static byte[] ndef() {
        return H4.unhex("d1010c5402656e716e74782063617264");
    }
}
