// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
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

/**
 * Ed25519 finish output independence: a fault in one challenge reduction must not sign for the
 * wrong challenge, and a modular-reduction fault must not output a non-canonical scalar merely
 * because scalar multiplication is unchanged modulo ℓ.
 */
final class Ed25519FinishIndependenceTest {
    private static final int INS_SIGN_ED25519 = 0x33;

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void challengeAndCanonicalityFaultsAreRefused(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(Ed25519FinishIndependenceTest.class, "", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("9000", v.get("CONTROL_FINISH_SW"), r.out());
        assertEquals("6f00", v.get("CHALLENGE_FINISH_SW"), r.out());
        assertEquals("6f00", v.get("CANONICAL_FINISH_SW"), r.out());
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        // First selection-branch execution of the final scalar addition. Stream 4 makes the raw
        // sum exceed the group order, so skipping the conditional subtraction emits a noncanonical
        // but congruent scalar; only the exact-byte range check can refuse it. The §16 digest
        // comparison shifted the finish-path occurrence counts, and they differ by key semantics
        // the identity draw made it vary between runs, so it is fixed below.
        // reproducible card identities: the nonce input ID(A) comes from genKeyPair, whose
        // jcardsim generator is otherwise seeded from the host — and the occurrence count of the
        // data-dependent reduction branch depends on r
        System.setProperty("qntx.sim.keygenSeed", "qntx-ed25519-finish-independence");
        // With the identity fixed the occurrence is stable and equal in both key semantics
        // (scan 200–262: 231 is the accepted canonical execution, 232 the first refusal).
        caseRun("CANONICAL", "ModArith.addMod#b3", 232, Fault.SITE_TAKE);
        caseRun("CONTROL", null, 0, 0);
        // The SD sweep row Bytes.reverse#b1 occurrence 199. The duplicated reduction is after
        // the original reverse, so this occurrence still names the first challenge reduction.
        caseRun("CHALLENGE", "Bytes.reverse#b1", 199, Fault.SITE_TAKE);
        System.out.println("COMPLETE=true");
    }

    private static void caseRun(String name, String site, int occurrence, int mode)
            throws Exception {
        Object[] f = GateSweepTest.loaded(new EmuMember());
        Card card = (Card) f[0];
        Session session = (Session) f[1];
        Rng.fix(rngBlock());
        byte[] wire = Paths.wire("m/44'/501'/0'/0'");
        byte[] stream = Crypto.sha512("qntx-sweep4/stream4".getBytes());
        stream = cat(stream, stream);
        if (site != null && !name.equals("CANONICAL")) {
            Fault.armSite(site, occurrence, mode);
        }
        int finish;
        byte[] sig = new byte[0];
        try {
            Response begin = Vecs.roundtrip(card, session, INS_SIGN_ED25519, 0, 0, wire);
            if (begin.sw() != 0x9000) {
                finish = begin.sw();
            } else {
                Vecs.roundtrip(card, session, INS_SIGN_ED25519, 1, 0, Arrays.copyOf(stream, 40));
                if (site != null && name.equals("CANONICAL")) {
                    Fault.armSite(site, occurrence, mode);
                }
                Response fr =
                        Vecs.roundtrip(
                                card,
                                session,
                                INS_SIGN_ED25519,
                                2,
                                0,
                                Vecs.ed25519Finish(
                                        Arrays.copyOfRange(stream, 0, 40),
                                        Arrays.copyOfRange(stream, 40, stream.length)));
                finish = fr.sw();
                sig = fr.data();
            }
        } finally {
            Fault.reset();
        }
        System.out.println(name + "_FINISH_SW=" + String.format("%04x", finish));
        System.out.println(name + "_S=" + hex(sig));
        System.out.println(name + "_CANON=" + canonicalLittleEndian(sig));
    }

    private static boolean canonicalLittleEndian(byte[] x) {
        if (x.length != 32) return false;
        byte[] be = x.clone();
        for (int i = 0, j = 31; i < j; i++, j--) {
            byte t = be[i];
            be[i] = be[j];
            be[j] = t;
        }
        java.math.BigInteger s = new java.math.BigInteger(1, be);
        java.math.BigInteger l =
                java.math.BigInteger.ONE
                        .shiftLeft(252)
                        .add(new java.math.BigInteger("27742317777372353535851937790883648493"));
        return s.compareTo(l) < 0;
    }

    private static String hex(byte[] x) {
        StringBuilder out = new StringBuilder();
        for (byte b : x) out.append(String.format("%02x", b));
        return out.toString();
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
