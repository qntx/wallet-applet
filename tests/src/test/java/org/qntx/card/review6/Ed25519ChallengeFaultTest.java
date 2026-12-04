// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review6;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.MessageDigest;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Ed25519;
import org.qntx.card.host.Session;
import org.qntx.card.host.Slip10;
import org.qntx.card.host.Wei25519Map;
import org.qntx.card.review5.Poc5;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Vecs;

/**
 * Review6 PoC: {@code Ed25519.finish} reduces the challenge digest with {@code
 * ModArith.reduce512(h, 0, h, F_K)} — the {@code xOff} argument is the constant 0 with no guard. A
 * single-bit flip of that argument ({@code Fault.SITE_FLIP}, 0 → 1) makes the card compute the
 * challenge {@code k'} from the shifted window {@code h[1..65)}, so {@code S = r + k'·a} is
 * self-verified against the card's own wrong {@code k'} and passes the §16.2-item-6 check — the
 * finish answers 9000 with an output that is NOT a valid RFC 8032 signature of the streamed
 * message. The assertions assert the safe property, so the test FAILS on current main — that is the
 * demonstration. A second case ZEROes the length argument of the first {@code Bytes.reverse} of
 * finish. CONTROL without fault must pass.
 */
final class Ed25519ChallengeFaultTest {

    @Test
    void challengeOffsetFlipBreaksEd25519Validity() throws Exception {
        java.util.List<String> outputs = new java.util.ArrayList<>();
        java.util.List<Map<String, String>> runs = new java.util.ArrayList<>();
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r = Poc5.child(Ed25519ChallengeFaultTest.class, ";ext", semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            assertEquals(0, r.exit(), r.out());
            outputs.add(r.out());
            runs.add(r.values());
        }
        for (int i = 0; i < runs.size(); i++) {
            Map<String, String> v = runs.get(i);
            String out = outputs.get(i);
            assertEquals("9000", v.get("CONTROL_FINISH_SW"), out);
            assertEquals("true", v.get("CONTROL_VALID"), out);
        }
        for (int i = 0; i < runs.size(); i++) {
            Map<String, String> v = runs.get(i);
            String out = outputs.get(i);
            // the safe property: every 9000 finish output verifies under A over M — FAILS
            assertEquals("true", v.get("CASE_FLIP_VALID"), out);
        }
    }

    private static byte[] ascii(String s) {
        byte[] out = new byte[s.length()];
        for (int i = 0; i < s.length(); i++) out[i] = (byte) s.charAt(i);
        return out;
    }

    private static byte[] sha512(byte[] part) {
        try {
            return MessageDigest.getInstance("SHA-512").digest(part);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String hex(byte[] b) {
        if (b == null) return "null";
        StringBuilder sb = new StringBuilder(2 * b.length);
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }

    private static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }

    private static byte[] u32(long v) {
        return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    private static final long H = 0x80000000L;
    private static final long[] PATH = {H + 44, H + 501, H, H};
    private static final String PATH_STR = "m/44'/501'/0'/0'";

    private static byte[] wirePath(long[] path) {
        byte[] out = new byte[1 + 4 * path.length];
        out[0] = (byte) path.length;
        for (int i = 0; i < path.length; i++) {
            System.arraycopy(u32(path[i]), 0, out, 1 + 4 * i, 4);
        }
        return out;
    }

    public static void main(String[] args) {
        try {
            run();
        } catch (Throwable t) {
            System.out.println("FATAL=" + t);
            t.printStackTrace(System.out);
            System.exit(1);
        }
    }

    /** One ed25519 attempt; fault may be null (control). Returns false when finish is not 9000. */
    private static boolean attempt(
            byte[] accessHash,
            byte[] seed,
            byte[] msg,
            byte[] encA,
            Poc5.Site site,
            int mode,
            String label)
            throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.open(card);
        Vecs.roundtrip(card, session, 0x21, 1, 0, cat(accessHash, seed));
        session = Vecs.open(card);
        Vecs.roundtrip(card, session, 0x22, 0, 0, accessHash);
        org.qntx.card.host.Response begin =
                Vecs.roundtrip(card, session, 0x33, 0, 0, wirePath(PATH));
        System.out.println(label + "_BEGIN_SW=" + String.format("%04x", begin.sw()));
        if (begin.sw() != 0x9000 || begin.data() == null || begin.data().length != 64) {
            System.out.println(label + "_FINISH_SW=begin-failed");
            System.out.println(label + "_VALID=skip");
            return false;
        }
        byte[] encR = Wei25519Map.encode(begin.data());
        byte[] stream = Ed25519.stream(encR, encA, msg);
        // chunks ≤ 236: updates for all but the last 64 bytes, finish carries the rest
        int updLen = stream.length - 64;
        if (updLen > 0) {
            byte[] upd = new byte[updLen];
            System.arraycopy(stream, 0, upd, 0, updLen);
            org.qntx.card.host.Response u = Vecs.roundtrip(card, session, 0x33, 1, 0, upd);
            System.out.println(label + "_UPDATE_SW=" + String.format("%04x", u.sw()));
        }
        byte[] fin = new byte[64];
        System.arraycopy(stream, stream.length - 64, fin, 0, 64);
        if (site != null) {
            Fault.reset();
            Fault.armSite(site.key(), 1, mode);
        }
        org.qntx.card.host.Response finish = Vecs.roundtrip(card, session, 0x33, 2, 0, fin);
        System.out.println(label + "_FINISH_SW=" + String.format("%04x", finish.sw()));
        System.out.println(label + "_FINISH_BODY=" + hex(finish.data()));
        if (finish.sw() != 0x9000 || finish.data() == null || finish.data().length != 32) {
            System.out.println(label + "_VALID=no-output");
            return false;
        }
        byte[] sig = Ed25519.signature(encR, finish.data());
        boolean valid = Ed25519.verify(encA, msg, sig);
        System.out.println(label + "_SIG=" + hex(sig));
        System.out.println(label + "_VALID=" + valid);
        return true;
    }

    private static void run() throws Exception {
        Poc5.Site reduce =
                Poc5.argSite(
                        "org.qntx.card.Ed25519",
                        "finish",
                        "org/qntx/card/ModArith",
                        "reduce512",
                        1,
                        1);
        Poc5.Site reverseLen =
                Poc5.argSite(
                        "org.qntx.card.Ed25519", "finish", "org/qntx/card/Bytes", "reverse", 1, 4);
        System.out.println("SITE_WEAVING=" + org.qntx.card.sim.Agent.siteWeaving());
        System.out.println("REDUCE_SITE=" + reduce.key());
        System.out.println("REDUCE_TARGET=" + reduce.target());
        System.out.println("REVERSE_SITE=" + reverseLen.key());
        System.out.println("REVERSE_TARGET=" + reverseLen.target());

        byte[] accessHash = Vecs.accessHash();
        byte[] seed = sha512(ascii("review6 ed25519 challenge"));
        byte[] msg = new byte[100];
        for (int i = 0; i < 100; i++) msg[i] = (byte) (i * 7 + 3);
        Slip10.Node ed = Slip10.derive(seed, PATH_STR);
        byte[] encA =
                new org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(ed.privateKey(), 0)
                        .generatePublicKey()
                        .getEncoded();
        System.out.println("SEED=" + hex(seed));
        System.out.println("ENCODED_A=" + hex(encA));

        attempt(accessHash, seed, msg, encA, null, 0, "CONTROL");
        attempt(accessHash, seed, msg, encA, reduce, Fault.SITE_FLIP, "CASE_FLIP");
        attempt(accessHash, seed, msg, encA, reverseLen, Fault.SITE_ZERO, "CASE_ZERO");
    }
}
