// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review6;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Bip32;
import org.qntx.card.host.Bip340;
import org.qntx.card.host.Crypto;
import org.qntx.card.host.Session;
import org.qntx.card.review5.Poc5;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Vecs;

/**
 * Review6 PoC: the second parity test of {@code Bip340.sign} ({@code if (bit != 0)} on {@code
 * p[129] & 1}, which negates the tweaked scalar {@code h[0..32)} and {@code y(Q)} for BIP-340's
 * even-y signing) is a single conditional branch. Inverting it ({@code Fault.SITE_INVERT}) with a
 * seed/path/tweak chosen so that {@code y(P)} and {@code y(Q)} are both even makes the card sign
 * with {@code n − d} instead of {@code d} while self-verifying against the equally negated point —
 * the self-verification passes (it checks the card's own consistent equation), and the output is a
 * 9000 signature that is INVALID under BIP-340 for the expected x-only key {@code x(Q)}. The
 * assertions assert the safe property, so the test FAILS on current main — that is the
 * demonstration. CONTROL without the fault must pass.
 */
final class Bip340ParityBranchTest {

    private static final BigInteger N =
            new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);

    @Test
    void parityBranchInversionBreaksBip340Validity() throws Exception {
        java.util.List<String> outputs = new java.util.ArrayList<>();
        java.util.List<Map<String, String>> runs = new java.util.ArrayList<>();
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r = Poc5.child(Bip340ParityBranchTest.class, ";ext", semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            assertEquals(0, r.exit(), r.out());
            outputs.add(r.out());
            runs.add(r.values());
        }
        for (int i = 0; i < runs.size(); i++) {
            Map<String, String> v = runs.get(i);
            String out = outputs.get(i);
            assertEquals("9000", v.get("CONTROL_SW"), out);
            assertEquals("true", v.get("CONTROL_VALID"), out);
        }
        for (int i = 0; i < runs.size(); i++) {
            Map<String, String> v = runs.get(i);
            String out = outputs.get(i);
            // the safe property: every 9000 SIGN_BIP340 output verifies under x(Q) — FAILS
            assertEquals("true", v.get("CASE_VALID_XQ"), out);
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

    /** Path wire bytes: count ‖ big-endian indices, hardened bit set per element. */
    private static byte[] wirePath(long[] path) {
        byte[] out = new byte[1 + 4 * path.length];
        out[0] = (byte) path.length;
        for (int i = 0; i < path.length; i++) {
            System.arraycopy(u32(path[i]), 0, out, 1 + 4 * i, 4);
        }
        return out;
    }

    private static final long H = 0x80000000L;
    private static final long[] PATH = {H + 86, H, H, 0, 1}; // depth 5
    private static final String PATH_STR = "m/86'/0'/0'/0/1";

    private static byte[] pub(BigInteger d) {
        return Crypto.publicKey(d);
    }

    private static boolean oddY(byte[] pub65) {
        return (pub65[64] & 1) != 0;
    }

    /** The leaf scalar of a seed, requiring y(P) even — seeds iterated by counter. */
    private static Object[] evenSeed() {
        for (int i = 0; ; i++) {
            byte[] seed = sha512(ascii("review6 bip340 parity " + i));
            BigInteger d0 = new BigInteger(1, Bip32.derive(seed, PATH_STR).privateKey());
            if (!oddY(pub(d0))) {
                return new Object[] {seed, d0, i};
            }
        }
    }

    /** The smallest tweak t ≥ 1 with y(Q) even for Q = (d + t)·G (d already even-y). */
    private static Object[] evenTweak(BigInteger d) {
        for (long t = 1; ; t++) {
            BigInteger q = d.add(BigInteger.valueOf(t)).mod(N);
            if (!oddY(pub(q))) {
                byte[] tweak = new byte[32];
                for (int i = 0; i < 8; i++) tweak[24 + i] = (byte) (t >>> (56 - 8 * i));
                return new Object[] {tweak, BigInteger.valueOf(t)};
            }
            if (t > 100) throw new IllegalStateException("no even tweak found");
        }
    }

    /** The x-only even lift of x(Q): point with x = pub65[1..33) and even y. */
    private static org.bouncycastle.math.ec.ECPoint liftX(byte[] x32, boolean wantOdd) {
        org.bouncycastle.asn1.x9.X9ECParameters params =
                org.bouncycastle.crypto.ec.CustomNamedCurves.getByName("secp256k1");
        byte[] enc = new byte[33];
        enc[0] = (byte) (wantOdd ? 3 : 2);
        System.arraycopy(x32, 0, enc, 1, 32);
        return params.getCurve().decodePoint(enc).normalize();
    }

    /** tagged hash per BIP-340. */
    private static byte[] tagged(String tag, byte[] msg) {
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            byte[] th = MessageDigest.getInstance("SHA-256").digest(ascii(tag));
            d.update(th);
            d.update(th);
            d.update(msg);
            return d.digest();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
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

    private static void run() throws Exception {
        Poc5.Site site = Poc5.branchOnLocal("org.qntx.card.Bip340", "sign", 7, 2);
        System.out.println("SITE_WEAVING=" + org.qntx.card.sim.Agent.siteWeaving());
        System.out.println("BRANCH_SITE=" + site.key());
        System.out.println("BRANCH_TARGET=" + site.target());
        System.out.println(
                "BRANCH_NOTE=local slot 7 is `bit`; the second `if (bit != 0)` of Bip340.sign"
                        + " (bytecode ifeq after sipush 129;baload) — the y(Q) parity negation");

        byte[] accessHash = Vecs.accessHash();
        byte[] msg = sha256of(ascii("review6 bip340 message"));
        Object[] es = evenSeed();
        byte[] seed = (byte[]) es[0];
        BigInteger d0 = (BigInteger) es[1];
        Object[] et = evenTweak(d0);
        byte[] tweak = (byte[]) et[0];
        BigInteger t = (BigInteger) et[1];
        System.out.println("SEED_INDEX=" + es[2]);
        byte[] pubP = pub(d0);
        BigInteger d = d0; // y(P) even by construction
        BigInteger dq = d.add(t).mod(N);
        byte[] pubQ = pub(dq);
        byte[] xQ = Arrays.copyOfRange(pubQ, 1, 33);
        System.out.println("SEED=" + hex(seed));
        System.out.println("PATH=" + PATH_STR);
        System.out.println("TWEAK_INT=" + t);
        System.out.println("YP_ODD=" + oddY(pubP));
        System.out.println("YQ_ODD=" + oddY(pubQ));
        System.out.println("XQ=" + hex(xQ));

        byte[] data = cat(msg, tweak, wirePath(PATH));

        // CONTROL: unfaulted sign must be valid
        {
            Card card = Vecs.blankSelf();
            Session session = Vecs.open(card);
            Vecs.roundtrip(card, session, 0x21, 1, 0, cat(accessHash, seed));
            session = Vecs.open(card);
            Vecs.roundtrip(card, session, 0x22, 0, 0, accessHash);
            org.qntx.card.host.Response sig = Vecs.roundtrip(card, session, 0x32, 0, 0, data);
            boolean valid =
                    sig.data() != null
                            && sig.data().length == 64
                            && Bip340.verify(xQ, msg, sig.data());
            System.out.println("CONTROL_SW=" + String.format("%04x", sig.sw()));
            System.out.println("CONTROL_SIG=" + hex(sig.data()));
            System.out.println("CONTROL_VALID=" + valid);
        }

        // CASE: invert the second parity branch
        {
            Card card = Vecs.blankSelf();
            Session session = Vecs.open(card);
            Vecs.roundtrip(card, session, 0x21, 1, 0, cat(accessHash, seed));
            session = Vecs.open(card);
            Vecs.roundtrip(card, session, 0x22, 0, 0, accessHash);
            Fault.reset();
            Fault.armSite(site.key(), 1, Fault.SITE_INVERT);
            org.qntx.card.host.Response sig = Vecs.roundtrip(card, session, 0x32, 0, 0, data);
            boolean valid =
                    sig.data() != null
                            && sig.data().length == 64
                            && Bip340.verify(xQ, msg, sig.data());
            System.out.println("CASE_SW=" + String.format("%04x", sig.sw()));
            System.out.println("CASE_SIG=" + hex(sig.data()));
            System.out.println("CASE_VALID_XQ=" + valid);
            // the card's own equation: s·G − e·(−Q) == R with the negated point
            if (sig.data() != null && sig.data().length == 64) {
                org.bouncycastle.asn1.x9.X9ECParameters params =
                        org.bouncycastle.crypto.ec.CustomNamedCurves.getByName("secp256k1");
                byte[] rX = Arrays.copyOf(sig.data(), 32);
                BigInteger s = new BigInteger(1, sig.data(), 32, 32);
                byte[] challengeInput = cat(rX, xQ, msg);
                BigInteger e =
                        new BigInteger(1, tagged("BIP0340/challenge", challengeInput)).mod(N);
                org.bouncycastle.math.ec.ECPoint R = liftX(rX, false);
                org.bouncycastle.math.ec.ECPoint Qeven = liftX(xQ, false);
                org.bouncycastle.math.ec.ECPoint negQ = Qeven.negate();
                org.bouncycastle.math.ec.ECPoint lhs =
                        params.getG().multiply(s).subtract(negQ.multiply(e)).normalize();
                System.out.println("CASE_CARD_EQ_HOLDS=" + lhs.equals(R));
                // sanity: the same equation with +Q must NOT hold (that is the honest one)
                org.bouncycastle.math.ec.ECPoint lh2 =
                        params.getG().multiply(s).subtract(Qeven.multiply(e)).normalize();
                System.out.println("CASE_HONEST_EQ_HOLDS=" + lh2.equals(R));
            }
        }
    }

    private static byte[] sha256of(byte[] part) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(part);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
