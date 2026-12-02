// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import java.math.BigInteger;
import java.util.Arrays;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/** Shared host-side recovery and forgery oracles of the review5 secret-release PoCs. */
final class SecretLeak5 {

    static final long HARD = PublicTree5.HARD;
    static final long[] ED_ACCOUNT = PublicTree5.ED_ACCOUNT;
    static final long[] BIP86_LEAF = {HARD + 86, HARD, HARD, 0, 0};
    static final byte[] MESSAGE = H5.ascii("review5 secret-release forgery");

    private SecretLeak5() {}

    static boolean eq(byte[] a, byte[] b) {
        return a != null && b != null && Arrays.equals(a, b);
    }

    static byte[] slice(byte[] a, int off, int len) {
        return a == null || a.length < off + len ? null : Arrays.copyOfRange(a, off, off + len);
    }

    static byte[] edPublicEncFromWei(byte[] wei64) {
        return H5.weiToEd25519(H5.weiPoint(wei64));
    }

    /** RFC 8032 signing with the original SLIP-10 key bytes as the Ed25519 seed. */
    static byte[] bcEdSign(byte[] seed32, byte[] msg) {
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, new Ed25519PrivateKeyParameters(seed32, 0));
        signer.update(msg, 0, msg.length);
        return signer.generateSignature();
    }

    static boolean bcEdVerify(byte[] pubEnc, byte[] msg, byte[] sig) {
        Ed25519Signer verifier = new Ed25519Signer();
        verifier.init(false, new Ed25519PublicKeyParameters(pubEnc, 0));
        verifier.update(msg, 0, msg.length);
        return verifier.verifySignature(sig);
    }

    /**
     * A mathematical Ed25519 forgery from the scalar a alone: choose r, compute R and k exactly as
     * RFC 8032 verification expects, then S = r + k·a. The original key bytes/prefix are not
     * needed.
     */
    static byte[] edForgeFromScalar(BigInteger a, byte[] pubEnc, byte[] msg) {
        BigInteger r;
        do {
            r = new BigInteger(256, H5.RND).mod(H5.L);
        } while (r.signum() == 0);
        byte[] rEnc = H5.weiToEd25519(H5.weiMul(r, H5.GW));
        BigInteger k = H5.bigLe(H5.sha512(rEnc, pubEnc, msg)).mod(H5.L);
        BigInteger s = r.add(k.multiply(a)).mod(H5.L);
        return H5.cat(rEnc, H5.le32(s));
    }

    static int mode(String name) {
        return switch (name) {
            case "ZERO" -> org.qntx.card.sim.Fault.SITE_ZERO;
            case "ONES" -> org.qntx.card.sim.Fault.SITE_ONES;
            case "FLIP1" -> org.qntx.card.sim.Fault.SITE_FLIP;
            default -> throw new IllegalArgumentException(name);
        };
    }

    static String modeLabel(int mode) {
        return switch (mode) {
            case org.qntx.card.sim.Fault.SITE_ZERO -> "ZERO";
            case org.qntx.card.sim.Fault.SITE_ONES -> "ONES";
            case org.qntx.card.sim.Fault.SITE_FLIP -> "FLIP1";
            default -> "M" + mode;
        };
    }
}
