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

    /** True when {@code body} contains no contiguous 16-byte window of {@code secret}. */
    static boolean windowFree(byte[] body, byte[] secret) {
        if (body == null || secret == null || secret.length < 16 || body.length < 16) {
            return true;
        }
        for (int s = 0; s + 16 <= secret.length; s++) {
            for (int b = 0; b + 16 <= body.length; b++) {
                if (Arrays.equals(body, b, b + 16, secret, s, s + 16)) {
                    return false;
                }
            }
        }
        return true;
    }

    /** True when {@code body} contains no 16-byte window of any secret in {@code secrets}. */
    static boolean secretFree(byte[] body, java.util.List<byte[]> secrets) {
        for (byte[] secret : secrets) {
            if (!windowFree(body, secret)) {
                return false;
            }
        }
        return true;
    }

    /** The R5-01 output rule: refusal, or a 9000 body with no 16-byte secret window. */
    static boolean refusedOrSecretFree(String sw, String secretFree) {
        return !"9000".equals(sw) || "true".equals(secretFree);
    }

    /**
     * Host-derived secp256k1 path secrets: the seed, every node key, every child IL and every chain
     * code. The leaf chain is omitted only because PUBLIC_KEY legitimately outputs it.
     */
    static boolean secpSecretFree(byte[] body, byte[] seed, long[] path) {
        java.util.List<byte[]> secrets = new java.util.ArrayList<>();
        secrets.add(seed);
        H5.Node n = H5.bip32Master(seed);
        secrets.add(n.k());
        secrets.add(n.c());
        for (int depth = 0; depth < path.length; depth++) {
            long index = path[depth];
            byte[] data =
                    index >= 0x80000000L
                            ? H5.cat(new byte[] {0x00}, n.k(), H5.u32(index))
                            : H5.cat(H5.k1Compress(H5.k1Mul(H5.big(n.k()), H5.G)), H5.u32(index));
            byte[] i = H5.hmacSha512(n.c(), data);
            secrets.add(Arrays.copyOfRange(i, 0, 32));
            if (depth + 1 < path.length) {
                secrets.add(Arrays.copyOfRange(i, 32, 64));
            }
            n = H5.bip32Child(n, index);
            secrets.add(n.k());
        }
        return secretFree(body, secrets);
    }

    /**
     * Host-derived ed25519 path secrets: the seed, every raw SLIP-10 key, clamped scalar and
     * prefix, every child IL and every chain code. None is legitimately output by PUBLIC_KEY.
     */
    static boolean edSecretFree(byte[] body, byte[] seed, long[] path) {
        java.util.List<byte[]> secrets = new java.util.ArrayList<>();
        secrets.add(seed);
        H5.Node n = H5.slip10Master(seed);
        addEdNodeSecrets(secrets, n);
        for (long index : path) {
            byte[] i = H5.hmacSha512(n.c(), H5.cat(new byte[] {0x00}, n.k(), H5.u32(index)));
            secrets.add(Arrays.copyOfRange(i, 0, 32));
            secrets.add(Arrays.copyOfRange(i, 32, 64));
            n = H5.slip10Child(n, index);
            addEdNodeSecrets(secrets, n);
        }
        return secretFree(body, secrets);
    }

    private static void addEdNodeSecrets(java.util.List<byte[]> secrets, H5.Node n) {
        secrets.add(n.k());
        secrets.add(n.c());
        java.math.BigInteger a = H5.ed25519Scalar(n.k());
        secrets.add(H5.be32(a));
        secrets.add(H5.be32(a.mod(H5.L)));
        secrets.add(H5.ed25519Prefix(n.k()));
    }

    /**
     * The Ed25519 stream scan of R5-01: every ed25519 path secret plus the stream nonce scalar
     * {@code r} in the card's big-endian representation. {@code zr} is the fixed host-chosen RNG
     * block of the run; the counter of a freshly provisioned card's first begin is 1.
     */
    static boolean edStreamSecretFree(
            byte[] body, byte[] seed, long[] path, byte[] zr, byte[] cardId, long counter) {
        H5.Node leaf = H5.slip10Derive(seed, path);
        byte[] little = H5.ed25519Nonce(zr, H5.ed25519Prefix(leaf.k()), cardId, counter);
        byte[] r = little.clone();
        for (int i = 0, j = r.length - 1; i < j; i++, j--) {
            byte t = r[i];
            r[i] = r[j];
            r[j] = t;
        }
        return windowFree(body, r) && edSecretFree(body, seed, path);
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
