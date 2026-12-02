// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

/**
 * Independent host-side crypto, written from spec/protocol.md; each method cites the section it
 * implements. BigInteger arithmetic only; BouncyCastle supplies Argon2id (the card tests use it
 * too) and serves as the cross-check oracle in HostSelfTest4.
 */
final class H5 {

    static final SecureRandom RND = new SecureRandom();

    private H5() {}

    // §1 conventions

    static byte[] unhex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return out;
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(2 * b.length);
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }

    static byte[] cat(byte[]... parts) {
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

    static byte[] u32(long v) { // §1: unsigned big-endian
        return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    static byte[] u16(int v) {
        return new byte[] {(byte) (v >>> 8), (byte) v};
    }

    static BigInteger big(byte[] b) { // int(b): big-endian unsigned (§1)
        return new BigInteger(1, b);
    }

    static BigInteger bigLe(byte[] b) { // int_le(b): little-endian unsigned (§1)
        byte[] r = b.clone();
        for (int i = 0, j = r.length - 1; i < j; i++, j--) {
            byte t = r[i];
            r[i] = r[j];
            r[j] = t;
        }
        return new BigInteger(1, r);
    }

    static byte[] be32(BigInteger v) { // 32-byte big-endian
        byte[] raw = v.toByteArray();
        byte[] out = new byte[32];
        int n = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - n, out, 32 - n, n);
        return out;
    }

    static byte[] le32(BigInteger v) { // §1: le32(x)
        byte[] out = be32(v);
        for (int i = 0, j = 31; i < j; i++, j--) {
            byte t = out[i];
            out[i] = out[j];
            out[j] = t;
        }
        return out;
    }

    static byte[] sha256(byte[]... parts) { // §1
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) d.update(p);
            return d.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] sha512(byte[]... parts) { // §1
        try {
            MessageDigest d = MessageDigest.getInstance("SHA-512");
            for (byte[] p : parts) d.update(p);
            return d.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] hmacSha512(byte[] key, byte[]... parts) { // §1: HMAC-SHA512 (RFC 2104)
        try {
            Mac m = Mac.getInstance("HmacSHA512");
            m.init(new SecretKeySpec(key, "HmacSHA512"));
            for (byte[] p : parts) m.update(p);
            return m.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] aes(byte[] key, byte[] block) { // §1: AES(K, X), one block
        try {
            Cipher c = Cipher.getInstance("AES/ECB/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
            return c.doFinal(block);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] cbc(byte[] key, byte[] iv, byte[] data, boolean encrypt) { // §1: CBC(K, IV, X)
        try {
            Cipher c = Cipher.getInstance("AES/CBC/NoPadding");
            c.init(
                    encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
                    new SecretKeySpec(key, "AES"),
                    new IvParameterSpec(iv));
            return c.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] dbl(byte[] b) { // §1/SP 800-38B: subkey doubling in GF(2^128), Rb = 0x87
        byte[] out = new byte[16];
        int carry = 0;
        for (int i = 15; i >= 0; i--) {
            int v = b[i] & 0xFF;
            out[i] = (byte) ((v << 1) | carry);
            carry = v >>> 7;
        }
        if (carry != 0) out[15] ^= 0x87;
        return out;
    }

    static byte[] cmac(byte[] key, byte[] msg) { // §1: CMAC(K, M), AES-CMAC SP 800-38B
        byte[] l = aes(key, new byte[16]);
        byte[] k1 = dbl(l);
        byte[] k2 = dbl(k1);
        int n = Math.max(1, (msg.length + 15) / 16);
        byte[] last = new byte[16];
        if (msg.length > 0 && msg.length % 16 == 0) {
            System.arraycopy(msg, msg.length - 16, last, 0, 16);
            for (int i = 0; i < 16; i++) last[i] ^= k1[i];
        } else {
            int off = 16 * (n - 1);
            System.arraycopy(msg, off, last, 0, msg.length - off);
            last[msg.length - off] = (byte) 0x80;
            for (int i = 0; i < 16; i++) last[i] ^= k2[i];
        }
        byte[] state = new byte[16];
        for (int i = 0; i < n - 1; i++) {
            for (int j = 0; j < 16; j++) state[j] ^= msg[16 * i + j];
            state = aes(key, state);
        }
        for (int j = 0; j < 16; j++) state[j] ^= last[j];
        return aes(key, state);
    }

    static byte[] m2(byte[] data) { // §1: ISO/IEC 9797-1 padding method 2
        int padded = 16 * (data.length / 16 + 1);
        byte[] out = Arrays.copyOf(data, padded);
        out[data.length] = (byte) 0x80;
        return out;
    }

    static byte[] unM2(byte[] data) { // §1: removes M2 padding, null on failure
        if (data == null || data.length == 0 || data.length % 16 != 0) return null;
        int i = data.length - 1;
        while (i >= 0 && data[i] == 0) i--;
        if (i < 0 || data[i] != (byte) 0x80 || data.length - 1 - i > 15) return null;
        return Arrays.copyOf(data, i);
    }

    static byte[] kdf(byte[] z, byte[] label, byte[] ctx, int len) { // §1: SP 800-56C option 1
        if (len > 64) throw new IllegalArgumentException("len ≤ 64");
        byte[] out = new byte[len];
        for (int i = 0; i < (len + 31) / 32; i++) {
            byte[] h = sha256(u32(i + 1), z, label, ctx);
            System.arraycopy(h, 0, out, 32 * i, Math.min(32, len - 32 * i));
        }
        return out;
    }

    static byte[] kdf108(byte[] key, byte[] label, byte[] ctx) { // §1: SP 800-108r1, r = 8
        byte[] suffix = cat(new byte[] {0x00}, ctx, new byte[] {0x01, 0x00});
        return cat(
                cmac(key, cat(new byte[] {0x01}, label, suffix)),
                cmac(key, cat(new byte[] {0x02}, label, suffix)));
    }

    // secp256k1 (§1: SEC 2 v2 §2.4.1)

    static final BigInteger P =
            new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16);
    static final BigInteger N =
            new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);
    static final BigInteger GX =
            new BigInteger("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16);
    static final BigInteger GY =
            new BigInteger("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16);

    /** Affine point on a short-Weierstrass curve; {@code null} is the point at infinity. */
    record Pt(BigInteger x, BigInteger y) {}

    private static Pt add(Pt a, Pt b, BigInteger p, BigInteger curveA) {
        if (a == null) return b;
        if (b == null) return a;
        if (a.x().equals(b.x())) {
            if (!a.y().equals(b.y()) || a.y().signum() == 0) return null;
            BigInteger m =
                    a.x().multiply(a.x())
                            .multiply(BigInteger.valueOf(3))
                            .add(curveA)
                            .multiply(a.y().shiftLeft(1).modInverse(p))
                            .mod(p);
            BigInteger x = m.multiply(m).subtract(a.x().shiftLeft(1)).mod(p);
            return new Pt(x, m.multiply(a.x().subtract(x)).subtract(a.y()).mod(p));
        }
        BigInteger m =
                b.y().subtract(a.y()).multiply(b.x().subtract(a.x()).mod(p).modInverse(p)).mod(p);
        BigInteger x = m.multiply(m).subtract(a.x()).subtract(b.x()).mod(p);
        return new Pt(x, m.multiply(a.x().subtract(x)).subtract(a.y()).mod(p));
    }

    private static Pt mul(BigInteger k, Pt base, BigInteger p, BigInteger curveA) {
        Pt r = null;
        for (int i = k.bitLength() - 1; i >= 0; i--) {
            r = add(r, r, p, curveA);
            if (k.testBit(i)) r = add(r, base, p, curveA);
        }
        return r;
    }

    static final Pt G = new Pt(GX, GY);

    static Pt k1Mul(BigInteger k, Pt base) { // scalar multiplication on secp256k1
        return mul(k.mod(N), base, P, BigInteger.ZERO);
    }

    static Pt k1Add(Pt a, Pt b) {
        return add(a, b, P, BigInteger.ZERO);
    }

    static boolean k1OnCurve(Pt q) { // §9.14 step 6: y² ≡ x³ + 7 (mod p)
        return q.x().signum() >= 0
                && q.x().compareTo(P) < 0
                && q.y().signum() >= 0
                && q.y().compareTo(P) < 0
                && q.y().multiply(q.y())
                        .mod(P)
                        .equals(
                                q.x().multiply(q.x())
                                        .multiply(q.x())
                                        .add(BigInteger.valueOf(7))
                                        .mod(P));
    }

    static Pt k1Parse(byte[] uncompressed65) { // 0x04 ‖ x ‖ y, validated, null on failure
        if (uncompressed65 == null || uncompressed65.length != 65 || uncompressed65[0] != 0x04) {
            return null;
        }
        Pt q =
                new Pt(
                        big(Arrays.copyOfRange(uncompressed65, 1, 33)),
                        big(Arrays.copyOfRange(uncompressed65, 33, 65)));
        return k1OnCurve(q) ? q : null;
    }

    static byte[] k1Uncompress(Pt q) {
        return cat(new byte[] {0x04}, be32(q.x()), be32(q.y()));
    }

    static byte[] k1Compress(Pt q) { // §1: 0x02|0x03 ‖ x
        return cat(new byte[] {(byte) (q.y().testBit(0) ? 0x03 : 0x02)}, be32(q.x()));
    }

    static Pt k1Decompress(byte[] a) { // §10.5, null on any failure
        if (a == null || a.length != 33 || (a[0] != 0x02 && a[0] != 0x03)) return null;
        BigInteger x = big(Arrays.copyOfRange(a, 1, 33));
        if (x.compareTo(P) >= 0) return null;
        BigInteger z = x.multiply(x).multiply(x).add(BigInteger.valueOf(7)).mod(P);
        BigInteger y = z.modPow(P.add(BigInteger.ONE).shiftRight(2), P);
        if (!y.multiply(y).mod(P).equals(z)) return null;
        if (y.testBit(0) != ((a[0] & 1) != 0)) y = P.subtract(y);
        return new Pt(x, y);
    }

    static byte[] k1Ecdh(BigInteger priv, byte[] pub65) { // §8.1/§9.13: x-coordinate of priv·pub
        Pt q = k1Parse(pub65);
        if (q == null) return null;
        Pt r = k1Mul(priv, q);
        return r == null ? null : be32(r.x());
    }

    static byte[] ecdsaSign(BigInteger d, byte[] digest) { // §1 Sign(k, M) over e = int(digest)
        BigInteger e = big(digest);
        for (; ; ) {
            BigInteger k;
            do {
                k = new BigInteger(256, RND);
            } while (k.signum() <= 0 || k.compareTo(N) >= 0);
            Pt r = k1Mul(k, G);
            BigInteger rr = r.x().mod(N);
            if (rr.signum() == 0) continue;
            BigInteger s = k.modInverse(N).multiply(e.add(rr.multiply(d))).mod(N);
            if (s.signum() == 0) continue;
            return cat(be32(rr), be32(s));
        }
    }

    static boolean ecdsaVerify(Pt a, byte[] digest, byte[] sig) { // §1 Verify(A, M, sig)
        if (a == null || sig == null || sig.length != 64) return false;
        BigInteger r = big(Arrays.copyOfRange(sig, 0, 32));
        BigInteger s = big(Arrays.copyOfRange(sig, 32, 64));
        if (r.signum() <= 0 || r.compareTo(N) >= 0) return false;
        if (s.signum() <= 0 || s.compareTo(N) >= 0) return false;
        BigInteger w = s.modInverse(N);
        BigInteger e = big(digest);
        Pt x = k1Add(k1Mul(e.multiply(w).mod(N), G), k1Mul(r.multiply(w).mod(N), a));
        return x != null && x.x().mod(N).equals(r);
    }

    static boolean ecdsaVerify(byte[] pub, byte[] digest, byte[] sig) {
        Pt a = pub.length == 33 ? k1Decompress(pub) : k1Parse(pub);
        return ecdsaVerify(a, digest, sig);
    }

    static byte[] cardId(byte[] compressedA) { // §1: ID(A) = SHA-256(A)[0..16)
        return Arrays.copyOf(sha256(compressedA), 16);
    }

    static String shortId(byte[] cardId16) { // §1: XXXX-XXXX
        String h = hex(cardId16).toUpperCase();
        return h.substring(0, 4) + "-" + h.substring(4, 8);
    }

    // §7.1 access code

    static boolean validAccessCode(byte[] code) { // 6–64 printable ASCII
        if (code.length < 6 || code.length > 64) return false;
        for (byte c : code) if (c < 0x20 || c > 0x7E) return false;
        return true;
    }

    static byte[] accessHash(byte[] code, byte[] cardId) { // §7.1: Argon2id
        if (!validAccessCode(code)) throw new IllegalArgumentException("access code rules");
        byte[] salt =
                cat(
                        "qntx-card/v1/access".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                        cardId);
        Argon2Parameters params =
                new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                        .withSalt(salt)
                        .withMemoryAsKB(65536)
                        .withIterations(3)
                        .withParallelism(4)
                        .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                        .build();
        Argon2BytesGenerator g = new Argon2BytesGenerator();
        g.init(params);
        byte[] out = new byte[32];
        g.generateBytes(code, out);
        return out;
    }

    // §10.1 seed storage

    static byte[] wrapKeys(byte[] wrapKey, byte[] accessHash) { // §10.1/§7.2: K_enc ‖ K_mac
        return kdf108(wrapKey, ascii("qntx-card/v1/wrap"), accessHash);
    }

    static byte[] fingerprint(byte[] seed) { // §10.1 fp
        return sha256(ascii("qntx-card/v1/fingerprint"), seed);
    }

    static byte[] wrapSeed(byte[] wrapKey, byte[] accessHash, byte[] seed) { // §10.1 ct ‖ tag
        byte[] km = wrapKeys(wrapKey, accessHash);
        byte[] kEnc = Arrays.copyOfRange(km, 0, 16);
        byte[] kMac = Arrays.copyOfRange(km, 16, 32);
        byte[] ct = cbc(kEnc, new byte[16], seed, true);
        return cat(ct, cmac(kMac, ct));
    }

    static byte[] unwrapSeed(byte[] wrapKey, byte[] accessHash, byte[] ct, byte[] tag) {
        // §10.1/§7.2: null on MAC mismatch
        byte[] km = wrapKeys(wrapKey, accessHash);
        byte[] kEnc = Arrays.copyOfRange(km, 0, 16);
        byte[] kMac = Arrays.copyOfRange(km, 16, 32);
        if (!Arrays.equals(cmac(kMac, ct), tag)) return null;
        return cbc(kEnc, new byte[16], ct, false);
    }

    static byte[] ascii(String s) {
        return s.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    }

    // §10.2–10.3 BIP-32

    /** A BIP-32/SLIP-10 node: scalar (secp256k1) or raw 32-byte key (ed25519) + chain code. */
    record Node(byte[] k, byte[] c) {}

    static Node bip32Master(byte[] seed) { // §10.2: "Bitcoin seed"; null if invalid master
        byte[] i = hmacSha512(ascii("Bitcoin seed"), seed);
        BigInteger k = big(Arrays.copyOfRange(i, 0, 32));
        if (k.signum() <= 0 || k.compareTo(N) >= 0) return null;
        return new Node(Arrays.copyOfRange(i, 0, 32), Arrays.copyOfRange(i, 32, 64));
    }

    static Node bip32Child(Node parent, long index) { // §10.3 CKDpriv; null if invalid child
        byte[] data =
                index >= 0x80000000L
                        ? cat(new byte[] {0x00}, parent.k(), u32(index))
                        : cat(k1Compress(k1Mul(big(parent.k()), G)), u32(index));
        byte[] i = hmacSha512(parent.c(), data);
        BigInteger il = big(Arrays.copyOfRange(i, 0, 32));
        if (il.compareTo(N) >= 0) return null;
        BigInteger k = il.add(big(parent.k())).mod(N);
        if (k.signum() == 0) return null;
        return new Node(be32(k), Arrays.copyOfRange(i, 32, 64));
    }

    static Node bip32Derive(byte[] seed, long[] indices) { // null on invalid master or child
        Node n = bip32Master(seed);
        if (n == null) return null;
        for (long idx : indices) {
            n = bip32Child(n, idx);
            if (n == null) return null;
        }
        return n;
    }

    static Pt ckdPub(Pt parent, long index, byte[] il) { // BIP-32 CKDpub point step
        return k1Add(k1Mul(big(il), G), parent);
    }

    /** Standard BIP-32 CKDpub for a non-hardened index; null on invalid child. */
    static Node bip32ChildPub(byte[] parentCompressed, byte[] parentChain, long index) {
        if (index >= 0x80000000L) throw new IllegalArgumentException("hardened");
        byte[] i = hmacSha512(parentChain, cat(parentCompressed, u32(index)));
        BigInteger il = big(Arrays.copyOfRange(i, 0, 32));
        if (il.compareTo(N) >= 0) return null;
        Pt parent = k1Decompress(parentCompressed);
        if (parent == null) return null;
        Pt child = k1Add(k1Mul(il, G), parent);
        if (child == null) return null;
        return new Node(k1Compress(child), Arrays.copyOfRange(i, 32, 64));
    }

    // §10.4 SLIP-10 ed25519

    static Node slip10Master(byte[] seed) { // §10.2: "ed25519 seed"
        byte[] i = hmacSha512(ascii("ed25519 seed"), seed);
        return new Node(Arrays.copyOfRange(i, 0, 32), Arrays.copyOfRange(i, 32, 64));
    }

    static Node slip10Child(Node parent, long index) { // §10.4: hardened only
        if (index < 0x80000000L) throw new IllegalArgumentException("ed25519 needs hardened");
        byte[] i = hmacSha512(parent.c(), cat(new byte[] {0x00}, parent.k(), u32(index)));
        return new Node(Arrays.copyOfRange(i, 0, 32), Arrays.copyOfRange(i, 32, 64));
    }

    static Node slip10Derive(byte[] seed, long[] indices) {
        Node n = slip10Master(seed);
        for (long idx : indices) n = slip10Child(n, idx);
        return n;
    }

    // Wei25519 (§10.4)

    static final BigInteger Q =
            new BigInteger("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED", 16);
    static final BigInteger AW =
            new BigInteger("2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA984914A144", 16);
    static final BigInteger BW =
            new BigInteger("7B425ED097B425ED097B425ED097B425ED097B425ED097B4260B5E9C7710C864", 16);
    static final BigInteger L =
            new BigInteger("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED", 16);
    static final BigInteger A3 =
            new BigInteger("2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2451", 16);
    static final BigInteger CMAP =
            new BigInteger("70D9120B9F5FF9442D84F723FC03B0813A5E2C2EB482E57D3391FB5500BA81E7", 16);
    static final Pt GW =
            new Pt(
                    new BigInteger(
                            "2AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD245A", 16),
                    new BigInteger(
                            "20AE19A1B8A086B4E01EDD2C7748D14C923D4D7E6D7C61B229E9C5A27ECED3D9",
                            16));

    static Pt weiMul(BigInteger k, Pt base) { // §10.4: scalar reduced mod ℓ
        return mul(k.mod(L), base, Q, AW);
    }

    static Pt weiAdd(Pt a, Pt b) {
        return add(a, b, Q, AW);
    }

    static byte[] weiEncode(Pt w) { // §10.4 wire form: X(32) ‖ Y(32)
        return cat(be32(w.x()), be32(w.y()));
    }

    static Pt weiPoint(byte[] w64) {
        if (w64 == null || w64.length != 64) return null;
        Pt p = new Pt(big(Arrays.copyOfRange(w64, 0, 32)), big(Arrays.copyOfRange(w64, 32, 64)));
        return weiOnCurve(p) ? p : null;
    }

    static boolean weiOnCurve(Pt w) {
        return w.x().signum() >= 0
                && w.x().compareTo(Q) < 0
                && w.y().signum() >= 0
                && w.y().compareTo(Q) < 0
                && w.y().multiply(w.y())
                        .mod(Q)
                        .equals(
                                w.x().multiply(w.x())
                                        .multiply(w.x())
                                        .add(AW.multiply(w.x()))
                                        .add(BW)
                                        .mod(Q));
    }

    static byte[] weiToEd25519(Pt w) { // §10.4 map + RFC 8032 §5.1.2 encode
        BigInteger u = w.x().subtract(A3).mod(Q);
        BigInteger y =
                u.subtract(BigInteger.ONE).multiply(u.add(BigInteger.ONE).modInverse(Q)).mod(Q);
        BigInteger x = CMAP.multiply(u).multiply(w.y().modInverse(Q)).mod(Q);
        byte[] enc = le32(y);
        if (x.testBit(0)) enc[31] |= (byte) 0x80;
        return enc;
    }

    static Pt ed25519ToWei(byte[] enc) { // RFC 8032 §5.1.3 decode, mapped to Wei25519 (§10.4)
        if (enc == null || enc.length != 32) return null;
        byte[] le = enc.clone();
        boolean sign = (le[31] & 0x80) != 0;
        le[31] &= 0x7F;
        BigInteger y = bigLe(le);
        if (y.compareTo(Q) >= 0) return null;
        BigInteger d =
                new BigInteger(
                        "52036CEE2B6FFE738CC740797779E89800700A4D4141D8AB75EB4DCA135978A3", 16);
        BigInteger y2 = y.multiply(y).mod(Q);
        BigInteger xx =
                y2.subtract(BigInteger.ONE)
                        .multiply(d.multiply(y2).add(BigInteger.ONE).modInverse(Q))
                        .mod(Q);
        BigInteger x = xx.modPow(Q.add(BigInteger.valueOf(3)).shiftRight(3), Q);
        if (!x.multiply(x).mod(Q).equals(xx)) {
            x =
                    x.multiply(BigInteger.TWO.modPow(Q.subtract(BigInteger.ONE).shiftRight(2), Q))
                            .mod(Q);
            if (!x.multiply(x).mod(Q).equals(xx)) return null;
        }
        if (x.testBit(0) != sign) x = Q.subtract(x);
        if (x.signum() == 0) return null; // the identity and order-2 points have no Wei image
        try {
            BigInteger u =
                    BigInteger.ONE
                            .add(y)
                            .multiply(BigInteger.ONE.subtract(y).mod(Q).modInverse(Q))
                            .mod(Q);
            BigInteger wy = CMAP.multiply(u).multiply(x.modInverse(Q)).mod(Q);
            Pt w = new Pt(u.add(A3).mod(Q), wy);
            return weiOnCurve(w) ? w : null;
        } catch (ArithmeticException notInvertible) {
            return null;
        }
    }

    static BigInteger ed25519Scalar(byte[] sk32) { // §10.4: a = clamp(SHA-512(sk)[0..32))
        byte[] h = sha512(sk32);
        h[0] &= 0xF8;
        h[31] &= 0x3F;
        h[31] |= 0x40;
        return bigLe(Arrays.copyOfRange(h, 0, 32));
    }

    static byte[] ed25519Prefix(byte[] sk32) { // §10.4: prefix = SHA-512(sk)[32..64)
        return Arrays.copyOfRange(sha512(sk32), 32, 64);
    }

    static byte[] ed25519PublicWei(byte[] sk32) { // §10.4: W(A), A = (a mod ℓ)·G_W
        return weiEncode(weiMul(ed25519Scalar(sk32), GW));
    }

    static byte[] ed25519Public(byte[] sk32) { // RFC 8032 public key encoding of W(A)
        return weiToEd25519(weiPoint(ed25519PublicWei(sk32)));
    }

    static byte[] ed25519Nonce(byte[] zr, byte[] prefix, byte[] cardId, long counter) {
        // §12.3: r = int_le(SHA-512(label ‖ Zr ‖ prefix ‖ ID ‖ u32(N))) mod ℓ
        return le32(
                bigLe(sha512(ascii("qntx-card/v1/ed25519-nonce"), zr, prefix, cardId, u32(counter)))
                        .mod(L));
    }

    static boolean ed25519Verify(byte[] pubEnc, byte[] msg, byte[] sig) {
        // RFC 8032 §5.1.7, evaluated on Wei25519 per §10.4
        if (sig == null || sig.length != 64) return false;
        Pt a = ed25519ToWei(pubEnc);
        Pt r = ed25519ToWei(Arrays.copyOfRange(sig, 0, 32));
        if (a == null || r == null) return false;
        BigInteger s = bigLe(Arrays.copyOfRange(sig, 32, 64));
        if (s.compareTo(L) >= 0) return false;
        BigInteger k = bigLe(sha512(Arrays.copyOfRange(sig, 0, 32), pubEnc, msg)).mod(L);
        Pt lhs = weiMul(s, GW);
        Pt rhs = weiAdd(r, weiMul(k, a));
        return lhs != null && lhs.equals(rhs);
    }

    // §12.2 BIP-340 + tweaks

    static byte[] taggedHash(String tag, byte[]... parts) { // BIP-340 TaggedHash
        byte[] th = sha256(ascii(tag));
        byte[][] all = new byte[parts.length + 2][];
        all[0] = th;
        all[1] = th;
        System.arraycopy(parts, 0, all, 2, parts.length);
        return sha256(all);
    }

    static Pt bip340LiftX(byte[] pubX) { // BIP-340 lift_x; null on failure
        if (pubX == null || pubX.length != 32) return null;
        BigInteger x = big(pubX);
        if (x.compareTo(P) >= 0) return null;
        BigInteger c = x.multiply(x).multiply(x).add(BigInteger.valueOf(7)).mod(P);
        BigInteger y = c.modPow(P.add(BigInteger.ONE).shiftRight(2), P);
        if (!y.multiply(y).mod(P).equals(c)) return null;
        if (y.testBit(0)) y = P.subtract(y);
        return new Pt(x, y);
    }

    static boolean bip340Verify(byte[] pubX, byte[] msg32, byte[] sig) {
        // BIP-340 Verify; pubX is x(P), sig = R_x ‖ s (§12.2 output)
        if (sig == null || sig.length != 64 || msg32 == null) return false;
        Pt p = bip340LiftX(pubX);
        if (p == null) return false;
        BigInteger r = big(Arrays.copyOfRange(sig, 0, 32));
        BigInteger s = big(Arrays.copyOfRange(sig, 32, 64));
        if (r.compareTo(P) >= 0 || s.compareTo(N) >= 0) return false;
        BigInteger e =
                big(taggedHash(
                                "BIP0340/challenge",
                                Arrays.copyOfRange(sig, 0, 32),
                                be32(p.x()),
                                msg32))
                        .mod(N);
        Pt rp = k1Add(k1Mul(s, G), k1Mul(N.subtract(e).mod(N), p));
        if (rp == null) return false;
        return !rp.y().testBit(0) && rp.x().equals(r);
    }

    static byte[] bip340Sign(BigInteger d0, byte[] msg32, byte[] aux32) {
        // BIP-340 Default Signing
        Pt p = k1Mul(d0, G);
        BigInteger d = p.y().testBit(0) ? N.subtract(d0) : d0;
        byte[] px = be32(p.x());
        byte[] t = be32(d);
        byte[] rand = taggedHash("BIP0340/aux", aux32);
        for (int i = 0; i < 32; i++) t[i] ^= rand[i];
        BigInteger k0 = big(taggedHash("BIP0340/nonce", t, px, msg32)).mod(N);
        if (k0.signum() == 0) throw new IllegalStateException("zero nonce");
        Pt r = k1Mul(k0, G);
        BigInteger k = r.y().testBit(0) ? N.subtract(k0) : k0;
        BigInteger e = big(taggedHash("BIP0340/challenge", be32(r.x()), px, msg32)).mod(N);
        return cat(be32(r.x()), be32(k.add(e.multiply(d)).mod(N)));
    }

    static BigInteger bip340TweakSecret(BigInteger d0, byte[] tweak32) {
        // §12.2: d = (d₀' + t) mod n after the even-y negation; null on d = 0
        Pt p = k1Mul(d0, G);
        BigInteger d = p.y().testBit(0) ? N.subtract(d0) : d0;
        BigInteger t = big(tweak32);
        if (t.compareTo(N) >= 0) throw new IllegalArgumentException("tweak ≥ n");
        BigInteger out = d.add(t).mod(N);
        return out.signum() == 0 ? null : out;
    }

    static byte[] bip340TweakPubX(BigInteger d0, byte[] tweak32) {
        // §12.2: x(Q), Q = P_even + t·G (independent of d)
        Pt p = k1Mul(d0, G);
        if (p.y().testBit(0)) p = new Pt(p.x(), P.subtract(p.y()));
        BigInteger t = big(tweak32);
        if (t.compareTo(N) >= 0) throw new IllegalArgumentException("tweak ≥ n");
        Pt q = t.signum() == 0 ? p : k1Add(p, k1Mul(t, G));
        if (q == null) return null;
        return be32(q.x());
    }

    // §9.2 paths

    static long[] parsePath(String path) { // "m/44'/501'/0'" → indices (' = hardened)
        if (path.equals("m")) return new long[0];
        if (!path.startsWith("m/")) throw new IllegalArgumentException("path");
        String[] parts = path.substring(2).split("/");
        long[] out = new long[parts.length];
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i];
            boolean hard = p.endsWith("'");
            if (hard) p = p.substring(0, p.length() - 1);
            long v = Long.parseLong(p);
            out[i] = hard ? v + 0x80000000L : v;
        }
        return out;
    }

    static byte[] pathWire(long[] indices) { // §9.2: depth ‖ u32(i₁) ‖ …
        byte[] out = new byte[1 + 4 * indices.length];
        out[0] = (byte) indices.length;
        for (int i = 0; i < indices.length; i++) {
            System.arraycopy(u32(indices[i]), 0, out, 1 + 4 * i, 4);
        }
        return out;
    }
}
