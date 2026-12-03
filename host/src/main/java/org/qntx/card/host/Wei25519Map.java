// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.host;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * The host map of spec/protocol.md §10.4 from a Wei25519 point {@code W(P) = X(32) ‖ Y(32)} to the
 * RFC 8032 edwards25519 encoding: {@code u = X − A₃}, {@code y = (u−1)·(u+1)⁻¹}, {@code x =
 * c·u·Y⁻¹} (all mod {@code q}), then {@code le32(y)} with bit 255 = {@code x mod 2}.
 */
public final class Wei25519Map {
    private Wei25519Map() {}

    /**
     * The RFC 8032 encoding (32 bytes) of the point whose affine Wei25519 coordinates are {@code
     * wei64}.
     *
     * @throws IllegalArgumentException when {@code wei64} is not a Wei25519 point
     */
    public static byte[] encode(byte[] wei64) {
        if (wei64 == null || wei64.length != 64) {
            throw new IllegalArgumentException("W(P) must be 64 bytes");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(wei64, 0, 32));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(wei64, 32, 64));
        if (!Wei25519.onCurve(x, y)) {
            throw new IllegalArgumentException("not a Wei25519 point");
        }
        BigInteger q = Wei25519.Q;
        BigInteger u = x.subtract(Wei25519.A3).mod(q);
        BigInteger ey =
                u.subtract(BigInteger.ONE).multiply(u.add(BigInteger.ONE).modInverse(q)).mod(q);
        BigInteger ex = Wei25519.C.multiply(u).multiply(y.modInverse(q)).mod(q);
        byte[] be = ey.toByteArray();
        int skip = Math.max(0, be.length - 32);
        byte[] out = new byte[32];
        // le32(y): the 32 low big-endian bytes of y, reversed
        for (int i = skip; i < be.length; i++) {
            out[be.length - 1 - i] = be[i];
        }
        if (ex.testBit(0)) {
            out[31] |= (byte) 0x80;
        }
        return out;
    }

    /**
     * The card's exact Ed25519 stream equation on Wei25519: {@code S·G_W = R +
     * int_le(H(stream))·A}. {@code wR}/{@code wA} are the protocol's 64-byte Wei points and {@code
     * sLe32} the card's little-endian scalar output. This is the host oracle for streams that are
     * not already a well-formed RFC 8032 {@code encode(R) ‖ encode(A) ‖ M} transcript.
     */
    public static boolean verifyWei(byte[] wR, byte[] wA, byte[] stream, byte[] sLe32) {
        if (wR == null
                || wA == null
                || wR.length != 64
                || wA.length != 64
                || sLe32 == null
                || sLe32.length != 32) {
            return false;
        }
        try {
            org.bouncycastle.math.ec.ECPoint r = point(wR);
            org.bouncycastle.math.ec.ECPoint a = point(wA);
            BigInteger s = littleEndian(sLe32);
            if (s.compareTo(Wei25519.ORDER) >= 0) {
                return false;
            }
            BigInteger k = littleEndian(Crypto.sha512(stream)).mod(Wei25519.ORDER);
            org.bouncycastle.math.ec.ECPoint left = Wei25519.G.multiply(s).normalize();
            org.bouncycastle.math.ec.ECPoint right = r.add(a.multiply(k)).normalize();
            return left.equals(right);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static org.bouncycastle.math.ec.ECPoint point(byte[] w) {
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(w, 0, 32));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(w, 32, 64));
        if (!Wei25519.onCurve(x, y)) {
            throw new IllegalArgumentException("not a Wei25519 point");
        }
        return Wei25519.CURVE.createPoint(x, y);
    }

    private static BigInteger littleEndian(byte[] in) {
        byte[] be = in.clone();
        for (int i = 0, j = be.length - 1; i < j; i++, j--) {
            byte t = be[i];
            be[i] = be[j];
            be[j] = t;
        }
        return new BigInteger(1, be);
    }
}
