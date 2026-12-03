// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.real;

import java.math.BigInteger;
import org.bouncycastle.math.ec.ECPoint;
import org.qntx.card.host.Bip32;
import org.qntx.card.host.Crypto;
import org.qntx.card.host.Paths;
import org.qntx.card.tests.Vecs;

/** Host-side search for BIP-340 inputs whose internal and tweaked keys both have odd y. */
final class Bip340Parity {
    record Input(byte[] wire, byte[] tweak, String path, int last, int tweakValue) {}

    private Bip340Parity() {}

    /** depth u32 indices 0..depth−1, all non-hardened, except the searched last index. */
    private static byte[] wire(int depth, int last) {
        byte[] out = new byte[1 + 4 * depth];
        out[0] = (byte) depth;
        for (int i = 0; i < depth; i++) {
            long v = i == depth - 1 ? last : i;
            out[1 + 4 * i] = (byte) (v >>> 24);
            out[2 + 4 * i] = (byte) (v >>> 16);
            out[3 + 4 * i] = (byte) (v >>> 8);
            out[4 + 4 * i] = (byte) v;
        }
        return out;
    }

    /**
     * Searches the non-hardened last index from zero and a small positive tweak from one for y(P)
     * odd and y(Q) odd, where Q uses the even-Y internal key required by BIP-340.
     */
    static Input oddOddInput(int depth) {
        for (int last = 0; last < 1024; last++) {
            byte[] wire = wire(depth, last);
            String path = Paths.format(wire);
            byte[] pub = internalPoint(wire);
            if (!oddY(pub)) {
                continue;
            }
            ECPoint even = Crypto.DOMAIN.getCurve().decodePoint(pub).normalize().negate();
            for (int t = 1; t < 1024; t++) {
                ECPoint q = even.add(Crypto.G.multiply(BigInteger.valueOf(t))).normalize();
                if (q.getAffineYCoord().toBigInteger().testBit(0)) {
                    byte[] tweak = new byte[32];
                    tweak[28] = (byte) (t >>> 24);
                    tweak[29] = (byte) (t >>> 16);
                    tweak[30] = (byte) (t >>> 8);
                    tweak[31] = (byte) t;
                    return new Input(wire, tweak, path, last, t);
                }
            }
        }
        throw new IllegalStateException("no odd/odd parity input found for depth " + depth);
    }

    /** The leaf internal key point, uncompressed, recomputed from the input path. */
    private static byte[] internalPoint(byte[] wire) {
        return Crypto.decompress(Bip32.derive(Vecs.seed(), Paths.format(wire)).publicKey());
    }

    /** True when the leaf internal key P of {@code input} has odd y. */
    static boolean internalYOdd(Input input) {
        return oddY(internalPoint(input.wire()));
    }

    /** True when Q = evenY(P) + t·G of {@code input} has odd y. */
    static boolean tweakedYOdd(Input input) {
        ECPoint p = Crypto.DOMAIN.getCurve().decodePoint(internalPoint(input.wire())).normalize();
        if (p.getAffineYCoord().toBigInteger().testBit(0)) {
            p = p.negate();
        }
        ECPoint q = p.add(Crypto.G.multiply(new BigInteger(1, input.tweak()))).normalize();
        return q.getAffineYCoord().toBigInteger().testBit(0);
    }

    private static boolean oddY(byte[] point65) {
        return (point65[64] & 1) != 0;
    }
}
