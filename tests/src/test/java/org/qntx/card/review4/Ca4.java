// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import java.math.BigInteger;

/** A standalone test CA: a secp256k1 key pair that issues §5.2 certificates. */
final class Ca4 {

    private final BigInteger caPrivate;
    private final byte[] caPublic; // uncompressed, 65 bytes

    Ca4(BigInteger caPrivate) {
        if (caPrivate.signum() <= 0 || caPrivate.compareTo(H4.N) >= 0) {
            throw new IllegalArgumentException("CA key outside [1, n−1]");
        }
        this.caPrivate = caPrivate;
        this.caPublic = H4.k1Uncompress(H4.k1Mul(caPrivate, H4.G));
    }

    static Ca4 generate() {
        BigInteger d;
        do {
            d = new BigInteger(256, H4.RND);
        } while (d.signum() <= 0 || d.compareTo(H4.N) >= 0);
        return new Ca4(d);
    }

    byte[] publicKey() { // 65-byte uncompressed anchor
        return caPublic.clone();
    }

    /** §5.2: cert = A ‖ Sign(caPrivate, "qntx-card/v1/cert" ‖ A). */
    byte[] issue(byte[] compressedA) {
        byte[] sig = H4.ecdsaSign(caPrivate, H4.sha256(H4.ascii("qntx-card/v1/cert"), compressedA));
        return H4.cat(compressedA, sig);
    }

    /** §5.2 host-side certificate check under this CA's public key. */
    boolean verify(byte[] cert) {
        if (cert == null || cert.length != 97) return false;
        byte[] a = java.util.Arrays.copyOfRange(cert, 0, 33);
        byte[] sig = java.util.Arrays.copyOfRange(cert, 33, 97);
        return H4.ecdsaVerify(
                H4.k1Parse(caPublic), H4.sha256(H4.ascii("qntx-card/v1/cert"), a), sig);
    }

    /** §14.2 PERSONALIZE command data: cert(97) ‖ caKey(65). */
    byte[] personalizeData(byte[] compressedA) {
        return H4.cat(issue(compressedA), caPublic);
    }
}
