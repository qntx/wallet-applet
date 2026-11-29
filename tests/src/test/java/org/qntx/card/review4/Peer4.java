// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * An emulated genuine card for the §11 transfer: an identity key certified under a {@link Ca4} and
 * a link key. Offers (§9.12), export heads (§9.13 source) and import heads (§9.13 target) are
 * computed exactly as a card would, so a real card under test accepts them.
 */
final class Peer4 {

    /** The 129-byte head the source card answers to EXPORT P1 = 00 plus its transfer keys. */
    record ExportHead(byte[] e65, byte[] sigS, byte[] kTe, byte[] kTm) {}

    private final BigInteger idPrivate;
    private final BigInteger linkPrivate;
    private final byte[] a; // compressed identity
    private final byte[] cert;
    private final byte[] lk; // uncompressed link public key

    Peer4(Ca4 ca, BigInteger idPrivate, BigInteger linkPrivate) {
        this.idPrivate = idPrivate;
        this.linkPrivate = linkPrivate;
        a = H4.k1Compress(H4.k1Mul(idPrivate, H4.G));
        cert = ca.issue(a);
        lk = H4.k1Uncompress(H4.k1Mul(linkPrivate, H4.G));
    }

    static Peer4 generate(Ca4 ca) {
        return new Peer4(ca, scalar(), scalar());
    }

    private static BigInteger scalar() {
        BigInteger d;
        do {
            d = new BigInteger(256, H4.RND);
        } while (d.signum() <= 0 || d.compareTo(H4.N) >= 0);
        return d;
    }

    byte[] identity() {
        return a.clone();
    }

    byte[] cardId() {
        return H4.cardId(a);
    }

    byte[] cert() {
        return cert.clone();
    }

    byte[] linkPublic() {
        return lk.clone();
    }

    /** §9.12: OFFER response, LK(65) ‖ Sign(idKey, "qntx-card/v1/offer" ‖ LK)(64). */
    byte[] offer() {
        byte[] sig = H4.ecdsaSign(idPrivate, H4.sha256(H4.ascii("qntx-card/v1/offer"), lk));
        return H4.cat(lk, sig);
    }

    /**
     * §9.13 P1 = 00 as the source: given the target's cert and offer key, returns E and sig_S and
     * the derived transfer keys. {@code fixedE} may be null for a fresh scalar.
     */
    ExportHead exportHead(byte[] certT, byte[] lkT, BigInteger fixedE) {
        byte[] aT = Arrays.copyOfRange(certT, 0, 33);
        BigInteger e = fixedE != null ? fixedE : scalar();
        byte[] e65 = H4.k1Uncompress(H4.k1Mul(e, H4.G));
        byte[] m = H4.cat(H4.ascii("qntx-card/v1/export"), a, aT, lkT, e65);
        byte[] th = H4.sha256(m);
        byte[] sigS = H4.ecdsaSign(idPrivate, th);
        byte[] z = H4.k1Ecdh(e, lkT);
        byte[] keys = H4.kdf(z, H4.ascii("qntx-card/v1/kdf-transfer"), th, 32);
        return new ExportHead(
                e65, sigS, Arrays.copyOfRange(keys, 0, 16), Arrays.copyOfRange(keys, 16, 32));
    }

    /**
     * §9.14 P1 = 00 as the target: given the sender's compressed identity and E, derives the
     * transfer keys from Z = x(l·E) and TH of M = "qntx-card/v1/export" ‖ A_S ‖ A ‖ LK ‖ E.
     */
    byte[] importKeys(byte[] aS, byte[] e65) {
        byte[] m = H4.cat(H4.ascii("qntx-card/v1/export"), aS, a, lk, e65);
        byte[] th = H4.sha256(m);
        byte[] z = H4.k1Ecdh(linkPrivate, e65);
        byte[] keys = H4.kdf(z, H4.ascii("qntx-card/v1/kdf-transfer"), th, 32);
        return keys;
    }

    /** §9.13 P1 = 01 payload: origin(1) ‖ seed(64) ‖ accessHash_T(32) ‖ c(1) ‖ ID₁…ID_c. */
    record Payload(byte[] origin, byte[] seed, byte[] accessHashT, byte[] memberIds) {}

    /** §9.13 P1 = 01: seal a payload under transfer keys → ct ‖ tag. */
    static byte[] seal(byte[] payload, byte[] kTe, byte[] kTm) {
        byte[] ct = H4.cbc(kTe, new byte[16], H4.m2(payload), true);
        return H4.cat(ct, H4.cmac(kTm, ct));
    }

    /** §9.14 P1 = 01: open ct ‖ tag under transfer keys → payload, or null on MAC/pad failure. */
    static byte[] unseal(byte[] sealed, byte[] kTe, byte[] kTm) {
        byte[] ct = Arrays.copyOf(sealed, sealed.length - 16);
        byte[] tag = Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length);
        if (!Arrays.equals(H4.cmac(kTm, ct), tag)) return null;
        return H4.unM2(H4.cbc(kTe, new byte[16], ct, false));
    }

    /** §9.13 P1 = 01 payload parsed into fields; null on a malformed payload. */
    static Payload payloadFields(byte[] payload) {
        if (payload == null || payload.length < 98 || (payload.length - 98) % 16 != 0) return null;
        int c = payload[97] & 0xFF;
        if (payload.length != 98 + 16 * c) return null;
        return new Payload(
                Arrays.copyOfRange(payload, 0, 1),
                Arrays.copyOfRange(payload, 1, 65),
                Arrays.copyOfRange(payload, 65, 97),
                Arrays.copyOfRange(payload, 98, payload.length));
    }
}
