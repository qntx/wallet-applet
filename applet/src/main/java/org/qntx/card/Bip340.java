// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.security.MessageDigest;

/**
 * SIGN_BIP340 (§9.10, §12.2): BIP-340 "Default Signing" with the BIP-341 tweak — {@code d₀} from
 * the first derivation, parity-normalized, tweaked, the nonce hedged with 32 random bytes, the
 * secret product {@code e·d} recombined masked per §16.2 item 7, and the output bytes self-verified
 * against the second derivation's internal key.
 *
 * <p>Scratch layout: {@code P[0..65)} the internal key {@code P}, then the output-verify point
 * {@code V}; {@code P[65..130)} {@code Q}; {@code N[0..65)} the self-verify's {@code T = c·Q};
 * {@code H[0..32)} {@code d}, then {@code mulMasked}'s {@code tmp}; {@code H[32..64)} {@code k'};
 * {@code H[64..96)} {@code t_aux}, then {@code e}/{@code c}; {@code H[96..128)} {@code aux}, then
 * share {@code s₁}; {@code H[128..160)} share {@code s₂}; {@code H[160..192)} {@code s}.
 */
final class Bip340 {
    private final Mem mem;
    private final Session session;
    private final Derivation derivation;
    private final Secp256k1 secp;
    private final ModArith modArith;

    Bip340(Mem mem, Session session, Derivation derivation, Secp256k1 secp, ModArith modArith) {
        this.mem = mem;
        this.session = session;
        this.derivation = derivation;
        this.secp = secp;
        this.modArith = modArith;
    }

    /**
     * Data {@code message(32) ‖ tweak(32) ‖ path}, response {@code R_x(32) ‖ s(32)} at {@code
     * buf[0]} (§9.10). {@code int(tweak) ≥ n} or a zero tweaked key is {@code 6A80}; a failed
     * self-verification or degraded flag is {@code 6F00}.
     */
    short sign(byte[] buf, short dataOff) {
        byte[] h = mem.H;
        byte[] p = mem.P;
        byte[] n = mem.N;
        byte[] n2 = mem.N2;
        short base = ISO7816.OFFSET_CDATA + 3;
        short tweakOff = (short) (dataOff + 32);
        derivation.derive(buf, Derivation.CURVE_SECP, (short) (dataOff + 64));
        derivation.deriveCheck(buf, Derivation.CURVE_SECP, (short) (base + 64));
        derivation.checkLeaf();
        Util.arrayCopy(n, (short) 0, h, (short) 0, (short) 32); // d₀
        secp.mul(n2, (short) 0, Secp256k1.G, (short) 0, p, (short) 0);
        secp.wipeScalar();
        // the signing tweak copy is loaded through the handler offset; Q's copy below uses the
        // literal offset, so a parameter fault cannot feed both instances from one read
        Util.arrayCopy(buf, tweakOff, n, (short) 32, (short) 32);
        // §9.10 data checks after the path checks: t < n, then the tweaked key ≠ 0
        if (modArith.below(ModArith.MOD_N, n, (short) 32) != Const.CHECK_OK) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        // §12.2: odd y(P) negates both d₀ (mod n) and y (mod p) — the BIP-341 internal key.
        // The two operands are read and branched on independently: one fault must not complement
        // the scalar and the point together into a consistent key the output check trusts.
        if ((p[64] & 1) != 0) {
            modArith.negate(ModArith.MOD_N, h, (short) 0);
        }
        if ((p[64] & 1) != 0) {
            modArith.negate(ModArith.MOD_P, p, (short) 33);
        }
        modArith.addMod(ModArith.MOD_N, h, (short) 0, n, (short) 32, h, (short) 0);
        if (Bytes.isZero(h, (short) 0, (short) 32) == Const.CHECK_OK) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        if (Bytes.isZero(buf, (short) (base + 32), (short) 32) == Const.CHECK_OK) {
            // t = 0 signs with the even internal key; PACE_GM never gets a zero scalar
            Util.arrayCopy(p, (short) 0, p, (short) 65, Const.POINT_LEN);
        } else {
            secp.mulAdd(buf, (short) (base + 32), p, (short) 0, p, (short) 65);
        }
        // BIP-340 Sign's own negation: parity of the tweaked Q = d·G, not of P. The
        // self-verify's T = c·Q' needs the even point too, so y flips with the scalar
        if ((p[129] & 1) != 0) {
            modArith.negate(ModArith.MOD_N, h, (short) 0);
        }
        if ((p[129] & 1) != 0) {
            modArith.negate(ModArith.MOD_P, p, (short) 98);
        }
        // aux is drawn into a wiped slot and must be non-zero (§16.2 item 11, rule C)
        Bytes.wipe(h, (short) 96, (short) 32);
        mem.random.nextBytes(h, (short) 96, (short) 32);
        if (Bytes.isZero(h, (short) 96, (short) 32) != Const.CHECK_FAIL) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // run 1: t_aux = d ⊕ TaggedHash_aux(aux), then k₁ over t_aux ‖ x(Q) ‖ m
        tagged(Const.TAG_AUX);
        mem.sha256.doFinal(h, (short) 96, (short) 32, h, (short) 64);
        for (short i = 0; i != 32; i++) {
            h[(short) (64 + i)] ^= h[i];
        }
        tagged(Const.TAG_NONCE);
        mem.sha256.update(h, (short) 64, (short) 32);
        mem.sha256.update(p, (short) 66, (short) 32);
        mem.sha256.doFinal(buf, dataOff, (short) 32, h, (short) 32);
        // run 2 loads every input itself. N[0..96) is dead between the d₀/tweak copies and the
        // self-verify's T = c·Q; P[0..32) is dead between Q and R, so the public-input hash
        // can use it without another scratch array.
        tagged(Const.TAG_AUX);
        mem.sha256.doFinal(h, (short) 96, (short) 32, n, (short) 0);
        for (short i = 0; i != 32; i++) {
            n[(short) (32 + i)] = (byte) (n[i] ^ h[i]);
        }
        tagged(Const.TAG_NONCE);
        mem.sha256.update(n, (short) 32, (short) 32);
        mem.sha256.update(p, (short) 66, (short) 32);
        mem.sha256.doFinal(buf, dataOff, (short) 32, n, (short) 64);
        if (Bytes.equal(h, (short) 32, n, (short) 64, (short) 32) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the raw nonce must not be the hash of only its public inputs (§16.2 item 11, rule C)
        tagged(Const.TAG_NONCE);
        mem.sha256.update(p, (short) 66, (short) 32);
        mem.sha256.doFinal(buf, dataOff, (short) 32, p, (short) 0);
        if (Bytes.equal(h, (short) 32, p, (short) 0, (short) 32) != Const.CHECK_FAIL) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Bytes.wipe(n, (short) 0, (short) 96);
        Bytes.wipe(p, (short) 0, (short) 32);
        // k' = int(k₁) mod n
        if (modArith.reduce(ModArith.MOD_N, h, (short) 32) != Const.CHECK_OK
                || Bytes.isZero(h, (short) 32, (short) 32) == Const.CHECK_OK) {
            // probability 2^-256; a fault is the plausible explanation
            ISOException.throwIt(Const.SW_FAULT);
        }
        secp.mul(h, (short) 32, Secp256k1.G, (short) 0, p, (short) 0);
        secp.wipeScalar();
        if ((p[64] & 1) != 0) {
            modArith.negate(ModArith.MOD_N, h, (short) 32);
        }
        // e = int(TaggedHash_challenge(x(R) ‖ x(Q) ‖ m)) mod n
        tagged(Const.TAG_CHALLENGE);
        mem.sha256.update(p, (short) 1, (short) 32);
        mem.sha256.update(p, (short) 66, (short) 32);
        mem.sha256.doFinal(buf, dataOff, (short) 32, h, (short) 64);
        if (modArith.reduce(ModArith.MOD_N, h, (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // s = ((k + e·d₁) + e·d₂) mod n, shares re-drawn per signature (§16.2 item 7)
        modArith.share(ModArith.MOD_N, h, (short) 0, h, (short) 96, h, (short) 128);
        modArith.mulMasked(
                ModArith.MOD_N,
                h,
                (short) 32,
                (short) 64,
                (short) 96,
                (short) 128,
                (short) 160,
                (short) 0);
        // the guarded check, evaluated twice, immediately before the output (§16.2 item 4);
        // the second evaluation reads the shadow word
        if (session.verified() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (session.verifiedShadow() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // I.1: only s survives in H when the response bytes are assembled
        Bytes.wipe(h, (short) 0, (short) 160);
        // the response overwrites the plaintext message in the shared APDU buffer, so the
        // literal-offset message load is taken into H before the response copy
        Util.arrayCopy(buf, base, h, (short) 0, (short) 32);
        Util.arrayCopy(p, (short) 1, buf, (short) 0, (short) 32);
        Util.arrayCopy(h, (short) 160, buf, (short) 32, (short) 32);
        // scalar multiplication is unchanged modulo n, so the point equation cannot see a
        // residue plus one group order; the output s bytes are range-checked twice (§9.10)
        if (modArith.below(ModArith.MOD_N, buf, (short) 32) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (modArith.below(ModArith.MOD_N, buf, (short) 32) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // I.3: recompute e′ over the output R_x, x(Q) and the independently loaded message, then
        // verify the s bytes that leave the card: V = s·G − e′·Q, twice. Every mem.* reference
        // is a fresh load at the point of use (design rule I.2): a handle fault on the first
        // instance's captured local cannot move the challenge, the verify key and the output
        // scalar to the same substituted array.
        tagged(Const.TAG_CHALLENGE);
        mem.sha256.update(buf, (short) 0, (short) 32);
        mem.sha256.update(mem.P, (short) 66, (short) 32);
        mem.sha256.doFinal(mem.H, (short) 0, (short) 32, mem.H, (short) 64);
        if (modArith.reduce(ModArith.MOD_N, mem.H, (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        modArith.negate(ModArith.MOD_N, mem.H, (short) 64); // c′ = n − e′
        secp.mul(mem.H, (short) 64, mem.P, (short) 65, mem.N, (short) 0);
        secp.wipeScalar();
        // p[0..65) held the signing R until here; a skipped or truncated verification
        // multiplication must not leave exactly the expected output point in the compared slot
        Bytes.wipe(mem.P, (short) 0, Const.POINT_LEN);
        secp.mulAdd(buf, (short) 32, mem.N, (short) 0, mem.P, (short) 0);
        if (verifyPoint(mem.P, buf) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (verifyPoint(mem.P, buf) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        session.markEffect(Const.INS_SIGN_BIP340);
        return (short) 64;
    }

    /** Starts a BIP-340 tagged hash: {@code SHA-256(tag ‖ tag ‖ …)}. */
    private void tagged(byte[] tag) {
        // every sha256 use on the card ends in doFinal, which resets the engine
        MessageDigest sha = mem.sha256;
        sha.update(tag, (short) 0, (short) 32);
        sha.update(tag, (short) 0, (short) 32);
    }

    /**
     * The output self-verify check {@code x(V) = buf[0..32)} (constant time) and {@code y(V)} even;
     * {@code V} is at {@code p[0..65)}. Coded result.
     */
    private short verifyPoint(byte[] p, byte[] buf) {
        short r = Const.CHECK_FAIL;
        if (Bytes.equal(p, (short) 1, buf, (short) 0, (short) 32) == Const.CHECK_OK
                && (p[64] & 1) == 0) {
            r = Const.CHECK_OK;
        }
        return r;
    }
}
