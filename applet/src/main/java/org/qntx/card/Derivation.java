// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.MessageDigest;

/**
 * BIP-32 secp256k1 and SLIP-10 ed25519 derivation from the session seed (protocol.md §10.2–10.4)
 * behind PUBLIC_KEY (§9.8), plus the node caches of architecture.md §5.3. HMAC-SHA512 is computed
 * in software over the shared SHA-512 engine (RFC 2104, block 128; every key used here is at most
 * 64 bytes) with {@link Mem#H} as the pad/digest area and {@link Mem#N} as the working node.
 *
 * <p>Every derivation is doubled into {@link Mem#N2}; the two leaves meet in {@link #checkLeaf}
 * before any output depends on them (§16.2 item 12).
 */
final class Derivation {
    /** Curve selector: the command's {@code P1} (§9.8). */
    static final byte CURVE_SECP = 0;

    static final byte CURVE_ED = 1;

    /** {@link Mem#N} layout: {@code key(32) ‖ chain(32) ‖ ckdInput(37)}. */
    private static final short N_KEY = 0;

    private static final short N_CHAIN = 32;
    private static final short N_CKD = 64;
    private static final short N_CKD_LEN = 37;

    /**
     * Cache layout inside {@link Mem#secpCache} and {@link Mem#edCache}: {@code depth(1) ‖
     * indices(4·(MAX_DEPTH−1)) ‖ key(32) ‖ chain(32) ‖ pubC(33, secp256k1 only)}. {@code pubC[0] =
     * 0} marks an absent point; a present point is stored compressed (§16.2 item 12).
     */
    private static final short C_DEPTH = 0;

    private static final short C_PATH = 1;
    private static final short C_KEY = (short) (C_PATH + (Const.MAX_DEPTH - 1) * 4);
    private static final short C_CHAIN = (short) (C_KEY + Const.HASH_LEN);
    private static final short C_PUB = (short) (C_CHAIN + Const.HASH_LEN);

    /** {@link Mem#P} slot: uncompressed point / CKD {@code I} (64 B), below the identity slot. */
    private static final short P_TMP = 0;

    /** {@link Mem#P} slot of a parent public point (65 B). */
    static final short P_PAR = 65;

    private final Mem mem;
    private final State state;
    private final Session session;
    private final Secp256k1 secp;
    private final Wei25519 wei;
    private final ModArith modArith;

    Derivation(
            Mem mem,
            State state,
            Session session,
            Secp256k1 secp,
            Wei25519 wei,
            ModArith modArith) {
        this.mem = mem;
        this.state = state;
        this.session = session;
        this.secp = secp;
        this.wei = wei;
        this.modArith = modArith;
    }

    /**
     * RFC 2104 HMAC-SHA512 in two engine calls: the message (at most 64 bytes) is staged behind the
     * ipad block in {@code H}, the inner digest is copied back behind the pad, and the outer digest
     * reads the contiguous {@code opad ‖ inner} at {@code H[0..192)}. {@code out} must not overlap
     * {@code key} (the opad rebuild re-reads the key); {@code msg} may overlap {@code out}, because
     * the message is staged before either digest writes.
     */
    private void hmac(
            byte[] key,
            short kOff,
            short kLen,
            byte[] msg,
            short mOff,
            short mLen,
            byte[] out,
            short oOff) {
        byte[] h = mem.H;
        MessageDigest sha = mem.sha512;
        // a command that died between update and doFinal leaves pending bytes
        sha.reset();
        Util.arrayFillNonAtomic(h, (short) 0, (short) 128, (byte) 0x36);
        for (short i = 0; i < kLen; i++) {
            h[i] ^= key[(short) (kOff + i)];
        }
        Util.arrayCopy(msg, mOff, h, (short) 128, mLen);
        sha.doFinal(h, (short) 0, (short) (128 + mLen), out, oOff);
        Util.arrayCopy(out, oOff, h, (short) 128, (short) 64);
        Util.arrayFillNonAtomic(h, (short) 0, (short) 128, (byte) 0x5C);
        for (short i = 0; i < kLen; i++) {
            h[i] ^= key[(short) (kOff + i)];
        }
        sha.doFinal(h, (short) 0, (short) 192, out, oOff);
    }

    /**
     * §10.2: {@code out = kM(32) ‖ cM(32)}, the BIP-32 master node {@code HMAC-SHA512("Bitcoin
     * seed", seed)}; coded {@code CHECK_OK} iff {@code 1 ≤ int(kM) ≤ n − 1} (constant time via
     * {@link Bytes#isZero}/{@link ModArith#below}).
     */
    short master(byte[] seed, short sOff, short sLen, byte[] out, short oOff) {
        hmac(
                Const.HMAC_BITCOIN,
                (short) 0,
                (short) Const.HMAC_BITCOIN.length,
                seed,
                sOff,
                sLen,
                out,
                oOff);
        short r = Const.CHECK_FAIL;
        if (Bytes.isZero(out, oOff, (short) 32) != Const.CHECK_OK
                && modArith.below(ModArith.MOD_N, out, oOff) == Const.CHECK_OK) {
            r = Const.CHECK_OK;
        }
        return r;
    }

    /**
     * One {@code CKDpriv} step of §10.3 / the hardened-only SLIP-10 step of §10.4 for the first
     * derivation chain: reads the node in {@link Mem#N}, applies index {@code data[iOff..iOff+4)}
     * and leaves the child in {@link Mem#N}. The scalar slot is wiped once by the chain loop, not
     * between levels; a {@code CryptoException} still wipes it here before yielding an invalid
     * child. Coded result: {@code IL < n} and {@code k ≠ 0} for secp256k1; always {@code CHECK_OK}
     * for ed25519.
     */
    short child(byte[] data, short iOff, byte curve, byte[] pub, short pOff) {
        return childStep(mem.N, mem.N, N_CKD, data, iOff, curve, pub, pOff);
    }

    /**
     * The node-array-general child step: the node is {@code node[0..64)}, its CKD input is built at
     * {@code ckd[ckdOff..ckdOff+37)}, the HMAC output is staged at {@code P[0..64)}, and a needed
     * parent point goes to {@code P[65..130)}. The input may share {@code P[0..37)} with the output
     * because {@link #hmac} stages the message before writing.
     */
    private short childStep(
            byte[] node,
            byte[] ckd,
            short ckdOff,
            byte[] data,
            short iOff,
            byte curve,
            byte[] pub,
            short pOff) {
        byte[] p = mem.P;
        boolean hardened = (data[iOff] & 0x80) != 0 || curve == CURVE_ED;
        short c = Const.CHECK_OK;
        if (hardened) {
            ckd[ckdOff] = 0;
            Util.arrayCopy(node, N_KEY, ckd, (short) (ckdOff + 1), (short) 32);
        } else if (pOff > -1 && pub[pOff] != 0) {
            Util.arrayCopy(pub, pOff, ckd, ckdOff, Const.COMPRESSED_LEN);
        } else {
            try {
                secp.mul(node, N_KEY, Secp256k1.G, (short) 0, p, P_PAR);
                secp.compress(p, P_PAR, ckd, ckdOff);
                if (pOff > -1) {
                    Util.arrayCopy(ckd, ckdOff, pub, pOff, Const.COMPRESSED_LEN);
                }
            } catch (CryptoException e) {
                secp.wipeScalar();
                c = Const.CHECK_FAIL;
            }
        }
        if (c == Const.CHECK_OK) {
            Util.arrayCopy(data, iOff, ckd, (short) (ckdOff + 33), (short) 4);
            hmac(node, N_CHAIN, Const.HASH_LEN, ckd, ckdOff, N_CKD_LEN, p, P_TMP);
            if (curve == CURVE_ED) {
                Util.arrayCopy(p, P_TMP, node, N_KEY, (short) 64);
            } else {
                c = stepSecp(node, p);
            }
        }
        return c;
    }

    // the secp256k1 tail of a child step: IL < n, k = (int(IL) + k_par) mod n, k != 0
    private short stepSecp(byte[] node, byte[] p) {
        short r = Const.CHECK_FAIL;
        if (modArith.below(ModArith.MOD_N, p, P_TMP) == Const.CHECK_OK) {
            modArith.addMod(ModArith.MOD_N, p, P_TMP, node, N_KEY, node, N_KEY);
            if (Bytes.isZero(node, N_KEY, (short) 32) != Const.CHECK_OK) {
                Util.arrayCopy(p, (short) (P_TMP + 32), node, N_CHAIN, Const.HASH_LEN);
                r = Const.CHECK_OK;
            }
        }
        return r;
    }

    /**
     * {@code out = compressed(kM·G)} (33 B) of the session seed (§10.2). The stored seed's master
     * was valid when written, so a failure here is a detected fault ({@code 6F00}).
     */
    void masterPublicKey(byte[] out, short oOff) {
        byte[] n = mem.N;
        if (master(mem.seed, (short) 0, (short) mem.seed.length, n, N_KEY) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        secp.mul(n, N_KEY, Secp256k1.G, (short) 0, mem.P, P_TMP);
        secp.wipeScalar();
        secp.compress(mem.P, P_TMP, out, oOff);
    }

    /**
     * Second WalletInfo master instance (§9.2): the J.2 fingerprint gate, an independent master
     * derivation of {@code mem.seed} into {@link Mem#N2}, and {@code k′·G} compressed into {@code
     * out[oOff..oOff+33)}. Uses {@code P[65..130)} so it never shares the first instance's point
     * slot; callers compare the bytes and wipe scratch.
     */
    void masterCheck(byte[] out, short oOff) {
        checkFingerprint();
        if (master(mem.seed, (short) 0, (short) mem.seed.length, mem.N2, (short) 0)
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        secp.mul(mem.N2, (short) 0, Secp256k1.G, (short) 0, mem.P, P_PAR);
        secp.wipeScalar();
        secp.compress(mem.P, P_PAR, out, oOff);
    }

    /** §8.5 / §9.5 step 1: wipes both node caches (session state, not scratch). */
    void wipeCaches() {
        Bytes.wipe(mem.secpCache, (short) 0, (short) mem.secpCache.length);
        Bytes.wipe(mem.edCache, (short) 0, (short) mem.edCache.length);
    }

    /**
     * PUBLIC_KEY (§9.8): derives twice and compares the leaves before the output. Response:
     * secp256k1 {@code compressed(k·G) ‖ c} (65 B), ed25519 {@code W(A) = X ‖ Y} (64 B). Writes at
     * {@code buf[0]}.
     */
    short publicKey(byte[] buf, byte p1, short dataOff, short dataLen) {
        byte curve = buf[(short) (ISO7816.OFFSET_CDATA + 1)];
        short pathOff = (short) (ISO7816.OFFSET_CDATA + 3);
        derive(buf, p1, dataOff);
        deriveCheck(buf, curve, pathOff);
        checkLeaf();
        byte[] n = mem.N;
        byte[] n2 = mem.N2;
        byte[] p = mem.P;
        // the guarded check, evaluated twice, immediately before the output (§16.2 item 4);
        // the second evaluation reads the shadow word
        if (session.verified() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (session.verifiedShadow() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (curve != (byte) session.dispatchCommand()) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (p1 == CURVE_SECP) {
            secp.mul(n, N_KEY, Secp256k1.G, (short) 0, p, P_TMP);
            secp.wipeScalar();
            secp.compress(p, P_TMP, buf, (short) 0);
            // the key and CKD-input halves of the first node are dead before the chain copy
            Bytes.wipe(n, N_KEY, (short) 32);
            Bytes.wipe(n, N_CKD, (short) 37);
            Util.arrayCopy(n, N_CHAIN, buf, Const.COMPRESSED_LEN, Const.HASH_LEN);
            secp.mul(n2, N_KEY, Secp256k1.G, (short) 0, p, P_PAR);
            secp.wipeScalar();
            secp.compress(p, P_PAR, mem.W, (short) 0);
            if (Bytes.equal(buf, (short) 0, mem.W, (short) 0, Const.COMPRESSED_LEN)
                    != Const.CHECK_OK) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            if (Bytes.equal(buf, Const.COMPRESSED_LEN, n2, N_CHAIN, Const.HASH_LEN)
                    != Const.CHECK_OK) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            if (Bytes.equal(buf, Const.COMPRESSED_LEN, n2, N_KEY, Const.HASH_LEN)
                    != Const.CHECK_FAIL) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            Bytes.wipe(p, (short) 0, (short) p.length);
            session.markEffect(Const.INS_PUBLIC_KEY);
            return (short) (Const.COMPRESSED_LEN + Const.HASH_LEN);
        }
        // §10.4: a = clamped scalar of the leaf, reduced mod ℓ; A = a·G_W → W(A) = X ‖ Y
        byte[] h = mem.H;
        Bytes.wipe(p, (short) 0, (short) p.length);
        edKey(n, N_KEY, h, (short) 64, (short) 96);
        wei.mulBase(h, (short) 64, p, P_TMP);
        Util.arrayCopy(p, (short) (P_TMP + 1), buf, (short) 0, (short) 64);
        edKey(n2, N_KEY, mem.W, (short) 0, (short) 32);
        wei.mulBase(mem.W, (short) 0, p, P_PAR);
        if (Bytes.equal(buf, (short) 0, p, (short) (P_PAR + 1), (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Bytes.wipe(h, (short) 0, (short) 128);
        Bytes.wipe(p, (short) 0, (short) p.length);
        session.markEffect(Const.INS_PUBLIC_KEY);
        return (short) 64;
    }

    /**
     * Derives the leaf node of {@code buf[dataOff..]} ({@code path = depth(1) ‖ indices}): data
     * checks in order — {@code depth ∈ [1, 5]}, every index before the last two hardened, every
     * ed25519 index hardened, every BIP-32 child valid (each {@code 6A80}) — the node caches and
     * the wipe-and-{@code 6A80} on an invalid child. Post-condition: {@code N[0..64)} = leaf {@code
     * key ‖ chain}; for secp256k1 additionally {@code P[0..32)} = {@code IL} of the leaf step.
     */
    void derive(byte[] buf, byte curve, short dataOff) {
        byte[] n = mem.N;
        byte[] cache = curve == CURVE_SECP ? mem.secpCache : mem.edCache;
        short depth = (short) (buf[dataOff] & 0xFF);
        if (depth < 1 || depth > Const.MAX_DEPTH) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        // §9.2: the point-bearing levels are bounded to the last two before any key material
        // is touched; the check bounds the doubled derivation's worst-case time (§16.6)
        for (short i = 0; i < (short) (depth - 2); i++) {
            if ((buf[(short) (dataOff + 1 + i * 4)] & 0x80) == 0) {
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
        }
        if (curve == CURVE_ED) {
            // §10.4: every ed25519 index is hardened (§9.8)
            for (short i = 0; i != depth; i++) {
                if ((buf[(short) (dataOff + 1 + i * 4)] & 0x80) == 0) {
                    ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                }
            }
        }
        try {
            short start = 0;
            boolean cached =
                    depth >= 2
                            && cache[C_DEPTH] == (byte) (depth - 1)
                            && Bytes.equal(
                                            cache,
                                            C_PATH,
                                            buf,
                                            (short) (dataOff + 1),
                                            (short) ((depth - 1) * 4))
                                    == Const.CHECK_OK;
            if (cached) {
                // §5.3: the cached parent at depth d−1; the leaf costs one HMAC-SHA512
                Util.arrayCopy(cache, C_KEY, n, N_KEY, (short) 64);
                start = (short) (depth - 1);
            } else if (curve == CURVE_SECP) {
                if (master(mem.seed, (short) 0, (short) mem.seed.length, n, N_KEY)
                        != Const.CHECK_OK) {
                    // the stored seed's master was valid when written: a fault
                    ISOException.throwIt(Const.SW_FAULT);
                }
            } else {
                hmac(
                        Const.HMAC_ED25519,
                        (short) 0,
                        (short) Const.HMAC_ED25519.length,
                        mem.seed,
                        (short) 0,
                        (short) mem.seed.length,
                        n,
                        N_KEY);
            }
            for (short i = start; i != depth; i++) {
                short c =
                        child(
                                buf,
                                (short) (dataOff + 1 + i * 4),
                                curve,
                                cache,
                                cached ? C_PUB : (short) -1);
                if (c != Const.CHECK_OK) {
                    Bytes.wipe(n, (short) 0, (short) 64);
                    ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                }
                if (i == (short) (depth - 2)) {
                    // N holds the leaf's parent after this step: cache it before the leaf step
                    cache[C_DEPTH] = (byte) (depth - 1);
                    Util.arrayCopy(
                            buf, (short) (dataOff + 1), cache, C_PATH, (short) ((depth - 1) * 4));
                    Util.arrayCopy(n, N_KEY, cache, C_KEY, (short) 64);
                    if (curve == CURVE_SECP) {
                        cache[C_PUB] = 0;
                    }
                    cached = true;
                }
            }
        } finally {
            if (curve == CURVE_SECP) {
                secp.wipeScalar();
            }
        }
    }

    /**
     * The uncached second derivation. It recomputes the stored seed fingerprint into a pre-filled
     * slot first, re-reads the path at the caller's literal offset, derives from its own master
     * into {@link Mem#N2}, never reads either node cache, and maps every inconsistency or invalid
     * child to {@code 6F00} (the first derivation owns the {@code 6A80} data check).
     */
    void deriveCheck(byte[] buf, byte curve, short pathOff) {
        checkFingerprint();
        short depth = (short) (buf[pathOff] & 0xFF);
        if (depth < 1 || depth > Const.MAX_DEPTH) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the second evaluation of the §9.2 point-bearing-levels bound of derive: a single
        // faulted comparison in the first derivation's shape check cannot then produce a
        // key for a path the command must refuse (§16.2 item 4)
        for (short i = 0; i < (short) (depth - 2); i++) {
            if ((buf[(short) (pathOff + 1 + i * 4)] & 0x80) == 0) {
                ISOException.throwIt(Const.SW_FAULT);
            }
        }
        if (curve == CURVE_ED) {
            for (short i = 0; i != depth; i++) {
                if ((buf[(short) (pathOff + 1 + i * 4)] & 0x80) == 0) {
                    ISOException.throwIt(Const.SW_FAULT);
                }
            }
        }
        byte[] n2 = mem.N2;
        try {
            if (curve == CURVE_SECP) {
                if (master(mem.seed, (short) 0, (short) mem.seed.length, n2, N_KEY)
                        != Const.CHECK_OK) {
                    ISOException.throwIt(Const.SW_FAULT);
                }
            } else {
                hmac(
                        Const.HMAC_ED25519,
                        (short) 0,
                        (short) Const.HMAC_ED25519.length,
                        mem.seed,
                        (short) 0,
                        (short) mem.seed.length,
                        n2,
                        N_KEY);
            }
            for (short i = 0; i != depth; i++) {
                short c =
                        childStep(
                                n2,
                                mem.P,
                                P_TMP,
                                buf,
                                (short) (pathOff + 1 + i * 4),
                                curve,
                                mem.secpCache,
                                (short) -1);
                if (c != Const.CHECK_OK) {
                    ISOException.throwIt(Const.SW_FAULT);
                }
            }
        } finally {
            if (curve == CURVE_SECP) {
                secp.wipeScalar();
            }
        }
    }

    /** The two leaf nodes, compared twice in constant time; a mismatch is {@code 6F00}. */
    void checkLeaf() {
        short c1 = Bytes.equal(mem.N, N_KEY, mem.N2, N_KEY, (short) 64);
        short c2 = Bytes.equal(mem.N, N_KEY, mem.N2, N_KEY, (short) 64);
        if (c1 != Const.CHECK_OK || c2 != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
    }

    /** The J.2 seed-fingerprint gate of {@link #deriveCheck}. */
    private void checkFingerprint() {
        byte[] w = mem.W;
        Util.arrayFillNonAtomic(w, (short) 0, Const.HASH_LEN, (byte) 0xA5);
        mem.sha256.reset();
        mem.sha256.update(
                Const.LABEL_FINGERPRINT, (short) 0, (short) Const.LABEL_FINGERPRINT.length);
        mem.sha256.doFinal(mem.seed, (short) 0, (short) mem.seed.length, w, (short) 0);
        state.read(State.OFF_FP, w, Const.HASH_LEN, Const.HASH_LEN);
        if (Bytes.equal(w, (short) 0, w, Const.HASH_LEN, Const.HASH_LEN) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
    }

    /**
     * §10.4: reads the leaf {@code sk} at {@code src[sOff..sOff+32)} and writes {@code a} — the
     * clamped first half of {@code SHA-512(sk)} read little-endian, big-endian and reduced mod
     * {@code ℓ} — at {@code out[aOff..aOff+32)} and {@code prefix = h[32..64)} at {@code
     * out[prefixOff..prefixOff+32)}; wipes the digest in {@link Mem#H}.
     */
    void edKey(byte[] src, short sOff, byte[] out, short aOff, short prefixOff) {
        byte[] h = mem.H;
        mem.sha512.reset();
        mem.sha512.doFinal(src, sOff, Const.HASH_LEN, h, (short) 0);
        h[0] &= (byte) 0xF8;
        h[31] &= (byte) 0x7F;
        h[31] |= (byte) 0x40;
        // reduce the big-endian scalar in H, never in the caller's output: ModArith owns W,
        // and the second-instance call sites use W as their independent slot
        Bytes.reverse(h, (short) 0, h, (short) 64, (short) 32);
        if (modArith.reduce(ModArith.MOD_L, h, (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Util.arrayCopy(h, (short) 64, out, aOff, (short) 32);
        Util.arrayCopy(h, (short) 32, out, prefixOff, (short) 32);
        Bytes.wipe(h, (short) 0, (short) 64);
    }
}
