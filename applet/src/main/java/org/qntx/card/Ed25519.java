// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;

/**
 * SIGN_ED25519 (§9.11, §12.3): the hedged, single-pass Ed25519 signature — begin derives the key,
 * commits T-EDCTR and produces the nonce {@code r} and {@code R}, update streams the message into
 * the shared SHA-512 engine and finish computes {@code S = (r + k·a) mod ℓ} with the masked
 * recombination of §16.2 item 7 and the {@code S·G_W = R + k·A} self-verification of §16.2 item 6.
 *
 * <p>Stream state in {@link Mem#edStream} {@code a(32) ‖ r(32) ‖ R(65) ‖ A(65)} — {@code a}, {@code
 * r} big-endian scalars, {@code R}, {@code A} uncompressed Wei25519 points.
 *
 * <p>Scratch layout of {@link #begin}: {@code H[0..64)} the nonce digest, {@code H[96..128)} {@code
 * prefix}, {@code H[128..144)} {@code ID(A_card)}, {@code H[160..192)} {@code a} (copied to {@code
 * edStream[0..32)}); {@code N[0..64)} the reversed digest for {@code reduce512}, {@code N[64..72)}
 * the counter {@code u32(N)} and its read-back — read there also for the pre-derive exhaustion
 * precondition. {@link #finish}: {@code N[0..64)} the challenge digest, {@code H[0..64)} the
 * reversed digest then the shares {@code a₁ ‖ a₂}, {@code H[64..96)} {@code r}, {@code H[96..128)}
 * {@code S}, {@code H[128..160)} the {@code mulMasked} temporary, {@code H[160..192)} {@code k}
 * then {@code c = ℓ − k}; {@code P[0..65)} {@code T = c·A}, {@code P[65..130)} {@code V}. {@link
 * Mem#W} belongs to {@link ModArith} throughout.
 */
final class Ed25519 {
    /** {@link Mem#edStream} layout: {@code a ‖ r ‖ R ‖ A}. */
    private static final short ED_A = 0;

    private static final short ED_R = 32;
    private static final short ED_PT_R = 64;
    private static final short ED_PT_A = 129;

    /** {@link Mem#N} counter slots — free once derive has finished with {@code N[64..101)}. */
    private static final short N_X = 64;

    private static final short N_Y = 68;
    private static final short N_R1 = 72;
    private static final short N_R2 = 76;

    /** {@link Mem#H} layout of {@link #begin}. */
    private static final short H_PREFIX = 96;

    private static final short H_ID = 128;
    private static final short H_SCALAR = 160;

    /** {@link Mem#H} layout of {@link #finish}. */
    private static final short F_R = 64;

    private static final short F_S = 96;
    private static final short F_TMP = 128;
    private static final short F_K = 160;

    private final Mem mem;
    private final State state;
    private final Session session;
    private final Derivation derivation;
    private final Wei25519 wei;
    private final ModArith modArith;
    private final Identity identity;

    Ed25519(
            Mem mem,
            State state,
            Session session,
            Derivation derivation,
            Wei25519 wei,
            ModArith modArith,
            Identity identity) {
        this.mem = mem;
        this.state = state;
        this.session = session;
        this.derivation = derivation;
        this.wei = wei;
        this.modArith = modArith;
        this.identity = identity;
    }

    /**
     * {@code P1 = 0x00} begin (§9.11): data {@code path}, response {@code W(R)} (64 B) at {@code
     * buf[0]}. The {@code edCounter} precondition comes before the data checks (§9.2): {@code
     * 0xFFFFFFFF} returns {@code 6985} and writes nothing.
     */
    short begin(byte[] buf, short dataOff) {
        byte[] h = mem.H;
        byte[] n = mem.N;
        byte[] ed = mem.edStream;
        // the exhaustion precondition precedes derive (§9.11); the bytes in N are dead —
        // derive overwrites the array, and the counter is re-read below for the increment
        state.read(State.OFF_EDCOUNTER, n, N_X, (short) 4);
        if (n[N_X] == (byte) 0xFF
                && n[(short) (N_X + 1)] == (byte) 0xFF
                && n[(short) (N_X + 2)] == (byte) 0xFF
                && n[(short) (N_X + 3)] == (byte) 0xFF) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        derivation.derive(buf, Derivation.CURVE_ED, dataOff);
        derivation.deriveCheck(buf, Derivation.CURVE_ED, (short) (ISO7816.OFFSET_CDATA + 3));
        derivation.checkLeaf();
        derivation.edKey(
                n, (short) 0, h, H_SCALAR, H_PREFIX); // a → H[160..192), prefix → H[96..128)
        Util.arrayCopy(h, H_SCALAR, ed, ED_A, (short) 32);
        wei.mulBase(ed, ED_A, ed, ED_PT_A); // A = a·G_W
        // identity.id clobbers P[65..130) and parts of W — called before the second key use
        identity.id(h, H_ID);
        // the second instance derives a′ from N2 and compares the point the stream will use
        byte[] p = mem.P;
        byte[] w = mem.W;
        derivation.edKey(mem.N2, (short) 0, w, (short) 0, (short) 32);
        wei.mulBase(w, (short) 0, p, (short) 0);
        if (Bytes.equal(p, (short) 1, ed, (short) (ED_PT_A + 1), (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the guarded check, evaluated twice, immediately before T-EDCTR (§16.2 item 4);
        // the second evaluation reads the shadow word
        if (session.verified() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (session.verifiedShadow() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // two increments of two independent reads, compared before commit (§16.2 item 11, rule C)
        state.read(State.OFF_EDCOUNTER, n, N_X, (short) 4);
        inc(n, N_X);
        state.read(State.OFF_EDCOUNTER, n, N_Y, (short) 4);
        inc(n, N_Y);
        if (Bytes.equal(n, N_X, n, N_Y, (short) 4) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        tEdctr(n, N_X);
        // §16.1 item 3 read-back gate: committed before r is computed; read back twice
        if (session.txDepth() != 0) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        state.read(State.OFF_EDCOUNTER, n, N_R1, (short) 4);
        state.read(State.OFF_EDCOUNTER, n, N_R2, (short) 4);
        if (Bytes.equal(n, N_R1, n, N_Y, (short) 4) != Const.CHECK_OK
                || Bytes.equal(n, N_R2, n, N_X, (short) 4) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // Zr is drawn into a wiped slot and must be non-zero (§16.2 item 11, rule C)
        Bytes.wipe(h, (short) 64, (short) 32);
        mem.random.nextBytes(h, (short) 64, (short) 32);
        if (Bytes.isZero(h, (short) 64, (short) 32) != Const.CHECK_FAIL) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // r₁ = SHA-512(label ‖ Zr ‖ prefix ‖ ID ‖ N_R1); doFinal leaves the stream reset
        mem.sha512.reset();
        mem.sha512.update(
                Const.LABEL_ED25519_NONCE, (short) 0, (short) Const.LABEL_ED25519_NONCE.length);
        mem.sha512.update(h, (short) 64, (short) 32);
        mem.sha512.update(h, H_PREFIX, (short) 32);
        mem.sha512.update(h, H_ID, (short) 16);
        mem.sha512.doFinal(n, N_R1, (short) 4, h, (short) 0);
        // prefix₂ is the second half of SHA-512(k_leaf), computed before the reverse below
        // overwrites the leaf key in N[0..32)
        mem.sha512.reset();
        mem.sha512.doFinal(n, (short) 0, (short) 32, p, (short) 64);
        // r₂ loads Zr, prefix₂, ID and N_R2 itself; the two raw digests must match
        mem.sha512.reset();
        mem.sha512.update(
                Const.LABEL_ED25519_NONCE, (short) 0, (short) Const.LABEL_ED25519_NONCE.length);
        mem.sha512.update(h, (short) 64, (short) 32);
        mem.sha512.update(p, (short) 96, (short) 32);
        mem.sha512.update(h, H_ID, (short) 16);
        mem.sha512.doFinal(n, N_R2, (short) 4, p, (short) 0);
        if (Bytes.equal(h, (short) 0, p, (short) 0, (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the nonce must not be the hash of only label ‖ ID ‖ N (§16.2 item 11, rule C)
        mem.sha512.reset();
        mem.sha512.update(
                Const.LABEL_ED25519_NONCE, (short) 0, (short) Const.LABEL_ED25519_NONCE.length);
        mem.sha512.update(h, H_ID, (short) 16);
        mem.sha512.doFinal(n, N_R1, (short) 4, p, (short) 64);
        if (Bytes.equal(h, (short) 0, p, (short) 64, (short) 64) != Const.CHECK_FAIL) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Bytes.reverse(h, (short) 0, n, (short) 0, (short) 64);
        modArith.reduce512(n, (short) 0, ed, ED_R);
        wei.mulBase(ed, ED_R, ed, ED_PT_R); // R = r·G_W — the doFinal reset left
        // the empty stream context H of §12.3 that update/finish extend

        // R′ is the output instance: the second run's raw digest is reduced in its own slot
        // and multiplied into P, so the bytes leaving the card are not the stream copy
        Bytes.reverse(p, (short) 0, n, (short) 0, (short) 64);
        modArith.reduce512(n, (short) 0, h, (short) 64);
        wei.mulBase(h, (short) 64, p, (short) 0);
        // I.1: the digest/prefix scratch behind the point slot is dead before P becomes the
        // copy source; P then holds only the public R′
        Bytes.wipe(p, Const.POINT_LEN, (short) (p.length - Const.POINT_LEN));
        Util.arrayCopy(p, (short) 1, buf, (short) 0, (short) 64);
        if (Bytes.equal(buf, (short) 0, ed, (short) (ED_PT_R + 1), (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (Bytes.equal(buf, (short) 0, ed, (short) 0, (short) 64) != Const.CHECK_FAIL) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        session.setPending(Const.PENDING_STREAM); // armed last (§9.2)
        session.markEffect(Const.INS_SIGN_ED25519);
        return (short) 64;
    }

    /**
     * {@code P1 = 0x01} update (§9.11): streams {@code chunk} into the RFC 8032 challenge hash. An
     * absent stream is {@code 6985}.
     */
    short update(byte[] buf, short dataOff, short dataLen) {
        if (session.pending() != Const.PENDING_STREAM) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        mem.sha512.update(buf, dataOff, dataLen);
        session.markEffect(Const.INS_SIGN_ED25519);
        return 0;
    }

    /**
     * {@code P1 = 0x02} finish (§9.11): {@code chunk} completes the stream; response {@code
     * le32(S)} (32 B) at {@code buf[0]} with {@code S = (r + k·a) mod ℓ} per §16.2 item 7 and the
     * {@code S·G_W = R + k·A} self-check of §16.2 item 6, twice.
     */
    short finish(byte[] buf, short dataOff, short dataLen) {
        if (session.pending() != Const.PENDING_STREAM) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        byte[] h = mem.H;
        byte[] n = mem.N;
        byte[] p = mem.P;
        byte[] ed = mem.edStream;
        // design §16: finish data is chunk(1..172) ‖ d(64) with d = SHA-512(stream) from the
        // host; the stream is finished over chunk only, and the raw digest is compared with d
        // in constant time twice before k is reduced — a skipped or mis-offset update can no
        // longer sign for a message the host never sent (I.2: the independent operand comes
        // from the host, the one re-hash the single engine cannot provide)
        short chunkLen = (short) (dataLen - 64);
        mem.sha512.doFinal(buf, dataOff, chunkLen, n, (short) 0);
        short dOff = (short) (dataOff + chunkLen);
        if (Bytes.equal(n, (short) 0, buf, dOff, (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (Bytes.equal(n, (short) 0, buf, dOff, (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the public challenge reduction is computed twice from separated copies of the raw
        // digest: one faulted reverse/reduction must not sign for a challenge the host did not
        // measure (§16.2 item 10); the point equation alone cannot detect that shared-input fault
        Util.arrayCopyNonAtomic(n, (short) 0, p, (short) 0, (short) 64);
        Bytes.reverse(n, (short) 0, h, (short) 0, (short) 64);
        modArith.reduce512(h, (short) 0, h, F_K);
        Bytes.reverse(p, (short) 0, h, (short) 0, (short) 64);
        modArith.reduce512(h, (short) 0, h, F_TMP);
        if (Bytes.equal(h, F_K, h, F_TMP, (short) 32) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Util.arrayCopy(ed, ED_R, h, F_R, (short) 32);
        // S = ((r + k·a₁) + k·a₂) mod ℓ, shares re-drawn per signature (§16.2 item 7)
        modArith.share(ModArith.MOD_L, ed, ED_A, h, (short) 0, h, (short) 32);
        modArith.mulMasked(ModArith.MOD_L, h, F_R, F_K, (short) 0, (short) 32, F_S, F_TMP);
        // the guarded check, evaluated twice, immediately before the output (§16.2 item 4);
        // the second evaluation reads the shadow word
        if (session.verified() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (session.verifiedShadow() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // I.1: only the public reduced challenge k and S survive in H while the output bytes
        // are assembled; the shares, r and the masked temporary are secret (§12.3)
        Bytes.wipe(h, (short) 0, F_S);
        Bytes.wipe(h, F_TMP, (short) 32);
        Bytes.reverse(h, F_S, buf, (short) 0, (short) 32); // le32(S)
        // I.3: re-read the bytes that leave, reverse them into their own slot and repeat the
        // stream verification. k is public (the message transcript is not secret), so the
        // verification negates the retained reduction instead of reducing the raw digest again.
        // Every mem.* reference of the second instance is a fresh load at the point of use
        // (design rule I.2): a handle fault on the first instance's captured local cannot move
        // the stream, the scalar slots and the verification to the same substituted array.
        modArith.negate(ModArith.MOD_L, mem.H, F_K);
        Bytes.reverse(buf, (short) 0, mem.H, F_R, (short) 32);
        // the scalar multiplication is blind to a residue plus one group order; the bytes that
        // leave must be the canonical le32(S), so the output scalar is range-checked twice
        if (modArith.below(ModArith.MOD_L, mem.H, F_R) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (modArith.below(ModArith.MOD_L, mem.H, F_R) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        wei.mul(mem.H, F_K, mem.edStream, ED_PT_A, mem.P, (short) 0);
        wei.mulAdd(mem.H, F_R, mem.P, (short) 0, mem.P, (short) 65);
        if (Bytes.equal(mem.P, (short) 65, mem.edStream, ED_PT_R, Const.POINT_LEN)
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (Bytes.equal(mem.P, (short) 65, mem.edStream, ED_PT_R, Const.POINT_LEN)
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // §12.3: wipe the stream here as well — endDispatch ends it again on any outcome
        Bytes.wipe(ed, (short) 0, (short) ed.length);
        Bytes.wipe(h, (short) 0, (short) h.length);
        session.markEffect(Const.INS_SIGN_ED25519);
        return (short) 32;
    }

    /** Increments the big-endian u32 at {@code off}; the FF pre-check bounds the carry. */
    private static void inc(byte[] n, short off) {
        for (short i = (short) (off + 3); ; i--) {
            n[i]++;
            if (n[i] != 0) {
                break;
            }
        }
    }

    /**
     * T-EDCTR (§4.3, §12.3): {@code edCounter ← N}, a single 4-byte write committed before {@code
     * r} exists. Kept narrow so the commit's work is exactly what the spec names.
     */
    private void tEdctr(byte[] n32, short off) {
        state.frameDigest(State.TX_EDCTR, mem, (short) 0, (byte) 0x3C);
        JCSystem.beginTransaction();
        state.write(State.OFF_EDCOUNTER, n32, off, (short) 4);
        state.frameDigest(State.TX_EDCTR, mem, Const.HASH_LEN, (byte) 0xC3);
        state.frameCheck(mem);
        JCSystem.commitTransaction();
        state.frameDigest(State.TX_EDCTR, mem, Const.HASH_LEN, (byte) 0x5A);
        state.frameCheck(mem);
    }
}
