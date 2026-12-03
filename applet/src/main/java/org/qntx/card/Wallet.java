// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.ECPrivateKey;
import javacard.security.KeyBuilder;
import javacard.security.Signature;
import javacardx.crypto.Cipher;

/**
 * The wallet commands STATUS, CREATE, VERIFY, CHANGE, ERASE and WAIT (protocol.md §7.2, §9.3–9.7,
 * §9.15), the seed wrap of §10.1 and the persistent {@code wrapKey}. Everything a transaction
 * writes is computed into scratch first; the {@code t*()} methods only begin, write and commit — no
 * computation and no APDU-buffer writes inside (§16.1 item 2). Every guarded check is written
 * {@code if (x != CHECK_OK) { failure }} so a skipped conditional branch falls into the failure
 * path (§16.2 item 3).
 */
final class Wallet {
    /**
     * {@link Mem#W} layout of the wrap computation (all below {@link Mem#W_KDF} = 216): {@code
     * h(32) ‖ t(32) ‖ newWrapKey(16) ‖ kdfOut(32) ‖ ct(64) ‖ tag(16) ‖ fp(32)}. The KDF engines
     * write only {@code W[252..256)} internally, so the layout never collides with them.
     */
    private static final short W_H = 0;

    private static final short W_T = 32;
    private static final short W_NEWKEY = 64;
    private static final short W_KEYS = 80;
    private static final short W_CT = 112;
    private static final short W_TAG = 176;
    private static final short W_FP = 192;
    private static final short W_TAG2 = 224;

    /** {@link Mem#P} layout: stored tag/fingerprint staging and {@code ID(A)} for CREATE. */
    private static final short P_STAG = 0;

    private static final short P_SFP = 16;

    /** VERIFY's second fingerprint output ({@code P[48..80)}), disjoint from the stored-fp read. */
    private static final short P_FP2 = 48;

    private static final short P_IDA = 113;

    /** {@link Mem#H} slot of the 49-byte {@code members} staging block of CREATE and T-INSTALL. */
    private static final short H_MEMBERS = 0;

    /**
     * {@link Mem#H} slot of the second {@code seed} computation of CREATE {@code P1 = 0} — the
     * {@link #H_MEMBERS} region under its own name: dead before {@link Derivation#master}
     * overwrites {@code H}, and the members block is staged after the draw loop.
     */
    private static final short H_SEED = 0;

    /** {@link #wrapCheck} buffers: decrypted seed, re-derived keys, recomputed tag; second fp. */
    private static final short H_CHK_SEED = 64;

    private static final short H_CHK_KEYS = 128;
    private static final short H_CHK_TAG = 160;
    private static final short P_CHK_FP = 0;

    private final Mem mem;
    private final State state;
    private final Session session;
    private final Identity identity;
    private final Derivation derivation;
    private final Secp256k1 secp;

    /**
     * The persistent AES-128 wrap key of §10.1: overwritten inside T-CREATE, T-CHANGE, T-INSTALL
     * and T-ERASE; a random key unrelated to any ciphertext in BLANK (§4.2).
     */
    private final AESKey wrapKey;

    /**
     * The private half of the link key pair §4.2 assigns to T-OFFER; T-CREATE, T-INSTALL and
     * T-ERASE overwrite it with a fresh random scalar so no published {@code LK} keeps a working
     * private key (§4.2, §16.1). Owned by {@link Transfer}; only the transaction bodies write it.
     */
    private final ECPrivateKey linkPrivate;

    Wallet(
            Mem mem,
            State state,
            Session session,
            Identity identity,
            Derivation derivation,
            Secp256k1 secp,
            ECPrivateKey linkPrivate) {
        this.mem = mem;
        this.state = state;
        this.session = session;
        this.identity = identity;
        this.derivation = derivation;
        this.secp = secp;
        this.linkPrivate = linkPrivate;
        wrapKey =
                (AESKey) KeyBuilder.buildKey(KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_128, false);
    }

    /**
     * Initialisation step 6 (§4.3): a fresh random {@code wrapKey} and the coded FACTORY state —
     * {@code fails ← 0} (value and complement), {@code offer ← NONE}, {@code life ← FACTORY};
     * {@code init ← INIT_DONE} is written by the dispatch, last.
     */
    void initState() {
        mem.random.nextBytes(mem.W, (short) 0, Const.AES_KEY_LEN);
        wrapKey.setKey(mem.W, (short) 0);
        state.writeFails((short) 0);
        state.setCoded(State.OFF_OFFER, Const.OFFER_NONE);
        state.setLife(Const.LIFE_FACTORY);
    }

    /**
     * STATUS (§9.3): {@code life(1) ‖ tries(1)} — {@code 0x01} BLANK, {@code 0x02} LOADED; {@code
     * tries = 0} in BLANK, {@code max(L − f, 0)} in LOADED with {@code f} an unsigned count
     * (consistent out-of-range values such as {@code 0x8000} give 0). The {@code fails} complement
     * is checked in both states and a disagreement is a fault (§16.2 item 2).
     */
    short status(byte[] out, short off) {
        short life = state.life();
        short f = state.fails();
        if (life == Const.LIFE_BLANK) {
            out[off] = 0x01;
            out[(short) (off + 1)] = 0;
            session.markEffect(Const.INS_STATUS);
            return 2;
        }
        if (life == Const.LIFE_LOADED) {
            out[off] = 0x02;
            // tries = max(L − f, 0) read unsigned: f < 0 or f ≥ L shows 0
            short t = (short) (Const.FAIL_LIMIT - f);
            out[(short) (off + 1)] = (byte) (t < 1 || t > Const.FAIL_LIMIT ? 0 : t);
            session.markEffect(Const.INS_STATUS);
            return 2;
        }
        // a life the §9.2 table would have denied is a detected fault: the gate
        // re-check must have been skipped (§16.2 item 4)
        ISOException.throwIt(Const.SW_FAULT);
        return 0;
    }

    /**
     * S1 second instance: re-read {@code life} and {@code fails}, rebuild the two STATUS bytes in
     * scratch and compare the exact response (§9.3).
     */
    void checkStatus(byte[] buf) {
        byte[] w = mem.W;
        short life = state.life();
        short f = state.fails();
        if (life == Const.LIFE_BLANK) {
            w[0] = 0x01;
            w[1] = 0;
        } else if (life == Const.LIFE_LOADED) {
            w[0] = 0x02;
            short t = (short) (Const.FAIL_LIMIT - f);
            w[1] = (byte) (t < 1 || t > Const.FAIL_LIMIT ? 0 : t);
        } else {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (Bytes.equal(buf, (short) 0, w, (short) 0, (short) 2) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
    }

    /**
     * CREATE (§9.4). Data checks: {@code others} pairwise distinct and none {@code == ID(A)}, then
     * the seed/master validity (each {@code 6A80}). {@code P1 = 0} draws {@code t} into a cleared
     * slot, checks it non-zero and hashes {@code seed = SHA-512(label ‖ t ‖ hostEntropy)} twice
     * into separate buffers, compared in constant time, redrawing while the master is invalid;
     * {@code P1 = 1} takes the given seed, compared with the staged copy. Both modes compare the
     * staged access hash with its source before T-CREATE (§16.2 item 4). On success: T-CREATE,
     * {@code verified ← YES}, the seed stays in {@link Mem#seed}, response {@code WalletInfo}
     * (§9.2).
     */
    short create(byte[] buf, byte p1, short dataOff, short dataLen) {
        byte[] w = mem.W;
        byte[] p = mem.P;
        short base = (short) (p1 == 0 ? 64 : 96);
        short m = (short) ((short) (dataLen - base) / 16);
        identity.id(p, P_IDA);
        short others = (short) (dataOff + base);
        short last = (short) (others + m * 16);
        for (short i = others; i != last; i += 16) {
            // an other rejected unless proven different from ID(A): equal and faulted
            // reads alike take the rejection path (§9.4, §16.2 item 3)
            if (Bytes.equal(buf, i, p, P_IDA, (short) 16) != Const.CHECK_FAIL) {
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
            for (short j = (short) (i + 16); j != last; j += 16) {
                if (Bytes.equal(buf, i, buf, j, (short) 16) != Const.CHECK_FAIL) {
                    ISOException.throwIt(ISO7816.SW_WRONG_DATA);
                }
            }
        }
        byte[] h = mem.H;
        short origin;
        if (p1 == 0) {
            for (; ; ) {
                // t is drawn into a cleared slot and checked non-zero: a skipped or
                // truncated draw leaves the wiped 0³² and is a detected fault (§9.4)
                Bytes.wipe(w, W_T, Const.HASH_LEN);
                mem.random.nextBytes(w, W_T, Const.HASH_LEN);
                if (Bytes.isZero(w, W_T, Const.HASH_LEN) != Const.CHECK_FAIL) {
                    ISOException.throwIt(Const.SW_FAULT);
                }
                short entropy = (short) (dataOff + Const.HASH_LEN);
                // the seed is computed twice into separate buffers and compared: a
                // single fault inside one hash leaves a mismatch (§16.2 item 4)
                seedHash(buf, entropy, mem.seed, (short) 0);
                seedHash(buf, entropy, h, H_SEED);
                if (Bytes.equal(mem.seed, (short) 0, h, H_SEED, (short) 64) != Const.CHECK_OK) {
                    ISOException.throwIt(Const.SW_FAULT);
                }
                if (derivation.master(
                                mem.seed, (short) 0, (short) mem.seed.length, mem.N, (short) 0)
                        == Const.CHECK_OK) {
                    break;
                }
                // the retry decision is recomputed independently: a faulted success comparison
                // must cost one extra derivation, never spin forever (§16.2 item 4, §16.3)
                if (derivation.master(
                                mem.seed, (short) 0, (short) mem.seed.length, mem.N, (short) 0)
                        == Const.CHECK_OK) {
                    break;
                }
            }
            // a zero seed never reaches the wrap whatever produced it (§9.4)
            if (Bytes.isZero(mem.seed, (short) 0, (short) 64) != Const.CHECK_FAIL) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            origin = Const.ORIGIN_GENERATED;
        } else {
            Util.arrayCopy(
                    buf,
                    (short) (dataOff + Const.HASH_LEN),
                    mem.seed,
                    (short) 0,
                    (short) mem.seed.length);
            // the staged seed is compared with its source: a skipped copy leaves
            // zeros, not the seed the host sent (§16.2 item 4)
            if (Bytes.equal(
                            mem.seed,
                            (short) 0,
                            buf,
                            (short) (dataOff + Const.HASH_LEN),
                            (short) 64)
                    != Const.CHECK_OK) {
                Bytes.wipe(mem.seed, (short) 0, (short) mem.seed.length);
                ISOException.throwIt(Const.SW_FAULT);
            }
            if (derivation.master(mem.seed, (short) 0, (short) mem.seed.length, mem.N, (short) 0)
                    != Const.CHECK_OK) {
                Bytes.wipe(mem.seed, (short) 0, (short) mem.seed.length);
                ISOException.throwIt(ISO7816.SW_WRONG_DATA);
            }
            origin = Const.ORIGIN_IMPORTED;
        }
        derivation.wipeCaches();
        // the members block c ‖ ID(A) ‖ others ‖ 0* and the wrap are prepared before the
        // transaction opens (§16.1 item 2)
        h[H_MEMBERS] = (byte) (m + 1);
        Util.arrayCopy(p, P_IDA, h, (short) (H_MEMBERS + 1), (short) 16);
        Util.arrayFillNonAtomic(h, (short) (H_MEMBERS + 17), (short) 32, (byte) 0);
        Util.arrayCopy(buf, others, h, (short) (H_MEMBERS + 17), (short) (m * 16));
        // the staged members block is verified against independent recomputation before
        // T-CREATE (§16.2 item 4): ID(A) is compressed and hashed again — P[P_FP2) is
        // VERIFY-only scratch, dead here, and P_IDA is dead past the copy — the others
        // region is compared with its source in buf, and the count byte and the zero
        // padding are re-derived; a single fault in the first computation, the copies
        // or the fill leaves a mismatch
        identity.id(p, P_FP2);
        if (Bytes.equal(p, P_FP2, h, (short) (H_MEMBERS + 1), (short) 16) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the count and copy bounds are recomputed from the command parameters, not read
        // back from the locals the assembly used: a fault in the first computation of m,
        // base or the offsets then mismatches the recomputation (§16.2 item 4)
        short base2 = (short) (p1 == 0 ? 64 : 96);
        short m2 = (short) ((short) (dataLen - base2) / 16);
        short others2 = (short) (dataOff + base2);
        if (m2 != m || others2 != others) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (Bytes.equal(h, (short) (H_MEMBERS + 17), buf, others2, (short) (m2 * 16))
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if ((short) (h[H_MEMBERS] & 0xFF) != (short) (m2 + 1)) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (Bytes.isZero(h, (short) (H_MEMBERS + 17 + m2 * 16), (short) (32 - m2 * 16))
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        mem.random.nextBytes(w, W_NEWKEY, Const.AES_KEY_LEN);
        // the access hash is staged only now: ModArith owns W[0..96) and W[128..256),
        // so the master check above would have clobbered an earlier copy (§5.1)
        Util.arrayCopy(buf, dataOff, w, W_H, Const.HASH_LEN);
        wrap(w);
        // W_T is dead past the draw loop: the link-scalar overwrite of §4.3
        secp.randomScalar(w, W_T);
        // the staged access hash is compared with its source, immediately before the
        // guarded life checks (§16.2 item 4): a skipped copy leaves the stale
        // SHA-256(A) identity() wrote, which the host never sent
        if (Bytes.equal(w, W_H, buf, dataOff, Const.HASH_LEN) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the guarded life check, evaluated twice, immediately before T-CREATE (§16.2 item 4)
        if (state.life() != Const.LIFE_BLANK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (state.life() != Const.LIFE_BLANK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        tInstall(h, origin, buf, (short) (m + 1), false);
        // §17 G3: the post-commit re-open of a P1=1 create compares the decrypted seed with
        // the command bytes at their literal seed offset, not with mem.seed — the source
        // selection is in the operands of the single re-open invoke
        short reopenOk =
                reopenStored(
                        buf,
                        (short) (ISO7816.OFFSET_CDATA + 3),
                        p1 == 1 ? buf : mem.seed,
                        p1 == 1 ? (short) (ISO7816.OFFSET_CDATA + 3 + 32) : (short) 0);
        if (reopenOk != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        checkInstalledState(origin, h);
        // §17 G3: ID(A) the members comparison trusted is recomputed with fresh scratch
        // loads and compared with the stored member block directly
        identity.id(mem.P, P_FP2);
        if (state.equal((short) (State.OFF_MEMBERS + 1), mem.P, P_FP2, (short) 16)
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // §17 G2: the committed origin is compared with the value the dispatch-recorded
        // P1 implies (0 → GENERATED, 1 → IMPORTED) — the stored word read twice, so a
        // faulted origin local in the comparisons above cannot decide them all
        short expectedOrigin =
                (byte) session.dispatchCommand() == 0
                        ? Const.ORIGIN_GENERATED
                        : Const.ORIGIN_IMPORTED;
        if (state.origin() != expectedOrigin || state.origin() != expectedOrigin) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        session.setVerified();
        session.markEffect(Const.INS_CREATE);
        return walletInfo(buf);
    }

    /**
     * VERIFY (§9.5): the exact step order of the spec; every guarded comparison is {@code if (x !=
     * CHECK_OK) { failure }}. The candidate hash is first used in step 7, after T-FAIL has been
     * committed and read back (§16.1 item 2).
     */
    short verify(byte[] buf, short dataOff) {
        byte[] w = mem.W;
        // step 1
        session.clearVerified();
        Bytes.wipe(mem.seed, (short) 0, (short) mem.seed.length);
        derivation.wipeCaches();
        // the candidate is only copied — not used — before the gate of step 6 passes
        Util.arrayCopy(buf, dataOff, w, W_H, Const.HASH_LEN);
        // step 2: three independent reads — a fault forcing one cannot decide
        // both of step 6's gate evaluations (§16.2 item 4); each of fa and fb
        // gets the tests below
        short fa = state.readFails();
        short fb = state.readFails();
        short fc = state.readFails();
        if (fa == -1) {
            tErase();
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (fb == -1) {
            tErase();
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (belowLimit(fa) != Const.CHECK_OK) {
            tErase();
            ISOException.throwIt(Const.SW_ERASED);
        }
        if (belowLimit(fb) != Const.CHECK_OK) {
            tErase();
            ISOException.throwIt(Const.SW_ERASED);
        }
        // step 3: evaluated once — a skip buys one unwaited attempt, never more (§16.2 item 4)
        if (fa >= Const.FREE_ATTEMPTS && session.waited() < Const.WAIT_UNITS) {
            ISOException.throwIt(ISO7816.SW_COMMAND_NOT_ALLOWED);
        }
        // step 4
        session.clearWaited();
        // step 5: T-FAIL
        tFail((short) (fa + 1));
        // step 6: the read-back gate, twice independently — once on fb, once on
        // the third read fc, so the two evaluations never share one read
        // (§16.2 item 4)
        if (gate(fb) != Const.CHECK_OK) {
            gateFail();
        }
        if (gate(fc) != Const.CHECK_OK) {
            gateFail();
        }
        // step 7: two independent KDF108+CMAC computations into differently
        // pre-filled output slots (§16.2 item 10)
        if (match(w, W_TAG, (byte) 0xA5) != Const.CHECK_OK) {
            mismatch(fb);
        }
        if (match(w, W_TAG2, (byte) 0x5A) != Const.CHECK_OK) {
            mismatch(fb);
        }
        // step 8: match() has just read the stored ct into W_CT for the CMAC — the
        // freshest read is already in place, a second read could only be stale
        mem.verifyCbc.init(mem.kEnc, Cipher.MODE_DECRYPT, Const.ZEROS, (short) 0, (short) 16);
        mem.verifyCbc.doFinal(w, W_CT, (short) 64, mem.seed, (short) 0);
        if (seedFingerprint(mem.seed, (short) 0, w, W_FP, (byte) 0xA5) != Const.CHECK_OK) {
            Bytes.wipe(mem.seed, (short) 0, (short) mem.seed.length);
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (seedFingerprint(mem.seed, (short) 0, mem.P, P_FP2, (byte) 0x5A) != Const.CHECK_OK) {
            Bytes.wipe(mem.seed, (short) 0, (short) mem.seed.length);
            ISOException.throwIt(Const.SW_FAULT);
        }
        tOk();
        short rf1 = state.readFails();
        short rf2 = state.readFails();
        if (rf1 != 0 || rf2 != 0) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        session.setVerified();
        if (session.verified() != Const.VERIFIED_YES
                || session.verifiedShadow() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        session.markEffect(Const.INS_VERIFY);
        return walletInfo(buf);
    }

    /**
     * CHANGE (§9.6): {@code verified} evaluated twice immediately before T-CHANGE; new random
     * {@code wrapKey}, {@code ct} and {@code tag} from the session seed and the new hash; the
     * session stays verified. Empty response.
     */
    void change(byte[] buf, short dataOff) {
        // the inner data offset is fixed by §9.2; a faulted handler argument is detected
        // before any seal computation or commit (§16.2 item 4)
        if (dataOff != (short) (ISO7816.OFFSET_CDATA + 3)) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        byte[] w = mem.W;
        Util.arrayCopy(buf, (short) (ISO7816.OFFSET_CDATA + 3), w, W_H, Const.HASH_LEN);
        mem.random.nextBytes(w, W_NEWKEY, Const.AES_KEY_LEN);
        wrap(w);
        // the staged access hash is compared with its source, immediately before the
        // guarded checks (§16.2 item 4): a skipped copy leaves whatever unwrap's
        // scratch held, which the host never sent
        if (Bytes.equal(w, W_H, buf, (short) (ISO7816.OFFSET_CDATA + 3), Const.HASH_LEN)
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the new seal's fingerprint — computed by wrap() from mem.seed — must equal the
        // stored fp: the session seed has not changed since VERIFY (§16.2 item 12). W_FP
        // is untouched since wrap() wrote it, and the scratch fp read reuses P_SFP, which
        // nothing after this point needs (wrapCheck's P use ran inside wrap)
        if (storedFingerprint(w, W_FP) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the guarded check, evaluated twice, immediately before T-CHANGE (§16.2 item 4);
        // the second evaluation reads the shadow word
        if (session.verified() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (session.verifiedShadow() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // K.1: keep the pre-commit seal outside the transaction scratch, then open the
        // committed seal again with the VERIFY engines before the empty response leaves
        state.read(State.OFF_CT, mem.N, (short) 0, (short) 80);
        tChange(buf);
        if (reopenStored(buf, (short) (ISO7816.OFFSET_CDATA + 3)) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        state.read(State.OFF_CT, mem.W, W_CT, (short) 80);
        if (Bytes.equal(mem.W, W_CT, mem.N, (short) 0, (short) 80) != Const.CHECK_FAIL) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        session.markEffect(Const.INS_CHANGE);
    }

    /**
     * ERASE (§9.7): {@code life} and {@code verified} evaluated twice immediately before T-ERASE;
     * then {@code verified} cleared, session seed and caches wiped; the session stays open. Empty
     * response.
     */
    void erase() {
        // the guarded checks, each evaluated twice, immediately before T-ERASE (§16.2 item 4)
        if (state.life() != Const.LIFE_LOADED) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (state.life() != Const.LIFE_LOADED) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (session.verified() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (session.verifiedShadow() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        tErase();
        short el1 = state.life();
        short el2 = state.life();
        if (el1 != Const.LIFE_BLANK || el2 != Const.LIFE_BLANK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (state.equal(State.OFF_MEMBERS, Const.ZEROS, (short) 0, Const.HASH_LEN) != Const.CHECK_OK
                || state.equal(
                                (short) (State.OFF_MEMBERS + 32),
                                Const.ZEROS,
                                (short) 0,
                                Const.HASH_LEN)
                        != Const.CHECK_OK
                || state.equal(
                                (short) (State.OFF_MEMBERS + 64),
                                Const.ZEROS,
                                (short) 0,
                                Const.HASH_LEN)
                        != Const.CHECK_OK
                || state.equal(
                                (short) (State.OFF_MEMBERS + 96),
                                Const.ZEROS,
                                (short) 0,
                                Const.HASH_LEN)
                        != Const.CHECK_OK
                || state.equal(
                                (short) (State.OFF_MEMBERS + 128),
                                Const.ZEROS,
                                (short) 0,
                                Const.HASH_LEN)
                        != Const.CHECK_OK
                || state.equal((short) (State.OFF_MEMBERS + 160), Const.ZEROS, (short) 0, (short) 1)
                        != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // F15-2: the ERASE write-set read-back also covers origin and fails — the bytes
        // T-ERASE clears — each read twice, so spill or skipped clears cannot survive as a
        // non-zero residue under 9000
        if (state.equal(State.OFF_ORIGIN, Const.ZEROS, (short) 0, (short) 2) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (state.equal(State.OFF_ORIGIN, Const.ZEROS, (short) 0, (short) 2) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // fails = 0 is stored as 0x0000 with its complement 0xFFFF (§16.2 item 2): readFails
        // checks the pair and returns -1 on a disagreement
        short ef1 = state.readFails();
        short ef2 = state.readFails();
        if (ef1 != 0 || ef2 != 0) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        session.clearVerified();
        Bytes.wipe(mem.seed, (short) 0, (short) mem.seed.length);
        derivation.wipeCaches();
        session.markEffect(Const.INS_ERASE);
    }

    /** WAIT (§9.15): {@code I = 400} iterated SHA-256 of a zero block; {@code waited += 1}. */
    void waitUnit() {
        byte[] w = mem.W;
        Bytes.wipe(w, (short) 0, Const.HASH_LEN);
        // 224 + 176 = 400 iterations. Each index writes dead scratch inside the array it
        // indexes: a faulted loop condition reaches the array bound and stops as a fault instead
        // of spinning (§16.3), while the exact digest count remains the semantic oracle (§9.15).
        for (short i = 0; i < 224; i++) {
            w[(short) (Const.HASH_LEN + i)] = 0;
            mem.sha256.doFinal(w, (short) 0, Const.HASH_LEN, w, (short) 0);
        }
        byte[] h = mem.H;
        for (short i = 0; i < 176; i++) {
            h[i] = 0;
            mem.sha256.doFinal(w, (short) 0, Const.HASH_LEN, w, (short) 0);
        }
        Bytes.wipe(w, (short) 0, Const.HASH_LEN);
        short before = session.waited();
        session.addWait();
        short expected = before == Const.WAIT_UNITS ? before : (short) (before + 1);
        if (session.waited() != expected) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        session.markEffect(Const.INS_WAIT);
    }

    /**
     * K.1/K.2 post-commit re-open: independently reload the access hash from its source, derive the
     * wrap keys with the VERIFY engines and the stored {@code wrapKey}, read the committed {@code
     * ct ‖ tag} from {@link State}, verify the CMAC into a pre-filled buffer, decrypt into another
     * pre-filled buffer and compare the fingerprint and seed. Coded result; no branch of the
     * caller's transaction scratch is trusted as the state of record (§10.1, §16.2 item 10).
     */
    short reopenStored(byte[] hashSrc, short hOff) {
        return reopenStored(hashSrc, hOff, mem.seed, (short) 0);
    }

    /**
     * {@link #reopenStored(byte[], short)} with an explicit seed reference: CREATE {@code P1=1}
     * passes the command data at its literal offset, so a substituted staging reference cannot make
     * the stored seed differ from the seed the host sent while {@code mem.seed}-based re-opens
     * agree (§17 G3).
     */
    short reopenStored(byte[] hashSrc, short hOff, byte[] seedSrc, short sOff) {
        byte[] w = mem.W;
        byte[] h = mem.H;
        Util.arrayFillNonAtomic(h, H_CHK_SEED, (short) 112, (byte) 0xA5);
        Util.arrayFillNonAtomic(mem.P, P_FP2, Const.HASH_LEN, (byte) 0x5A);
        Kdf.kdf108(
                mem,
                mem.verifyMac,
                wrapKey,
                Const.LABEL_WRAP,
                hashSrc,
                hOff,
                Const.HASH_LEN,
                w,
                W_KEYS);
        mem.kEnc.setKey(w, W_KEYS);
        mem.kMac.setKey(w, (short) (W_KEYS + 16));
        state.read(State.OFF_CT, w, W_CT, (short) 64);
        state.read(State.OFF_TAG, mem.P, P_STAG, (short) 16);
        mem.verifyMac.init(mem.kMac, Signature.MODE_SIGN);
        mem.verifyMac.sign(w, W_CT, (short) 64, h, H_CHK_TAG);
        short ok = Bytes.equal(h, H_CHK_TAG, mem.P, P_STAG, (short) 16);
        mem.verifyCbc.init(mem.kEnc, Cipher.MODE_DECRYPT, Const.ZEROS, (short) 0, (short) 16);
        mem.verifyCbc.doFinal(w, W_CT, (short) 64, h, H_CHK_SEED);
        fpHash(h, H_CHK_SEED, mem.P, P_FP2);
        state.read(State.OFF_FP, mem.P, P_SFP, Const.HASH_LEN);
        if (Bytes.equal(mem.P, P_FP2, mem.P, P_SFP, Const.HASH_LEN) != Const.CHECK_OK) {
            ok = Const.CHECK_FAIL;
        }
        if (Bytes.equal(h, H_CHK_SEED, seedSrc, sOff, (short) 64) != Const.CHECK_OK) {
            ok = Const.CHECK_FAIL;
        }
        Bytes.wipe(h, H_CHK_SEED, (short) 112);
        Bytes.wipe(mem.P, P_FP2, Const.HASH_LEN);
        return ok;
    }

    /**
     * K.2 read-back of a freshly committed install/create state: life twice, {@code fails = 0}
     * twice, {@code offer = NONE} twice, and the stored coded origin/members against their staged
     * values. {@code members} is the 49-byte staged block in {@link Mem#H}.
     */
    void checkInstalledState(short origin, byte[] members) {
        short l1 = state.life();
        short l2 = state.life();
        if (l1 != Const.LIFE_LOADED || l2 != Const.LIFE_LOADED) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        short f1 = state.readFails();
        short f2 = state.readFails();
        if (f1 != 0 || f2 != 0) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        short o1 = state.offer();
        short o2 = state.offer();
        if (o1 != Const.OFFER_NONE || o2 != Const.OFFER_NONE) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        short or1 = state.origin();
        short or2 = state.origin();
        if (or1 != origin || or2 != origin) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (state.equal(State.OFF_MEMBERS, members, (short) 0, (short) 49) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
    }

    /**
     * T-CREATE and T-INSTALL of §4.3 — the same field set with different sources: everything
     * prepared in scratch (the fresh {@code wrapKey} at {@code W_NEWKEY}, {@code ct}/{@code
     * tag}/{@code fp} at their slots, {@code members} in {@code mem.H}, the fresh link scalar at
     * {@code W_T}) is written inside one transaction.
     */
    private void tInstall(byte[] members, short origin, byte[] buf, short c, boolean imp) {
        byte[] w = mem.W;
        state.frameDigest(State.TX_INSTALL, mem, (short) 0, (byte) 0x3C);
        JCSystem.beginTransaction();
        wrapKey.setKey(w, W_NEWKEY);
        state.write(State.OFF_CT, w, W_CT, (short) 64);
        state.write(State.OFF_TAG, w, W_TAG, (short) 16);
        state.write(State.OFF_FP, w, W_FP, Const.HASH_LEN);
        state.setCoded(State.OFF_ORIGIN, origin);
        state.write(State.OFF_MEMBERS, members, (short) 0, (short) 49);
        state.writeFails((short) 0);
        linkPrivate.setS(w, W_T, Const.HASH_LEN);
        state.setCoded(State.OFF_OFFER, Const.OFFER_NONE);
        state.setLife(Const.LIFE_LOADED);
        state.frameDigest(State.TX_INSTALL, mem, Const.HASH_LEN, (byte) 0xC3);
        state.frameCheck(mem);
        // rule K pre-commit source comparison (§16.2 item 4): reads inside the transaction see
        // the new values, so a staging reference substituted or clobbered after the staged
        // compares — the frame digests above write mem.frame, a substitution target — surfaces
        // here, and the throw aborts the transaction instead of committing a member list or
        // seal nobody sent. The sources are the decrypted payload bytes at their literal
        // offsets, never the staged copies and never the faultable dispatcher parameter
        short lit = (short) (ISO7816.OFFSET_CDATA + 3);
        short idsLen = (short) (c * 16);
        if (imp) {
            // IMPORT P1=1: the decrypted payload carries o(1) ‖ seed(64) ‖ hash(32) ‖ c(1) ‖ IDs
            if (state.equal(State.OFF_MEMBERS, buf, (short) (lit + 97), (short) (1 + idsLen))
                    != Const.CHECK_OK) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            short po = buf[lit] == 0x01 ? Const.ORIGIN_GENERATED : Const.ORIGIN_IMPORTED;
            if (state.origin() != po) {
                ISOException.throwIt(Const.SW_FAULT);
            }
        } else {
            // CREATE: members is c ‖ ID(A) ‖ others ‖ 0*; ID(A) is recomputed into VERIFY-dead
            // scratch and the others compared with the command bytes at their literal offsets
            identity.id(mem.P, P_FP2);
            if (state.equal((short) (State.OFF_MEMBERS + 1), mem.P, P_FP2, (short) 16)
                    != Const.CHECK_OK) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            short m = (short) (c - 1);
            short litOthers = (short) (lit + (origin == Const.ORIGIN_GENERATED ? 64 : 96));
            if (state.equal((short) (State.OFF_MEMBERS + 17), buf, litOthers, (short) (m * 16))
                    != Const.CHECK_OK) {
                ISOException.throwIt(Const.SW_FAULT);
            }
            state.read(State.OFF_MEMBERS, mem.P, P_FP2, (short) 1);
            if ((short) (mem.P[P_FP2] & 0xFF) != c) {
                ISOException.throwIt(Const.SW_FAULT);
            }
        }
        if (state.zeroRange((short) (State.OFF_MEMBERS + 1 + idsLen), (short) (48 - idsLen))
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // §17 G3: CREATE P1=1 re-opens against the command data at its literal seed offset
        // (OFFSET_CDATA + 3 + 32), never the staged mem.seed copy — the source selection is
        // in the operands so the single re-open invoke cannot be bypassed by a branch fault
        boolean litSeed = !imp && origin == Const.ORIGIN_IMPORTED;
        short reopenOk =
                reopenStored(
                        buf,
                        (short) (lit + (imp ? 65 : 0)),
                        litSeed ? buf : mem.seed,
                        litSeed ? (short) (lit + 32) : (short) 0);
        if (reopenOk != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        JCSystem.commitTransaction();
        state.frameDigest(State.TX_INSTALL, mem, Const.HASH_LEN, (byte) 0x5A);
        state.frameCheck(mem);
    }

    /** T-FAIL (§4.3): {@code fails ← f} with its complement. */
    private void tFail(short f) {
        state.frameDigest(State.TX_FAILS, mem, (short) 0, (byte) 0x3C);
        JCSystem.beginTransaction();
        state.writeFails(f);
        state.frameDigest(State.TX_FAILS, mem, Const.HASH_LEN, (byte) 0xC3);
        state.frameCheck(mem);
        JCSystem.commitTransaction();
        state.frameDigest(State.TX_FAILS, mem, Const.HASH_LEN, (byte) 0x5A);
        state.frameCheck(mem);
    }

    /** T-OK (§4.3): {@code fails ← 0}. */
    private void tOk() {
        state.frameDigest(State.TX_FAILS, mem, (short) 0, (byte) 0x3C);
        JCSystem.beginTransaction();
        state.writeFails((short) 0);
        state.frameDigest(State.TX_FAILS, mem, Const.HASH_LEN, (byte) 0xC3);
        state.frameCheck(mem);
        JCSystem.commitTransaction();
        state.frameDigest(State.TX_FAILS, mem, Const.HASH_LEN, (byte) 0x5A);
        state.frameCheck(mem);
    }

    /** T-CHANGE (§4.3): fresh {@code wrapKey}, {@code ct} and {@code tag}. */
    private void tChange(byte[] buf) {
        byte[] w = mem.W;
        state.frameDigest(State.TX_CHANGE, mem, (short) 0, (byte) 0x3C);
        JCSystem.beginTransaction();
        wrapKey.setKey(w, W_NEWKEY);
        state.write(State.OFF_CT, w, W_CT, (short) 64);
        state.write(State.OFF_TAG, w, W_TAG, (short) 16);
        state.frameDigest(State.TX_CHANGE, mem, Const.HASH_LEN, (byte) 0xC3);
        state.frameCheck(mem);
        // rule K pre-commit source comparison, same shape as T-INSTALL: the seal opens under
        // the new access hash re-read from the command data at its literal offset while the
        // reads still see the uncommitted values
        if (reopenStored(buf, (short) (ISO7816.OFFSET_CDATA + 3)) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        JCSystem.commitTransaction();
        state.frameDigest(State.TX_CHANGE, mem, Const.HASH_LEN, (byte) 0x5A);
        state.frameCheck(mem);
    }

    /**
     * T-ERASE (§4.3): {@code life ← BLANK}; {@code wrapKey} overwritten with fresh random drawn
     * before the transaction opens; {@code ct}, {@code tag}, {@code fp}, {@code origin} and {@code
     * members} cleared (offsets 6–8 and 14–175; {@code edCounter} and {@code cert} survive); {@code
     * fails ← 0}; {@code offer ← NONE}.
     */
    private void tErase() {
        byte[] w = mem.W;
        mem.random.nextBytes(w, W_NEWKEY, Const.AES_KEY_LEN);
        secp.randomScalar(w, W_T);
        state.frameDigest(State.TX_INSTALL, mem, (short) 0, (byte) 0x3C);
        JCSystem.beginTransaction();
        state.setLife(Const.LIFE_BLANK);
        wrapKey.setKey(w, W_NEWKEY);
        state.clear(State.OFF_ORIGIN, (short) 2);
        state.clear(State.OFF_MEMBERS, (short) (State.OFF_TAG + 16 - State.OFF_MEMBERS));
        state.writeFails((short) 0);
        linkPrivate.setS(w, W_T, Const.HASH_LEN);
        state.setCoded(State.OFF_OFFER, Const.OFFER_NONE);
        state.frameDigest(State.TX_INSTALL, mem, Const.HASH_LEN, (byte) 0xC3);
        state.frameCheck(mem);
        JCSystem.commitTransaction();
        state.frameDigest(State.TX_INSTALL, mem, Const.HASH_LEN, (byte) 0x5A);
        state.frameCheck(mem);
    }

    /**
     * {@code 0 ≤ f < L} as a coded result: {@code f} is an unsigned 16-bit count, so in {@code
     * short} arithmetic the out-of-range values are {@code f < 0 || f >= L} (§7.3).
     */
    private short belowLimit(short f) {
        return f >= 0 && f < Const.FAIL_LIMIT ? Const.CHECK_OK : Const.CHECK_FAIL;
    }

    /**
     * VERIFY step 6 read-back gate, on a fresh {@code fails} read: the transaction is closed, the
     * read is consistent, equals {@code fb + 1} and {@code 0 < f₁ ≤ L} (§9.5).
     */
    private short gate(short fb) {
        short r = Const.CHECK_FAIL;
        if (JCSystem.getTransactionDepth() == 0) {
            short f1 = state.readFails();
            // f1 must be exactly the committed fb + 1, which also fixes 1 ≤ f1 ≤ L;
            // belowLimit(f1 − 1) keeps that range check explicit (§9.5 step 6)
            if (f1 == (short) (fb + 1) && belowLimit((short) (f1 - 1)) == Const.CHECK_OK) {
                r = Const.CHECK_OK;
            }
        }
        return r;
    }

    /** VERIFY step 6 failure: abort a still-open transaction, then T-ERASE and {@code 6F00}. */
    private void gateFail() {
        if (JCSystem.getTransactionDepth() != 0) {
            JCSystem.abortTransaction();
        }
        tErase();
        ISOException.throwIt(Const.SW_FAULT);
    }

    /**
     * One independent §7.2 MAC recomputation (VERIFY step 7): KDF108 from the stored {@code
     * wrapKey} over the candidate at {@code W_H}, then {@code CMAC(kMac, ct)} against the stored
     * {@code tag}, constant time. Loads both {@code K_enc} and {@code K_mac} so a match leaves
     * {@code K_enc} ready for the decryption of step 8.
     */
    private short match(byte[] w, short tagOff, byte fill) {
        Kdf.kdf108(
                mem, mem.verifyMac, wrapKey, Const.LABEL_WRAP, w, W_H, Const.HASH_LEN, w, W_KEYS);
        mem.kEnc.setKey(w, W_KEYS);
        mem.kMac.setKey(w, (short) (W_KEYS + 16));
        state.read(State.OFF_CT, w, W_CT, (short) 64);
        Util.arrayFillNonAtomic(w, tagOff, (short) 16, fill);
        mem.verifyMac.init(mem.kMac, Signature.MODE_SIGN);
        mem.verifyMac.sign(w, W_CT, (short) 64, w, tagOff);
        state.read(State.OFF_TAG, mem.P, P_STAG, (short) 16);
        return Bytes.equal(w, tagOff, mem.P, P_STAG, (short) 16);
    }

    /** VERIFY step 9–10: {@code f₁ = fb + 1} — {@code f₁ = L} erases, else {@code 63Cx}. */
    private void mismatch(short fb) {
        short f1 = (short) (fb + 1);
        if (f1 == Const.FAIL_LIMIT) {
            tErase();
            ISOException.throwIt(Const.SW_ERASED);
        }
        ISOException.throwIt((short) (Const.SW_WRONG_CODE | (Const.FAIL_LIMIT - f1)));
    }

    /**
     * One independent fingerprint check of VERIFY step 8 — and of every path that persists or
     * transfers the session seed (§16.2 item 12): recomputes {@code SHA-256(label ‖ seed)} of
     * {@code seed[sOff]} into the pre-filled {@code out[outOff..+32)} and compares it with the
     * stored {@code fp}, constant time. The stored fingerprint is the session seed's reference
     * outside transient memory: a fault that alters {@code mem.seed} in place after VERIFY is
     * caught here before the seed is re-sealed or exported.
     */
    short seedFingerprint(byte[] seed, short sOff, byte[] out, short outOff, byte fill) {
        Util.arrayFillNonAtomic(out, outOff, Const.HASH_LEN, fill);
        fpHash(seed, sOff, out, outOff);
        state.read(State.OFF_FP, mem.P, P_SFP, Const.HASH_LEN);
        return Bytes.equal(out, outOff, mem.P, P_SFP, Const.HASH_LEN);
    }

    /**
     * The stored {@code fp} compared with {@code fp[off..+32)}, constant time — for a fingerprint
     * already computed (CHANGE's new seal, whose {@code fpHash} ran inside {@link #wrap}).
     */
    short storedFingerprint(byte[] fp, short off) {
        state.read(State.OFF_FP, mem.P, P_SFP, Const.HASH_LEN);
        return Bytes.equal(fp, off, mem.P, P_SFP, Const.HASH_LEN);
    }

    /**
     * {@code out = SHA-512("qntx-card/v1/seed" ‖ t ‖ hostEntropy)} (§9.4): one seed computation of
     * the CREATE {@code P1 = 0} draw loop — the card's {@code t} is at {@code W_T}, the host's
     * entropy in {@code buf} — so the loop can compute it twice independently (§16.2 item 4).
     * Resets the engine: a command that died between update and doFinal leaves pending bytes.
     */
    private void seedHash(byte[] buf, short entropyOff, byte[] out, short oOff) {
        mem.sha512.reset();
        mem.sha512.update(Const.LABEL_SEED, (short) 0, (short) Const.LABEL_SEED.length);
        mem.sha512.update(mem.W, W_T, Const.HASH_LEN);
        mem.sha512.doFinal(buf, entropyOff, Const.HASH_LEN, out, oOff);
    }

    /** {@code out = SHA-256("qntx-card/v1/fingerprint" ‖ seed)} (§10.1). */
    void fpHash(byte[] seed, short sOff, byte[] out, short oOff) {
        // a command that died between update and doFinal leaves pending bytes
        mem.sha256.reset();
        mem.sha256.update(
                Const.LABEL_FINGERPRINT, (short) 0, (short) Const.LABEL_FINGERPRINT.length);
        mem.sha256.doFinal(seed, sOff, (short) 64, out, oOff);
    }

    /**
     * The wrap of §10.1 for a NEW {@code wrapKey} (CREATE, CHANGE, T-INSTALL): the fresh key at
     * {@code W_NEWKEY} is loaded into {@code mem.kMac} temporarily to run KDF108 (the persistent
     * {@code wrapKey.setKey} happens only inside the transaction); then {@code kEnc ‖ kMac} derive
     * from the hash at {@code W_H} and {@code W_CT}, {@code W_TAG}, {@code W_FP} are filled from
     * the seed in {@link Mem#seed}. The seed is not a parameter: §16.2 item 10 requires the
     * computation and its check to load guarded operands independently, so each use reads {@code
     * mem.seed} itself.
     */
    private void wrap(byte[] w) {
        mem.kMac.setKey(w, W_NEWKEY);
        Kdf.kdf108(
                mem, mem.storeMac, mem.kMac, Const.LABEL_WRAP, w, W_H, Const.HASH_LEN, w, W_KEYS);
        mem.kEnc.setKey(w, W_KEYS);
        mem.kMac.setKey(w, (short) (W_KEYS + 16));
        mem.storeCbc.init(mem.kEnc, Cipher.MODE_ENCRYPT, Const.ZEROS, (short) 0, (short) 16);
        mem.storeCbc.doFinal(mem.seed, (short) 0, (short) 64, w, W_CT);
        mem.storeMac.init(mem.kMac, Signature.MODE_SIGN);
        mem.storeMac.sign(w, W_CT, (short) 64, w, W_TAG);
        fpHash(mem.seed, (short) 0, w, W_FP);
        wrapCheck();
    }

    /**
     * The new wrap is opened again before the transaction that stores it (§16.2 item 10): the
     * {@code VERIFY} engines — independent of the storage engines that produced it — re-derive the
     * keys from the staged access hash and the new wrap key, recompute the tag, decrypt the
     * ciphertext and re-hash the fingerprint, each into its own pre-filled buffer ({@code
     * H[64..176)}, {@code P[0..32)}, free in all three callers once the members block is staged in
     * {@code H[0..49)}) and compared with what {@link #wrap} produced and with the seed it wrapped.
     * The seed is not a parameter: §16.2 item 10 requires this check to load it independently of
     * {@link #wrap}, so one substituted reference makes the operands differ.
     */
    private void wrapCheck() {
        Util.arrayFillNonAtomic(mem.H, H_CHK_SEED, (short) 112, (byte) 0xA5);
        Util.arrayFillNonAtomic(mem.P, P_CHK_FP, Const.HASH_LEN, (byte) 0x5A);
        mem.kMac.setKey(mem.W, W_NEWKEY);
        Kdf.kdf108(
                mem,
                mem.verifyMac,
                mem.kMac,
                Const.LABEL_WRAP,
                mem.W,
                W_H,
                Const.HASH_LEN,
                mem.H,
                H_CHK_KEYS);
        if (Bytes.equal(mem.H, H_CHK_KEYS, mem.W, W_KEYS, Const.HASH_LEN) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        mem.kEnc.setKey(mem.H, H_CHK_KEYS);
        mem.kMac.setKey(mem.H, (short) (H_CHK_KEYS + 16));
        mem.verifyMac.init(mem.kMac, Signature.MODE_SIGN);
        mem.verifyMac.sign(mem.W, W_CT, (short) 64, mem.H, H_CHK_TAG);
        if (Bytes.equal(mem.H, H_CHK_TAG, mem.W, W_TAG, (short) 16) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        mem.verifyCbc.init(mem.kEnc, Cipher.MODE_DECRYPT, Const.ZEROS, (short) 0, (short) 16);
        mem.verifyCbc.doFinal(mem.W, W_CT, (short) 64, mem.H, H_CHK_SEED);
        if (Bytes.equal(mem.H, H_CHK_SEED, mem.seed, (short) 0, (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        fpHash(mem.H, H_CHK_SEED, mem.P, P_CHK_FP);
        if (Bytes.equal(mem.P, P_CHK_FP, mem.W, W_FP, Const.HASH_LEN) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Bytes.wipe(mem.H, H_CHK_SEED, (short) 112);
        Bytes.wipe(mem.P, P_CHK_FP, Const.HASH_LEN);
    }

    /**
     * The install half of IMPORT {@code P1 = 0x01} (§9.14), called by {@link Transfer} after every
     * payload check passed: the decrypted payload at {@code buf[dataOff]} is {@code origin ‖
     * seed(64) ‖ accessHash_T(32) ‖ c ‖ IDs}; {@code dataLen} is the payload region to wipe ({@code
     * ct ‖ tag}). The seed is staged in {@link Mem#seed} for the wrap and the WalletInfo {@code
     * masterPublicKey}, then wiped; the payload is wiped before the response is written. {@code
     * verified} is cleared on success (§9.14). Staging the seed early is safe only because every
     * failure past this point is {@code 6F00}, which tears the session down and wipes {@code
     * Mem#seed} — every {@code 6A80} check runs before {@code install} is called. {@code life} is
     * the value {@link Transfer#import1} read at the start of the command; the guarded evaluations
     * below compare the live state against it, not merely against the BLANK/LOADED set.
     */
    short install(byte[] buf, short dataOff, short dataLen, short origin, short c, short life) {
        byte[] w = mem.W;
        byte[] h = mem.H;
        Util.arrayCopy(buf, (short) (dataOff + 1), mem.seed, (short) 0, (short) 64);
        Util.arrayCopy(buf, (short) (dataOff + 65), w, W_H, Const.HASH_LEN);
        h[H_MEMBERS] = (byte) c;
        short idsLen = (short) (c * 16);
        Util.arrayCopy(buf, (short) (dataOff + 98), h, (short) (H_MEMBERS + 1), idsLen);
        for (short i = (short) (H_MEMBERS + 1 + idsLen); i != (short) (H_MEMBERS + 49); i++) {
            h[i] = 0;
        }
        mem.random.nextBytes(w, W_NEWKEY, Const.AES_KEY_LEN);
        wrap(w);
        secp.randomScalar(w, W_T);
        // the staged seed and access hash are compared with their payload sources,
        // immediately before the guarded life reads (§16.2 item 4): a skipped copy
        // leaves zeros or the stale SHA-256(A) of identity.id, which the genuine
        // source card never sent
        if (Bytes.equal(mem.seed, (short) 0, buf, (short) (dataOff + 1), (short) 64)
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (Bytes.equal(w, W_H, buf, (short) (dataOff + 65), Const.HASH_LEN) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the staged members block is compared with its payload source in one call: the
        // count byte c at 97 and the IDs at 98.. are contiguous in the §9.13 payload, so the
        // staged c relates to the payload byte and the staged IDs to theirs together —
        // wrapCheck owns the same scratch regions, so a substituted H reference must surface
        // here rather than in a committed member list (§16.2 item 4)
        if (Bytes.equal(h, H_MEMBERS, buf, (short) (dataOff + 97), (short) (1 + idsLen))
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (Bytes.isZero(h, (short) (H_MEMBERS + 1 + idsLen), (short) (48 - idsLen))
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the guarded life check, evaluated twice, immediately before T-INSTALL (§16.2 item 4)
        if (state.life() != life || state.life() != life) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        tInstall(h, origin, buf, c, true);
        // K.2 reopens under the access hash reloaded from the payload at its literal offset;
        // this must complete before the payload wipe below erases that source (§9.14)
        if (reopenStored(buf, (short) (ISO7816.OFFSET_CDATA + 3 + 65)) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        checkInstalledState(origin, h);
        // every needed byte is out of buf now: the payload goes before the response lands (§9.14)
        Bytes.wipe(buf, dataOff, dataLen);
        session.clearVerified();
        short len = walletInfo(buf);
        Bytes.wipe(mem.seed, (short) 0, (short) mem.seed.length);
        derivation.wipeCaches();
        session.markEffect(Const.INS_IMPORT);
        return len;
    }

    /** The committed member count, range-checked before either length or copy uses it (§9.2). */
    private short memberCount(byte[] a, short off) {
        short c = (short) (a[off] & 0xFF);
        if (c < 1 || c > 3) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return c;
    }

    /** The WalletInfo length of §9.2 for a range-checked member count. */
    private short walletInfoLen(short c) {
        return (short) (Const.COMPRESSED_LEN + 2 + (short) (c * 16));
    }

    /** The count+members read-back length for a range-checked member count. */
    private short memberReadbackLen(short c) {
        return (short) (1 + c * 16);
    }

    /** The second count's independent WalletInfo length, compared with the assembled length. */
    private short checkWalletInfoLen(short c, short len) {
        if (walletInfoLen(c) != len) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return len;
    }

    /**
     * WalletInfo of §9.2 — {@code masterPublicKey(33) ‖ origin(1) ‖ c(1) ‖ IDs} — read back from
     * the stored coded state, at buffer offset 0. A stored count outside {@code [1, 3]} is a
     * detected fault.
     */
    private short walletInfo(byte[] buf) {
        byte[] p = mem.P;
        byte[] w = mem.W;
        derivation.masterPublicKey(buf, (short) 0);
        // I.1: the master node in N is dead before state bytes are assembled beside its output
        Bytes.wipe(mem.N, (short) 0, (short) mem.N.length);
        short o = state.origin();
        buf[Const.COMPRESSED_LEN] = o == Const.ORIGIN_GENERATED ? (byte) 0x01 : (byte) 0x02;
        state.read(State.OFF_MEMBERS, p, (short) 0, (short) 49);
        short c = memberCount(p, (short) 0);
        buf[(short) (Const.COMPRESSED_LEN + 1)] = (byte) c;
        Util.arrayCopy(p, (short) 1, buf, (short) (Const.COMPRESSED_LEN + 2), (short) (c * 16));
        short len = walletInfoLen(c);
        // I.2: derive the master again into N2, re-read origin and members, and compare the
        // exact bytes that leave; the second count also fixes the response length (§9.2)
        derivation.masterCheck(w, (short) 0);
        if (Bytes.equal(buf, (short) 0, w, (short) 0, Const.COMPRESSED_LEN) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        short o2 = state.origin();
        byte ob = o2 == Const.ORIGIN_GENERATED ? (byte) 0x01 : (byte) 0x02;
        if (buf[Const.COMPRESSED_LEN] != ob) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        state.read(State.OFF_MEMBERS, w, Const.COMPRESSED_LEN, (short) 49);
        short c2 = memberCount(w, Const.COMPRESSED_LEN);
        len = checkWalletInfoLen(c2, len);
        if (Bytes.equal(
                        buf,
                        (short) (Const.COMPRESSED_LEN + 1),
                        w,
                        Const.COMPRESSED_LEN,
                        memberReadbackLen(c2))
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Bytes.wipe(mem.N2, (short) 0, (short) mem.N2.length);
        return len;
    }
}
