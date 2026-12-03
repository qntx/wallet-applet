// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.KeyBuilder;
import javacard.security.Signature;
import javacardx.crypto.Cipher;

/**
 * The §8 secure session: OPEN (§8.1), the command/response records (§8.3–8.4), teardown (§8.5) and
 * the coded session flags (§16.2 item 1). All state is transient: four AES keys in {@code
 * CLEAR_ON_DESELECT} objects, the five record engines re-armed per session and one {@code byte[26]}
 * holding the ten 16-bit words {@code open}, {@code verified}, {@code ctr}, {@code pending}, {@code
 * waited} (the plain WAIT counter of §9.15, the only uncoded word), {@code verifiedShadow}, {@code
 * pendingExportShadow}, {@code rxAuth}, {@code rxLen} and the dispatch {@code INS ‖ P1} record —
 * the second words {@code setVerified} and {@code setPendingExport} write alongside theirs so a
 * guarded check's two evaluations never read the same flag (§16.2 item 1).
 */
final class Session {
    /** Offsets of the 16-bit words inside {@link #words}. */
    private static final short O_OPEN = 0;

    private static final short O_VERIFIED = 2;
    private static final short O_CTR = 4;
    private static final short O_PENDING = 6;
    private static final short O_WAITED = 8;
    private static final short O_VERIFIED_SHADOW = 10;
    private static final short O_PENDING_SHADOW = 12;
    private static final short O_RX_AUTH = 14;
    private static final short O_RX_LEN = 16;
    private static final short O_CMD = 18;

    private static final short O_DISPATCH = 20;

    /** The outer response length {@link #open} commits to, for the transmission check. */
    private static final short O_OUTLEN = 22;

    /** The handler-completion word of §16.2 item 14: {@code EFFECT_DONE ^ INS} or cleared. */
    private static final short O_EFFECT = 24;

    /**
     * {@link Mem#W} record layout (below {@link Mem#W_DER}): independent counter loads, IV seed/IV,
     * the two 8-byte tag slots (CMAC writes 16 bytes; only the first 8 are compared, and the tail
     * is dead before the next use) and the duplicate ciphertext slot.
     */
    private static final short W_CTR1 = 0;

    private static final short W_CTR2 = 2;
    private static final short W_IVSEED = 16;
    private static final short W_IV = 32;
    private static final short W_TAG1 = 48;
    private static final short W_TAG2 = 56;
    private static final short W_CT = 64;

    /**
     * {@link Mem#W} layout of {@link #open}: transcript hash, compressed identity, then the Z point
     * only after the signature copy has completed; the certificate read-back reuses the dead Z
     * slot. Session keys are KDFed in {@link Mem#H}, never in W (§8.1, §16.3 item 3).
     */
    private static final short W_TH = 32;

    /** A4's independent transcript slot, disjoint from the first transcript hash. */
    private static final short W_TH2 = 0;

    private static final short W_A = 64;
    private static final short W_ZPT = 64;
    private static final short W_Z = 65;
    private static final short W_CERT = 64;

    /** {@link Mem#H} slots of {@link #open}'s two independent session-key derivations. */
    private static final short H_K1 = 0;

    private static final short H_K2 = 64;

    /** {@link Mem#P} slot of {@link #open}: the host ephemeral. */
    private static final short P_HOST = 0;

    /**
     * {@link Mem#P} record-check slots: the first plaintext/ciphertext block, its independent
     * corrected copy, the second IV seed/IV and the single-block check ciphertext (§8.3–8.4). They
     * are dead command scratch by the time a record is unwrapped or wrapped.
     */
    private static final short P_C1 = 0;

    private static final short P_P1 = 16;
    private static final short P_IVSEED = 32;
    private static final short P_IV2 = 48;
    private static final short P_CHECK = 64;

    /** {@link Mem#N} slots of {@link #open}: scalar x and the independent cardEph point. */
    private static final short N_X = 0;

    private static final short N_EPH2 = 32;

    private final Mem mem;
    private final State state;
    private final Secp256k1 secp;
    private final Identity identity;
    private final AESKey kce;
    private final AESKey kcm;
    private final AESKey kre;
    private final AESKey krm;

    /**
     * The record layer's own engines (§8.3–8.4): {@code ceEnc}/{@code ceDec} on {@code kce},
     * duplicated {@code reEnc}/{@code reEnc2} on {@code kre} and duplicated CMAC pairs. {@link
     * #initEngines} sets them up once per session in {@link #open} and once per teardown with the
     * random replacement keys — {@code Cipher.doFinal}/{@code Signature.sign} reset an engine to
     * its initialised state, so a record costs no {@code init} at all (architecture §5.1).
     */
    private final Cipher ceEnc;

    private final Cipher ceDec;
    private final Cipher reEnc;
    private final Cipher reEnc2;
    private final Signature cm;
    private final Signature cm2;
    private final Signature rm;
    private final Signature rm2;
    private final byte[] words;

    Session(Mem mem, State state, Secp256k1 secp, Identity identity) {
        this.mem = mem;
        this.state = state;
        this.secp = secp;
        this.identity = identity;
        kce = aesKey();
        kcm = aesKey();
        kre = aesKey();
        krm = aesKey();
        ceEnc = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
        ceDec = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
        reEnc = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
        reEnc2 = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
        cm = Signature.getInstance(Signature.ALG_AES_CMAC_128, false);
        cm2 = Signature.getInstance(Signature.ALG_AES_CMAC_128, false);
        rm = Signature.getInstance(Signature.ALG_AES_CMAC_128, false);
        rm2 = Signature.getInstance(Signature.ALG_AES_CMAC_128, false);
        words = JCSystem.makeTransientByteArray((short) 26, JCSystem.CLEAR_ON_DESELECT);
    }

    private static AESKey aesKey() {
        return (AESKey)
                KeyBuilder.buildKey(
                        KeyBuilder.TYPE_AES_TRANSIENT_DESELECT, KeyBuilder.LENGTH_AES_128, false);
    }

    /** Initialises the eight record engines on whatever the four session keys currently hold. */
    private void initEngines() {
        ceEnc.init(kce, Cipher.MODE_ENCRYPT);
        ceDec.init(kce, Cipher.MODE_DECRYPT);
        reEnc.init(kre, Cipher.MODE_ENCRYPT);
        reEnc2.init(kre, Cipher.MODE_ENCRYPT);
        cm.init(kcm, Signature.MODE_SIGN);
        cm2.init(kcm, Signature.MODE_SIGN);
        rm.init(krm, Signature.MODE_SIGN);
        rm2.init(krm, Signature.MODE_SIGN);
    }

    /**
     * OPEN (§8.1). The four checks run before teardown, so a rejected OPEN leaves a previous
     * session alive; no persistent write happens. Writes the response at buffer offset 0 and
     * returns its length.
     */
    short open(APDU apdu, short lc) {
        byte[] buf = apdu.getBuffer();
        short life = state.life();
        if (life != Const.LIFE_BLANK && life != Const.LIFE_LOADED) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (buf[ISO7816.OFFSET_P1] != 0 || buf[ISO7816.OFFSET_P2] != 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        if (lc != Const.POINT_LEN) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        if (buf[ISO7816.OFFSET_CDATA] != 0x04) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        teardown();
        byte[] p = mem.P;
        byte[] w = mem.W;
        byte[] h = mem.H;
        Util.arrayCopy(buf, ISO7816.OFFSET_CDATA, p, P_HOST, Const.POINT_LEN);
        secp.randomScalar(mem.N, N_X);
        // the drawn scalar is checked in range a second time, independently of the
        // draw loop's own check, immediately before it is used (§16.2 item 4)
        if (Secp256k1.inRange(mem.N, N_X) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // cardEph = x·G straight into the response area. x stays in N, so no secret of
        // the key agreement is in W while signHash copies r ‖ s out of W_DER (§16.3 item 3)
        secp.mul(mem.N, N_X, Secp256k1.G, (short) 0, buf, (short) 0);
        identity.identity(w, W_A);
        mem.sha256.reset();
        mem.sha256.update(Const.LABEL_SESSION, (short) 0, (short) Const.LABEL_SESSION.length);
        mem.sha256.update(p, P_HOST, Const.POINT_LEN);
        mem.sha256.update(buf, (short) 0, Const.POINT_LEN);
        mem.sha256.doFinal(w, W_A, Const.COMPRESSED_LEN, w, W_TH);
        identity.signHash(w, W_TH, buf, Const.POINT_LEN);
        try {
            secp.mul(mem.N, N_X, p, P_HOST, w, W_ZPT);
            // A4's independent cardEph′ is computed while x is still loaded, into the
            // disjoint N slot the post-output check compares (§8.1)
            secp.mul(mem.N, N_X, Secp256k1.G, (short) 0, mem.N, N_EPH2);
        } catch (CryptoException e) {
            // §8.1: a multiplication failure on hostEph means an invalid point
            secp.wipeScalar();
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        secp.wipeScalar();
        // the session keys are derived twice into separate H slots and compared in constant
        // time: a single fault inside one KDF leaves a mismatch (§16.2 item 4); Z is shared —
        // a fault on it desynchronises the card from the host, which refuses the first record
        Kdf.kdf(
                mem,
                w,
                W_Z,
                (short) 32,
                Const.LABEL_KDF_SESSION,
                w,
                W_TH,
                Const.HASH_LEN,
                h,
                H_K1,
                (short) 64);
        Kdf.kdf(
                mem,
                w,
                W_Z,
                (short) 32,
                Const.LABEL_KDF_SESSION,
                w,
                W_TH,
                Const.HASH_LEN,
                h,
                H_K2,
                (short) 64);
        if (Bytes.equal(h, H_K1, h, H_K2, (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        kce.setKey(h, (short) (H_K1 + 0));
        kcm.setKey(h, (short) (H_K1 + 16));
        kre.setKey(h, (short) (H_K1 + 32));
        krm.setKey(h, (short) (H_K1 + 48));
        // each key object is read back and compared with the derivation: a skipped or
        // faulted setKey leaves no session keys at all (§16.2 item 4)
        kce.getKey(h, (short) (H_K2 + 0));
        kcm.getKey(h, (short) (H_K2 + 16));
        kre.getKey(h, (short) (H_K2 + 32));
        krm.getKey(h, (short) (H_K2 + 48));
        if (Bytes.equal(h, H_K2, h, H_K1, (short) 64) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        initEngines();
        setWord(O_OPEN, Const.SESSION_OPEN);
        state.cert(buf, (short) (Const.POINT_LEN + 64));
        checkOpen(buf, (short) 226);
        // the transmission boundary compares the length it sends with this word (§16.2 item 14)
        setWord(O_OUTLEN, (short) ((short) 226 ^ Const.OUT_MARK));
        return 226;
    }

    /**
     * A4 second instance: reload x for an independent {@code x·G}, recompute the transcript hash,
     * verify the signature in the response twice under the identity key, re-read the certificate
     * and compare every response byte class plus the length (§8.1).
     */
    void checkOpen(byte[] buf, short len) {
        if (len != (short) 226) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        byte[] p = mem.P;
        byte[] w = mem.W;
        if (Bytes.equal(buf, (short) 0, mem.N, N_EPH2, Const.POINT_LEN) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        identity.identity(w, W_A);
        mem.sha256.reset();
        mem.sha256.update(Const.LABEL_SESSION, (short) 0, (short) Const.LABEL_SESSION.length);
        mem.sha256.update(p, P_HOST, Const.POINT_LEN);
        mem.sha256.update(buf, (short) 0, Const.POINT_LEN);
        mem.sha256.doFinal(w, W_A, Const.COMPRESSED_LEN, w, W_TH2);
        short v1 = identity.verifyOwnHash(w, W_TH2, buf, Const.POINT_LEN);
        short v2 = identity.verifyOwnHash(w, W_TH2, buf, Const.POINT_LEN);
        if (v1 != Const.CHECK_OK || v2 != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        state.cert(w, W_CERT);
        if (Bytes.equal(buf, (short) (Const.POINT_LEN + 64), w, W_CERT, Const.CERT_LEN)
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
    }

    /**
     * §8.3 steps 1–5: validates and decrypts a command record in place at {@code OFFSET_CDATA};
     * returns the inner plaintext length. Steps 2–5 tear the session down and throw the outer
     * status.
     */
    short unwrap(APDU apdu, short lc) {
        byte[] buf = apdu.getBuffer();
        if (openWord() != Const.SESSION_OPEN) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (buf[ISO7816.OFFSET_P1] != 0 || buf[ISO7816.OFFSET_P2] != 0) {
            tearThrow(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        if (lc < 24 || (short) (lc & 0x0F) != 8) {
            tearThrow(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        byte[] w = mem.W;
        short ctLen = (short) (lc - 8);
        // tag = CMAC(K_cm, u16(ctr) ‖ ct)[0..8), computed twice independently:
        // each side loads the counter and the record length itself into its own
        // pre-filled output slot (§16.2 item 10)
        Util.setShort(w, W_CTR1, getWord(O_CTR));
        Util.arrayFillNonAtomic(w, W_TAG1, (short) 8, (byte) 0xA5);
        cm.update(w, W_CTR1, (short) 2);
        cm.update(buf, ISO7816.OFFSET_CDATA, (short) (lc - 8));
        cm.sign(w, (short) 0, (short) 0, w, W_TAG1);
        Util.setShort(w, W_CTR2, getWord(O_CTR));
        Util.arrayFillNonAtomic(w, W_TAG2, (short) 8, (byte) 0x5A);
        cm2.update(w, W_CTR2, (short) 2);
        cm2.update(buf, ISO7816.OFFSET_CDATA, (short) (lc - 8));
        cm2.sign(w, (short) 0, (short) 0, w, W_TAG2);
        short t1 = Bytes.equal(w, W_TAG1, buf, (short) (ISO7816.OFFSET_CDATA + ctLen), (short) 8);
        if (t1 != Const.CHECK_OK) {
            tearThrow(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        short t2 = Bytes.equal(w, W_TAG2, buf, (short) (ISO7816.OFFSET_CDATA + ctLen), (short) 8);
        if (t2 != Const.CHECK_OK) {
            tearThrow(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        // IV₁ = AES(K_ce, 0x01 ‖ 0¹³ ‖ u16(ctr)): one CBC block with a zero IV; ceDec
        // runs zero-IV too, so the first plaintext block is corrected by xoring the IV
        byte[] p = mem.P;
        Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, p, P_C1, (short) 16);
        initIv(w, (byte) 0x01);
        ceEnc.doFinal(w, W_IVSEED, (short) 16, w, W_IV);
        ceDec.doFinal(buf, ISO7816.OFFSET_CDATA, ctLen, buf, ISO7816.OFFSET_CDATA);
        for (short i = 15; i >= 0; i--) {
            buf[(short) (ISO7816.OFFSET_CDATA + i)] ^= w[(short) (W_IV + i)];
        }
        // §8.3 C1: independently reload the counter, correct the first plaintext block with
        // IV₂ and re-encrypt that one block; it must reproduce the public ciphertext block.
        Util.arrayCopyNonAtomic(buf, ISO7816.OFFSET_CDATA, p, P_P1, (short) 16);
        p[P_IVSEED] = (byte) 0x01;
        Util.arrayFillNonAtomic(p, (short) (P_IVSEED + 1), (short) 13, (byte) 0);
        Util.setShort(p, (short) (P_IVSEED + 14), getWord(O_CTR));
        ceEnc.doFinal(p, P_IVSEED, (short) 16, p, P_IV2);
        for (short i = 15; i >= 0; i--) {
            p[(short) (P_P1 + i)] ^= p[(short) (P_IV2 + i)];
        }
        ceEnc.doFinal(p, P_P1, (short) 16, p, P_CHECK);
        if (Bytes.equalCopy(p, P_CHECK, p, P_C1, (short) 16) != Const.CHECK_OK) {
            tearThrow(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        short plen = Bytes.unpad(buf, ISO7816.OFFSET_CDATA, ctLen);
        if (plen < 0) {
            // process() wipes the APDU buffer on every exceptional exit (§16.3 item 3)
            tearThrow(ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        // the dispatcher's use gate is armed last, only after both tag comparisons and the
        // padding check passed: length first, then the coded authenticated word (§16.2 item 10)
        setWord(O_RX_LEN, plen);
        setWord(O_RX_AUTH, Const.RECORD_OK);
        return plen;
    }

    /** Clears the command-record use gate before a record and after a response (§16.2 item 10). */
    void clearRx() {
        setWord(O_RX_AUTH, (short) 0);
        setWord(O_RX_LEN, (short) -1);
    }

    /** The coded word {@link #unwrap} writes last for an authenticated command record. */
    short rxAuth() {
        return getWord(O_RX_AUTH);
    }

    /** The plaintext length {@link #unwrap} wrote with the authenticated word. */
    short rxLen() {
        return getWord(O_RX_LEN);
    }

    /**
     * §8.4: wraps {@code data ‖ SW} (already at buffer offset 0) into a response record and wipes
     * every buffer byte past the R-APDU — the decrypted record's plaintext and M2 padding at {@code
     * OFFSET_CDATA} must not survive the command (§16.3 item 3). Returns the R-APDU length.
     */
    short wrap(APDU apdu, short dataLen, short sw, short expected) {
        return wrapBuffer(apdu.getBuffer(), dataLen, sw, expected);
    }

    /** The record wrap of {@link #wrap(APDU, short, short)}, direct on a plaintext buffer. */
    short wrapBuffer(byte[] buf, short dataLen, short sw, short expected) {
        byte[] w = mem.W;
        // §16.2 item 10, at the point of use: a successful plaintext is exactly the length the
        // dispatch record's command produces, and a refusal carries no data at all — the
        // dispatcher evaluates the same expectation independently before this call
        if (sw == ISO7816.SW_NO_ERROR) {
            if (dataLen != expected) {
                ISOException.throwIt(Const.SW_FAULT);
            }
        } else if (dataLen != 0) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Util.setShort(buf, dataLen, sw);
        // §17 G1: Fletcher-16 over the plaintext the padding must not touch — buf[0..e) with
        // e the dispatch-recorded expected length — computed before pad and again after it;
        // a padding write displaced below e changes the checksum (error responses have e = 0,
        // the empty range trivially stable)
        short ePad = expected;
        short fBefore = Bytes.fletcher16(buf, (short) 0, ePad);
        // the padded length is recomputed independently and bounded (§16.2 item 10)
        short plen = Bytes.pad(buf, (short) 0, (short) (dataLen + 2));
        short plen2 = (short) ((((short) (dataLen + 2) >> 4) + 1) << 4);
        if (plen != plen2 || plen > 192) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (Bytes.fletcher16(buf, (short) 0, ePad) != fBefore) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // §16.2 item 14, rule I at the record layer: the padding is re-checked from the
        // dispatch-recorded expected length, independent of dataLen — the SW bytes sit exactly
        // at e, the 0x80 marker at e + 2 and only zeros follow up to the padded length
        // recomputed from e. For an error response e = 0, the refusal carrying no plaintext
        short e = expected;
        if (buf[e] != (byte) (sw >>> 8) || buf[(short) (e + 1)] != (byte) sw) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (buf[(short) (e + 2)] != (byte) 0x80) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        short ep = (short) ((((short) (e + 2) >> 4) + 1) << 4);
        if (Bytes.isZero(buf, (short) (e + 3), (short) (ep - (short) (e + 3))) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // zero-IV CBC over the first-block-xored plaintext is CBC with the IV of §8.4
        byte[] p = mem.P;
        Util.arrayCopyNonAtomic(buf, (short) 0, p, P_P1, (short) 16);
        initIv(w, (byte) 0x02);
        reEnc.doFinal(w, W_IVSEED, (short) 16, w, W_IV);
        for (short i = 15; i >= 0; i--) {
            buf[i] ^= w[(short) (W_IV + i)];
        }
        // §8.4 R1: independently reload the counter, build IV₂ in its own slot, correct the
        // saved first plaintext block and re-encrypt that one block for comparison below.
        p[P_IVSEED] = (byte) 0x02;
        Util.arrayFillNonAtomic(p, (short) (P_IVSEED + 1), (short) 13, (byte) 0);
        Util.setShort(p, (short) (P_IVSEED + 14), getWord(O_CTR));
        reEnc2.doFinal(p, P_IVSEED, (short) 16, p, P_IV2);
        for (short i = 15; i >= 0; i--) {
            p[(short) (P_P1 + i)] ^= p[(short) (P_IV2 + i)];
        }
        Util.arrayFillNonAtomic(w, W_CT, plen, (byte) 0xA5);
        reEnc.doFinal(buf, (short) 0, plen, w, W_CT);
        reEnc2.doFinal(buf, (short) 0, plen, buf, (short) 0);
        if (Bytes.equalCopy(w, W_CT, buf, (short) 0, plen) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // reEnc2 is zero-IV CBC, so each complete single-block doFinal is an independent
        // encryption; the public first ciphertext block is compared with equalCopy.
        reEnc2.doFinal(p, P_P1, (short) 16, p, P_CHECK);
        if (Bytes.equalCopy(p, P_CHECK, buf, (short) 0, (short) 16) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Util.setShort(w, W_CTR1, getWord(O_CTR));
        Util.arrayFillNonAtomic(w, W_TAG1, (short) 8, (byte) 0xA5);
        rm.update(w, W_CTR1, (short) 2);
        rm.update(buf, (short) 0, plen);
        rm.sign(w, (short) 0, (short) 0, w, W_TAG1);
        Util.setShort(w, W_CTR2, getWord(O_CTR));
        Util.arrayFillNonAtomic(w, W_TAG2, (short) 8, (byte) 0x5A);
        rm2.update(w, W_CTR2, (short) 2);
        rm2.update(w, W_CT, plen);
        rm2.sign(w, (short) 0, (short) 0, w, W_TAG2);
        if (Bytes.equalCopy(w, W_TAG1, w, W_TAG2, (short) 8) != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Util.arrayCopyNonAtomic(w, W_TAG1, buf, plen, (short) 8);
        short used = (short) (plen + 8);
        Bytes.wipe(buf, used, (short) (buf.length - used));
        // §16.2 item 14: the transmission boundary compares the length it sends with this word
        setWord(O_OUTLEN, (short) (used ^ Const.OUT_MARK));
        return used;
    }

    /**
     * §8.4: advances {@code ctr} after the response was sent; the response carrying {@code ctr =
     * 0xFFFF} and any inner {@code 6F00} tear the session down (§8.5). The increment is duplicated
     * and read back twice (§16.2 item 10).
     */
    void afterResponse(short sw) {
        clearRx();
        if (sw == Const.SW_FAULT || getWord(O_CTR) == (short) 0xFFFF) {
            teardown();
        } else {
            short c1 = (short) (getWord(O_CTR) + 1);
            short c2 = (short) (getWord(O_CTR) + 1);
            if (c1 != c2) {
                teardown();
                return;
            }
            setWord(O_CTR, c1);
            short r1 = getWord(O_CTR);
            short r2 = getWord(O_CTR);
            if (r1 != c1 || r2 != c2) {
                teardown();
            }
        }
    }

    /**
     * §8.5: wipes, in spec order, the {@code verified} flag, the session seed, the derivation
     * caches, the pending state (its transfer keys overwritten with fresh random values, §16.2 item
     * 4), {@code waited}, the four session keys (random-overwritten, engines re-armed, then {@code
     * clearKey()}; §16.2 item 10), {@code ctr} and the open flag. If a session was open, {@link
     * #initEngines} re-arms the record engines on the random replacement keys before the key
     * objects are cleared, so no engine keeps a session-key schedule past the session (§16.3); a
     * teardown with nothing to tear down (e.g. a bare SELECT) skips it. Idempotent; also runs in
     * {@code select()} and OPEN without relying on deselection.
     */
    void teardown() {
        clearRx();
        short wasOpen = getWord(O_OPEN);
        setWord(O_VERIFIED, (short) 0);
        setWord(O_VERIFIED_SHADOW, (short) 0);
        Bytes.wipe(mem.seed, (short) 0, (short) mem.seed.length);
        Bytes.wipe(mem.secpCache, (short) 0, (short) mem.secpCache.length);
        Bytes.wipe(mem.edCache, (short) 0, (short) mem.edCache.length);
        // the Ed25519 stream, the pending export and import states (§8.5)
        endPending();
        setWord(O_WAITED, (short) 0);
        burnKey(kce);
        burnKey(kcm);
        burnKey(kre);
        burnKey(krm);
        setWord(O_CTR, (short) 0);
        setWord(O_OPEN, (short) 0);
        if (wasOpen == Const.SESSION_OPEN) {
            initEngines();
        }
        kce.clearKey();
        kcm.clearKey();
        kre.clearKey();
        krm.clearKey();
        // a torn-down session reads back fully cleared; -1 is only the between-records disarmed
        // length that clearRx leaves while the session stays open
        setWord(O_RX_LEN, (short) 0);
        setWord(O_CMD, (short) 0);
        setWord(O_DISPATCH, (short) 0);
        // O_OUTLEN is not cleared here: a response record committed before an inner 6F00's
        // teardown must still match at the transmission check; process() clears it on entry
        setWord(O_EFFECT, (short) 0);
    }

    /** Coded read of {@code verified}: {@code 0x0000} is the safe cleared state (§16.2 item 1). */
    short verified() {
        short v = getWord(O_VERIFIED);
        if (v != Const.VERIFIED_YES && v != Const.VERIFIED_NO && v != 0) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return v == Const.VERIFIED_YES ? Const.VERIFIED_YES : Const.VERIFIED_NO;
    }

    /**
     * Coded read of the {@code verified} shadow word (§16.2 item 1): {@code 0x0000} is the
     * platform-cleared state, any other non-member a detected fault. {@link #setVerified} is the
     * only writer of the member, so a first {@link #verified} evaluation forced to {@code
     * VERIFIED_YES} cannot make this second, independent read agree.
     */
    short verifiedShadow() {
        short v = getWord(O_VERIFIED_SHADOW);
        if (v != Const.VERIFIED_SHADOW && v != 0) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return v == Const.VERIFIED_SHADOW ? Const.VERIFIED_YES : Const.VERIFIED_NO;
    }

    /** VERIFY (§9.5 step 1) and ERASE clear {@code verified} to the coded NO member. */
    void clearVerified() {
        setWord(O_VERIFIED, Const.VERIFIED_NO);
        setWord(O_VERIFIED_SHADOW, (short) 0);
    }

    /** VERIFY and CREATE set {@code verified} on success (§9.2). */
    void setVerified() {
        setWord(O_VERIFIED, Const.VERIFIED_YES);
        setWord(O_VERIFIED_SHADOW, Const.VERIFIED_SHADOW);
    }

    /**
     * The plain WAIT count, 0..{@code W} (§9.15): uncoded session state, read by VERIFY step 3 — a
     * faulted read buys at most one unwaited attempt (§16.2 item 4 note).
     */
    short waited() {
        return getWord(O_WAITED);
    }

    /** {@code waited ← min(waited + 1, W)} (§9.15). */
    void addWait() {
        short w = getWord(O_WAITED);
        setWord(O_WAITED, w == Const.WAIT_UNITS ? w : (short) (w + 1));
    }

    /** VERIFY step 4 consumes the completed wait units. */
    void clearWaited() {
        setWord(O_WAITED, (short) 0);
    }

    /**
     * §9.2 pending states, before dispatch: returns the pending code this command continues and
     * ends (word {@code <- 0x0000}) every pending state it does not continue. A corrupt word is a
     * detected fault.
     */
    short beginDispatch(byte ins, byte p1) {
        // I.2: record the command words before the handler response overwrites the
        // plaintext in the APDU buffer; checkOutput reads this independent copy (§16.2 item 10)
        setWord(O_CMD, (short) ((short) ((short) (ins & 0xFF) << 8) | (short) (p1 & 0xFF)));
        short p = getWord(O_PENDING);
        if (p == 0) {
            return 0;
        }
        short cont;
        if (p == Const.PENDING_STREAM) {
            cont =
                    ins == Const.INS_SIGN_ED25519 && (p1 == 1 || p1 == 2)
                            ? Const.PENDING_STREAM
                            : (short) 0;
        } else if (p == Const.PENDING_EXPORT) {
            cont = ins == Const.INS_EXPORT && p1 == 1 ? Const.PENDING_EXPORT : (short) 0;
        } else if (p == Const.PENDING_IMPORT) {
            cont = ins == Const.INS_IMPORT && p1 == 1 ? Const.PENDING_IMPORT : (short) 0;
        } else {
            ISOException.throwIt(Const.SW_FAULT);
            return 0;
        }
        if (cont == 0) {
            endPending();
        }
        return cont;
    }

    /**
     * §9.2 pending states, after dispatch: a continuation command ends its own pending state on
     * every outcome except a successful {@code SIGN_ED25519} {@code P1 = 0x01}.
     */
    void endDispatch(short pending, byte ins, byte p1, short sw) {
        setWord(O_DISPATCH, Const.DISPATCH_DONE);
        if (pending == 0) {
            return;
        }
        if (ins != Const.INS_SIGN_ED25519 || p1 != 1 || sw != ISO7816.SW_NO_ERROR) {
            endPending();
        }
    }

    /** The dispatch-time {@code INS ‖ P1} record written before any response assembly. */
    short dispatchCommand() {
        return getWord(O_CMD);
    }

    /**
     * Invalidate the dispatch-completion word before the dispatch invoke (§16.2 item 10): only
     * {@link #endDispatch} writes {@code DISPATCH_DONE} again, so a dispatch invoke that never ran
     * leaves a non-member here.
     */
    void armDispatch() {
        setWord(O_DISPATCH, (short) 0);
        setWord(O_EFFECT, (short) 0);
    }

    /**
     * The handler-completion write of §16.2 item 14: the last statement of every inner handler,
     * after its effect read-backs. A skipped or bypassed handler never runs it, a skipped write
     * leaves the armed zero and a wrong branch leaves another command's value — all rejected by
     * {@code checkOutput}.
     */
    void markEffect(byte ins) {
        setWord(O_EFFECT, (short) (Const.EFFECT_DONE ^ (short) (ins & 0xFF)));
    }

    /** The raw handler-completion word; the caller compares it with {@code EFFECT_DONE ^ INS}. */
    short effect() {
        return getWord(O_EFFECT);
    }

    /**
     * The outer response-length commit of §16.2 item 14: {@code len ^ OUT_MARK}, so the cleared
     * word never matches and a stale length of a different command does not either.
     */
    void setOuterLen(short len) {
        setWord(O_OUTLEN, (short) (len ^ Const.OUT_MARK));
    }

    /**
     * The outer response length a handler committed to ({@code 0}: none). Read and cleared by
     * {@code WalletApplet.process} at the transmission boundary, cleared again at its start.
     */
    short takeOuterLen() {
        short v = getWord(O_OUTLEN);
        setWord(O_OUTLEN, (short) 0);
        return v;
    }

    /** The raw dispatch-completion word; the caller compares it with {@code DISPATCH_DONE}. */
    short dispatchState() {
        return getWord(O_DISPATCH);
    }

    /**
     * Coded read of the pending word (§16.2 item 1): {@code 0x0000} is the platform-cleared no
     * pending state; any other non-member is a detected fault.
     */
    short pending() {
        short p = getWord(O_PENDING);
        if (p != 0
                && p != Const.PENDING_STREAM
                && p != Const.PENDING_EXPORT
                && p != Const.PENDING_IMPORT) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return p;
    }

    /**
     * Coded read of the {@code pendingExport} shadow word (§16.2 item 1): {@code 0x0000} when no
     * export is pending, any other non-member a detected fault. {@link #setPendingExport} is the
     * only writer of the member, so a first {@link #pending} evaluation forced to {@code
     * PENDING_EXPORT} cannot make this second, independent read agree.
     */
    short pendingExportShadow() {
        short p = getWord(O_PENDING_SHADOW);
        if (p != Const.PENDING_EXPORT_SHADOW && p != 0) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return p == Const.PENDING_EXPORT_SHADOW ? Const.PENDING_EXPORT : (short) 0;
    }

    /** A successful {@code SIGN_ED25519} {@code P1 = 0x00} arms the stream pending state (§9.2). */
    void setPending(short code) {
        setWord(O_PENDING, code);
    }

    /** A successful {@code EXPORT} {@code P1 = 0x00} arms the export pending state (§9.2). */
    void setPendingExport() {
        setWord(O_PENDING, Const.PENDING_EXPORT);
        setWord(O_PENDING_SHADOW, Const.PENDING_EXPORT_SHADOW);
    }

    /**
     * The open-transaction depth, read through a woven short call so a fault test can arm it; a raw
     * {@code JCSystem.getTransactionDepth} is outside the weave (§16.1 item 3 needs the gate).
     */
    short txDepth() {
        return JCSystem.getTransactionDepth();
    }

    /**
     * Ends the active pending state (§9.2): wipes the Ed25519 stream {@link Mem#edStream}, resets
     * the shared SHA-512 engine the stream hashes with, overwrites the pending export/import keys
     * {@link Mem#kTe}/{@link Mem#kTm} with fresh random values and wipes the pending sender {@link
     * Mem#sender} (§8.5, every run — the keys hold a completed or aborted transfer's shared
     * secret), and clears the word. Idempotent — also runs when the word is already {@code 0x0000}.
     * The digest reset is the only stream-state cleanup: {@code begin} relies on it rather than
     * resetting again.
     */
    private void endPending() {
        Bytes.wipe(mem.edStream, (short) 0, (short) mem.edStream.length);
        mem.resetSha512();
        // outside a pending transfer K_te/K_tm must be keys nobody holds: fresh
        // random values, never a constant, so a pending check bypassed by a fault
        // encrypts/MACs under unknown keys (§16.2 item 4); sender stages them and
        // is wiped right after
        mem.wipeKey(mem.kTe);
        mem.wipeKey(mem.kTm);
        Bytes.wipe(mem.sender, (short) 0, (short) mem.sender.length);
        setWord(O_PENDING, (short) 0);
        setWord(O_PENDING_SHADOW, (short) 0);
    }

    /** Coded read of the open word; a corrupt word is a fault, torn down by {@code process}. */
    private short openWord() {
        short o = getWord(O_OPEN);
        if (o == 0 || o == Const.SESSION_OPEN) {
            return o;
        }
        ISOException.throwIt(Const.SW_FAULT);
        return 0;
    }

    /**
     * Random-overwrites a session key without clearing it (teardown's engine re-arm, §16.2 item
     * 10).
     */
    private void burnKey(AESKey key) {
        mem.random.nextBytes(mem.burn, (short) 0, Const.AES_KEY_LEN);
        key.setKey(mem.burn, (short) 0);
        Bytes.wipe(mem.burn, (short) 0, Const.AES_KEY_LEN);
    }

    /** §8.3 steps 2–5 and corrupt coded words: teardown, then the outer status. */
    private void tearThrow(short sw) {
        teardown();
        ISOException.throwIt(sw);
    }

    private short getWord(short off) {
        return Util.getShort(words, off);
    }

    private void setWord(short off, short value) {
        Util.setShort(words, off, value);
    }

    /** {@code W[W_IVSEED]} = {@code first ‖ 0¹³ ‖ u16(ctr)} (§8.3–8.4 IV construction). */
    private void initIv(byte[] w, byte first) {
        w[W_IVSEED] = first;
        Util.arrayFillNonAtomic(w, (short) (W_IVSEED + 1), (short) 13, (byte) 0);
        Util.setShort(w, (short) (W_IVSEED + 14), getWord(O_CTR));
    }
}
