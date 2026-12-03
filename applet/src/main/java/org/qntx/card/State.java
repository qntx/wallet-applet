// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.security.MessageDigest;

/**
 * The one persistent {@code byte[274]} holding every non-key field of protocol.md §4.2
 * (architecture.md §4 layout), so each named transaction touches a single array plus its key
 * objects. Writes happen only through {@link #write} and {@link #setLife}, only inside the
 * transaction the spec names, and always atomically. The constructor writes nothing (§4.3): the
 * zero-filled fresh array reads {@code init = 0}, the first initialisation step.
 */
final class State {
    static final short OFF_LIFE = 0;
    static final short OFF_FAILS = 2;
    static final short OFF_ORIGIN = 6;
    static final short OFF_OFFER = 8;
    static final short OFF_EDCOUNTER = 10;
    static final short OFF_MEMBERS = 14;
    static final short OFF_FP = 63;
    static final short OFF_CT = 95;
    static final short OFF_TAG = 159;
    static final short OFF_CERT = 175;
    static final short OFF_INIT = 272;

    /** Rule-K.3 frame transaction ids of §16.2: the write sets of spec §4.3 as digested ranges. */
    static final short TX_FAILS = 0;

    static final short TX_CHANGE = 1;
    static final short TX_INSTALL = 2;
    static final short TX_OFFER = 3;
    static final short TX_EDCTR = 4;
    static final short TX_PERSO = 5;

    private final byte[] state = new byte[Const.STATE_LEN];

    /** The coded life value; a non-member read is a detected fault (§16.2 item 1). */
    short life() {
        short life = Util.getShort(state, OFF_LIFE);
        if (life != Const.LIFE_FACTORY && life != Const.LIFE_BLANK && life != Const.LIFE_LOADED) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return life;
    }

    /** The failure count {@code f}; a complement mismatch is a detected fault (§16.2 item 2). */
    short fails() {
        short f = Util.getShort(state, OFF_FAILS);
        short c = Util.getShort(state, (short) (OFF_FAILS + 2));
        if ((short) (f ^ c) != -1) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return f;
    }

    /**
     * One independent read of {@code fails}: {@code f} when the value/complement pair agrees, else
     * {@code -1}. Never throws — VERIFY must reach T-ERASE on an inconsistent counter (§9.5 step 2,
     * §16.2 item 2).
     */
    short readFails() {
        short f = Util.getShort(state, OFF_FAILS);
        short c = Util.getShort(state, (short) (OFF_FAILS + 2));
        if ((short) (f ^ c) != -1) {
            return -1;
        }
        return f;
    }

    /** Writes {@code f} and its complement as two {@code setShort}s (§16.2 item 2). */
    void writeFails(short f) {
        Util.setShort(state, OFF_FAILS, f);
        Util.setShort(state, (short) (OFF_FAILS + 2), (short) ~f);
    }

    /** Atomic write of a coded word; only inside the transaction that owns the field. */
    void setCoded(short off, short v) {
        Util.setShort(state, off, v);
    }

    /**
     * Atomic clear of {@code state[off..off+len)} by {@code Util.arrayCopy} from {@link
     * Const#ZEROS} in chunks of at most 32 bytes — never a non-atomic fill on the persistent array
     * (§16.1 item 5). Only inside the transaction that owns the field.
     */
    void clear(short off, short len) {
        short left = len;
        left = clearChunk(off, left);
        left = clearChunk((short) (off + 32), left);
        left = clearChunk((short) (off + 64), left);
        left = clearChunk((short) (off + 96), left);
        left = clearChunk((short) (off + 128), left);
        Util.arrayCopy(Const.ZEROS, (short) 0, state, (short) (off + 160), left);
    }

    /** Clears one chunk of at most 32 bytes and returns the number of bytes still to clear. */
    private short clearChunk(short off, short left) {
        short n = left;
        if ((short) (n - 33) >= 0) {
            n = Const.HASH_LEN;
        }
        Util.arrayCopy(Const.ZEROS, (short) 0, state, off, n);
        return (short) (left - n);
    }

    /** A plain read out of the array; no coded interpretation. */
    void read(short off, byte[] dst, short dstOff, short len) {
        Util.arrayCopy(state, off, dst, dstOff, len);
    }

    /** The coded {@code origin}; a non-member read is a detected fault (§16.2 item 1). */
    short origin() {
        short o = Util.getShort(state, OFF_ORIGIN);
        if (o != Const.ORIGIN_GENERATED && o != Const.ORIGIN_IMPORTED) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return o;
    }

    /** The coded {@code offer}; a non-member read is a detected fault (§16.2 item 1). */
    short offer() {
        short o = Util.getShort(state, OFF_OFFER);
        if (o != Const.OFFER_NONE && o != Const.OFFER_VALID) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return o;
    }

    /**
     * Constant-time {@code Bytes.equal} of a region of the persistent array against {@code b},
     * without copying it out — for the membership and re-seal equality checks of §9.13–9.14.
     */
    short equal(short off, byte[] b, short bOff, short len) {
        return Bytes.equal(state, off, b, bOff, len);
    }

    /**
     * Constant-time all-zero test of a persistent range; reads inside a transaction see the new
     * values.
     */
    short zeroRange(short off, short len) {
        return Bytes.isZero(state, off, len);
    }

    /** Atomic write of a coded life value; only inside the transaction that owns it. */
    void setLife(short life) {
        Util.setShort(state, OFF_LIFE, life);
    }

    /**
     * The install-progress field of §4.3: the next initialisation step index {@code 0 … INIT_STEPS
     * − 1}, or {@code INIT_DONE} once every step ran. Membership is decided by the dispatch gate,
     * which reads it twice like {@link #life}.
     */
    short init() {
        return Util.getShort(state, OFF_INIT);
    }

    /** One atomic {@code init} write: the next step index, or {@code INIT_DONE} after the last. */
    void setInit(short v) {
        Util.setShort(state, OFF_INIT, v);
    }

    /**
     * Atomic copy into the array; only inside the transaction that owns the field. The write is
     * read back byte-wise (§16.2 item 4): a copy faulted to another offset or truncated leaves the
     * intended field inconsistent with the source, and the loop's operands are reloaded
     * independently of the copy's.
     */
    void write(short off, byte[] src, short srcOff, short len) {
        Util.arrayCopy(src, srcOff, state, off, len);
        for (short i = 0; i != len; i++) {
            if (state[(short) (off + i)] != src[(short) (srcOff + i)]) {
                ISOException.throwIt(Const.SW_FAULT);
            }
        }
    }

    /** The stored certificate at {@code cert(97)} (§5.2). */
    void cert(byte[] dst, short dstOff) {
        Util.arrayCopy(state, OFF_CERT, dst, dstOff, Const.CERT_LEN);
    }

    /**
     * Rule K.3 (§16.2): one frame digest computation — SHA-256 over the persistent bytes
     * <em>outside</em> transaction {@code txId}'s write set (spec §4.3), into {@code
     * mem.frame[slotOff..slotOff+32)}. The slot is filled with {@code fill} first, so a skipped
     * digest leaves the fill, never a value the other slot could equal (the two slots use different
     * fills). Every computation loads the engine, the array and the ranges itself; the
     * pre-transaction and post-commit instances share no local. Write sets as excluded ranges:
     * T-FAIL/T-OK {@code fails(2..6)}; T-CHANGE {@code ct ‖ tag(95..175)}; T-INSTALL/T-CREATE and
     * T-ERASE everything except {@code edCounter(10..14)}, {@code cert(175..272)} and {@code
     * init(272..274)}; T-OFFER {@code offer(8..10)}; T-EDCTR {@code edCounter(10..14)}; T-PERSO
     * {@code life(0..2)} and {@code cert(175..272)}.
     */
    void frameDigest(short txId, Mem mem, short slotOff, byte fill) {
        byte[] out = mem.frame;
        Util.arrayFillNonAtomic(out, slotOff, Const.HASH_LEN, fill);
        short r1off;
        short r1len;
        short r2off;
        short r2len;
        if (txId == TX_FAILS) {
            r1off = 0;
            r1len = 2;
            r2off = 6;
            r2len = (short) (Const.STATE_LEN - 6);
        } else if (txId == TX_CHANGE) {
            r1off = 0;
            r1len = OFF_CT;
            r2off = OFF_CERT;
            r2len = (short) (Const.STATE_LEN - OFF_CERT);
        } else if (txId == TX_INSTALL) {
            r1off = OFF_EDCOUNTER;
            r1len = (short) (OFF_MEMBERS - OFF_EDCOUNTER);
            r2off = OFF_CERT;
            r2len = (short) (Const.STATE_LEN - OFF_CERT);
        } else if (txId == TX_OFFER) {
            r1off = 0;
            r1len = OFF_OFFER;
            r2off = OFF_EDCOUNTER;
            r2len = (short) (Const.STATE_LEN - OFF_EDCOUNTER);
        } else if (txId == TX_EDCTR) {
            r1off = 0;
            r1len = OFF_EDCOUNTER;
            r2off = OFF_MEMBERS;
            r2len = (short) (Const.STATE_LEN - OFF_MEMBERS);
        } else {
            // TX_PERSO: life(0..2) and cert(175..272) are written
            r1off = 2;
            r1len = (short) (OFF_CERT - 2);
            r2off = OFF_INIT;
            r2len = (short) (Const.STATE_LEN - OFF_INIT);
        }
        MessageDigest sha = mem.sha256;
        // engine hygiene like every other sha256 user: a digest aborted mid-stream by a fault
        // leaves the engine dirty; without the reset the pre-frame would absorb the dirt and the
        // post-frame would not, refusing a legitimate transaction
        sha.reset();
        sha.update(state, r1off, r1len);
        sha.doFinal(state, r2off, r2len, out, slotOff);
    }

    /**
     * Rule K.3 (§16.2): the post-commit comparison of the two frame digests — constant-time, coded,
     * {@code 6F00} on mismatch. A committed transaction whose refusal follows is a refusal under P:
     * the host sees the state change, never a silent {@code 9000}.
     */
    void frameCheck(Mem mem) {
        if (Bytes.equal(mem.frame, (short) 0, mem.frame, Const.HASH_LEN, Const.HASH_LEN)
                != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
    }
}
