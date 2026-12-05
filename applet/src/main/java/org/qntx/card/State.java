// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * The persistent {@code byte[111]} holding the non-key lifecycle, counter, certificate and install
 * fields of protocol.md §4.2 (architecture.md §4 layout); the wallet seal lives in {@link Seal}, a
 * different array type, so a reference fault cannot reach it through this class's objects. Writes
 * happen only through {@link #write} and {@link #setLife}, only inside the transaction the spec
 * names, and always atomically. The constructor writes nothing (§4.3): the zero-filled fresh array
 * reads {@code init = 0}, the first initialisation step.
 */
final class State {
    static final short OFF_LIFE = 0;
    static final short OFF_FAILS = 2;
    static final short OFF_OFFER = 6;
    static final short OFF_INIT = 8;
    static final short OFF_CERT = 10;
    static final short OFF_EDCOUNTER = 107;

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
        clearBytes(state, off, len);
    }

    /** Shared atomic-chunk clear for the persistent State, Seal and Info arrays (§16.1 item 5). */
    static void clearBytes(byte[] array, short off, short len) {
        short at = off;
        short left = len;
        while (left != 0) {
            short n = left;
            if ((short) (n - 33) >= 0) {
                n = Const.HASH_LEN;
            }
            Util.arrayCopy(Const.ZEROS, (short) 0, array, at, n);
            at += n;
            left -= n;
        }
    }

    /** A plain read out of the array; no coded interpretation. */
    void read(short off, byte[] dst, short dstOff, short len) {
        Util.arrayCopy(state, off, dst, dstOff, len);
    }

    /** The coded {@code offer}; a non-member read is a detected fault (§16.2 item 1). */
    short offer() {
        short o = Util.getShort(state, OFF_OFFER);
        if (o != Const.OFFER_NONE && o != Const.OFFER_VALID) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return o;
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

    /** Atomic copy into the array; only inside the transaction that owns the field. */
    void write(short off, byte[] src, short srcOff, short len) {
        Util.arrayCopy(src, srcOff, state, off, len);
    }

    /** The stored certificate at {@code cert(97)} (§5.2). */
    void cert(byte[] dst, short dstOff) {
        Util.arrayCopy(state, OFF_CERT, dst, dstOff, Const.CERT_LEN);
    }
}
