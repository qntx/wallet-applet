// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.Util;

/**
 * The persistent wallet seal of architecture.md §4: {@code fp(32) ‖ ct(64) ‖ tag(16)} in its own
 * {@code byte[112]}. Keeping it outside {@link State}'s array type isolates counter and lifecycle
 * writes from the seal array, and keeping the public {@code origin ‖ members} in {@link Info}
 * leaves no public field to read out of this array by offset (architecture.md §4): every read lands
 * in {@link Mem} scratch or is an in-place {@link #equal}. Every write is inside the transaction
 * protocol.md §4.3 names for the field.
 */
final class Seal {
    static final short OFF_FP = 0;
    static final short OFF_CT = 32;
    static final short OFF_TAG = 96;

    private final byte[] seal = new byte[Const.SEAL_LEN];

    /** Atomic clear of a seal region in chunks of at most 32 bytes (§16.1 item 5). */
    void clear(short off, short len) {
        State.clearBytes(seal, off, len);
    }

    /** A plain read out of the seal into {@link Mem} scratch; no coded interpretation. */
    void read(short off, byte[] dst, short dstOff, short len) {
        Util.arrayCopy(seal, off, dst, dstOff, len);
    }

    /** Atomic copy into the seal; only inside the transaction that owns the field. */
    void write(short off, byte[] src, short srcOff, short len) {
        Util.arrayCopy(src, srcOff, seal, off, len);
    }

    /** Constant-time comparison of a seal region, without copying it out. */
    short equal(short off, byte[] b, short bOff, short len) {
        return Bytes.equal(seal, off, b, bOff, len);
    }
}
