// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * The persistent wallet seal of architecture.md §4: {@code origin(2) ‖ members(49) ‖ fp(32) ‖
 * ct(64) ‖ tag(16)} in its own {@code byte[163]}. Keeping it outside {@link State}'s array type
 * isolates counter and lifecycle writes from the seal array (architecture.md §4); every write is
 * inside the transaction protocol.md §4.3 names for the field.
 */
final class Seal {
    static final short OFF_ORIGIN = 0;
    static final short OFF_MEMBERS = 2;
    static final short OFF_FP = 51;
    static final short OFF_CT = 83;
    static final short OFF_TAG = 147;

    private final byte[] seal = new byte[Const.SEAL_LEN];

    /** The coded {@code origin}; a non-member read is a detected fault (§16.2 item 1). */
    short origin() {
        short o = Util.getShort(seal, OFF_ORIGIN);
        if (o != Const.ORIGIN_GENERATED && o != Const.ORIGIN_IMPORTED) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return o;
    }

    /** Atomic write of a coded word; only inside the transaction that owns the field. */
    void setCoded(short off, short v) {
        Util.setShort(seal, off, v);
    }

    /** Atomic clear of a seal region in chunks of at most 32 bytes (§16.1 item 5). */
    void clear(short off, short len) {
        State.clearBytes(seal, off, len);
    }

    /** A plain read out of the seal; no coded interpretation. */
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
