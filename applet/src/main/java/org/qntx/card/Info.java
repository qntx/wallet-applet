// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.ISOException;
import javacard.framework.Util;

/**
 * The public wallet info of architecture.md §4: {@code origin(2) ‖ members(49)} in its own
 * persistent {@code byte[51]}, the only array of its own object. WalletInfo (§9.2) and the member
 * checks of §9.13–§9.14 read only this array, so a faulted offset or length of a members read stays
 * inside it or throws — it cannot reach {@link Seal}'s {@code fp ‖ ct ‖ tag}, and no other array is
 * a field of this object for a reference fault to name (threat model §9.2 item 1). Every write is
 * inside the transaction protocol.md §4.3 names for the field.
 */
final class Info {
    private static final short OFF_ORIGIN = 0;
    private static final short OFF_MEMBERS = 2;
    private static final short MEMBERS_LEN = 49;

    private final byte[] info = new byte[Const.INFO_LEN];

    /** The coded {@code origin}; a non-member read is a detected fault (§16.2 item 1). */
    short origin() {
        short o = Util.getShort(info, OFF_ORIGIN);
        if (o != Const.ORIGIN_GENERATED && o != Const.ORIGIN_IMPORTED) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return o;
    }

    /** Atomic write of the coded {@code origin}; only inside T-CREATE or T-INSTALL. */
    void setOrigin(short v) {
        Util.setShort(info, OFF_ORIGIN, v);
    }

    /** The 49-byte {@code members} block {@code c ‖ IDs ‖ zero padding} into {@code dst}. */
    void readMembers(byte[] dst, short dstOff) {
        Util.arrayCopy(info, OFF_MEMBERS, dst, dstOff, MEMBERS_LEN);
    }

    /** Atomic write of the 49-byte {@code members} block; only inside T-CREATE or T-INSTALL. */
    void writeMembers(byte[] src, short srcOff) {
        Util.arrayCopy(src, srcOff, info, OFF_MEMBERS, MEMBERS_LEN);
    }

    /** Constant-time comparison of the first {@code len} bytes of {@code members}. */
    short equalMembers(byte[] b, short bOff, short len) {
        return Bytes.equal(info, OFF_MEMBERS, b, bOff, len);
    }

    /** Atomic clear of {@code origin} and {@code members} (§16.1 item 5); only inside T-ERASE. */
    void clear() {
        State.clearBytes(info, (short) 0, Const.INFO_LEN);
    }
}
