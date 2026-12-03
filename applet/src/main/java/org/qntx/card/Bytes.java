// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.ISOException;
import javacard.framework.Util;

/** Constant-time compare, wiping and the M2 padding of spec/protocol.md §1. */
final class Bytes {
    private Bytes() {}

    /**
     * Constant-time equality of {@code len} bytes (§16.4): fixed loop bound, OR of XORs, no early
     * exit. Returns the coded result (§16.2 item 1).
     */
    static short equal(byte[] a, short aOff, byte[] b, short bOff, short len) {
        byte diff = 0;
        for (short i = 0; i < len; i++) {
            diff |= (byte) (a[(short) (aOff + i)] ^ b[(short) (bOff + i)]);
        }
        return diff == 0 ? Const.CHECK_OK : Const.CHECK_FAIL;
    }

    /**
     * The duplicated public-output comparison of §16.2 item 10, keyed separately from {@link
     * #equal} so a fault test can force exactly that comparison without moving every secret-compare
     * ordinal.
     */
    static short equalCopy(byte[] a, short aOff, byte[] b, short bOff, short len) {
        return Util.arrayCompare(a, aOff, b, bOff, len) == 0 ? Const.CHECK_OK : Const.CHECK_FAIL;
    }

    /**
     * Constant-time all-zero test of {@code len} bytes: fixed loop bound, OR of the bytes, no early
     * exit. Returns the coded result (§16.2 item 1): {@code CHECK_OK} iff every byte is 0.
     */
    static short isZero(byte[] a, short off, short len) {
        byte any = 0;
        for (short i = 0; i < len; i++) {
            any |= a[(short) (off + i)];
        }
        return any == 0 ? Const.CHECK_OK : Const.CHECK_FAIL;
    }

    /** Zeroes transient memory or the APDU buffer; persistent arrays use atomic writes only. */
    static void wipe(byte[] arr, short off, short len) {
        Util.arrayFillNonAtomic(arr, off, len, (byte) 0);
    }

    /**
     * Byte reversal between different arrays (the {@code int_le} conversions of §10.4, §12.3);
     * {@code dst} must not overlap {@code src}.
     */
    static void reverse(byte[] src, short sOff, byte[] dst, short dOff, short len) {
        for (short i = 0; i < len; i++) {
            dst[(short) (dOff + i)] = src[(short) (sOff + len - 1 - i)];
        }
    }

    /**
     * ISO/IEC 9797-1 padding method 2 in place (§1): {@code X ‖ 0x80 ‖ 0ᵏ} to the next multiple of
     * 16, always appending the 0x80 byte so a full block gets a whole padding block.
     */
    static short pad(byte[] buf, short off, short len) {
        // every position and length is derived twice from its operands and compared before the
        // write it governs (§16.2 item 10): one faulted addition cannot displace the marker or
        // the zero fill into the plaintext the padding follows
        short padded = (short) (((len >> 4) + 1) << 4);
        short padded2 = (short) (((len >> 4) + 1) << 4);
        if (padded != padded2) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        short end = (short) (off + len);
        short end2 = (short) (off + len);
        if (end != end2) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        buf[end] = (byte) 0x80;
        short fillLen = (short) (padded - len - 1);
        short fillLen2 = (short) (padded - len - 1);
        if (fillLen != fillLen2) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        Util.arrayFillNonAtomic(buf, (short) (end + 1), fillLen, (byte) 0);
        // read-back of the padding region the write was meant to produce: a displaced write
        // leaves the region's stale bytes or a missing marker, both detected here
        if (buf[(short) (off + len)] != (byte) 0x80) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        short zero = 0;
        for (short i = (short) (end + 1); i < (short) (off + padded); i++) {
            zero |= buf[i];
        }
        if (zero != 0) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        return padded;
    }

    /**
     * Removes M2 padding (§1 {@code unM2}); returns the unpadded length or -1 when the input is
     * empty, not a multiple of 16, its last non-zero byte is not 0x80, or more than 15 zero bytes
     * follow it. Fixed bound: the marker must sit in the last block, so only the last 16 bytes are
     * scanned — the record layer calls this after the MAC check (§8.3 step 4), when the padding
     * position is no longer secret.
     */
    static short unpad(byte[] buf, short off, short len) {
        if (len <= 0 || (short) (len & 0x0F) != 0) {
            return -1;
        }
        short marker = -1;
        for (short i = (short) (len - 16); i < len; i++) {
            if (buf[(short) (off + i)] != 0) {
                marker = i;
            }
        }
        if (marker < 0 || buf[(short) (off + marker)] != (byte) 0x80) {
            return -1;
        }
        return marker;
    }

    /**
     * §17 G1: Fletcher-16 over {@code b[off..off+len)} — two 8-bit running sums mod 255, the second
     * position-weighting the first, so a displaced padding write anywhere in the region changes the
     * value; a constant-time loop with no early exit.
     */
    static short fletcher16(byte[] b, short off, short len) {
        short s1 = 0;
        short s2 = 0;
        for (short i = 0; i < len; i++) {
            s1 = (short) ((short) (s1 + (short) (b[(short) (off + i)] & 0xFF)) % 255);
            s2 = (short) ((short) (s2 + s1) % 255);
        }
        return (short) ((short) (s2 << 8) | s1);
    }
}
