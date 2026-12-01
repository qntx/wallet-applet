// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.licel.jcardsim.crypto.KeySemantics;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacard.security.KeyBuilder;
import javacard.security.Signature;
import javacardx.crypto.Cipher;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.CMac;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Simulator self-test of card A's read-current-key probe Q1–Q3. */
final class KeySemanticsTest {
    private static final byte[] K1 = {
        0x2b,
        0x7e,
        0x15,
        0x16,
        0x28,
        (byte) 0xae,
        (byte) 0xd2,
        (byte) 0xa6,
        (byte) 0xab,
        (byte) 0xf7,
        0x15,
        (byte) 0x88,
        0x09,
        (byte) 0xcf,
        0x4f,
        0x3c
    };
    private static final byte[] K2 = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    private static final byte[] ZERO = new byte[16];
    private static final byte[] X = {
        0x6b,
        (byte) 0xc1,
        (byte) 0xbe,
        (byte) 0xe2,
        0x2e,
        0x40,
        (byte) 0x9f,
        (byte) 0x96,
        (byte) 0xe9,
        0x3d,
        0x7e,
        0x11,
        0x73,
        (byte) 0x93,
        0x17,
        0x2a
    };

    @AfterEach
    void unbind() {
        KeySemantics.unbind();
    }

    @Test
    void cipherReadModeUsesTheCurrentKey() {
        KeySemantics.bind(true);
        AESKey key = aesKey(K1);
        Cipher cipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
        cipher.init(key, Cipher.MODE_ENCRYPT, ZERO, (short) 0, (short) 16);
        key.setKey(ZERO, (short) 0);
        assertArrayEquals(cbc(ZERO, X), run(cipher, X));
        key.setKey(K2, (short) 0);
        assertArrayEquals(cbc(K2, X), run(cipher, X));
        key.clearKey();
        CryptoException e = assertThrows(CryptoException.class, () -> run(cipher, X));
        org.junit.jupiter.api.Assertions.assertEquals(
                CryptoException.UNINITIALIZED_KEY, e.getReason());
    }

    @Test
    void cipherCopyModeUsesTheInitKey() {
        KeySemantics.bind(false);
        AESKey key = aesKey(K1);
        Cipher cipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
        cipher.init(key, Cipher.MODE_ENCRYPT, ZERO, (short) 0, (short) 16);
        key.setKey(ZERO, (short) 0);
        assertArrayEquals(cbc(K1, X), run(cipher, X));
        key.clearKey();
        assertArrayEquals(cbc(K1, X), run(cipher, X));
    }

    @Test
    void cmacReadModeUsesTheCurrentKey() {
        KeySemantics.bind(true);
        AESKey key = aesKey(K1);
        Signature mac = Signature.getInstance(Signature.ALG_AES_CMAC_128, false);
        mac.init(key, Signature.MODE_SIGN);
        key.setKey(ZERO, (short) 0);
        assertArrayEquals(cmac(ZERO, X), sign(mac, X));
        key.setKey(K2, (short) 0);
        assertArrayEquals(cmac(K2, X), sign(mac, X));
        key.clearKey();
        CryptoException e = assertThrows(CryptoException.class, () -> sign(mac, X));
        org.junit.jupiter.api.Assertions.assertEquals(
                CryptoException.UNINITIALIZED_KEY, e.getReason());
    }

    @Test
    void cmacCopyModeUsesTheInitKey() {
        KeySemantics.bind(false);
        AESKey key = aesKey(K1);
        Signature mac = Signature.getInstance(Signature.ALG_AES_CMAC_128, false);
        mac.init(key, Signature.MODE_SIGN);
        key.setKey(ZERO, (short) 0);
        assertArrayEquals(cmac(K1, X), sign(mac, X));
        key.clearKey();
        assertArrayEquals(cmac(K1, X), sign(mac, X));
    }

    @Test
    void updateSequencesAreCorrectInReadMode() {
        KeySemantics.bind(true);
        AESKey key = aesKey(K1);
        Cipher cipher = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
        cipher.init(key, Cipher.MODE_ENCRYPT, ZERO, (short) 0, (short) 16);
        byte[] two = new byte[32];
        System.arraycopy(X, 0, two, 0, 16);
        System.arraycopy(X, 0, two, 16, 16);
        byte[] out = new byte[32];
        short n = cipher.update(two, (short) 0, (short) 16, out, (short) 0);
        n += cipher.doFinal(two, (short) 16, (short) 16, out, n);
        org.junit.jupiter.api.Assertions.assertEquals(32, n);
        assertArrayEquals(cbc(K1, two), out);
    }

    private static AESKey aesKey(byte[] initial) {
        AESKey key =
                (AESKey)
                        KeyBuilder.buildKey(
                                KeyBuilder.TYPE_AES_TRANSIENT_DESELECT,
                                KeyBuilder.LENGTH_AES_128,
                                false);
        key.setKey(initial, (short) 0);
        return key;
    }

    private static byte[] run(Cipher cipher, byte[] input) {
        byte[] out = new byte[16];
        cipher.doFinal(input, (short) 0, (short) 16, out, (short) 0);
        return out;
    }

    private static byte[] sign(Signature mac, byte[] input) {
        byte[] out = new byte[16];
        mac.sign(input, (short) 0, (short) 16, out, (short) 0);
        return out;
    }

    private static byte[] cbc(byte[] key, byte[] input) {
        CBCBlockCipher cbc = new CBCBlockCipher(new AESEngine());
        cbc.init(true, new ParametersWithIV(new KeyParameter(key), ZERO));
        byte[] out = new byte[input.length];
        for (int off = 0; off < input.length; off += 16) {
            cbc.processBlock(input, off, out, off);
        }
        return out;
    }

    private static byte[] cmac(byte[] key, byte[] input) {
        CMac mac = new CMac(new AESEngine(), 128);
        mac.init(new KeyParameter(key));
        mac.update(input, 0, input.length);
        byte[] out = new byte[16];
        mac.doFinal(out, 0);
        return out;
    }
}
