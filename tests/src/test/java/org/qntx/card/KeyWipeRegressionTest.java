// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import javacard.framework.Applet;
import javacard.security.AESKey;
import javacard.security.CryptoException;
import javacardx.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Rng;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/** Rule-B key/scalar wipes: random overwrite first, then no usable constant key state remains. */
final class KeyWipeRegressionTest {

    @AfterEach
    void resetRng() {
        Rng.reset();
    }

    @Test
    void scratchKeysAreUninitializedAfterEveryCommand() throws Exception {
        Card card = Vecs.blankSelf();
        var session = Vecs.open(card);
        Applet applet = card.applet(Spec.WALLET_AID);
        assertEquals(0x9000, Vecs.roundtrip(card, session, 0x20, 0, 0, new byte[0]).sw());
        assertFalse(((AESKey) Internals.memField(applet, "kEnc")).isInitialized(), "kEnc live");
        assertFalse(((AESKey) Internals.memField(applet, "kMac")).isInitialized(), "kMac live");
    }

    @Test
    void teardownRandomisesThenClearsSessionKeys() throws Exception {
        Card card = Vecs.blankSelf();
        var session = Vecs.open(card);
        Applet applet = card.applet(Spec.WALLET_AID);

        // Fix the teardown burn value. A bad record tears the session down; under copy-at-init
        // semantics reEnc keeps that random schedule after clearKey, which is observable here.
        Rng.fix(new byte[] {0x11});
        byte[] bad = session.wrap(0x20, 0, 0, new byte[0]);
        bad[bad.length - 2] ^= 1;
        assertEquals(0x6982, Vecs.sw(card.transmit(bad)));
        Rng.reset();
        for (String name : new String[] {"kce", "kcm", "kre", "krm"}) {
            assertFalse(
                    Internals.sessionKey(applet, name).isInitialized(),
                    name + " still initialised");
        }

        Cipher reEnc = (Cipher) Internals.objectField(Internals.session(applet), "reEnc");
        byte[] input = new byte[16];
        byte[] out = new byte[16];
        if (System.getProperty("qntx.sim.keySemantics", "copy").equals("read")) {
            assertThrows(
                    CryptoException.class,
                    () -> reEnc.doFinal(input, (short) 0, (short) 16, out, (short) 0));
        } else {
            reEnc.doFinal(input, (short) 0, (short) 16, out, (short) 0);
            assertArrayEquals(
                    aesCbc(byteFill(0x11), input),
                    out,
                    "teardown engine did not hold the random burn key");
            assertFalse(
                    java.util.Arrays.equals(aesCbc(new byte[16], input), out),
                    "teardown engine held zero key");
        }
    }

    @Test
    void wipeScalarLeavesRandomNotZero() throws Exception {
        Card card = Vecs.blankSelf();
        Rng.fix(new byte[] {0x77});
        Vecs.open(card);
        Rng.reset();
        byte[] s = new byte[32];
        Internals.ephKey(card.applet(Spec.WALLET_AID)).getS(s, (short) 0);
        assertArrayEquals(byteFill32(0x77), s, "scalar wipe is not the fixed random overwrite");
    }

    private static byte[] aesCbc(byte[] key, byte[] block) throws Exception {
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/CBC/NoPadding");
        c.init(
                javax.crypto.Cipher.ENCRYPT_MODE,
                new SecretKeySpec(key, "AES"),
                new IvParameterSpec(new byte[16]));
        return c.doFinal(block);
    }

    private static byte[] byteFill(int b) {
        byte[] out = new byte[16];
        java.util.Arrays.fill(out, (byte) b);
        return out;
    }

    private static byte[] byteFill32(int b) {
        byte[] out = new byte[32];
        java.util.Arrays.fill(out, (byte) b);
        return out;
    }
}
