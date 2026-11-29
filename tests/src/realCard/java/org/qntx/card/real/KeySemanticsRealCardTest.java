// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.real;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigInteger;
import java.util.Arrays;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.CMac;
import org.bouncycastle.crypto.params.KeyParameter;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Crypto;
import org.qntx.card.tests.Vecs;

/**
 * Card-A key-semantics probe Q1–Q3 plus the clearKey/reset and PLAIN_XY scalar probes. Expected
 * ciphertexts, tags and EC products are computed host-side; the card output is never its own
 * oracle. Results are written to {@code key-semantics.txt}.
 */
final class KeySemanticsRealCardTest {
    private static final byte[] K1 = Vecs.unhex("2b7e151628aed2a6abf7158809cf4f3c");
    private static final byte[] K2 = Vecs.unhex("000102030405060708090a0b0c0d0e0f10");
    private static final byte[] ZERO16 = new byte[16];
    private static final byte[] X = Vecs.unhex("6bc1bee22e409f96e93d7e117393172a10");
    private static final StringBuilder LOG = new StringBuilder();

    private static byte[] apdu(int p1, byte[] data) {
        byte[] a = new byte[5 + data.length];
        a[0] = (byte) 0x80;
        a[1] = 0x70;
        a[2] = (byte) p1;
        a[4] = (byte) data.length;
        System.arraycopy(data, 0, a, 5, data.length);
        return a;
    }

    private static byte[] transmit(int p1, byte[] data) {
        byte[] r = Fixture.card().transmit(apdu(p1, data));
        LOG.append("70/")
                .append(p1)
                .append(" sw=")
                .append(String.format("%04x", RealCard.sw(r)))
                .append('\n');
        return r;
    }

    private static byte[] ok(int p1, byte[] data) {
        byte[] r = transmit(p1, data);
        assertEquals(0x9000, RealCard.sw(r), "probe 70/" + p1);
        return Arrays.copyOf(r, r.length - 2);
    }

    private static byte[] aesCbc(byte[] key, byte[] block) throws Exception {
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/CBC/NoPadding");
        c.init(
                javax.crypto.Cipher.ENCRYPT_MODE,
                new SecretKeySpec(key, "AES"),
                new IvParameterSpec(ZERO16));
        return c.doFinal(block);
    }

    private static byte[] cmac(byte[] key, byte[] msg) {
        CMac mac = new CMac(new AESEngine(), 128);
        mac.init(new KeyParameter(key));
        mac.update(msg, 0, msg.length);
        byte[] out = new byte[16];
        mac.doFinal(out, 0);
        return out;
    }

    @Test
    void keySemanticsProbe() throws Exception {
        Fixture.require();
        Fixture.ensureInstalled(Fixture.CapKind.PROBE);
        Fixture.selectProbe();

        // Q1 AES-CBC: init binds the key object; doFinal uses its current bytes
        byte[] init = new byte[32];
        System.arraycopy(K1, 0, init, 0, 16); // zero IV in the second half
        ok(1, init);
        ok(2, ZERO16);
        assertArrayEquals(aesCbc(ZERO16, X), ok(3, X), "AES-CBC after setKey(0)");
        ok(2, K2);
        assertArrayEquals(aesCbc(K2, X), ok(3, X), "AES-CBC after setKey(K2)");

        // Q2 CMAC: sign uses the current key bytes
        ok(5, K1);
        ok(2, ZERO16);
        assertArrayEquals(cmac(ZERO16, X), ok(6, X), "CMAC after setKey(0)");
        ok(2, K2);
        assertArrayEquals(cmac(K2, X), ok(6, X), "CMAC after setKey(K2)");

        // Q3a: the AES init state survives across APDUs in one selection
        ok(1, init);
        assertArrayEquals(aesCbc(K1, X), ok(3, X), "AES-CBC init across APDUs");

        // clearKey after init makes use throw UNINITIALIZED_KEY (reason 2 → 6F02); setKey revives
        // it
        ok(4, new byte[0]);
        byte[] r = transmit(3, X);
        assertEquals(0x6F02, RealCard.sw(r), "AES-CBC after clearKey");
        ok(2, ZERO16);
        assertArrayEquals(aesCbc(ZERO16, X), ok(3, X), "AES-CBC setKey after clearKey");

        // EC PLAIN_XY: setS(s2) after init(s1); report which scalar the platform uses
        // INS 0x10 is a different command, so set slot 4 explicitly through its wire form
        byte[] domainApdu = new byte[5 + 195];
        domainApdu[0] = (byte) 0x80;
        domainApdu[1] = 0x10;
        domainApdu[2] = 4;
        domainApdu[4] = (byte) 195;
        System.arraycopy(AdmissionRealCardTest.secpDomain(), 0, domainApdu, 5, 195);
        assertEquals(0x9000, RealCard.sw(Fixture.card().transmit(domainApdu)), "EC domain slot 4");
        BigInteger s1 =
                new BigInteger(
                        "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff", 16);
        BigInteger s2 =
                new BigInteger(
                        "00fedcba98765432100ffeeddccbbaa99887766554433221100ffeeddccbbaa99", 16);
        ok(7, be32(s1));
        ok(8, be32(s2));
        // This is a platform probe, not a conformance assertion: some cards refuse even a valid
        // PLAIN_XY operation on a transient-deselect key. Record the status and, when output
        // exists, whether it was computed under the init-time or the current scalar.
        byte[] secretResponse = transmit(9, Crypto.G.normalize().getEncoded(false));
        int secretSw = RealCard.sw(secretResponse);
        LOG.append("PLAIN_XY sw=").append(String.format("%04x", secretSw)).append('\n');
        if (secretSw == 0x9000) {
            byte[] secret = Arrays.copyOf(secretResponse, secretResponse.length - 2);
            boolean first = ecOutputMatches(secret, s1);
            boolean second = ecOutputMatches(secret, s2);
            LOG.append("PLAIN_XY scalar=")
                    .append(first ? "init" : second ? "current" : "neither")
                    .append('\n');
        }
        java.nio.file.Files.writeString(Fixture.out().resolve("key-semantics.txt"), LOG.toString());

        // Q3b last: deselect/reselect clears the transient key; doFinal is UNINITIALIZED_KEY
        Fixture.card().transmit(RealCard.SELECT_ISD);
        Fixture.selectProbe();
        ok(1, init);
        Fixture.card().transmit(RealCard.SELECT_ISD);
        Fixture.selectProbe();
        r = transmit(3, X);
        assertEquals(0x6F02, RealCard.sw(r), "AES-CBC after reselect");
        java.nio.file.Files.writeString(Fixture.out().resolve("key-semantics.txt"), LOG.toString());
    }

    private static byte[] be32(BigInteger x) {
        byte[] out = new byte[32];
        byte[] b = x.toByteArray();
        System.arraycopy(
                b,
                Math.max(0, b.length - 32),
                out,
                Math.max(0, 32 - b.length),
                Math.min(32, b.length));
        return out;
    }

    private static boolean ecOutputMatches(byte[] out, BigInteger scalar) {
        byte[] point = Crypto.G.multiply(scalar).normalize().getEncoded(false);
        if (out.length == point.length) {
            return Arrays.equals(out, point);
        }
        return out.length == 32 && Arrays.equals(out, Arrays.copyOfRange(point, 1, 33));
    }

    @AfterAll
    static void cleanUpCard() throws Exception {
        if (Fixture.available()) {
            Fixture.cleanupCard();
        }
    }
}
