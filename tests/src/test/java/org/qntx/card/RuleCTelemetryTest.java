// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;

import javacard.security.MessageDigest;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Session;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Vecs;

/**
 * Telemetry oracles for rule C's otherwise negative checks. The nonce-canonicalisation hashes do
 * not change a correct signature, so these counts are what make a skipped reset, input, or wipe
 * observable without using the applet's own output as an oracle.
 */
final class RuleCTelemetryTest {
    @Test
    void ed25519BeginRunsEveryNonceHashStepAndWipe() throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        assertEquals(0x9000, Vecs.roundtrip(card, session, 0x22, 0, 0, Vecs.accessHash()).sw());
        try {
            Fault.countCalls();
            assertEquals(
                    0x9000, Vecs.roundtrip(card, session, 0x33, 0, 0, Vecs.pathEdSolana()).sw());
            assertEquals(16, card.resets(MessageDigest.ALG_SHA_512), "sha512 resets");
            assertEquals(26, card.digests(MessageDigest.ALG_SHA_512), "sha512 doFinal calls");
            assertEquals(3986, card.digestBytes(MessageDigest.ALG_SHA_512), "sha512 input bytes");
            assertEquals(
                    17, Fault.calls("Bytes.wipe"), "wipe calls (+1: the §17 G6 wipe in process)");
        } finally {
            Fault.reset();
        }
    }

    @Test
    void bip340SignRunsEveryNonceHashStepAndWipe() throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        assertEquals(0x9000, Vecs.roundtrip(card, session, 0x22, 0, 0, Vecs.accessHash()).sw());
        java.util.Map<String, Object> doc = Vecs.load("bip340.json");
        java.util.Map<String, Object> vec = Vecs.list(doc, "cases").get(0);
        byte[] wire = Vecs.hex(vec, "wire");
        byte[] data = new byte[64 + wire.length];
        System.arraycopy(Vecs.hex(vec, "message"), 0, data, 0, 32);
        System.arraycopy(Vecs.hex(vec, "tweak"), 0, data, 32, 32);
        System.arraycopy(wire, 0, data, 64, wire.length);
        try {
            Fault.countCalls();
            assertEquals(0x9000, Vecs.roundtrip(card, session, 0x32, 0, 0, data).sw());
            assertEquals(8, card.digests(MessageDigest.ALG_SHA_256), "sha256 doFinal calls");
            assertEquals(1048, card.digestBytes(MessageDigest.ALG_SHA_256), "sha256 input bytes");
            assertEquals(
                    21,
                    Fault.calls("Bytes.wipe"),
                    "wipe calls (incl. the verify-slot wipe of the output-independence hardening; +1: the §17 G6 wipe in process)");
        } finally {
            Fault.reset();
        }
    }
}
