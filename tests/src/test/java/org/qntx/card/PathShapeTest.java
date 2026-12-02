// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.sim.Card;
import org.qntx.card.tests.Vecs;

/** The §9.2 depth bound and derivation-shape gate, exercised at every path-bearing command. */
final class PathShapeTest {

    private Card card;
    private Session session;

    private void verified() throws Exception {
        card = Vecs.blankSelf();
        session = Vecs.loadWallet(card);
        assertEquals(0x9000, Vecs.roundtrip(card, session, 0x22, 0, 0, Vecs.accessHash()).sw());
    }

    private Response inner(int ins, int p1, byte[] data) throws Exception {
        return Vecs.roundtrip(card, session, ins, p1, 0, data);
    }

    private static byte[] path(int depth, boolean ed25519) {
        byte[] out = new byte[1 + 4 * depth];
        out[0] = (byte) depth;
        for (int i = 0; i < depth; i++) {
            long index = (ed25519 || i < depth - 2 ? 0x80000000L : 0) + i + 1;
            putIndex(out, i, index);
        }
        return out;
    }

    private static void putIndex(byte[] path, int level, long index) {
        path[1 + 4 * level] = (byte) (index >>> 24);
        path[2 + 4 * level] = (byte) (index >>> 16);
        path[3 + 4 * level] = (byte) (index >>> 8);
        path[4 + 4 * level] = (byte) index;
    }

    private static long indexAt(byte[] path, int level) {
        return ((path[1 + 4 * level] & 0xFFL) << 24)
                | ((path[2 + 4 * level] & 0xFFL) << 16)
                | ((path[3 + 4 * level] & 0xFFL) << 8)
                | (path[4 + 4 * level] & 0xFFL);
    }

    private void assertEveryCommand(int expected, byte[] path, byte[] edPath, String label)
            throws Exception {
        assertEquals(expected, inner(0x30, 0, path).sw(), "PUBLIC_KEY " + label);
        byte[] ecdsa = new byte[32 + path.length];
        System.arraycopy(Vecs.digest(), 0, ecdsa, 0, 32);
        System.arraycopy(path, 0, ecdsa, 32, path.length);
        assertEquals(expected, inner(0x31, 0, ecdsa).sw(), "SIGN_ECDSA " + label);
        byte[] bip340 = new byte[64 + path.length];
        System.arraycopy(Vecs.message(), 0, bip340, 0, 32);
        System.arraycopy(Vecs.tweakBip86(), 0, bip340, 32, 32);
        System.arraycopy(path, 0, bip340, 64, path.length);
        assertEquals(expected, inner(0x32, 0, bip340).sw(), "SIGN_BIP340 " + label);
        assertEquals(expected, inner(0x33, 0, edPath).sw(), "SIGN_ED25519 " + label);
    }

    @Test
    void conformingBoundaryDepthsAreAcceptedAndDepthSixIsRefused() throws Exception {
        verified();
        for (int depth : new int[] {1, 2, 3, 5}) {
            assertEveryCommand(0x9000, path(depth, false), path(depth, true), "depth " + depth);
        }
        assertEveryCommand(0x6A80, path(6, false), path(6, true), "depth 6");
    }

    @Test
    void everyForbiddenNonHardenedLevelIsRefused() throws Exception {
        verified();
        for (int depth : new int[] {3, 4, 5}) {
            for (int level = 0; level < depth - 2; level++) {
                byte[] wire = path(depth, false);
                putIndex(wire, level, indexAt(wire, level) & 0x7FFF_FFFFL);
                assertEveryCommand(0x6A80, wire, wire, "depth " + depth + " level " + level);
            }
        }
    }
}
