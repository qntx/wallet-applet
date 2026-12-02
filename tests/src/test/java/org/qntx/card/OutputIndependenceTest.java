// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Map;
import javacard.framework.ISOException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Open;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * Rule-L output independence: the already assembled first output is corrupted host-side and the
 * second instance must reject it on its own. Control invocations prove the genuine output passes.
 */
final class OutputIndependenceTest {
    private static final int INS_OFFER = 0x40;

    @Test
    void statusSecondInstanceRejectsEachWrongByte() throws Exception {
        Card card = Vecs.blankSelf();
        Vecs.loadWallet(card);
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        Object wallet = Internals.wallet(applet);
        byte[] good = new byte[] {0x02, (byte) Const.FAIL_LIMIT};
        Internals.invoke(wallet, "checkStatus", new Class<?>[] {byte[].class}, good);
        for (int at = 0; at < 2; at++) {
            byte[] bad = good.clone();
            bad[at] ^= 1;
            assertFault(
                    () ->
                            Internals.invoke(
                                    wallet, "checkStatus", new Class<?>[] {byte[].class}, bad));
        }
    }

    @Test
    void identitySecondInstanceRejectsAWrongCompressedByte() throws Exception {
        Card card = Vecs.factory();
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        Object identity = Internals.identity(applet);
        byte[] good = new byte[Const.COMPRESSED_LEN];
        Internals.invoke(
                identity, "identity", new Class<?>[] {byte[].class, short.class}, good, (short) 0);
        Internals.invoke(identity, "checkIdentity", new Class<?>[] {byte[].class}, good);
        byte[] bad = good.clone();
        bad[10] ^= 1;
        assertFault(
                () ->
                        Internals.invoke(
                                identity, "checkIdentity", new Class<?>[] {byte[].class}, bad));
    }

    @Test
    void offerSecondInstanceRejectsWrongPointAndSignature() throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.open(card);
        Response offered = Vecs.roundtrip(card, session, INS_OFFER, 0, 0, new byte[0]);
        assertEquals(0x9000, offered.sw());
        byte[] good = offered.data();
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        Object transfer = Internals.transfer(applet);
        Internals.invoke(transfer, "checkOffer", new Class<?>[] {byte[].class}, good);
        for (int at : new int[] {0, Const.POINT_LEN}) {
            byte[] bad = good.clone();
            bad[at] ^= 1;
            assertFault(
                    () ->
                            Internals.invoke(
                                    transfer, "checkOffer", new Class<?>[] {byte[].class}, bad));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void openFirstInstanceFaultsAreRejectedByTheSecondInstance(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(OutputIndependenceTest.class, ";dsa=Session.open", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        for (String name : new String[] {"OPEN_E", "OPEN_TH", "OPEN_CERT"}) {
            assertEquals("6f00", v.get(name + "_SW"), name + "\n" + r.out());
        }
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        openCase(
                "OPEN_E",
                Poc4.site("org.qntx.card.Session", "open", "org/qntx/card/Secp256k1", "mul", 1));
        openCase(
                "OPEN_TH",
                Poc4.site(
                        "org.qntx.card.Session",
                        "open",
                        "javacard/security/MessageDigest",
                        "doFinal",
                        1));
        openCase(
                "OPEN_CERT",
                Poc4.site("org.qntx.card.Session", "open", "org/qntx/card/State", "cert", 1));
        System.out.println("COMPLETE=true");
    }

    private static void openCase(String name, Poc4.Site site) throws Exception {
        Card card = Vecs.blankSelf();
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        byte[] rapdu = card.transmit(Open.request(Vecs.RND).apdu());
        System.out.println(name + "_SW=" + String.format("%04x", Vecs.sw(rapdu)));
        Fault.reset();
    }

    private static void assertFault(ThrowingCall call) {
        ISOException e = assertThrows(ISOException.class, call::run);
        assertEquals(Const.SW_FAULT, e.getReason());
    }

    private interface ThrowingCall {
        void run();
    }
}
