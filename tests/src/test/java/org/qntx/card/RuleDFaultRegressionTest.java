// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Map;
import javacard.framework.Applet;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * Rule-D inbound-MAC regressions: the first computation is skipped while the attacker-controlled
 * received/stored value equals that computation's pre-fill. The second independent computation must
 * still refuse; without duplication the pre-filled first comparison is a bypass.
 */
final class RuleDFaultRegressionTest {
    private static final int INS_VERIFY = 0x22;
    private static final int INS_CREATE = 0x21;
    private static final int INS_OFFER = 0x40;
    private static final int INS_EXPORT = 0x41;
    private static final int INS_IMPORT = 0x42;

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void skippedFirstInboundMacIsCaughtBySecond(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(RuleDFaultRegressionTest.class, "", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("6982", v.get("SESSION_MAC_SW"), r.out());
        assertEquals("6f00", v.get("IMPORT_MAC_SW"), r.out());
        assertTrue(v.get("VERIFY_TAG_SW").startsWith("63c"), r.out());
        assertEquals("6f00", v.get("VERIFY_FP_SW"), r.out());
        assertEquals("true", v.get("CONTROL_IMPORT_OK"), r.out());
        assertEquals("true", v.get("CONTROL_VERIFY_OK"), r.out());
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        sessionMacCase();
        importMacCase(false, null);
        importMacCase(
                true,
                Poc4.site(
                        "org.qntx.card.Transfer", "mac", "javacard/security/Signature", "sign", 1));
        verifyTagCase();
        verifyFingerprintCase();
        System.out.println("COMPLETE=true");
    }

    /** The first command-MAC output stays A5⁸ and the received tag is A5⁸. */
    private static void sessionMacCase() throws Exception {
        Card card = Vecs.blankSelf();
        Session host = Vecs.open(card);
        Poc4.Site site =
                Poc4.site(
                        "org.qntx.card.Session",
                        "unwrap",
                        "javacard/security/Signature",
                        "sign",
                        1);
        byte[] apdu = host.wrap(0x20, 0, 0, new byte[0]);
        Arrays.fill(apdu, apdu.length - 2 - 8, apdu.length - 2, (byte) 0xA5);
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        byte[] rapdu = card.transmit(apdu);
        System.out.println("SESSION_MAC_SW=" + String.format("%04x", Vecs.sw(rapdu)));
        Fault.reset();
    }

    /** A genuine export/import pair; the faulted import tag is replaced by A5¹⁶. */
    private static void importMacCase(boolean fault, Poc4.Site site) throws Exception {
        Side target = new Side();
        Side source = new Side();
        source.create(Ids.cardId(target.a));
        byte[][] export = new byte[2][];
        export(source, target, export);
        Response head = target.import0(source, export[0]);
        if (head.sw() != 0x9000) throw new IllegalStateException("IMPORT0");
        byte[] payload = export[1].clone();
        if (fault) {
            Arrays.fill(payload, payload.length - 16, payload.length, (byte) 0xA5);
            Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        }
        int sw = innerSw(target, INS_IMPORT, 1, payload);
        String p = fault ? "IMPORT_MAC" : "CONTROL_IMPORT";
        System.out.println(p + "_SW=" + String.format("%04x", sw));
        if (!fault) System.out.println("CONTROL_IMPORT_OK=" + (sw == 0x9000));
        Fault.reset();
    }

    /** Stored tag A5¹⁶ plus a skipped first VERIFY CMAC: the second genuine MAC refuses. */
    private static void verifyTagCase() throws Exception {
        Card card = Vecs.blankSelf();
        Session host = Vecs.loadWallet(card);
        // a fresh successful VERIFY is the control oracle for the same access hash
        Response control = Vecs.roundtrip(card, host, INS_VERIFY, 0, 0, Vecs.accessHash());
        System.out.println("CONTROL_VERIFY_OK=" + (control.sw() == 0x9000));
        Applet applet = card.applet(Spec.WALLET_AID);
        byte[] state = Internals.stateArray(applet);
        Arrays.fill(state, State.OFF_TAG, State.OFF_TAG + 16, (byte) 0xA5);
        Poc4.Site site =
                Poc4.site(
                        "org.qntx.card.Wallet", "match", "javacard/security/Signature", "sign", 1);
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        int sw = innerSw(card, host, INS_VERIFY, 0, Vecs.accessHash());
        System.out.println("VERIFY_TAG_SW=" + String.format("%04x", sw));
        Fault.reset();
    }

    /** Stored fingerprint A5³² plus a skipped first recomputation: the second one faults. */
    private static void verifyFingerprintCase() throws Exception {
        Card card = Vecs.blankSelf();
        Session host = Vecs.loadWallet(card);
        Applet applet = card.applet(Spec.WALLET_AID);
        byte[] state = Internals.stateArray(applet);
        Arrays.fill(state, State.OFF_FP, State.OFF_FP + 32, (byte) 0xA5);
        Poc4.Site site =
                Poc4.site(
                        "org.qntx.card.Wallet", "verify", "org/qntx/card/Wallet", "fingerprint", 1);
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        int sw = innerSw(card, host, INS_VERIFY, 0, Vecs.accessHash());
        System.out.println("VERIFY_FP_SW=" + String.format("%04x", sw));
        Fault.reset();
    }

    private static int innerSw(Side side, int ins, int p1, byte[] data) throws Exception {
        return innerSw(side.card, side.session, ins, p1, data);
    }

    private static int innerSw(Card card, Session host, int ins, int p1, byte[] data)
            throws Exception {
        byte[] rapdu = card.transmit(host.wrap(ins, p1, 0, data));
        if (Vecs.sw(rapdu) != 0x9000) return Vecs.sw(rapdu);
        return host.unwrap(rapdu).sw();
    }

    private static void export(Side source, Side target, byte[][] out) throws Exception {
        source.session = Vecs.open(source.card);
        Response v = source.inner(INS_VERIFY, 0, Vecs.accessHash());
        if (v.sw() != 0x9000) throw new IllegalStateException("VERIFY");
        byte[] offer = target.offer();
        byte[] data = new byte[226];
        System.arraycopy(Vecs.certFor(target.a), 0, data, 0, 97);
        System.arraycopy(offer, 0, data, 97, 129);
        Response h = source.inner(INS_EXPORT, 0, data);
        if (h.sw() != 0x9000) throw new IllegalStateException("EXPORT0");
        Response p = source.inner(INS_EXPORT, 1, Vecs.accessHashNew());
        if (p.sw() != 0x9000) throw new IllegalStateException("EXPORT1");
        out[0] = h.data();
        out[1] = p.data();
    }

    private static final class Side {
        final Card card;
        final byte[] a;
        Session session;

        Side() throws Exception {
            card = Vecs.factory();
            a = Vecs.cardA(card);
            Vecs.blankFor(card, a);
            session = Vecs.open(card);
        }

        Response inner(int ins, int p1, byte[] data) throws Exception {
            return Vecs.roundtrip(card, session, ins, p1, 0, data);
        }

        byte[] offer() throws Exception {
            Response r = inner(INS_OFFER, 0, new byte[0]);
            if (r.sw() != 0x9000) throw new IllegalStateException("OFFER");
            return r.data();
        }

        void create(byte[] id) throws Exception {
            byte[] data = new byte[112];
            System.arraycopy(Vecs.accessHash(), 0, data, 0, 32);
            System.arraycopy(Vecs.seed(), 0, data, 32, 64);
            System.arraycopy(id, 0, data, 96, 16);
            Response r = inner(INS_CREATE, 1, data);
            if (r.sw() != 0x9000) throw new IllegalStateException("CREATE");
        }

        Response import0(Side source, byte[] head) throws Exception {
            byte[] data = new byte[226];
            System.arraycopy(Vecs.certFor(source.a), 0, data, 0, 97);
            System.arraycopy(head, 0, data, 97, 129);
            return inner(INS_IMPORT, 0, data);
        }
    }
}
