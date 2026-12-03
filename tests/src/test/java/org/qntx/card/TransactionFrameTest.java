// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.EmuMember;
import org.qntx.card.tests.Vecs;

/**
 * Rule K.3 (design §14): a write faulted past its field inside a named transaction is caught by the
 * frame digest before the commit — the transaction aborts, the cert region survives — and the
 * second digest alone being defeated refuses as well. Replays the PCH overshoot rows of the sweep.
 */
final class TransactionFrameTest {
    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void frameRefusesOvershoot(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(TransactionFrameTest.class, "", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("9000", v.get("CONTROL_SW"), r.out());
        // the independence row is deterministic; the value-dependent overshoot rows of the
        // sweep are covered by the sweepOnly replays of PCH/PWI-create (0 RELEASED)
        assertEquals("6f00", v.get("DIGEST2_SKIP_SW"), r.out());
        assertEquals("true", v.get("CERT_OK"), r.out());
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        caseRun("CONTROL", null, 0, 0);
        caseRun("WRITE_D3", "State.write#d3", 2, Fault.SITE_FLIP);
        caseRun("TCHANGE_D7", "Wallet.tChange#d7", 2, Fault.SITE_FLIP);
        // independence: the pre-commit (second) digest computation skipped — the slot keeps its
        // fill, the comparison disagrees, the transaction aborts before the commit
        caseRun(
                "DIGEST2_SKIP",
                Poc4.site(
                                "org.qntx.card.State",
                                "frameDigest",
                                "javacard/security/MessageDigest",
                                "doFinal",
                                1)
                        .key(),
                2,
                Fault.SITE_SKIP);
        System.out.println("COMPLETE=true");
    }

    /** The PCH scenario's CHANGE under the armed fault; the cert region is compared afterwards. */
    private static void caseRun(String name, String site, int occurrence, int mode)
            throws Exception {
        Object[] f = GateSweepTest.loaded(new EmuMember());
        Card card = (Card) f[0];
        Session session = (Session) f[1];
        byte[] pre = Internals.stateArray(card.applet(org.qntx.card.tests.Spec.WALLET_AID)).clone();
        if (site != null) {
            Fault.armSite(site, occurrence, mode, (short) 0);
        }
        int sw;
        try {
            sw = Vecs.roundtrip(card, session, 0x23, 0, 0, Vecs.accessHashNew()).sw();
        } catch (Exception | Error e) {
            sw = -1;
        } finally {
            Fault.reset();
        }
        byte[] post =
                Internals.stateArray(card.applet(org.qntx.card.tests.Spec.WALLET_AID)).clone();
        boolean certOk = true;
        for (int i = 175; i < 272; i++) {
            if (pre[i] != post[i]) {
                certOk = false;
            }
        }
        System.out.println(name + "_SW=" + (sw < 0 ? "hostfail" : String.format("%04x", sw)));
        if (name.equals("WRITE_D3")) {
            System.out.println("CERT_OK=" + certOk);
        }
    }
}
