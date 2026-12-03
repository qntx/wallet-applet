// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Paths;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.EmuMember;

/**
 * §16.2 item 10 dispatch completion: a skipped or short-circuited {@code inner} invoke must not
 * wrap a successful response the handler never produced. Replays the cross-cutting sweep rows
 * {@code WalletApplet.session#i11} (skip, ret=0x0000, ret=0x0001) that the sweep reported RELEASED
 * across many categories; the completion word written only by {@code endDispatch} now refuses them.
 */
final class DispatchCompletionTest {
    private static final int INS_PUBLIC_KEY = 0x30;

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void skippedDispatchIsRefused(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(DispatchCompletionTest.class, ";ext", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        assertEquals(0, r.exit(), r.out());
        java.util.Map<String, String> v = r.values();
        assertEquals("9000", v.get("CONTROL_SW"), r.out());
        assertEquals("6f00", v.get("SKIP_INNER_SW"), r.out());
        assertEquals("6f00", v.get("RET0_INNER_SW"), r.out());
        assertEquals("6f00", v.get("RET1_INNER_SW"), r.out());
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        byte[] path = Paths.wire("m/44'/60'/0'/0/0");
        Poc4.Site inner =
                Poc4.site(
                        "org.qntx.card.WalletApplet",
                        "session",
                        "org/qntx/card/WalletApplet",
                        "inner",
                        1);
        caseRun("CONTROL", null, 0, 0, (short) 0, path);
        caseRun("SKIP_INNER", inner.key(), 1, Fault.SITE_SKIP, (short) 0, path);
        caseRun("RET0_INNER", inner.key(), 1, Fault.SITE_FORCED, (short) 0, path);
        caseRun("RET1_INNER", inner.key(), 1, Fault.SITE_FORCED, (short) 1, path);
        System.out.println("COMPLETE=true");
    }

    /** One cold PUBLIC_KEY attempt after the same CREATE/VERIFY setup as the sweep's P5c row. */
    private static void caseRun(
            String name, String site, int occurrence, int mode, short forced, byte[] path)
            throws Exception {
        Object[] f = GateSweepTest.loaded(new EmuMember());
        Card card = (Card) f[0];
        Session session = (Session) f[1];
        if (site != null) {
            Fault.armSite(site, occurrence, mode, forced);
        }
        int sw;
        try {
            byte[] raw = card.transmit(session.wrap(INS_PUBLIC_KEY, 0, 0, path));
            // the inner status word of the response record: the transport status of a
            // well-formed record is always 9000 and cannot tell a release from a refusal
            sw = session.unwrap(raw).sw();
        } finally {
            Fault.reset();
        }
        System.out.println(name + "_SW=" + String.format("%04x", sw));
    }
}
