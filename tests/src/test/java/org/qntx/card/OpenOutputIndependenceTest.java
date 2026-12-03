// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Open;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Vecs;

/**
 * §16.2 item 14: OPEN's committed response length ({@code O_OUTLEN}) is independent of the
 * dispatcher's returned {@code len}. Scan form over every local-store site of {@code
 * WalletApplet.process}: a skipped store — in particular the {@code len = dispatch(...)} store,
 * which leaves {@code len = 0} — must never produce a {@code 9000} whose response length differs
 * from the §8.1 fixed 226 bytes; at least one store skip (the {@code len} store) must be refused
 * with {@code 6F00}, proving the scan exercises the comparison. Without the comparison the mutant
 * answers {@code 9000} with a truncated response here, so the scan kills it.
 */
final class OpenOutputIndependenceTest {
    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void noProcessStoreSkipSendsAWrongOpenLength(String semantics) throws Exception {
        Poc4.ChildOut r =
                Poc4.child(OpenOutputIndependenceTest.class, ";dsa=WalletApplet", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("9000", v.get("CONTROL_SW"), r.out());
        assertEquals("226", v.get("CONTROL_LEN"), r.out());
        assertEquals("0", v.get("WRONG"), r.out());
        assertTrue(Integer.parseInt(v.get("REFUSALS")) >= 1, r.out());
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        int wrong = 0;
        int refusals = 0;
        int stores = 0;
        // control first: it loads the applet classes, whose weave populates siteKinds
        int[] control = attempt(null);
        System.out.println("CONTROL_SW=" + String.format("%04x", control[0]));
        System.out.println("CONTROL_LEN=" + control[1]);
        for (Map.Entry<String, String> e : Agent.siteKinds().entrySet()) {
            String key = e.getKey();
            if (!key.startsWith("WalletApplet.process#s") || !"s".equals(e.getValue())) {
                continue;
            }
            stores++;
            int[] outcome = attempt(key);
            int sw = outcome[0];
            int len = outcome[1];
            System.out.println("SITE " + key + " sw=" + String.format("%04x", sw) + " len=" + len);
            if (sw == 0x9000 && len != 226) {
                wrong++;
            }
            if (sw == 0x6F00) {
                refusals++;
            }
        }
        System.out.println("STORES=" + stores);
        System.out.println("WRONG=" + wrong);
        System.out.println("REFUSALS=" + refusals);
        System.out.println("COMPLETE=true");
    }

    /** One OPEN attempt on a fresh blank card with {@code key} skipped on its first execution. */
    private static int[] attempt(String key) throws Exception {
        Card card = Vecs.blankSelf();
        Open.Request req = Open.request(Vecs.RND);
        if (key != null) {
            Fault.armSite(key, 1, Fault.SITE_SKIP);
        }
        int sw;
        int len;
        try {
            byte[] raw = card.transmit(req.apdu());
            sw = Vecs.sw(raw);
            len = raw.length - 2;
        } catch (Exception e) {
            sw = -1;
            len = -1;
        } finally {
            Fault.reset();
        }
        return new int[] {sw, len};
    }
}
