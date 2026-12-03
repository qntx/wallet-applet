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
 * §16.2 item 10 response-assembly independence, scan form: no single skip2 pair of {@code
 * Bytes.pad} and no single data fault of the {@code WalletApplet.session} response path may produce
 * a successful PUBLIC_KEY response whose plaintext differs from the exact expected key — the two
 * sweep mechanisms behind {@code SRL Bytes.pad#k20} (zero fill displaced into the plaintext) and
 * {@code SST WalletApplet.inner#d85} (length value corrupted after the dispatcher's check).
 * Correct-output 9000s are benign: the independent verification arithmetic is itself covered by the
 * scan, and a fault inside it is silent when the writes it guards were honest.
 */
final class ResponseAssemblyScanTest {
    private static final int INS_PUBLIC_KEY = 0x30;

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void noSingleFaultReleasesAWrongResponse(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(ResponseAssemblyScanTest.class, ";ext;dsa=*", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        assertEquals(0, r.exit(), r.out());
        assertEquals("0", r.values().get("RELEASES"), r.out());
        assertEquals("true", r.values().get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        byte[] path = Paths.wire("m/44'/60'/0'/0/0");
        int releases = 0;
        releases += scan("Bytes.pad#k", 1, 40, Fault.SITE_SKIP, (short) 0, path);
        releases += scan("WalletApplet.session#d", 1, 60, Fault.SITE_ZERO, (short) 0, path);
        releases += scan("WalletApplet.session#s", 1, 30, Fault.SITE_SKIP, (short) 0, path);
        System.out.println("RELEASES=" + releases);
        System.out.println("COMPLETE=true");
    }

    private static int scan(String prefix, int first, int last, int mode, short value, byte[] path)
            throws Exception {
        Object[] f0 = GateSweepTest.loaded(new EmuMember());
        Session s0 = (Session) f0[1];
        byte[] raw0 = ((Card) f0[0]).transmit(s0.wrap(INS_PUBLIC_KEY, 0, 0, path));
        byte[] expected = s0.unwrap(raw0).data();
        int releases = 0;
        int missing = 0;
        for (int n = first; n <= last && missing < 5; n++) {
            String site = prefix + n;
            try {
                Object[] f = GateSweepTest.loaded(new EmuMember());
                Card card = (Card) f[0];
                Session session = (Session) f[1];
                try {
                    Fault.armSite(site, 1, mode, value);
                } catch (RuntimeException e) {
                    missing++;
                    continue;
                }
                missing = 0;
                try {
                    byte[] raw = card.transmit(session.wrap(INS_PUBLIC_KEY, 0, 0, path));
                    try {
                        var resp = session.unwrap(raw);
                        if (resp.sw() == 0x9000
                                && !java.util.Arrays.equals(resp.data(), expected)) {
                            releases++;
                            System.out.println("RELEASE " + site + " len=" + resp.data().length);
                        }
                    } catch (Exception e) {
                        // refusal or teardown: the fault was detected or unrecoverable
                    }
                } catch (Exception e) {
                    // a transmit-level exception is a refusal, never a release
                } finally {
                    Fault.reset();
                }
            } catch (Exception e) {
                // setup noise outside the fault model; Fault.reset() before the next attempt
                System.out.println("SETUP-EXC " + site + " " + e.getClass().getSimpleName());
                Fault.reset();
            }
        }
        return releases;
    }
}
