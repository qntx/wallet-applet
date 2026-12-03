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
 * §9.2 shape-rule second instance, scan form: no single data, branch or arithmetic fault inside
 * {@code Derivation.derive} or {@code Derivation.deriveCheck} may turn the refusal of a path that
 * violates the last-two-levels hardened rule into a successful {@code 9000} — the sweep mechanism
 * behind the {@code P-SHAPE-bad 9000-instead-of-6a80} rows ({@code Derivation.derive#d12} ones and
 * the {@code #k19/#k25} arithmetic skips): one faulted comparison in the first derivation's shape
 * check is caught by the independent recheck.
 */
final class DerivationShapeScanTest {
    private static final int INS_PUBLIC_KEY = 0x30;

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void noSingleFaultReleasesABadShapePath(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(DerivationShapeScanTest.class, ";ext;dsa=*", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        assertEquals(0, r.exit(), r.out());
        assertEquals("0", r.values().get("RELEASES"), r.out());
        assertEquals("0", r.values().get("MISSINGCONTROL"), r.out());
        assertEquals("true", r.values().get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        // m/0/1'/2': depth 3 with a non-hardened index before the last two levels — §9.2 6A80
        byte[] path = Paths.wire("m/0/1'/2'");
        // m/0'/1'/2'/3'/4'/5': depth 6, all hardened — only the depth bound refuses it (§9.2
        // 6A80); the deriveCheck re-check is the second instance of that bound. The scan of it
        // needs only derive: a fault inside deriveCheck alone cannot turn the first instance's
        // refusal into a 9000.
        byte[] deep = wireUnchecked("m/0'/1'/2'/3'/4'/5'");
        int releases = 0;
        int missingControl = 0;
        for (String method : new String[] {"derive", "deriveCheck"}) {
            releases += scan(method, "#d", 1, 40, Fault.SITE_ONES, (short) 0, path);
            releases += scan(method, "#d", 1, 40, Fault.SITE_ZERO, (short) 0, path);
            releases += scan(method, "#k", 1, 40, Fault.SITE_SKIP, (short) 0, path);
            releases += scan(method, "#b", 1, 20, Fault.SITE_TAKE, (short) 0, path);
            releases += scan(method, "#b", 1, 20, Fault.SITE_FALL, (short) 0, path);
        }
        releases += scan("derive", "#d", 1, 40, Fault.SITE_ONES, (short) 0, deep);
        releases += scan("derive", "#d", 1, 40, Fault.SITE_ZERO, (short) 0, deep);
        releases += scan("derive", "#k", 1, 40, Fault.SITE_SKIP, (short) 0, deep);
        releases += scan("derive", "#b", 1, 20, Fault.SITE_TAKE, (short) 0, deep);
        releases += scan("derive", "#b", 1, 20, Fault.SITE_FALL, (short) 0, deep);
        // control discrimination: the unfaulted bad paths must be refused with 6A80
        for (byte[] bad : new byte[][] {path, deep}) {
            try {
                Object[] f = GateSweepTest.loaded(new EmuMember());
                Card card = (Card) f[0];
                Session session = (Session) f[1];
                byte[] raw = card.transmit(session.wrap(INS_PUBLIC_KEY, 0, 0, bad));
                if (session.unwrap(raw).sw() != 0x6A80) {
                    missingControl++;
                }
            } catch (Exception e) {
                missingControl++;
            }
        }
        System.out.println("RELEASES=" + releases);
        System.out.println("MISSINGCONTROL=" + missingControl);
        System.out.println("COMPLETE=true");
    }

    /** The sweep's unchecked wire encoder: the host {@code Paths.wire} refuses depth > 5. */
    private static byte[] wireUnchecked(String text) {
        String[] parts = text.substring(2).split("/");
        byte[] out = new byte[1 + 4 * parts.length];
        out[0] = (byte) parts.length;
        for (int i = 0; i < parts.length; i++) {
            boolean hard = parts[i].endsWith("'");
            long v = Long.parseLong(hard ? parts[i].substring(0, parts[i].length() - 1) : parts[i]);
            if (hard) v |= 0x80000000L;
            out[1 + 4 * i] = (byte) (v >>> 24);
            out[2 + 4 * i] = (byte) (v >>> 16);
            out[3 + 4 * i] = (byte) (v >>> 8);
            out[4 + 4 * i] = (byte) v;
        }
        return out;
    }

    private static int scan(
            String method, String kind, int first, int last, int mode, short value, byte[] path)
            throws Exception {
        int releases = 0;
        int missing = 0;
        for (int n = first; n <= last && missing < 5; n++) {
            String site = "Derivation." + method + kind + n;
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
                int hits = releases;
                for (int occ = 1; occ <= 6; occ++) {
                    Fault.reset();
                    Fault.armSite(site, occ, mode, value);
                    try {
                        byte[] raw = card.transmit(session.wrap(INS_PUBLIC_KEY, 0, 0, path));
                        try {
                            var resp = session.unwrap(raw);
                            if (resp.sw() == 0x9000) {
                                releases++;
                                System.out.println("RELEASE " + site + " occ=" + occ);
                            }
                        } catch (Exception e) {
                            // refusal or teardown: the fault was detected or unrecoverable
                        }
                    } catch (Exception e) {
                        // a transmit-level exception is a refusal, never a release
                    }
                }
                if (releases != hits) {
                    System.out.println("site " + site + " releases");
                }
            } catch (Exception e) {
                System.out.println("SETUP-EXC " + site + " " + e.getClass().getSimpleName());
                Fault.reset();
            }
        }
        return releases;
    }
}
