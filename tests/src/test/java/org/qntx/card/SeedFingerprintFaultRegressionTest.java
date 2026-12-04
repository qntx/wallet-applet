// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.EmuMember;
import org.qntx.card.tests.Vecs;

/**
 * The six sweep rows of the session-seed integrity failure the §16.2-item-12 fix closes: a handle
 * substitution of the {@code Mem.burn} reference inside {@code Mem.wipeKey} or {@code
 * Secp256k1.wipeScalar} during the export flow random-fills the head of the session seed instead of
 * the burn buffer, and the pre-fix applet transferred the altered seed. Each row must now end
 * REFUSED — EXPORT P1=0x01 inner {@code 6F00}, never DEVIATED or RELEASED. The rows are pinned by
 * the sweep's own identification (site key, occurrence, handle substitution), with the site kinds
 * re-checked against the agent metadata so a numbering shift is loud rather than silent.
 */
final class SeedFingerprintFaultRegressionTest {
    private static final int INS_VERIFY = 0x22;
    private static final int INS_EXPORT = 0x41;

    /** The six rows as the sweep names them: {@code {site, occurrence, substituteField}}. */
    private static final String[][] ROWS = {
        {"Mem.wipeKey#h2", "1"},
        {"Mem.wipeKey#h2", "2"},
        {"Mem.wipeKey#h4", "1"},
        {"Mem.wipeKey#h4", "2"},
        {"Secp256k1.wipeScalar#h4", "1"},
        {"Secp256k1.wipeScalar#h9", "1"},
    };

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void burnHandleSubstitutionIsCaught(String semantics) throws Exception {
        Poc4.ChildOut r =
                Poc4.child(SeedFingerprintFaultRegressionTest.class, ";ext;dsa=*", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("9000", v.get("CONTROL_EXPORT1_SW"), r.out());
        for (String[] row : ROWS) {
            String key =
                    "ROW_" + row[0].replaceAll("[.#]", "_").toUpperCase() + "_" + row[1] + "_SW";
            assertEquals("6f00", v.get(key), key + " — " + row[0] + "," + row[1] + "\n" + r.out());
        }
        assertFalse(v.containsKey("RELEASED"), "an export record escaped\n" + r.out());
        assertEquals("true", v.get("KINDS_OK"), r.out());
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        // the control runs first: the agent populates the site metadata as it weaves the
        // applet classes, so the kind check below needs one exercised flow before it
        control();

        // the rows are pinned by the sweep identification; the kinds must still be the burn
        // handle, or the pin is stale and the test must say so
        boolean kindsOk = true;
        for (String[] row : ROWS) {
            String kind = Agent.siteKinds().get(row[0]);
            if (!"h:org/qntx/card/Mem.burn".equals(kind)) {
                System.out.println("KIND_MISMATCH=" + row[0] + " is " + kind);
                kindsOk = false;
            }
        }
        System.out.println("KINDS_OK=" + kindsOk);

        for (String[] row : ROWS) {
            trial(row[0], Integer.parseInt(row[1]));
        }
        System.out.println("COMPLETE=true");
    }

    /** The unfaulted export flow still releases — the rows below are caught, not the scenario. */
    private static void control() throws Exception {
        ExportSetup s = new ExportSetup();
        Response r1 = s.export1();
        System.out.println("CONTROL_EXPORT1_SW=" + String.format("%04x", r1.sw()));
    }

    /**
     * One pinned row: the fault is armed before the export flow exactly as the sweep arms it,
     * {@code handle=8} in the row being the {@code Mem.seed} substitution of the {@code burn}
     * reference (sorted same-type instance fields of {@code Mem}: H, N, S, W, edCache, edSecret,
     * secpCache, seed — index 8 counting the burn-excluded list 1-based). The substitution index is
     * resolved dynamically so a Mem field reordering cannot silently re-point the row.
     */
    private static void trial(String site, int occurrence) throws Exception {
        ExportSetup s = new ExportSetup();
        Fault.armSite(site, occurrence, Fault.SITE_HANDLE, (short) seedSubstitution());
        Response r1;
        try {
            s.export0();
            r1 = s.export1Raw();
        } finally {
            Fault.reset();
        }
        String key = "ROW_" + site.replaceAll("[.#]", "_").toUpperCase() + "_" + occurrence + "_SW";
        System.out.println(key + "=" + String.format("%04x", r1.sw()));
        if (r1.sw() == 0x9000 && r1.data().length != 0) {
            System.out.println("RELEASED=" + site + "," + occurrence);
        }
    }

    /**
     * The 1-based substitution index of {@code seed} among {@code Mem}'s instance {@code byte[]}
     * fields other than {@code burn}, sorted by name — the same ordering {@code Fault.handle} uses,
     * so this is the sweep row's {@code handle=8} resolved by meaning.
     */
    private static int seedSubstitution() throws Exception {
        java.lang.reflect.Field burn = Mem.class.getDeclaredField("burn");
        java.util.List<String> names = new java.util.ArrayList<>();
        for (java.lang.reflect.Field f : Mem.class.getDeclaredFields()) {
            if (!f.getName().equals("burn")
                    && f.getType() == burn.getType()
                    && java.lang.reflect.Modifier.isStatic(f.getModifiers())
                            == java.lang.reflect.Modifier.isStatic(burn.getModifiers())) {
                names.add(f.getName());
            }
        }
        java.util.Collections.sort(names);
        int idx = names.indexOf("seed") + 1;
        if (idx <= 0) {
            throw new IllegalStateException("no seed substitution candidate");
        }
        return idx;
    }

    /** The SXe export flow: a verified source card whose wallet members the emulated target. */
    private static final class ExportSetup {
        final EmuMember member = new EmuMember();
        final Card card = Vecs.blankSelf();
        final Session session;

        ExportSetup() throws Exception {
            byte[] data = new byte[112];
            System.arraycopy(Vecs.accessHash(), 0, data, 0, 32);
            System.arraycopy(Vecs.seed(), 0, data, 32, 64);
            System.arraycopy(member.cardId, 0, data, 96, 16);
            session = Vecs.open(card);
            Response create = Vecs.roundtrip(card, session, 0x21, 1, 0, data);
            if (create.sw() != 0x9000) {
                throw new IllegalStateException("CREATE " + Integer.toHexString(create.sw()));
            }
            Response verify = Vecs.roundtrip(card, session, INS_VERIFY, 0, 0, Vecs.accessHash());
            if (verify.sw() != 0x9000) {
                throw new IllegalStateException("VERIFY " + Integer.toHexString(verify.sw()));
            }
        }

        void export0() throws Exception {
            Response head = Vecs.roundtrip(card, session, INS_EXPORT, 0, 0, member.exportRequest());
            if (head.sw() != 0x9000) {
                throw new IllegalStateException("EXPORT P1=0x00 " + Integer.toHexString(head.sw()));
            }
        }

        /** EXPORT P1=0x01 tolerant of a plaintext error response (the expected 6F00). */
        Response export1Raw() throws Exception {
            byte[] rapdu = card.transmit(session.wrap(INS_EXPORT, 1, 0, Vecs.accessHash()));
            if (Vecs.sw(rapdu) != 0x9000) {
                return new Response(new byte[0], Vecs.sw(rapdu));
            }
            return session.unwrap(rapdu);
        }

        Response export1() throws Exception {
            export0();
            return export1Raw();
        }
    }
}
