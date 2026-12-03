// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.TypeKind;
import java.lang.classfile.instruction.ArrayLoadInstruction;
import java.lang.classfile.instruction.ConstantInstruction;
import java.lang.classfile.instruction.LoadInstruction;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Response;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Vecs;

/**
 * Regression for the sweep row {@code SXe|WalletApplet.inner#d50,1,flip}: a flipped low bit of the
 * {@code switch (ins)} selector load turned EXPORT (0x41) into OFFER (0x40) — a valid command with
 * the same response length — so the dispatcher silently executed the wrong command. Every dispatch
 * case now calls {@code expect}, which re-reads the dispatch record; a flipped selector must refuse
 * {@code 6F00}. The faulted site is resolved by role — the integer load immediately preceding the
 * switch instruction of {@code inner} — never by ordinal.
 */
final class DispatchExpectRegressionTest {

    /**
     * The agent data-site key of the integer load immediately preceding the first switch
     * instruction of {@code WalletApplet.inner}, numbered exactly as the agent numbers {@code
     * #d<k>} data sites.
     */
    private static String switchSelectorSite() {
        String resource = "org/qntx/card/WalletApplet.class";
        byte[] bytes;
        try (var in =
                DispatchExpectRegressionTest.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) throw new IllegalStateException("no resource " + resource);
            bytes = in.readAllBytes();
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        ClassModel model = ClassFile.of().parse(bytes);
        for (MethodModel m : model.methods()) {
            if (!m.methodName().stringValue().equals("inner")) {
                continue;
            }
            int dataIndex = 0;
            int lastLoadIndex = -1;
            boolean pending = false;
            for (var el : m.code().orElseThrow().elementList()) {
                boolean intValue =
                        switch (el) {
                            case LoadInstruction l -> l.typeKind().asLoadable() == TypeKind.INT;
                            case ArrayLoadInstruction a ->
                                    switch (a.opcode()) {
                                        case BALOAD, SALOAD, CALOAD, IALOAD -> true;
                                        default -> false;
                                    };
                            case ConstantInstruction c -> c.constantValue() instanceof Integer;
                            case java.lang.classfile.instruction.FieldInstruction f ->
                                    switch (f.field().type().stringValue().charAt(0)) {
                                        case 'B', 'S', 'C', 'Z', 'I' ->
                                                f.opcode() == java.lang.classfile.Opcode.GETFIELD
                                                        || f.opcode()
                                                                == java.lang.classfile.Opcode
                                                                        .GETSTATIC;
                                        default -> false;
                                    };
                            default -> false;
                        };
                if (intValue) {
                    dataIndex++;
                    pending = el instanceof LoadInstruction;
                    if (pending) {
                        lastLoadIndex = dataIndex;
                    }
                    continue;
                }
                if (el instanceof java.lang.classfile.instruction.TableSwitchInstruction
                        || el instanceof java.lang.classfile.instruction.LookupSwitchInstruction) {
                    if (pending && lastLoadIndex > 0) {
                        return "WalletApplet.inner#d" + lastLoadIndex;
                    }
                    throw new IllegalStateException(
                            "the switch of inner is not fed by a local load");
                }
                if (!(el instanceof java.lang.classfile.PseudoInstruction)) {
                    pending = false;
                }
            }
            break;
        }
        throw new IllegalStateException("no switch selector load found in WalletApplet.inner");
    }

    private static final class Side {
        final Card card;
        final byte[] a;
        org.qntx.card.host.Session session;

        Side() throws Exception {
            card = Vecs.factory();
            a = Vecs.cardA(card);
            Vecs.blankFor(card, a);
            session = Vecs.open(card);
        }

        Response inner(int ins, int p1, byte[] data) throws Exception {
            return Vecs.roundtrip(card, session, ins, p1, 0, data);
        }

        void create() throws Exception {
            byte[] data = new byte[96];
            System.arraycopy(Vecs.accessHash(), 0, data, 0, 32);
            System.arraycopy(Vecs.seed(), 0, data, 32, 64);
            assertEquals(0x9000, inner(0x21, 1, data).sw(), "CREATE");
        }

        void verify() throws Exception {
            assertEquals(0x9000, inner(0x22, 0, Vecs.accessHash()).sw(), "VERIFY");
        }
    }

    @Test
    void flippedSelectorOnExportRefuses() throws Exception {
        String site = switchSelectorSite();

        // control: an honest OFFER succeeds
        Side honest = new Side();
        honest.create();
        honest.verify();
        assertEquals(0x9000, honest.inner(0x40, 0, new byte[0]).sw(), "control OFFER");

        // EXPORT P1=0 with the selector low bit flipped becomes OFFER (0x41 ^ 1 = 0x40):
        // the OFFER case's expect must read the recorded INS_EXPORT and refuse
        byte[] data = new byte[226];
        Side t = new Side();
        t.create();
        t.verify();
        int sw;
        try {
            Fault.armSite(site, 1, Fault.SITE_FLIP);
            sw = t.inner(0x41, 0, data).sw();
        } finally {
            Fault.reset();
        }
        assertEquals(
                0x6F00,
                sw,
                "flipped EXPORT selector must be caught by expect, got "
                        + Integer.toHexString(sw)
                        + " at "
                        + site);

        // the reverse direction: OFFER with the flipped selector becomes EXPORT and must refuse
        // the same way — the exported key material must never leave through the wrong case
        Side u = new Side();
        u.create();
        u.verify();
        int sw2;
        try {
            Fault.armSite(site, 1, Fault.SITE_FLIP);
            sw2 = u.inner(0x40, 0, new byte[0]).sw();
        } finally {
            Fault.reset();
        }
        assertEquals(
                0x6F00,
                sw2,
                "flipped OFFER selector must be caught by expect, got " + Integer.toHexString(sw2));

        // sanity: the unresolved-key guard — the site must be a real data site of inner
        assertNotEquals(-1, site.indexOf("#d"), "site resolution");
    }
}
