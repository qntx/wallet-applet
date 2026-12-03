// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.Opcode;
import java.lang.classfile.TypeKind;
import java.lang.classfile.instruction.ArrayLoadInstruction;
import java.lang.classfile.instruction.ConstantInstruction;
import java.lang.classfile.instruction.LoadInstruction;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Paths;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.EmuMember;
import org.qntx.card.tests.Vecs;

/**
 * §8.3–§8.4 record-IV independence: the first IV/correction is faulted alone and the independent
 * first-ciphertext-block check must refuse. Also replays the two P-OUT sweep rows that exposed the
 * missing check; the counter row's successor occurrence is 16 because the new inbound independent
 * counter read necessarily precedes it.
 */
final class RecordIvIndependenceTest {
    private static final int INS_PUBLIC_KEY = 0x30;

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void firstIvFaultsAreRefused(String semantics) throws Exception {
        Poc4.ChildOut r =
                Poc4.child(RecordIvIndependenceTest.class, ";dsa=Session.unwrap", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("9000", v.get("CONTROL_SW"), r.out());
        for (int occ = 1; occ <= 29; occ++) {
            // no counter-read skip may produce a correct-looking 9000 with a wrong key:
            // each is either a refusal or the correct public key (inner plaintext)
            assertNotEquals("bad", v.get("GETWORD" + occ), "occ " + occ + " " + r.out());
        }
        assertEquals("6f00", v.get("REPLAY_INITIV_SW"), r.out());
        assertEquals("6f00", v.get("RESPONSE_IV1_SW"), r.out());
        assertEquals("6982", v.get("COMMAND_IV1_SW"), r.out());
        assertEquals("6982", v.get("COMMAND_XOR_ZERO_SW"), r.out());
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        byte[] path = Paths.wire("m/44'/60'/0'/0/0");
        caseRun("CONTROL", null, 0, 0, path);
        for (int occ = 1; occ <= 29; occ++) {
            caseScan(occ, path);
        }
        caseRun("REPLAY_INITIV", "Session.initIv#i1", 2, Fault.SITE_SKIP, path);
        caseRun(
                "RESPONSE_IV1",
                Poc4.site(
                                "org.qntx.card.Session",
                                "wrapBuffer",
                                "javacardx/crypto/Cipher",
                                "doFinal",
                                1)
                        .key(),
                1,
                Fault.SITE_SKIP,
                path);
        caseRun(
                "COMMAND_IV1",
                Poc4.site(
                                "org.qntx.card.Session",
                                "unwrap",
                                "javacardx/crypto/Cipher",
                                "doFinal",
                                1)
                        .key(),
                1,
                Fault.SITE_SKIP,
                path);
        caseRun("COMMAND_XOR_ZERO", ivArrayLoadSite().key(), 1, Fault.SITE_ZERO, path);
        System.out.println("COMPLETE=true");
    }

    /** One cold PUBLIC_KEY attempt after the same CREATE/VERIFY setup as the sweep's P5c row. */
    private static void caseRun(String name, String site, int occurrence, int mode, byte[] path)
            throws Exception {
        Object[] f = GateSweepTest.loaded(new EmuMember());
        Card card = (Card) f[0];
        Session session = (Session) f[1];
        if (site != null) {
            Fault.armSite(site, occurrence, mode);
        }
        int sw;
        try {
            byte[] raw = card.transmit(session.wrap(INS_PUBLIC_KEY, 0, 0, path));
            sw = Vecs.sw(raw);
        } finally {
            Fault.reset();
        }
        System.out.println(name + "_SW=" + String.format("%04x", sw));
    }

    /**
     * One scan row of the counter-read regression: a fresh LOADED card per occurrence — the fixed
     * CREATE entropy makes the inner public-key plaintext comparable across setups — printing
     * {@code good} for a refusal or the correct key and {@code bad} for a wrong-key {@code 9000}
     * inner response.
     */
    private static void caseScan(int occ, byte[] path) throws Exception {
        Object[] f = GateSweepTest.loaded(new EmuMember());
        Card card = (Card) f[0];
        Session session = (Session) f[1];
        Response ctrl;
        try {
            ctrl = Vecs.roundtrip(card, session, INS_PUBLIC_KEY, 0, 0, path);
        } catch (Exception | Error e) {
            throw new IllegalStateException("control failed", e);
        }
        Fault.armSite("Session.getWord#i1", occ, Fault.SITE_SKIP);
        String verdict;
        try {
            Response r = Vecs.roundtrip(card, session, INS_PUBLIC_KEY, 0, 0, path);
            if (r.sw() == 0x9000 && !java.util.Arrays.equals(ctrl.data(), r.data())) {
                verdict = "bad";
            } else {
                verdict = "good";
            }
        } catch (Exception | Error e) {
            verdict = "good";
        } finally {
            Fault.reset();
        }
        System.out.println("GETWORD" + occ + "=" + verdict);
    }

    /**
     * The first byte-array load of {@code w[W_IV + i]} in the command-side correction loop. The
     * ordinal is computed with the same data-site numbering as {@link Poc4#dataSite}; tracking the
     * array reference keeps the oracle semantic rather than hard-coding the ordinal.
     */
    private static Poc4.Site ivArrayLoadSite() {
        String resource = "org/qntx/card/Session.class";
        byte[] bytes;
        try (var in =
                RecordIvIndependenceTest.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalStateException("no resource " + resource);
            }
            bytes = in.readAllBytes();
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        ClassModel model = ClassFile.of().parse(bytes);
        for (MethodModel m : model.methods()) {
            if (!m.methodName().stringValue().equals("unwrap")) {
                continue;
            }
            int dataIndex = 0;
            int lastArraySlot = -1;
            boolean afterDecrypt = false;
            for (var el : m.code().orElseThrow().elementList()) {
                if (el instanceof java.lang.classfile.instruction.InvokeInstruction inv
                        && inv.method()
                                .owner()
                                .name()
                                .stringValue()
                                .equals("javacardx/crypto/Cipher")
                        && inv.method().name().equalsString("doFinal")) {
                    afterDecrypt = true;
                }
                if (el instanceof LoadInstruction load
                        && load.typeKind().asLoadable() == TypeKind.REFERENCE) {
                    lastArraySlot = load.slot();
                }
                boolean intValue =
                        switch (el) {
                            case LoadInstruction l -> l.typeKind().asLoadable() == TypeKind.INT;
                            case ArrayLoadInstruction a ->
                                    switch (a.opcode()) {
                                        case BALOAD, SALOAD, CALOAD, IALOAD -> true;
                                        default -> false;
                                    };
                            case ConstantInstruction c -> c.constantValue() instanceof Integer;
                            default -> false;
                        };
                if (!intValue) {
                    continue;
                }
                dataIndex++;
                if (afterDecrypt
                        && el instanceof ArrayLoadInstruction a
                        && a.opcode() == Opcode.BALOAD
                        && lastArraySlot == 4) {
                    return new Poc4.Site(
                            "Session.unwrap#d" + dataIndex, "local", "arrayload", "w-iv");
                }
            }
        }
        throw new IllegalStateException("command IV array load not found");
    }
}
