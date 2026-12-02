// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.TypeKind;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.LoadInstruction;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Vecs;

/**
 * Rule-A regression faults (design §1): one side of each duplicated response/export ciphertext or
 * tag computation is skipped. The independent other computation must disagree — or the skipped
 * engine must be unusable — and the card answers {@code 6F00} without releasing a record.
 */
final class RuleAFaultRegressionTest {
    private static final int INS_VERIFY = 0x22;
    private static final int INS_CREATE = 0x21;
    private static final int INS_OFFER = 0x40;
    private static final int INS_EXPORT = 0x41;

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void oneSkippedEngineOperationFaults(String semantics) throws Exception {
        Poc4.ChildOut r =
                Poc4.child(
                        RuleAFaultRegressionTest.class,
                        ";dsa=Session.wrapBuffer|Transfer.export1",
                        semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("true", v.get("CONTROL_EXPORT_OK"), r.out());
        for (String name :
                new String[] {
                    "SESSION_CT1",
                    "SESSION_CT2",
                    "SESSION_TAG1",
                    "SESSION_TAG2",
                    "SESSION_PLEN",
                    "SESSION_LEN1",
                    "SESSION_LEN2",
                    "EXPORT_INIT1",
                    "EXPORT_INIT2",
                    "EXPORT_CT1",
                    "EXPORT_CT2",
                    "EXPORT_TAG1",
                    "EXPORT_TAG2",
                    "EXPORT_LEN_CT1",
                    "EXPORT_LEN_CT2",
                    "EXPORT_LEN_TAG1",
                    "EXPORT_LEN_TAG2"
                }) {
            assertEquals("6f00", v.get(name + "_SW"), name + "\n" + r.out());
            assertFalse(v.containsKey(name + "_DATA"), name + " released data\n" + r.out());
        }
        assertEquals("9000", v.get("CTR_FIRST_OUTER"), r.out());
        assertTrue(
                v.get("CTR_REPLAY_SW").equals("6985") || v.get("CTR_REPLAY_SW").equals("6982"),
                r.out());
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    /**
     * The two response tags do not merely repeat one another: the first MACs the ciphertext in the
     * output buffer and the second MACs the independent ciphertext copy in {@code W}. This
     * structural oracle is what rule L can pin here — the equality check between the ciphertexts
     * precedes both MACs, so a purely behavioural corruption of either copy is already caught
     * before the MACs run.
     */
    @org.junit.jupiter.api.Test
    void responseTagsReadIndependentCiphertextCopies() throws Exception {
        String resource = "org/qntx/card/Session.class";
        byte[] bytes;
        try (var in =
                RuleAFaultRegressionTest.class.getClassLoader().getResourceAsStream(resource)) {
            bytes = in.readAllBytes();
        }
        ClassModel model = ClassFile.of().parse(bytes);
        for (MethodModel m : model.methods()) {
            if (!m.methodName().stringValue().equals("wrapBuffer")) {
                continue;
            }
            int updates = 0;
            int firstCipherInput = -1;
            int secondCipherInput = -1;
            int lastReferenceLoad = -1;
            for (var el : m.code().orElseThrow().elementList()) {
                if (el instanceof LoadInstruction load
                        && load.typeKind().asLoadable() == TypeKind.REFERENCE) {
                    lastReferenceLoad = load.slot();
                }
                if (el instanceof InvokeInstruction inv
                        && inv.method()
                                .owner()
                                .name()
                                .stringValue()
                                .equals("javacard/security/Signature")
                        && inv.method().name().equalsString("update")) {
                    updates++;
                    if (updates == 2) {
                        firstCipherInput = lastReferenceLoad;
                    } else if (updates == 4) {
                        secondCipherInput = lastReferenceLoad;
                    }
                }
            }
            assertEquals(4, updates, "counter and ciphertext input of both response MACs");
            assertTrue(
                    firstCipherInput >= 0
                            && secondCipherInput >= 0
                            && firstCipherInput != secondCipherInput,
                    "response MAC ciphertext inputs occupy independent buffers: slots "
                            + firstCipherInput
                            + " and "
                            + secondCipherInput);
            return;
        }
        throw new AssertionError("Session.wrapBuffer not found");
    }

    public static void main(String[] args) throws Exception {
        // resolving the second prefill is itself the prefill-independence check: the export
        // ciphertext and tag each have one; removing the ciphertext prefill leaves only the
        // tag's, so no second matching instruction exists and the child fails here
        Poc4.site(
                "org.qntx.card.Transfer",
                "export1",
                "javacard/framework/Util",
                "arrayFillNonAtomic",
                2);
        sessionCase(
                "SESSION_CT1",
                Poc4.site(
                        "org.qntx.card.Session",
                        "wrapBuffer",
                        "javacardx/crypto/Cipher",
                        "doFinal",
                        2));
        sessionCase(
                "SESSION_CT2",
                Poc4.site(
                        "org.qntx.card.Session",
                        "wrapBuffer",
                        "javacardx/crypto/Cipher",
                        "doFinal",
                        3));
        sessionCase(
                "SESSION_TAG1",
                Poc4.site(
                        "org.qntx.card.Session",
                        "wrapBuffer",
                        "javacard/security/Signature",
                        "sign",
                        1));
        sessionCase(
                "SESSION_TAG2",
                Poc4.site(
                        "org.qntx.card.Session",
                        "wrapBuffer",
                        "javacard/security/Signature",
                        "sign",
                        2));
        sessionCase(
                "SESSION_PLEN",
                Poc4.site("org.qntx.card.Session", "wrapBuffer", "org/qntx/card/Bytes", "pad", 1));
        counterReplayCase();
        sessionCase(
                "SESSION_LEN1",
                Poc4.dataSite("org.qntx.card.Session", "wrapBuffer", 5, 4),
                Fault.SITE_ZERO);
        sessionCase(
                "SESSION_LEN2",
                Poc4.dataSite("org.qntx.card.Session", "wrapBuffer", 5, 5),
                Fault.SITE_ZERO);

        exportCase("CONTROL", null);
        exportCase(
                "EXPORT_INIT1",
                Poc4.site(
                        "org.qntx.card.Transfer", "export1", "javacardx/crypto/Cipher", "init", 1));
        exportCase(
                "EXPORT_INIT2",
                Poc4.site(
                        "org.qntx.card.Transfer", "export1", "javacardx/crypto/Cipher", "init", 2));
        exportCase(
                "EXPORT_CT1",
                Poc4.site(
                        "org.qntx.card.Transfer",
                        "export1",
                        "javacardx/crypto/Cipher",
                        "doFinal",
                        1));
        exportCase(
                "EXPORT_CT2",
                Poc4.site(
                        "org.qntx.card.Transfer",
                        "export1",
                        "javacardx/crypto/Cipher",
                        "doFinal",
                        2));
        exportCase(
                "EXPORT_TAG1",
                Poc4.site(
                        "org.qntx.card.Transfer",
                        "export1",
                        "javacard/security/Signature",
                        "sign",
                        1));
        exportCase(
                "EXPORT_TAG2",
                Poc4.site(
                        "org.qntx.card.Transfer",
                        "export1",
                        "javacard/security/Signature",
                        "sign",
                        2));
        exportCase(
                "EXPORT_LEN_CT1",
                Poc4.dataSite("org.qntx.card.Transfer", "export1", 5, 1),
                Fault.SITE_ZERO);
        exportCase(
                "EXPORT_LEN_CT2",
                Poc4.dataSite("org.qntx.card.Transfer", "export1", 5, 3),
                Fault.SITE_ZERO);
        exportCase(
                "EXPORT_LEN_TAG1",
                Poc4.dataSite("org.qntx.card.Transfer", "export1", 5, 5),
                Fault.SITE_ZERO);
        exportCase(
                "EXPORT_LEN_TAG2",
                Poc4.dataSite("org.qntx.card.Transfer", "export1", 5, 8),
                Fault.SITE_ZERO);
        System.out.println("COMPLETE=true");
    }

    /** A blank card plus host session; the fault fires inside the first protected response. */
    private static void sessionCase(String name, Poc4.Site site) throws Exception {
        sessionCase(name, site, Fault.SITE_SKIP);
    }

    private static void sessionCase(String name, Poc4.Site site, int mode) throws Exception {
        Card card = Vecs.blankSelf();
        Session host = Vecs.open(card);
        Fault.armSite(site.key(), 1, mode);
        byte[] rapdu = card.transmit(host.wrap(0x20, 0, 0, new byte[0]));
        System.out.println(name + "_SW=" + swHex(rapdu));
        if (rapdu.length > 2) {
            System.out.println(
                    name + "_DATA=" + Hex.hex(java.util.Arrays.copyOf(rapdu, rapdu.length - 2)));
        }
        Fault.reset();
    }

    /** A skipped counter store is caught by the read-back; the replayed record then refuses. */
    private static void counterReplayCase() throws Exception {
        Card card = Vecs.blankSelf();
        Session host = Vecs.open(card);
        Poc4.Site site =
                Poc4.site(
                        "org.qntx.card.Session",
                        "afterResponse",
                        "org/qntx/card/Session",
                        "setWord",
                        1);
        byte[] record = host.wrap(0x20, 0, 0, new byte[0]);
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        byte[] first = card.transmit(record);
        System.out.println("CTR_FIRST_OUTER=" + swHex(first));
        Fault.reset();
        byte[] replay = card.transmit(record);
        System.out.println("CTR_REPLAY_SW=" + swHex(replay));
    }

    /** A complete two-card export setup; {@code site} is armed only for EXPORT P1=01. */
    private static void exportCase(String name, Poc4.Site site) throws Exception {
        exportCase(name, site, Fault.SITE_SKIP);
    }

    private static void exportCase(String name, Poc4.Site site, int mode) throws Exception {
        Side target = new Side();
        Side source = new Side();
        source.create(Ids.cardId(target.a));
        byte[] offer = target.offer();
        source.session = Vecs.open(source.card);
        Response verify = source.inner(INS_VERIFY, 0, Vecs.accessHash());
        if (verify.sw() != 0x9000) {
            throw new IllegalStateException("VERIFY " + Integer.toHexString(verify.sw()));
        }
        byte[] data = new byte[226];
        System.arraycopy(Vecs.certFor(target.a), 0, data, 0, 97);
        System.arraycopy(offer, 0, data, 97, 129);
        Response head = source.inner(INS_EXPORT, 0, data);
        if (head.sw() != 0x9000) {
            throw new IllegalStateException("EXPORT0 " + Integer.toHexString(head.sw()));
        }
        if (site != null) {
            Fault.armSite(site.key(), 1, mode);
        }
        byte[] rapdu =
                source.card.transmit(source.session.wrap(INS_EXPORT, 1, 0, Vecs.accessHashNew()));
        String prefix = name.equals("CONTROL") ? "CONTROL" : name;
        System.out.println(prefix + "_OUTER=" + swHex(rapdu));
        if (Vecs.sw(rapdu) == 0x9000) {
            // an inner-command fault is itself protected inside the session record; unwrap it
            // host-side so the assertion is on the inner status, not on ciphertext bytes
            Response unwrapped = source.session.unwrap(rapdu);
            System.out.println(prefix + "_SW=" + String.format("%04x", unwrapped.sw()));
            if (unwrapped.sw() == 0x9000 && unwrapped.data().length != 0) {
                System.out.println(prefix + "_DATA=" + Hex.hex(unwrapped.data()));
            }
            if (name.equals("CONTROL")) {
                System.out.println("CONTROL_EXPORT_OK=" + (unwrapped.sw() == 0x9000));
            }
        } else {
            System.out.println(prefix + "_SW=" + swHex(rapdu));
            if (rapdu.length > 2) {
                System.out.println(
                        prefix
                                + "_DATA="
                                + Hex.hex(java.util.Arrays.copyOf(rapdu, rapdu.length - 2)));
            }
        }
        Fault.reset();
    }

    private static String swHex(byte[] rapdu) {
        int sw = Vecs.sw(rapdu);
        return String.format("%04x", sw);
    }

    /** Compact copy of the transfer-test card fixture. */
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
    }

    private static final class Hex {
        static String hex(byte[] b) {
            StringBuilder out = new StringBuilder();
            for (byte x : b) out.append(String.format("%02x", x));
            return out.toString();
        }
    }
}
