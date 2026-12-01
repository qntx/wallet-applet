// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.Instruction;
import java.lang.classfile.MethodModel;
import java.lang.classfile.instruction.InvokeInstruction;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import javacard.framework.Applet;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Agent;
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
        Poc4.ChildOut r = Poc4.child(RuleDFaultRegressionTest.class, ";ext;dsa=*", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("6982", v.get("SESSION_MAC_SW"), r.out());
        assertEquals("6f00", v.get("IMPORT_MAC_SW"), r.out());
        assertTrue(v.get("VERIFY_TAG_SW").startsWith("63c"), r.out());
        assertEquals("6f00", v.get("VERIFY_FP_SW"), r.out());
        assertEquals("true", v.get("CONTROL_IMPORT_OK"), r.out());
        assertEquals("true", v.get("CONTROL_VERIFY_OK"), r.out());
        assertEquals("0", v.get("O3_FAILURES"), r.out());
        assertEquals("true", v.get("O3_COMPLETE"), r.out());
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
        o3Cases();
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
        Fault.reset();
        System.out.println("SESSION_MAC_SW=" + String.format("%04x", Vecs.sw(rapdu)));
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
                        "org.qntx.card.Wallet",
                        "verify",
                        "org/qntx/card/Wallet",
                        "seedFingerprint",
                        1);
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        int sw = innerSw(card, host, INS_VERIFY, 0, Vecs.accessHash());
        System.out.println("VERIFY_FP_SW=" + String.format("%04x", sw));
        Fault.reset();
    }

    /**
     * O3 rule-D regression: a forged command record whose ciphertext bytes are a plaintext inner
     * command when read raw. Skipping or short-circuiting {@code Session.unwrap} must not dispatch
     * those bytes: the only allowed outcome is outer 6F00, no response record and a torn session.
     */
    private static void o3Cases() throws Exception {
        Poc4.Site unwrap =
                Poc4.site(
                        "org.qntx.card.WalletApplet",
                        "session",
                        "org/qntx/card/Session",
                        "unwrap",
                        1);
        int failures = 0;
        failures += o3Case("STATUS_SKIP", false, unwrap.key(), Fault.SITE_SKIP, (short) 0);
        failures += o3Case("STATUS_RET3", false, unwrap.key(), Fault.SITE_FORCED, (short) 3);
        failures +=
                o3Case("STATUS_RET3333", false, unwrap.key(), Fault.SITE_FORCED, (short) 0x3333);
        failures += o3Case("CHANGE_RET35", true, unwrap.key(), Fault.SITE_FORCED, (short) 35);
        List<String> pairs = unwrapSkip2Sites();
        System.out.println("O3_SKIP2_SITES=" + pairs);
        int n = 0;
        for (String key : pairs) {
            failures += o3Case("STATUS_SKIP2_" + (++n), false, key, Fault.SITE_SKIP, (short) 0);
        }
        System.out.println("O3_FAILURES=" + failures);
        System.out.println("O3_COMPLETE=true");
    }

    /**
     * The two adjacent-instruction pairs feeding and containing the {@code Session.unwrap} invoke,
     * located on the class bytecode by the invoke target. Their k indexes are derived from the
     * instruction positions, never hard-coded from the vulnerable revision.
     */
    private static List<String> unwrapSkip2Sites() {
        String resource = "org/qntx/card/WalletApplet.class";
        byte[] bytes;
        try (var in =
                RuleDFaultRegressionTest.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) throw new IllegalStateException("no resource " + resource);
            bytes = in.readAllBytes();
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        ClassModel model = ClassFile.of().parse(bytes);
        for (MethodModel m : model.methods()) {
            if (!m.methodName().stringValue().equals("session")) {
                continue;
            }
            // The agent holds one instruction and flushes that pending pair at every
            // non-instruction element. Before the unwrap invoke every instruction pair is
            // weaveable, so the same scan reproduces its k numbering without hard-coding it.
            int pairIndex = 0;
            Instruction pending = null;
            for (var el : m.code().orElseThrow().elementList()) {
                if (!(el instanceof Instruction ins)) {
                    pending = null;
                    continue;
                }
                if (pending != null) {
                    pairIndex++;
                    if (ins instanceof InvokeInstruction inv
                            && inv.method()
                                    .owner()
                                    .name()
                                    .stringValue()
                                    .equals("org/qntx/card/Session")
                            && inv.method().name().stringValue().equals("unwrap")) {
                        List<String> out =
                                List.of(
                                        "WalletApplet.session#k" + (pairIndex - 1),
                                        "WalletApplet.session#k" + pairIndex);
                        String first = Agent.siteKinds().get(out.get(0));
                        String second = Agent.siteKinds().get(out.get(1));
                        if (first == null
                                || second == null
                                || !first.contains("ALOAD")
                                || !first.contains("ILOAD")
                                || !second.contains("ILOAD")
                                || !second.contains("INVOKEVIRTUAL")) {
                            throw new IllegalStateException(
                                    "unexpected unwrap skip2 kinds: "
                                            + out
                                            + " "
                                            + first
                                            + " "
                                            + second);
                        }
                        return out;
                    }
                }
                pending = ins;
            }
        }
        throw new IllegalStateException("Session.unwrap invoke not found");
    }

    private static int o3Case(String label, boolean change, String site, int mode, short value)
            throws Exception {
        Card card = Vecs.blankSelf();
        Session host = change ? Vecs.loadWallet(card) : Vecs.open(card);
        if (change) {
            Response v = Vecs.roundtrip(card, host, INS_VERIFY, 0, 0, Vecs.accessHash());
            if (v.sw() != 0x9000) throw new IllegalStateException("VERIFY");
        }
        byte[] data = change ? Vecs.accessHashNew() : new byte[0];
        byte[] apdu = rawPlaintextRecord(change ? 0x23 : 0x20, data);
        Fault.armSite(site, 1, mode, value);
        byte[] raw = card.transmit(apdu);
        Fault.reset();
        int outer = Vecs.sw(raw);
        byte[] words = Internals.words(card.applet(Spec.WALLET_AID));
        boolean open = words[0] != 0 || words[1] != 0;
        boolean record = outer == 0x9000 && raw.length > 2;
        boolean oldOnly = true;
        if (change) {
            Session check = Vecs.open(card);
            oldOnly =
                    Vecs.roundtrip(card, check, INS_VERIFY, 0, 0, Vecs.accessHash()).sw() == 0x9000;
            oldOnly &=
                    Vecs.roundtrip(card, check, INS_VERIFY, 0, 0, Vecs.accessHashNew()).sw()
                            != 0x9000;
        }
        System.out.println(label + "_SW=" + String.format("%04x", outer));
        System.out.println(label + "_RECORD=" + record);
        System.out.println(label + "_OPEN=" + open);
        System.out.println(label + "_OLD_ONLY=" + oldOnly);
        return outer == 0x6F00 && !open && !record && oldOnly ? 0 : 1;
    }

    /** A record-shaped APDU whose ciphertext bytes begin with the raw plaintext command. */
    private static byte[] rawPlaintextRecord(int ins, byte[] data) {
        int plainLen = 3 + data.length;
        int ctLen = 16;
        while (ctLen < plainLen) {
            ctLen += 16;
        }
        byte[] body = new byte[ctLen + 8];
        body[0] = (byte) ins;
        body[1] = 0;
        body[2] = 0;
        System.arraycopy(data, 0, body, 3, data.length);
        byte[] apdu = new byte[5 + body.length];
        apdu[0] = (byte) 0x80;
        apdu[1] = 0x12;
        apdu[4] = (byte) body.length;
        System.arraycopy(body, 0, apdu, 5, body.length);
        return apdu;
    }

    private static int innerSw(Side side, int ins, int p1, byte[] data) throws Exception {
        return innerSw(side.card, side.session, ins, p1, data);
    }

    private static int innerSw(Card card, Session host, int ins, int p1, byte[] data)
            throws Exception {
        byte[] rapdu = card.transmit(host.wrap(ins, p1, 0, data));
        Fault.reset();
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
