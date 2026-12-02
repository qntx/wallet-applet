// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.review5.Poc5;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Vecs;

/**
 * The two handle-substitution faults the harden4 sweep released: {@code Transfer.loadKeys} compared
 * one stale buffer with itself after its single {@code Mem.H} load became {@code Mem.edStream}, and
 * {@code Wallet.wrap} signed the new seal with {@code Mem.verifyMac} instead of {@code
 * Mem.storeMac}. The sites are found through the agent's field-name metadata, never through the
 * bytecode ordinals of the vulnerable revision.
 */
final class HandleFaultRegressionTest {
    private static final int INS_STATUS = 0x20;
    private static final int INS_CREATE = 0x21;
    private static final int INS_VERIFY = 0x22;
    private static final int INS_CHANGE = 0x23;
    private static final int INS_OFFER = 0x40;
    private static final int INS_EXPORT = 0x41;
    private static final int INS_IMPORT = 0x42;

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void handleSubstitutionIsCaught(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(HandleFaultRegressionTest.class, ";ext;dsa=*", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("edStream", v.get("TRANSFER_SUBSTITUTE"), r.out());
        assertEquals("verifyMac", v.get("WRAP_SUBSTITUTE"), r.out());
        assertEquals("9000", v.get("CONTROL_EXPORT_SW"), r.out());
        assertEquals("6f00", v.get("EXPORT0_HANDLE_SW"), r.out());
        assertFalse(v.get("EXPORT_HANDLE_SW").equals("9000"), r.out());
        assertFalse(v.containsKey("EXPORT_HANDLE_DATA"), "export released data\n" + r.out());
        assertEquals("9000", v.get("CONTROL_CREATE_SW"), r.out());
        assertEquals("6f00", v.get("CREATE_HANDLE_SW"), r.out());
        assertEquals("01", v.get("CREATE_HANDLE_LIFE"), r.out());
        assertEquals("9000", v.get("CONTROL_CHANGE_SW"), r.out());
        assertEquals("9000", v.get("CONTROL_NEW_VERIFY_SW"), r.out());
        assertFalse(v.get("CONTROL_OLD_VERIFY_SW").equals("9000"), r.out());
        // Under copy semantics the substituted verifyMac keeps the pre-change key and the seal
        // must be refused. Under read semantics it re-reads the same mutable mem.kMac object after
        // wrap() rekeys it, so the substitution is output-benign; the security assertion there is
        // that a committed CHANGE binds exactly the new hash, never a public one.
        if (semantics.equals("copy")) {
            assertEquals("6f00", v.get("CHANGE_HANDLE_SW"), r.out());
            assertEquals("9000", v.get("FAULT_OLD_VERIFY_SW"), r.out());
            assertFalse(v.get("FAULT_NEW_VERIFY_SW").equals("9000"), r.out());
        } else if (v.get("CHANGE_HANDLE_SW").equals("6f00")) {
            assertEquals("9000", v.get("FAULT_OLD_VERIFY_SW"), r.out());
            assertFalse(v.get("FAULT_NEW_VERIFY_SW").equals("9000"), r.out());
        } else {
            assertEquals("9000", v.get("CHANGE_HANDLE_SW"), r.out());
            assertEquals("9000", v.get("FAULT_NEW_VERIFY_SW"), r.out());
            assertFalse(v.get("FAULT_OLD_VERIFY_SW").equals("9000"), r.out());
        }
        assertFalse(v.get("FAULT_ZERO_VERIFY_SW").equals("9000"), r.out());
        assertEquals("0", v.get("INSTALL_SEED_FAILURES"), r.out());
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    public static void main(String[] args) throws Exception {
        // wrapCheck's independent MAC engine is structural: the first verifyMac handle is the
        // KDF engine argument, the second is the receiver of the seal-tag recompute. M32's
        // storeMac substitution leaves only the first, so this resolution itself pins the row.
        System.out.println(
                "WRAPCHECK_VERIFYMAC="
                        + Poc5.handleSite(
                                        "org.qntx.card.Wallet",
                                        "wrapCheck",
                                        "org/qntx/card/Mem",
                                        "verifyMac",
                                        2)
                                .key());
        exportCase(false);
        exportCase(true);
        createCase(false);
        createCase(true);
        changeCase(false);
        changeCase(true);
        createSeedHandleMatrix();
        installSeedHandleMatrix();
        System.out.println("COMPLETE=true");
    }

    /** EXPORT P1=01 with the vulnerable revision's {@code Transfer.loadKeys#h2} fault. */
    private static void exportCase(boolean fault) throws Exception {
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
        String prefix = fault ? "EXPORT_HANDLE" : "CONTROL_EXPORT";
        if (fault) {
            // Mem's byte[] fields sort N,P,W,burn,edCache,edStream,... without H: value 6 is
            // edStream. The first Mem.H load of loadKeys is the K1 operand of the K1=K2 check.
            String site = handleSite("Transfer.loadKeys", "org/qntx/card/Mem.H", 1);
            System.out.println("TRANSFER_SITE=" + site);
            System.out.println("TRANSFER_SUBSTITUTE=edStream");
            Fault.armSite(site, 1, Fault.SITE_HANDLE, (short) 6);
        }
        Response head =
                fault
                        ? roundtripReset(source.card, source.session, INS_EXPORT, 0, data)
                        : source.inner(INS_EXPORT, 0, data);
        System.out.println(
                (fault ? "EXPORT0_HANDLE" : "CONTROL_EXPORT0")
                        + "_SW="
                        + String.format("%04x", head.sw()));
        if (!fault && head.sw() != 0x9000) {
            throw new IllegalStateException("EXPORT0 " + Integer.toHexString(head.sw()));
        }
        // loadKeys runs while EXPORT P1=00 stages the pending keys; P1=01 is the output that
        // must never appear. It is attempted even after the faulted head refused, so a dropped
        // refusal cannot hide behind the missing pending state.
        Response r =
                fault
                        ? roundtripReset(
                                source.card, source.session, INS_EXPORT, 1, Vecs.accessHashNew())
                        : source.inner(INS_EXPORT, 1, Vecs.accessHashNew());
        System.out.println(prefix + "_SW=" + String.format("%04x", r.sw()));
        if (r.sw() == 0x9000 && r.data().length != 0) {
            System.out.println(prefix + "_DATA=" + HexFormat.of().formatHex(r.data()));
        }
        Fault.reset();
    }

    /** CREATE with the same wrap-site fault; a refusal must leave the card BLANK. */
    private static void createCase(boolean fault) throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.open(card);
        byte[] data = new byte[96];
        System.arraycopy(Vecs.accessHash(), 0, data, 0, 32);
        System.arraycopy(Vecs.seed(), 0, data, 32, 64);
        String prefix = fault ? "CREATE_HANDLE" : "CONTROL_CREATE";
        if (fault) {
            armWrapHandle();
        }
        Response r = roundtripReset(card, session, INS_CREATE, 1, data);
        System.out.println(prefix + "_SW=" + String.format("%04x", r.sw()));
        Fault.reset();
        Session after = Vecs.open(card);
        Response status = Vecs.roundtrip(card, after, INS_STATUS, 0, 0, new byte[0]);
        System.out.println(prefix + "_LIFE=" + String.format("%02x", status.data()[0]));
        if (!fault) {
            Session verify = Vecs.open(card);
            Response ok = Vecs.roundtrip(card, verify, INS_VERIFY, 0, 0, Vecs.accessHash());
            System.out.println("CONTROL_CREATE_VERIFY_SW=" + String.format("%04x", ok.sw()));
        }
    }

    /**
     * CHANGE with the vulnerable revision's {@code Wallet.wrap#h25} fault. A refusal keeps the old
     * binding; the unfaulted control proves that a committed CHANGE binds exactly the new hash.
     */
    private static void changeCase(boolean fault) throws Exception {
        Card card = Vecs.blankSelf();
        Vecs.loadWallet(card);
        Session session = Vecs.open(card);
        Response verify = Vecs.roundtrip(card, session, INS_VERIFY, 0, 0, Vecs.accessHash());
        if (verify.sw() != 0x9000) {
            throw new IllegalStateException("VERIFY " + Integer.toHexString(verify.sw()));
        }
        String prefix = fault ? "CHANGE_HANDLE" : "CONTROL_CHANGE";
        if (fault) {
            armWrapHandle();
        }
        Response r = roundtripReset(card, session, INS_CHANGE, 0, Vecs.accessHashNew());
        System.out.println(prefix + "_SW=" + String.format("%04x", r.sw()));
        Fault.reset();

        String probe = fault ? "FAULT" : "CONTROL";
        byte[] oldHash = Vecs.accessHash();
        byte[] newHash = Vecs.accessHashNew();
        byte[] zeroHash = new byte[32];
        System.out.println(
                probe + "_OLD_VERIFY_SW=" + String.format("%04x", verifySw(card, oldHash)));
        System.out.println(
                probe + "_NEW_VERIFY_SW=" + String.format("%04x", verifySw(card, newHash)));
        System.out.println(
                probe + "_ZERO_VERIFY_SW=" + String.format("%04x", verifySw(card, zeroHash)));
    }

    /** Every substitution of every CREATE seed load must refuse or preserve the honest seed. */
    private static void createSeedHandleMatrix() throws Exception {
        List<String> sites = new ArrayList<>();
        for (String prefix : new String[] {"Wallet.create", "Wallet.wrap", "Wallet.wrapCheck"}) {
            for (Map.Entry<String, String> e : Agent.siteKinds().entrySet()) {
                if (e.getKey().startsWith(prefix + "#h")
                        && e.getValue().equals("h:org/qntx/card/Mem.seed")) {
                    sites.add(e.getKey());
                }
            }
        }
        sites.sort(Comparator.comparing(HandleFaultRegressionTest::handleOrdinal));
        int trials = 0;
        List<String> failures = new ArrayList<>();
        for (String site : sites) {
            int candidates = handleCandidateCount(site);
            for (int value = 1; value <= candidates; value++) {
                trials++;
                String failure = createSeedHandleTrial(site, value);
                if (failure != null) {
                    failures.add(failure);
                }
            }
        }
        System.out.println("CREATE_SEED_SITES=" + sites.size());
        System.out.println("CREATE_SEED_TRIALS=" + trials);
        System.out.println("CREATE_SEED_FAILURES=" + failures.size());
        if (!failures.isEmpty()) {
            System.out.println("CREATE_SEED_FIRST_FAILURE=" + failures.get(0));
            throw new IllegalStateException(failures.get(0));
        }
    }

    /** Runs one create under one handle substitution and checks refusal or exact honest binding. */
    private static String createSeedHandleTrial(String site, int value) throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.open(card);
        byte[] data = new byte[96];
        System.arraycopy(Vecs.accessHash(), 0, data, 0, 32);
        System.arraycopy(Vecs.seed(), 0, data, 32, 64);
        Fault.armSite(site, 1, Fault.SITE_HANDLE, (short) value);
        Response r = roundtripReset(card, session, INS_CREATE, 1, data);
        Fault.reset();
        Session probe = Vecs.open(card);
        Response status = Vecs.roundtrip(card, probe, INS_STATUS, 0, 0, new byte[0]);
        int life = status.data().length == 0 ? -1 : status.data()[0] & 0xFF;
        String id =
                site + " value=" + value + " sw=" + Integer.toHexString(r.sw()) + " life=" + life;
        if (r.sw() == 0x6f00 && life == 1) {
            return null;
        }
        if (life != 2) {
            return id + " neither refused-blank nor loaded";
        }
        if (verifySw(card, Vecs.accessHash()) != 0x9000) {
            return id + " loaded but does not open under the sent hash";
        }
        byte[][] bound = new byte[1][];
        byte[] keys = GateSweepTest.accessBound(card, List.of(Vecs.accessHash()), bound);
        if (keys == null || !Arrays.equals(bound[0], Vecs.accessHash())) {
            return id + " stored seal is not bound to the sent hash";
        }
        byte[] st = Internals.stateArray(card.applet(org.qntx.card.tests.Spec.WALLET_AID));
        byte[] ct = Arrays.copyOfRange(st, State.OFF_CT, State.OFF_TAG);
        if (!Arrays.equals(GateSweepTest.unwrappedSeed(keys, ct), Vecs.seed())) {
            return id + " stored seed differs";
        }
        return null;
    }

    /**
     * Every substitution of every seed/member staging load on the IMPORT P1=01 install path must
     * either refuse and leave the target BLANK or install exactly the source seed under the access
     * hash carried by the genuine transfer payload.
     */
    private static void installSeedHandleMatrix() throws Exception {
        List<String> sites = new ArrayList<>();
        for (String prefix : new String[] {"Wallet.install", "Transfer.import1"}) {
            for (Map.Entry<String, String> e : Agent.siteKinds().entrySet()) {
                if (e.getKey().startsWith(prefix + "#h")
                        && (e.getValue().equals("h:org/qntx/card/Mem.seed")
                                || e.getValue().equals("h:org/qntx/card/Mem.H"))) {
                    sites.add(e.getKey());
                }
            }
        }
        sites.sort(Comparator.comparing(HandleFaultRegressionTest::handleOrdinal));
        int trials = 0;
        List<String> failures = new ArrayList<>();
        for (String site : sites) {
            int candidates = handleCandidateCount(site);
            for (int value = 1; value <= candidates; value++) {
                trials++;
                String failure = installSeedHandleTrial(site, value);
                if (failure != null) {
                    failures.add(failure);
                }
            }
        }
        System.out.println("INSTALL_SEED_SITES=" + sites.size());
        System.out.println("INSTALL_SEED_TRIALS=" + trials);
        System.out.println("INSTALL_SEED_FAILURES=" + failures.size());
        if (!failures.isEmpty()) {
            System.out.println("INSTALL_SEED_FIRST_FAILURE=" + failures.get(0));
            throw new IllegalStateException(failures.get(0));
        }
    }

    /** One faulted IMPORT P1=01 install, with a genuine export/pending-import prefix. */
    private static String installSeedHandleTrial(String site, int value) throws Exception {
        Side target = new Side();
        Side source = new Side();
        source.create(Ids.cardId(target.a));
        byte[] offer = target.offer();
        source.session = Vecs.open(source.card);
        Response verify = source.inner(INS_VERIFY, 0, Vecs.accessHash());
        if (verify.sw() != 0x9000) {
            throw new IllegalStateException("VERIFY " + Integer.toHexString(verify.sw()));
        }
        byte[] export0 = new byte[226];
        System.arraycopy(Vecs.certFor(target.a), 0, export0, 0, 97);
        System.arraycopy(offer, 0, export0, 97, 129);
        Response head = source.inner(INS_EXPORT, 0, export0);
        if (head.sw() != 0x9000) {
            throw new IllegalStateException("EXPORT0 " + Integer.toHexString(head.sw()));
        }
        Response payload = source.inner(INS_EXPORT, 1, Vecs.accessHashNew());
        if (payload.sw() != 0x9000) {
            throw new IllegalStateException("EXPORT1 " + Integer.toHexString(payload.sw()));
        }
        byte[] import0 = new byte[226];
        System.arraycopy(Vecs.certFor(source.a), 0, import0, 0, 97);
        System.arraycopy(head.data(), 0, import0, 97, 129);
        Response pending = target.inner(INS_IMPORT, 0, import0);
        if (pending.sw() != 0x9000) {
            throw new IllegalStateException("IMPORT0 " + Integer.toHexString(pending.sw()));
        }

        Fault.armSite(site, 1, Fault.SITE_HANDLE, (short) value);
        Response r = roundtripReset(target.card, target.session, INS_IMPORT, 1, payload.data());
        Fault.reset();
        Session probe = Vecs.open(target.card);
        Response status = Vecs.roundtrip(target.card, probe, INS_STATUS, 0, 0, new byte[0]);
        int life = status.data().length == 0 ? -1 : status.data()[0] & 0xFF;
        String id =
                site + " value=" + value + " sw=" + Integer.toHexString(r.sw()) + " life=" + life;
        if (r.sw() == 0x6f00 && life == 1) {
            return null;
        }
        if (life != 2) {
            return id + " neither refused-blank nor loaded";
        }
        if (verifySw(target.card, Vecs.accessHashNew()) != 0x9000) {
            return id + " loaded but does not open under the transferred hash";
        }
        byte[][] bound = new byte[1][];
        byte[] keys = GateSweepTest.accessBound(target.card, List.of(Vecs.accessHashNew()), bound);
        if (keys == null || !Arrays.equals(bound[0], Vecs.accessHashNew())) {
            return id + " stored seal is not bound to the transferred hash";
        }
        byte[] st = Internals.stateArray(target.card.applet(org.qntx.card.tests.Spec.WALLET_AID));
        byte[] ct = Arrays.copyOfRange(st, State.OFF_CT, State.OFF_TAG);
        if (!Arrays.equals(GateSweepTest.unwrappedSeed(keys, ct), Vecs.seed())) {
            return id + " stored seed differs";
        }
        return null;
    }

    /** The same candidate count as Fault's sorted same-type field substitution. */
    private static int handleCandidateCount(String site) throws Exception {
        int count = 0;
        java.lang.reflect.Field seed = Mem.class.getDeclaredField("seed");
        for (java.lang.reflect.Field f : Mem.class.getDeclaredFields()) {
            if (!f.getName().equals("seed")
                    && f.getType() == seed.getType()
                    && java.lang.reflect.Modifier.isStatic(f.getModifiers())
                            == java.lang.reflect.Modifier.isStatic(seed.getModifiers())) {
                count++;
            }
        }
        if (count == 0) {
            throw new IllegalStateException("no substitution candidates: " + site);
        }
        return count;
    }

    /**
     * The last {@code Mem.storeMac} load of {@code Wallet.wrap} is the receiver of the seal-signing
     * call. Among Mem's other Signature fields sorted by name, handle value 1 is {@code verifyMac}.
     */
    private static void armWrapHandle() {
        String site = handleSite("Wallet.wrap", "org/qntx/card/Mem.storeMac", 3);
        System.out.println("WRAP_SITE=" + site);
        System.out.println("WRAP_SUBSTITUTE=verifyMac");
        Fault.armSite(site, 1, Fault.SITE_HANDLE, (short) 1);
    }

    /**
     * Finds the {@code occurrence}-th handle site naming {@code ownerField} inside {@code prefix},
     * ordered by the ordinal the current bytecode assigned. This is a field/meaning lookup, not the
     * vulnerable revision's numbered site.
     */
    private static String handleSite(String prefix, String ownerField, int occurrence) {
        String kind = "h:" + ownerField;
        return Agent.siteKinds().entrySet().stream()
                .filter(e -> e.getKey().startsWith(prefix + "#h") && e.getValue().equals(kind))
                .sorted(Comparator.comparingInt(e -> handleOrdinal(e.getKey())))
                .skip(occurrence - 1L)
                .findFirst()
                .orElseThrow(
                        () -> new IllegalStateException("no handle site " + prefix + " " + kind))
                .getKey();
    }

    private static int handleOrdinal(String key) {
        return Integer.parseInt(key.substring(key.lastIndexOf("#h") + 2));
    }

    /**
     * The fault is disarmed as soon as the card answers, before host-side unwrapping or evidence
     * output: the tests share the applet package, so their own {@code System.out} handle loads
     * would otherwise be counted and reflected on while the site fault is active.
     */
    private static Response roundtripReset(Card card, Session session, int ins, int p1, byte[] data)
            throws Exception {
        byte[] rapdu;
        try {
            rapdu = card.transmit(session.wrap(ins, p1, 0, data));
        } finally {
            Fault.reset();
        }
        if (Vecs.sw(rapdu) != 0x9000) {
            return new Response(new byte[0], Vecs.sw(rapdu));
        }
        return session.unwrap(rapdu);
    }

    private static int verifySw(Card card, byte[] accessHash) throws Exception {
        Session session = Vecs.open(card);
        return Vecs.roundtrip(card, session, INS_VERIFY, 0, 0, accessHash).sw();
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
    }
}
