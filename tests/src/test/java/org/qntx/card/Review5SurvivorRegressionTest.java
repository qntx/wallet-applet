// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.util.Arrays;
import java.util.Map;
import javacard.framework.ISOException;
import javacard.security.AESKey;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.host.Crypto;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * Regression tests for the fifteen review5 hand-mutant survivors. The site-fault cases run in the
 * child JVM's sites weave; each one disables or corrupts one side of an independent pair and the
 * unmutated applet must refuse, while the survivor's operand/buffer sharing lets it pass.
 */
final class Review5SurvivorRegressionTest {
    private static final int INS_VERIFY = 0x22;
    private static final int INS_CREATE = 0x21;
    private static final int INS_OFFER = 0x40;
    private static final int INS_EXPORT = 0x41;
    private static final int INS_SIGN_ED25519 = 0x33;

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void survivorMutantsAreRefused(String semantics) throws Exception {
        Poc4.ChildOut r =
                Poc4.child(
                        Review5SurvivorRegressionTest.class,
                        ";dsa=Session.unwrap|Transfer.mac|Transfer.export1|Wallet.match|Wallet.verify|Wallet.wrapCheck|Ed25519.begin",
                        semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        for (String name :
                new String[] {
                    "M01", "M02", "M03", "M23", "M24", "M25", "M26", "M28", "M29", "M30", "M34",
                    "M42", "M43"
                }) {
            assertNotEquals("9000", v.get(name + "_SW"), name + "\n" + r.out());
            assertFalse(v.containsKey(name + "_DATA"), name + " released data\n" + r.out());
        }
        assertEquals("true", v.get("M28_SLOT"), r.out());
        assertEquals("true", v.get("M30_SLOT"), r.out());
        assertEquals("true", v.get("COMPLETE"), r.out());
    }

    /** M19: a command that actually used kMac must leave both scratch keys uninitialised. */
    @Test
    void kMacDoesNotSurviveACommandThatUsedIt() throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.open(card);
        byte[] create = new byte[96];
        System.arraycopy(Vecs.accessHash(), 0, create, 0, 32);
        System.arraycopy(Vecs.seed(), 0, create, 32, 64);
        assertEquals(
                0x9000, Vecs.roundtrip(card, session, INS_CREATE, 1, 0, create).sw(), "CREATE");
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        assertFalse(((AESKey) Internals.memField(applet, "kEnc")).isInitialized(), "kEnc live");
        assertFalse(((AESKey) Internals.memField(applet, "kMac")).isInitialized(), "kMac live");
    }

    /**
     * M27: force only the K1/K2 cross-check past unequal derivations. Correct code compares the
     * key-object read-back with K2 and refuses; the survivor compares it with K1 and passes.
     */
    @Test
    void transferKeyReadbackIsComparedWithK2() throws Exception {
        Card card = Vecs.blankSelf();
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        byte[] h = Internals.hBytes(applet);
        for (int i = 0; i < 32; i++) {
            h[97 + i] = (byte) (0x40 + i); // H_K1
            h[129 + i] = (byte) (0x60 + i); // H_K2
        }
        Object transfer = Internals.transfer(applet);
        Fault.arm("Bytes.equal", 1, Const.CHECK_OK);
        try {
            Internals.invoke(transfer, "loadKeys", new Class<?>[] {}, new Object[] {});
            throw new AssertionError("loadKeys accepted a read-back/K2 mismatch");
        } catch (ISOException e) {
            assertEquals(Const.SW_FAULT, e.getReason());
        } finally {
            Fault.reset();
        }
    }

    public static void main(String[] args) throws Exception {
        inboundCases();
        exportCases();
        verifyCases();
        edCases();
        macPrefillCase();
        macEngineCase();
        wrapCheckPrefillCase();
        verifySlotCase();
        System.out.println("COMPLETE=true");
    }

    /** M01–M03: the inbound CMAC's second counter, pre-fill and compare slot are independent. */
    private static void inboundCases() throws Exception {
        sessionCase(
                "M01",
                Poc4.site(
                        "org.qntx.card.Session",
                        "unwrap",
                        "javacard/framework/Util",
                        "setShort",
                        2),
                false,
                false);
        sessionCase(
                "M02",
                Poc4.site(
                        "org.qntx.card.Session",
                        "unwrap",
                        "javacard/security/Signature",
                        "sign",
                        2),
                true,
                true);
        sessionCase(
                "M03",
                Poc4.site(
                        "org.qntx.card.Session",
                        "unwrap",
                        "javacard/security/Signature",
                        "sign",
                        2),
                false,
                false);
    }

    private static void sessionCase(
            String name, Poc4.Site site, boolean prefillProbe, boolean forceFirstEqual)
            throws Exception {
        Card card = Vecs.blankSelf();
        Session host = Vecs.open(card);
        // first use counter 0: move to counter 1 so a skipped second load cannot reuse zero
        host.unwrap(card.transmit(host.wrap(0x20, 0, 0, new byte[0])));
        byte[] cmd = host.wrap(0x20, 0, 0, new byte[0]);
        if (prefillProbe) {
            // the last eight bytes are the record tag; make them the first slot's fill pattern
            Arrays.fill(cmd, cmd.length - 9, cmd.length - 1, (byte) 0xA5);
        }
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        if (forceFirstEqual) {
            Fault.arm("Bytes.equal", 1, Const.CHECK_OK);
        }
        byte[] rapdu = card.transmit(cmd);
        printSw(name, rapdu);
        Fault.reset();
    }

    /** M23/M24: export1's second ciphertext and staged-seed fingerprint are independent. */
    private static void exportCases() throws Exception {
        exportCase(
                "M23",
                Poc4.site(
                        "org.qntx.card.Transfer",
                        "export1",
                        "javacardx/crypto/Cipher",
                        "doFinal",
                        2),
                true,
                null);
        exportCase(
                "M24",
                Poc4.site(
                        "org.qntx.card.Transfer",
                        "export1",
                        "javacard/framework/Util",
                        "arrayCopy",
                        1),
                false,
                Poc4.site("org.qntx.card.Transfer", "export1", "org/qntx/card/Bytes", "equal", 1));
    }

    private static void exportCase(
            String name, Poc4.Site site, boolean forceCtCompare, Poc4.Site forcedEqual)
            throws Exception {
        Side target = new Side();
        Side source = new Side();
        source.create(Ids.cardId(target.a));
        byte[] offer = target.offer();
        source.session = Vecs.open(source.card);
        assertEquals(0x9000, source.inner(INS_VERIFY, 0, Vecs.accessHash()).sw(), "VERIFY");
        byte[] data = new byte[226];
        System.arraycopy(Vecs.certFor(target.a), 0, data, 0, 97);
        System.arraycopy(offer, 0, data, 97, 129);
        assertEquals(0x9000, source.inner(INS_EXPORT, 0, data).sw(), "EXPORT0");
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        if (forceCtCompare) {
            Fault.arm("Bytes.equalCopy", 1, Const.CHECK_OK);
        }
        if (forcedEqual != null) {
            Fault.armSite(forcedEqual.key(), 1, Fault.SITE_FORCED, Const.CHECK_OK);
        }
        Response r = source.inner(INS_EXPORT, 1, Vecs.accessHashNew());
        System.out.println(name + "_SW=" + String.format("%04x", r.sw()));
        if (r.sw() == 0x9000 && r.data().length != 0) {
            System.out.println(name + "_DATA=" + Hex.hex(r.data()));
        }
        Fault.reset();
    }

    /** M28–M30: VERIFY's second MAC slot, MAC pre-fill and fingerprint slot are independent. */
    private static void verifyCases() throws Exception {
        verifyCase(
                "M28",
                Poc4.site(
                        "org.qntx.card.Wallet", "match", "javacard/security/Signature", "sign", 1),
                2,
                false);
        verifyCase(
                "M29",
                Poc4.site(
                        "org.qntx.card.Wallet", "match", "javacard/security/Signature", "sign", 1),
                2,
                true);
        verifyCase(
                "M30",
                Poc4.site(
                        "org.qntx.card.Wallet",
                        "seedFingerprint",
                        "org/qntx/card/Wallet",
                        "fpHash",
                        1),
                2,
                false);
    }

    private static void verifyCase(String name, Poc4.Site site, int nth, boolean preloadTag)
            throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        if (preloadTag) {
            byte[] st = Internals.stateArray(applet);
            System.arraycopy(st, State.OFF_TAG, Internals.wBytes(applet), 224, 16);
        }
        Fault.armSite(site.key(), nth, Fault.SITE_SKIP);
        Response r = Vecs.roundtrip(card, session, INS_VERIFY, 0, 0, Vecs.accessHash());
        System.out.println(name + "_SW=" + String.format("%04x", r.sw()));
        if (r.sw() == 0x9000 && r.data().length != 0) {
            System.out.println(name + "_DATA=" + Hex.hex(r.data()));
        }
        Fault.reset();
    }

    /**
     * M28/M30 slot independence: skip only the trailing walletInfo call so the fingerprint scratch
     * is not legitimately overwritten, then inspect the second slots after a direct VERIFY.
     */
    private static void verifySlotCase() throws Exception {
        Card card = Vecs.blankSelf();
        Vecs.loadWallet(card);
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        Object wallet = Internals.wallet(applet);
        Poc4.Site out =
                Poc4.site(
                        "org.qntx.card.Wallet", "verify", "org/qntx/card/Wallet", "walletInfo", 1);
        Fault.armSite(out.key(), 1, Fault.SITE_SKIP);
        byte[] buf = new byte[100];
        System.arraycopy(Vecs.accessHash(), 0, buf, 8, 32);
        Internals.invoke(
                wallet, "verify", new Class<?>[] {byte[].class, short.class}, buf, (short) 8);
        Fault.reset();
        byte[] w = Internals.wBytes(applet);
        byte[] p = Internals.pBytes(applet);
        byte[] state = Internals.stateArray(applet);
        boolean mac = true;
        for (int i = 0; i < 16; i++) mac &= state[State.OFF_TAG + i] == w[224 + i];
        boolean fp = true;
        for (int i = 0; i < 32; i++) fp &= state[State.OFF_FP + i] == p[48 + i];
        System.out.println("M28_SLOT=" + mac);
        System.out.println("M30_SLOT=" + fp);
    }

    /** M42/M43: the ed25519 second run recomputes its prefix and reads the counter itself. */
    private static void edCases() throws Exception {
        edCase(
                "M42",
                Poc4.site(
                        "org.qntx.card.Ed25519",
                        "begin",
                        "javacard/security/MessageDigest",
                        "doFinal",
                        2),
                false);
        edCase(
                "M43",
                Poc4.site("org.qntx.card.Ed25519", "begin", "org/qntx/card/State", "read", 4),
                true);
    }

    private static void edCase(String name, Poc4.Site site, boolean warmCounter) throws Exception {
        Card card = Vecs.blankSelf();
        Session session = Vecs.loadWallet(card);
        assertEquals(
                0x9000, Vecs.roundtrip(card, session, INS_VERIFY, 0, 0, Vecs.accessHash()).sw());
        if (warmCounter) {
            assertEquals(
                    0x9000,
                    Vecs.roundtrip(card, session, INS_SIGN_ED25519, 0, 0, Vecs.pathEdSolana()).sw(),
                    "counter warm-up begin");
            assertEquals(
                    0x9000,
                    Vecs.roundtrip(
                                    card,
                                    session,
                                    INS_SIGN_ED25519,
                                    2,
                                    0,
                                    Vecs.ed25519Finish(new byte[0], new byte[] {0}))
                            .sw(),
                    "counter warm-up finish");
        }
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        if (name.equals("M43")) {
            // let the two read-back equality gates pass so only the duplicated transcript
            // input decides: correct code re-reads the committed counter, the mutant reuses R1
            Fault.armSite(
                    Poc4.site("org.qntx.card.Ed25519", "begin", "org/qntx/card/Bytes", "equal", 3)
                            .key(),
                    1,
                    Fault.SITE_FORCED,
                    Const.CHECK_OK);
            Fault.armSite(
                    Poc4.site("org.qntx.card.Ed25519", "begin", "org/qntx/card/Bytes", "equal", 4)
                            .key(),
                    1,
                    Fault.SITE_FORCED,
                    Const.CHECK_OK);
        }
        Response r = Vecs.roundtrip(card, session, INS_SIGN_ED25519, 0, 0, Vecs.pathEdSolana());
        System.out.println(name + "_SW=" + String.format("%04x", r.sw()));
        if (r.sw() == 0x9000 && r.data().length != 0) {
            System.out.println(name + "_DATA=" + Hex.hex(r.data()));
        }
        Fault.reset();
    }

    /**
     * M25: force only the first MAC comparison past a tag of the first pre-fill byte, then skip the
     * second MAC engine's sign. Correct code leaves the second slot at 0x5A and refuses; the
     * survivor's identical 0xA5 pre-fill equals the tag and accepts.
     */
    private static void macPrefillCase() throws Exception {
        Card card = Vecs.blankSelf();
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        AESKey ktm = (AESKey) Internals.memField(applet, "kTm");
        byte[] key = new byte[16];
        for (int i = 0; i < 16; i++) key[i] = (byte) (0x30 + i);
        ktm.setKey(key, (short) 0);
        byte[] buf = new byte[48];
        for (int i = 0; i < 32; i++) buf[i] = (byte) (0x70 + i);
        Arrays.fill(buf, 32, 48, (byte) 0xA5);
        Object transfer = Internals.transfer(applet);
        Poc4.Site sign =
                Poc4.site(
                        "org.qntx.card.Transfer", "mac", "javacard/security/Signature", "sign", 1);
        Fault.arm("Bytes.equal", 1, Const.CHECK_OK);
        Fault.armSite(sign.key(), 2, Fault.SITE_SKIP);
        int sw = 0x6f00;
        try {
            Internals.invoke(
                    transfer,
                    "macFirst",
                    new Class<?>[] {byte[].class, short.class, short.class},
                    buf,
                    (short) 0,
                    (short) 32);
            Object second =
                    Internals.invoke(
                            transfer,
                            "macSecond",
                            new Class<?>[] {byte[].class, short.class, short.class},
                            buf,
                            (short) 0,
                            (short) 32);
            if (second instanceof Short && (Short) second == Const.CHECK_OK) {
                sw = 0x9000;
            }
        } catch (Throwable t) {
            sw = 0x6f00;
        }
        Fault.reset();
        System.out.println("M25_SW=" + String.format("%04x", sw));
    }

    /** M26: skipping the second engine init leaves engine #2 unusable; engine #1 is still armed. */
    private static void macEngineCase() throws Exception {
        Card card = Vecs.blankSelf();
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        AESKey ktm = (AESKey) Internals.memField(applet, "kTm");
        byte[] key = new byte[16];
        for (int i = 0; i < 16; i++) key[i] = (byte) (0x30 + i);
        ktm.setKey(key, (short) 0);
        byte[] buf = new byte[48];
        for (int i = 0; i < 32; i++) buf[i] = (byte) (0x70 + i);
        byte[] tag = Crypto.cmac(key, Arrays.copyOf(buf, 32));
        System.arraycopy(tag, 0, buf, 32, 16);
        Object transfer = Internals.transfer(applet);
        Poc4.Site init =
                Poc4.site(
                        "org.qntx.card.Transfer", "mac", "javacard/security/Signature", "init", 1);
        Fault.armSite(init.key(), 2, Fault.SITE_SKIP);
        int sw = 0x9000;
        try {
            Object first =
                    Internals.invoke(
                            transfer,
                            "macFirst",
                            new Class<?>[] {byte[].class, short.class, short.class},
                            buf,
                            (short) 0,
                            (short) 32);
            if (!(first instanceof Short) || (Short) first != Const.CHECK_OK) sw = 0x6f00;
            Internals.invoke(
                    transfer,
                    "macSecond",
                    new Class<?>[] {byte[].class, short.class, short.class},
                    buf,
                    (short) 0,
                    (short) 32);
        } catch (Throwable t) {
            sw = 0x6f00;
        }
        Fault.reset();
        System.out.println("M26_SW=" + String.format("%04x", sw));
    }

    /**
     * M34: without the pre-fill, stale zero scratch can be the zero seed after a skipped decrypt.
     */
    private static void wrapCheckPrefillCase() throws Exception {
        Card card = Vecs.blankSelf();
        javacard.framework.Applet applet = card.applet(Spec.WALLET_AID);
        Object wallet = Internals.wallet(applet);
        byte[] w = Internals.wBytes(applet);
        Internals.invoke(wallet, "wrap", new Class<?>[] {byte[].class}, w);
        Poc4.Site decrypt =
                Poc4.site(
                        "org.qntx.card.Wallet",
                        "wrapCheck",
                        "javacardx/crypto/Cipher",
                        "doFinal",
                        1);
        Fault.armSite(decrypt.key(), 1, Fault.SITE_SKIP);
        int sw = 0x9000;
        try {
            Internals.invoke(wallet, "wrapCheck", new Class<?>[] {});
        } catch (ISOException e) {
            sw = e.getReason() & 0xFFFF;
        } catch (Throwable t) {
            sw = 0x6f00;
        }
        Fault.reset();
        System.out.println("M34_SW=" + String.format("%04x", sw));
    }

    private static void printSw(String name, byte[] rapdu) {
        System.out.println(name + "_SW=" + String.format("%04x", Vecs.sw(rapdu)));
        if (Vecs.sw(rapdu) == 0x9000 && rapdu.length > 2) {
            System.out.println(name + "_DATA=" + Hex.hex(Arrays.copyOf(rapdu, rapdu.length - 2)));
        }
    }

    private static final class Hex {
        static String hex(byte[] in) {
            StringBuilder out = new StringBuilder();
            for (byte b : in) out.append(String.format("%02x", b & 0xff));
            return out.toString();
        }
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
}
