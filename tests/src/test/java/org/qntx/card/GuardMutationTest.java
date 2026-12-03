// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.security.AESKey;
import javacard.security.MessageDigest;
import javacardx.crypto.Cipher;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.qntx.card.host.Bip32;
import org.qntx.card.host.Open;
import org.qntx.card.host.Response;
import org.qntx.card.host.Slip10;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/** Direct negative coverage of defensive branches whose command path has a second backstop. */
final class GuardMutationTest {
    private Card card;
    private org.qntx.card.host.Session host;

    @AfterEach
    void disarm() {
        Fault.reset();
    }

    private Applet applet() {
        return card.applet(Spec.WALLET_AID);
    }

    private void loaded() throws Exception {
        card = Vecs.blankSelf();
        host = Vecs.loadWallet(card);
    }

    private void verified() throws Exception {
        loaded();
        assertEquals(0x9000, inner(0x22, 0, Vecs.accessHash()).sw(), "VERIFY");
    }

    private Response inner(int ins, int p1, byte[] data) throws Exception {
        return Vecs.roundtrip(card, host, ins, p1, 0, data);
    }

    private static ISOException fault(Executable run) {
        ISOException e = assertThrows(ISOException.class, run);
        assertEquals(Const.SW_FAULT, e.getReason());
        return e;
    }

    @Test
    void statusRejectsAFaultedLifeDirectly() throws Exception {
        loaded();
        Wallet wallet = Internals.wallet(applet());
        byte[] out = new byte[2];
        assertEquals(2, wallet.status(out, (short) 0));
        Fault.arm("State.life", 1, Const.LIFE_FACTORY);
        fault(() -> wallet.status(out, (short) 0));
        Fault.reset();
        Fault.arm("State.life", 1, Const.LIFE_FACTORY);
        out[0] = 0;
        out[1] = 0;
        fault(() -> wallet.checkStatus(out));
    }

    @Test
    void statusInvalidLifeCannotTakeTheLoadedBranch() throws Exception {
        loaded();
        Wallet wallet = Internals.wallet(applet());
        byte[] out = new byte[2];
        assertEquals(2, wallet.status(out, (short) 0));
        // An invalid life that the mutated LOADED comparison admits must still differ from the
        // first response: prefill the comparison side with exactly what that branch would write.
        Fault.arm("State.life", 1, Const.LIFE_FACTORY);
        fault(() -> wallet.checkStatus(out));
    }

    @Test
    void memberCountAndWalletInfoLengthsRejectDirectly() throws Exception {
        loaded();
        Wallet wallet = Internals.wallet(applet());
        byte[] one = new byte[1];
        for (int bad : new int[] {0, 4}) {
            one[0] = (byte) bad;
            fault(
                    () ->
                            Internals.invoke(
                                    wallet,
                                    "memberCount",
                                    new Class<?>[] {byte[].class, short.class},
                                    one,
                                    (short) 0));
        }
        for (int c = 1; c <= 3; c++) {
            one[0] = (byte) c;
            Object got =
                    Internals.invoke(
                            wallet,
                            "memberCount",
                            new Class<?>[] {byte[].class, short.class},
                            one,
                            (short) 0);
            assertEquals(c, ((Number) got).intValue());
            Object infoLen =
                    Internals.invoke(
                            wallet, "walletInfoLen", new Class<?>[] {short.class}, (short) c);
            assertEquals(35 + 16 * c, ((Number) infoLen).intValue());
            Object readbackLen =
                    Internals.invoke(
                            wallet, "memberReadbackLen", new Class<?>[] {short.class}, (short) c);
            assertEquals(1 + 16 * c, ((Number) readbackLen).intValue());
            short len = (short) (35 + 16 * c);
            Internals.invoke(
                    wallet,
                    "checkWalletInfoLen",
                    new Class<?>[] {short.class, short.class},
                    (short) c,
                    len);
            final short cc = (short) c;
            fault(
                    () ->
                            Internals.invoke(
                                    wallet,
                                    "checkWalletInfoLen",
                                    new Class<?>[] {short.class, short.class},
                                    cc,
                                    (short) (len + 1)));
        }
    }

    @Test
    void walletInfoRejectsBadCountsAndInconsistentSecondReads() throws Exception {
        verified();
        Applet applet = applet();
        Wallet wallet = Internals.wallet(applet);
        State state = Internals.state(applet);
        byte[] buf = new byte[100];
        int len = walletInfo(wallet, buf);
        assertEquals(35 + 16 * (Internals.stateArray(applet)[State.OFF_MEMBERS] & 0xFF), len);
        Fault.countCalls();
        walletInfo(wallet, buf);
        int stateReads = Fault.calls("State.read");
        Fault.reset();

        byte[] stateBytes = Internals.stateArray(applet);
        byte count = stateBytes[State.OFF_MEMBERS];
        for (byte bad : new byte[] {0, 4}) {
            stateBytes[State.OFF_MEMBERS] = bad;
            fault(() -> walletInfo(wallet, buf));
        }
        stateBytes[State.OFF_MEMBERS] = count;

        short other = Const.ORIGIN_GENERATED;
        if (state.origin() == Const.ORIGIN_GENERATED) {
            other = Const.ORIGIN_IMPORTED;
        }
        final short forced = other;
        Fault.arm("State.origin", 2, forced);
        fault(() -> walletInfo(wallet, buf));
        Fault.reset();

        byte[] members = new byte[49];
        state.read(State.OFF_MEMBERS, members, (short) 0, (short) 49);
        byte[] w = Internals.wBytes(applet);
        for (byte bad : new byte[] {0, 4}) {
            System.arraycopy(members, 0, w, Const.COMPRESSED_LEN, 49);
            w[Const.COMPRESSED_LEN] = bad;
            Fault.armSkip("State.read", stateReads);
            fault(() -> walletInfo(wallet, buf));
            Fault.reset();
        }
        System.arraycopy(members, 0, w, Const.COMPRESSED_LEN, 49);
        w[Const.COMPRESSED_LEN] = (byte) (members[0] == 1 ? 2 : 1);
        Fault.armSkip("State.read", stateReads);
        fault(() -> walletInfo(wallet, buf));
        Fault.reset();
        System.arraycopy(members, 0, w, Const.COMPRESSED_LEN, 49);
        w[Const.COMPRESSED_LEN + 1] ^= 1;
        Fault.armSkip("State.read", stateReads);
        fault(() -> walletInfo(wallet, buf));
    }

    @Test
    void verifyPostCommitReadbacksStandAlone() throws Exception {
        loaded();
        Fault.countCalls();
        assertEquals(0x9000, verifyOnce().sw(), "VERIFY count run");
        int reads = Fault.calls("State.readFails");
        int verifiedCalls = Fault.calls("Session.verified");
        int shadowCalls = Fault.calls("Session.verifiedShadow");
        Fault.reset();
        for (int nth : new int[] {reads - 1, reads}) {
            loaded();
            Fault.arm("State.readFails", nth, (short) 1);
            assertEquals(0x6F00, verifyOnce().sw(), "readFails " + nth);
            Fault.reset();
        }
        loaded();
        Fault.arm("Session.verified", verifiedCalls, Const.VERIFIED_NO);
        assertEquals(0x6F00, verifyOnce().sw(), "verified readback");
        Fault.reset();
        loaded();
        Fault.arm("Session.verifiedShadow", shadowCalls, Const.VERIFIED_NO);
        assertEquals(0x6F00, verifyOnce().sw(), "verified shadow readback");
    }

    private static int walletInfo(Wallet wallet, byte[] buf) {
        return (Short)
                Internals.invoke(
                        wallet, "walletInfo", new Class<?>[] {byte[].class}, new Object[] {buf});
    }

    private Response verifyOnce() throws Exception {
        return inner(0x22, 0, Vecs.accessHash());
    }

    @Test
    void verifyEachMacAndFingerprintEvaluationStandsAlone() throws Exception {
        for (int nth : new int[] {1, 2}) {
            loaded();
            Fault.arm("Wallet.match", nth, Const.CHECK_FAIL);
            assertEquals(
                    0x63C0 | (Const.FAIL_LIMIT - 1),
                    verifyOnce().sw(),
                    "MAC evaluation " + nth + " alone");
            Fault.reset();

            verified();
            Fault.arm("Wallet.seedFingerprint", nth, Const.CHECK_FAIL);
            assertEquals(0x6F00, verifyOnce().sw(), "fingerprint evaluation " + nth + " alone");
            Fault.reset();
        }
    }

    @Test
    void verifyFingerprintResetsADirtySha256() throws Exception {
        loaded();
        MessageDigest sha256 = (MessageDigest) Internals.memField(applet(), "sha256");
        sha256.update(new byte[] {0x55}, (short) 0, (short) 1);
        assertEquals(0x9000, verifyOnce().sw(), "VERIFY after a dirty SHA-256 engine");
    }

    @Test
    void waitRejectsAFaultedReadback() throws Exception {
        loaded();
        Wallet wallet = Internals.wallet(applet());
        wallet.waitUnit();
        Fault.arm("Session.waited", 2, (short) 0);
        fault(wallet::waitUnit);
    }

    @Test
    void changeReadsThePreAndPostCommitSeals() throws Exception {
        verified();
        Wallet wallet = Internals.wallet(applet());
        Fault.countCalls();
        wallet.change(changeBuffer(), (short) (ISO7816.OFFSET_CDATA + 3));
        assertEquals(9, Fault.calls("State.read"), "fp, pre-seal, re-open and post-seal reads");
    }

    @Test
    void erasePostCommitReadbacksStandAlone() throws Exception {
        for (int nth : new int[] {3, 4}) {
            verified();
            Wallet wallet = Internals.wallet(applet());
            Fault.arm("State.life", nth, Const.LIFE_LOADED);
            fault(wallet::erase);
            Fault.reset();
        }
        verified();
        Wallet wallet = Internals.wallet(applet());
        Fault.countCalls();
        wallet.erase();
        // +2 since F15-2: the ERASE origin read-back runs twice like the members zero checks
        assertEquals(8, Fault.calls("State.equal"), "zero read-back iterations");
        Fault.reset();
        for (int nth = 1; nth <= 8; nth++) {
            verified();
            Wallet w = Internals.wallet(applet());
            Fault.arm("State.equal", nth, Const.CHECK_FAIL);
            fault(w::erase);
            Fault.reset();
        }
    }

    @Test
    void changeRejectsAWrongLiteralOffsetDirectly() throws Exception {
        verified();
        Wallet wallet = Internals.wallet(applet());
        byte[] buf = changeBuffer();
        fault(() -> wallet.change(buf, (short) (ISO7816.OFFSET_CDATA + 4)));
    }

    @Test
    void changeSealReadbacksCatchAnUnchangedStoredSeal() throws Exception {
        verified();
        Wallet wallet = Internals.wallet(applet());
        byte[] buf = changeBuffer();
        Fault.armSkip("State.write", 1);
        Fault.armSkip("State.write", 2);
        Fault.arm("Wallet.reopenStored", 1, Const.CHECK_OK);
        fault(() -> wallet.change(buf, (short) (ISO7816.OFFSET_CDATA + 3)));
    }

    private static byte[] changeBuffer() {
        byte[] buf = new byte[ISO7816.OFFSET_CDATA + 3 + 32];
        System.arraycopy(Vecs.accessHashNew(), 0, buf, ISO7816.OFFSET_CDATA + 3, 32);
        return buf;
    }

    @Test
    void reopenStoredReinitializesKeysCipherAndStateCopies() throws Exception {
        verified();
        Applet applet = applet();
        Wallet wallet = Internals.wallet(applet);
        byte[] w = Internals.wBytes(applet);
        java.util.Arrays.fill(w, (byte) 0);
        AESKey kEnc = (AESKey) Internals.memField(applet, "kEnc");
        AESKey kMac = (AESKey) Internals.memField(applet, "kMac");
        AESKey kTe = (AESKey) Internals.memField(applet, "kTe");
        Cipher verifyCbc = (Cipher) Internals.memField(applet, "verifyCbc");
        kEnc.clearKey();
        kMac.clearKey();
        kTe.setKey(new byte[16], (short) 0);
        verifyCbc.init(kTe, Cipher.MODE_ENCRYPT, Const.ZEROS, (short) 0, (short) 16);
        assertEquals(
                Const.CHECK_OK,
                wallet.reopenStored(Vecs.accessHash(), (short) 0),
                "re-open with deliberately disturbed key/engine state");
    }

    @Test
    void deriveCheckRejectsBadShapeDirectlyAndLeafMismatch() throws Exception {
        verified();
        Applet applet = applet();
        Derivation derivation = Internals.derivation(applet);
        byte[] buf = new byte[80];
        short pathOff = 10;
        byte[] path = Vecs.pathSecpEvm();
        System.arraycopy(path, 0, buf, pathOff, path.length);
        derivation.deriveCheck(buf, Derivation.CURVE_SECP, pathOff);
        Bip32.Node secpNode = Bip32.derive(Vecs.seed(), "m/44'/60'/0'/0/0");
        byte[] n2Expected = Internals.mem(applet).N2;
        assertArrayEquals(secpNode.privateKey(), java.util.Arrays.copyOfRange(n2Expected, 0, 32));
        assertArrayEquals(secpNode.chainCode(), java.util.Arrays.copyOfRange(n2Expected, 32, 64));
        buf[pathOff] = 0;
        fault(() -> derivation.deriveCheck(buf, Derivation.CURVE_SECP, pathOff));
        buf[pathOff] = 6;
        fault(() -> derivation.deriveCheck(buf, Derivation.CURVE_SECP, pathOff));
        byte[] ed = Vecs.pathEdSolana();
        System.arraycopy(ed, 0, buf, pathOff, ed.length);
        buf[pathOff + 1] &= 0x7F;
        fault(() -> derivation.deriveCheck(buf, Derivation.CURVE_ED, pathOff));
        buf[pathOff + 1] |= (byte) 0x80;
        derivation.deriveCheck(buf, Derivation.CURVE_ED, pathOff);
        Slip10.Node edNode = Slip10.derive(Vecs.seed(), "m/44'/501'/0'/0'");
        assertArrayEquals(
                edNode.privateKey(), java.util.Arrays.copyOfRange(Internals.mem(applet).N2, 0, 32));
        assertArrayEquals(
                edNode.chainCode(), java.util.Arrays.copyOfRange(Internals.mem(applet).N2, 32, 64));

        System.arraycopy(path, 0, buf, pathOff, path.length);
        Fault.arm("Derivation.master", 1, Const.CHECK_FAIL);
        fault(() -> derivation.deriveCheck(buf, Derivation.CURVE_SECP, pathOff));
        Fault.reset();
        Fault.arm("Derivation.childStep", 1, Const.CHECK_FAIL);
        fault(() -> derivation.deriveCheck(buf, Derivation.CURVE_SECP, pathOff));
        Fault.reset();

        byte[] n = Internals.nBytes(applet);
        byte[] n2 = Internals.mem(applet).N2;
        for (int i = 0; i < 64; i++) {
            n[i] = (byte) (i + 1);
            n2[i] = (byte) (i + 1);
        }
        derivation.checkLeaf();
        n2[10] ^= 1;
        fault(derivation::checkLeaf);
        for (int nth : new int[] {1, 2}) {
            for (int i = 0; i < 64; i++) {
                n[i] = (byte) (i + 1);
                n2[i] = (byte) (i + 1);
            }
            Fault.arm("Bytes.equal", nth, Const.CHECK_FAIL);
            fault(derivation::checkLeaf);
            Fault.reset();
        }
    }

    @Test
    void publicKeyOutputComparisonsStandAlone() throws Exception {
        verified();
        byte[] path = Vecs.pathSecpEvm();
        Fault.countCalls();
        assertEquals(0x9000, inner(0x30, 0, path).sw(), "PUBLIC_KEY count run");
        int equals = Fault.calls("Bytes.equal");
        assertEquals(1, Fault.calls("Derivation.checkLeaf"), "leaf comparison ran");
        assertEquals(1, Fault.calls("Derivation.deriveCheck"), "second derivation ran");
        Fault.reset();
        for (int nth : new int[] {equals - 2, equals - 1}) {
            verified();
            Fault.arm("Bytes.equal", nth, Const.CHECK_FAIL);
            assertEquals(0x6F00, inner(0x30, 0, path).sw(), "positive output compare " + nth);
            Fault.reset();
        }
        verified();
        Fault.arm("Bytes.equal", equals, Const.CHECK_OK);
        assertEquals(0x6F00, inner(0x30, 0, path).sw(), "negative chain/key compare");

        verified();
        // expect() consumes occurrence 1; Derivation's independent curve read is occurrence 2
        Fault.arm("Session.dispatchCommand", 2, (short) 0x3001);
        assertEquals(0x6F00, inner(0x30, 0, path).sw(), "independently recorded curve mismatch");
        Fault.reset();

        verified();
        byte[] edPath = Vecs.pathEdSolana();
        Fault.countCalls();
        assertEquals(0x9000, inner(0x30, 1, edPath).sw(), "ed PUBLIC_KEY count run");
        int edEquals = Fault.calls("Bytes.equal");
        Fault.reset();
        verified();
        Fault.arm("Bytes.equal", edEquals, Const.CHECK_FAIL);
        assertEquals(0x6F00, inner(0x30, 1, edPath).sw(), "ed second output point compare");
    }

    @Test
    void personalizePostCommitReadbacksStandAlone() throws Exception {
        int lives = personalizeCount("State.life");
        for (int nth : new int[] {lives - 1, lives}) {
            Card c = Vecs.factory();
            byte[] a = Vecs.cardA(c);
            Fault.arm("State.life", nth, Const.LIFE_FACTORY);
            assertEquals(
                    0x6F00,
                    Vecs.sw(c.transmit(Vecs.personalizeApdu(Vecs.certFor(a)))),
                    "post-commit life readback " + nth);
            Fault.reset();
        }
        int equals = personalizeCount("Bytes.equal");
        for (int nth : new int[] {equals - 1, equals}) {
            Card c = Vecs.factory();
            byte[] a = Vecs.cardA(c);
            Fault.arm("Bytes.equal", nth, Const.CHECK_FAIL);
            assertEquals(
                    0x6F00,
                    Vecs.sw(c.transmit(Vecs.personalizeApdu(Vecs.certFor(a)))),
                    "post-commit copy compare " + nth);
            Fault.reset();
        }
    }

    private static int personalizeCount(String method) throws Exception {
        Card c = Vecs.factory();
        byte[] a = Vecs.cardA(c);
        Fault.countCalls();
        assertEquals(0x9000, Vecs.sw(c.transmit(Vecs.personalizeApdu(Vecs.certFor(a)))));
        int calls = Fault.calls(method);
        Fault.reset();
        return calls;
    }

    @Test
    void openAndDispatchResetDirtyDigestEngines() throws Exception {
        card = Vecs.blankSelf();
        MessageDigest sha256 = (MessageDigest) Internals.memField(applet(), "sha256");
        sha256.update(new byte[] {0x55}, (short) 0, (short) 1);
        assertEquals(
                0x9000,
                Vecs.sw(card.transmit(Open.request(Vecs.RND).apdu())),
                "OPEN after a dirty SHA-256 engine");

        card = Vecs.blankSelf();
        host = Vecs.open(card);
        MessageDigest sha512 = (MessageDigest) Internals.memField(applet(), "sha512");
        sha512.update(new byte[] {0x55}, (short) 0, (short) 1);
        assertEquals(0x9000, inner(0x20, 0, new byte[0]).sw(), "STATUS after dirty SHA-512");
    }

    @Test
    void walletInfoIndependentMasterInstanceStandsAlone() throws Exception {
        verified();
        Applet applet = applet();
        Wallet wallet = Internals.wallet(applet);
        byte[] buf = new byte[100];
        Fault.countCalls();
        walletInfo(wallet, buf);
        assertEquals(1, Fault.calls("Derivation.masterCheck"), "second master derivation");
        assertEquals(1, Fault.calls("Derivation.checkFingerprint"), "seed fingerprint gate");
        Fault.reset();

        verified();
        Wallet wallet2 = Internals.wallet(applet());
        // Inside walletInfo the equality calls are the seed fingerprint, the second master
        // public key and the members block. Fault only the second master comparison.
        Fault.arm("Bytes.equal", 2, Const.CHECK_FAIL);
        byte[] out = new byte[100];
        fault(() -> walletInfo(wallet2, out));
    }

    @Test
    void reopenStoredRejectsSeedAndFingerprintMismatch() throws Exception {
        verified();
        Applet applet = applet();
        Wallet wallet = Internals.wallet(applet);
        Internals.seedBytes(applet)[0] ^= 1;
        assertEquals(
                Const.CHECK_FAIL,
                wallet.reopenStored(Vecs.accessHash(), (short) 0),
                "decrypted seed vs session seed");

        verified();
        applet = applet();
        wallet = Internals.wallet(applet);
        Internals.stateArray(applet)[State.OFF_FP] ^= 1;
        assertEquals(
                Const.CHECK_FAIL,
                wallet.reopenStored(Vecs.accessHash(), (short) 0),
                "decrypted seed fingerprint vs stored fp");
    }

    @Test
    void centralOutputGuardsAreCalledAndFaultedIndependently() throws Exception {
        loaded();
        Fault.countCalls();
        assertEquals(0x9000, inner(0x20, 0, new byte[0]).sw(), "STATUS");
        assertEquals(1, Fault.calls("WalletApplet.checkOutput"), "central output check");
        assertEquals(1, Fault.calls("Wallet.checkStatus"), "STATUS second instance");
        Fault.reset();

        loaded();
        // the dispatch case's expect() re-read consumes occurrence 1; checkOutput's own
        // independent read of the dispatch record is occurrence 2
        Fault.arm("Session.dispatchCommand", 2, (short) 0x2001);
        assertEquals(0x6F00, inner(0x20, 0, new byte[0]).sw(), "dispatch word mismatch");
        Fault.reset();

        loaded();
        Fault.arm("WalletApplet.expectedOutputLen", 1, (short) 0);
        assertEquals(0x6F00, inner(0x20, 0, new byte[0]).sw(), "response length mismatch");
    }

    @Test
    void storedCountRejectsOutOfRangeDirectly() throws Exception {
        loaded();
        Applet applet = applet();
        // WalletApplet itself owns the private helper; invoke it reflectively like the other
        // simulator-only internals.
        byte[] state = Internals.stateArray(applet);
        byte count = state[State.OFF_MEMBERS];
        Object walletApplet = applet;
        for (byte bad : new byte[] {0, 4}) {
            state[State.OFF_MEMBERS] = bad;
            fault(() -> Internals.invoke(walletApplet, "storedCount", new Class<?>[0]));
        }
        state[State.OFF_MEMBERS] = count;
        Object got = Internals.invoke(walletApplet, "storedCount", new Class<?>[0]);
        assertEquals(count, ((Number) got).byteValue());
    }

    @Test
    void openSecondInstanceRejectsEachOutputClass() throws Exception {
        card = Vecs.blankSelf();
        byte[] request = Open.request(Vecs.RND).apdu();
        byte[] rapdu = card.transmit(request);
        assertEquals(0x9000, Vecs.sw(rapdu), "OPEN");
        byte[] good = java.util.Arrays.copyOf(rapdu, 226);
        // process() burns per-command scratch after the response; stage the two inputs the
        // second instance reads (hostEph in P[0..65), cardEph' in N[32..97)) as they were
        // inside the command, then exercise the check directly.
        Mem mem = Internals.mem(applet());
        System.arraycopy(request, ISO7816.OFFSET_CDATA, mem.P, 0, Const.POINT_LEN);
        System.arraycopy(good, 0, mem.N, 32, Const.POINT_LEN);
        org.qntx.card.Session session = Internals.session(applet());
        session.checkOpen(good, (short) 226);
        ((MessageDigest) Internals.memField(applet(), "sha256"))
                .update(new byte[] {0x55}, (short) 0, (short) 1);
        session.checkOpen(good, (short) 226);
        for (int at : new int[] {0, Const.POINT_LEN, Const.POINT_LEN + 64}) {
            byte[] bad = good.clone();
            bad[at] ^= 1;
            fault(() -> session.checkOpen(bad, (short) 226));
        }
    }

    @Test
    void checkOpenRejectsAWrongLengthBeforeWork() throws Exception {
        card = Vecs.blankSelf();
        byte[] request = Open.request(Vecs.RND).apdu();
        byte[] rapdu = card.transmit(request);
        assertEquals(0x9000, Vecs.sw(rapdu), "OPEN");
        byte[] good = java.util.Arrays.copyOf(rapdu, 226);
        Mem mem = Internals.mem(applet());
        System.arraycopy(request, ISO7816.OFFSET_CDATA, mem.P, 0, Const.POINT_LEN);
        System.arraycopy(good, 0, mem.N, 32, Const.POINT_LEN);
        org.qntx.card.Session session = Internals.session(applet());
        fault(() -> session.checkOpen(good, (short) 225));
    }

    @Test
    void expectedOutputLenRejectsAnUnknownCommandDirectly() throws Exception {
        loaded();
        Object walletApplet = applet();
        fault(
                () ->
                        Internals.invoke(
                                walletApplet,
                                "expectedOutputLen",
                                new Class<?>[] {byte.class, byte.class},
                                (byte) 0x7f,
                                (byte) 0));
    }

    @Test
    void getIdentitySecondInstanceCatchesAFaultedFirstCopy() throws Exception {
        card = Vecs.factory();
        Fault.armSkip("Identity.identity", 1);
        assertEquals(
                Const.SW_FAULT,
                Vecs.sw(card.transmit(Vecs.unhex("80E0000000"))),
                "first identity copy skipped");
    }

    @Test
    void stateClearHandlesChunkBoundariesExactly() throws Exception {
        loaded();
        State state = Internals.state(applet());
        byte[] persistent = Internals.stateArray(applet());
        for (short len : new short[] {1, 31, 32, 33, 64, 65, 161}) {
            java.util.Arrays.fill(
                    persistent, State.OFF_MEMBERS, State.OFF_MEMBERS + 162, (byte) 0x55);
            state.clear(State.OFF_MEMBERS, len);
            for (int i = 0; i < len; i++) {
                assertEquals(
                        0, persistent[State.OFF_MEMBERS + i], "cleared byte " + i + " len " + len);
            }
            assertEquals(
                    0x55,
                    persistent[State.OFF_MEMBERS + len] & 0xFF,
                    "first byte after len " + len + " overwritten");
        }
    }

    @Test
    void ecdsaCallsLeafCheckAndWipesTheSecondNode() throws Exception {
        verified();
        byte[] data = new byte[32 + Vecs.pathSecpEvm().length];
        System.arraycopy(Vecs.digest(), 0, data, 0, 32);
        System.arraycopy(Vecs.pathSecpEvm(), 0, data, 32, Vecs.pathSecpEvm().length);
        Fault.countCalls();
        assertEquals(0x9000, inner(0x31, 0, data).sw(), "SIGN_ECDSA");
        assertEquals(1, Fault.calls("Derivation.checkLeaf"), "leaf comparison ran");
        assertEquals(
                14,
                Fault.calls("Bytes.wipe"),
                "every ECDSA secret/scratch wipe (+1: the §17 G6 wipe in process)");
        Fault.reset();
        assertArrayEquals(new byte[64], Internals.mem(applet()).N2, "second leaf wiped");
    }
}
