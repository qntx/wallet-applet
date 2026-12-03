// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import javacard.framework.Applet;
import javacard.framework.ISOException;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Response;
import org.qntx.card.sim.Card;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * In-process kills for the H4 defence-in-depth mutants that survived PIT: the private methods are
 * invoked by reflection with fabricated inconsistent inputs, so the check the mutant removes is the
 * only thing between the wrong value and the commit — no fault-injection weaving needed.
 */
class H4ReflectionKillTest {

    private static Object[] appletAndDerivation() throws Exception {
        Card c = Vecs.factory();
        Applet a = c.applet(Spec.WALLET_AID);
        return new Object[] {c, a};
    }

    private static void invokeVoid(Object target, String method, Class<?>[] sig, Object... args) {
        Internals.invoke(target, method, sig, args);
    }

    /** deriveCheck with a fabricated path must throw 6F00 whenever a check is real. */
    private static void resetTransactionDepth() {
        while (javacard.framework.JCSystem.getTransactionDepth() != 0) {
            javacard.framework.JCSystem.abortTransaction();
        }
    }

    private static void expectFault(Runnable r, String what) {
        resetTransactionDepth();
        try {
            r.run();
        } catch (Throwable t) {
            resetTransactionDepth();
            Throwable cause = t;
            while (cause.getCause() != null && !(cause instanceof ISOException)) {
                cause = cause.getCause();
            }
            assertTrue(
                    cause instanceof ISOException || t.getCause() instanceof ISOException,
                    what + ": expected ISOException, got " + t);
            return;
        }
        resetTransactionDepth();
        org.junit.jupiter.api.Assertions.fail(what + ": no exception — the check did not fire");
    }

    private static void deriveCheck(Object d, byte[] buf, byte curve, short pathOff) {
        Internals.invoke(
                d,
                "deriveCheck",
                new Class<?>[] {byte[].class, byte.class, short.class},
                buf,
                curve,
                pathOff);
    }

    /** A path buffer: depth byte at 0, then depth big-endian indices. */
    private static byte[] path(int depth, long... indices) {
        byte[] b = new byte[1 + depth * 4];
        b[0] = (byte) depth;
        for (int i = 0; i < indices.length; i++) {
            b[1 + i * 4] = (byte) (indices[i] >>> 24);
            b[2 + i * 4] = (byte) (indices[i] >>> 16);
            b[3 + i * 4] = (byte) (indices[i] >>> 8);
            b[4 + i * 4] = (byte) indices[i];
        }
        return b;
    }

    @Test
    void deriveCheckRefusesBadShapes() throws Exception {
        Card c = Vecs.blankSelf();
        org.qntx.card.host.Session host = Vecs.loadWallet(c);
        assertEquals(0x9000, Vecs.roundtrip(c, host, 0x22, 0, 0, Vecs.accessHash()).sw(), "VERIFY");
        Applet a = c.applet(Spec.WALLET_AID);
        Object d = Internals.derivation(a);
        byte secp = 0;
        byte ed = 1;
        long H = 0x80000000L;
        // control: a valid hardened secp path passes
        deriveCheck(d, path(2, H + 44, H), secp, (short) 0);
        // depth 0 and depth > 5 refuse (lines 408/416)
        expectFault(() -> deriveCheck(d, path(0), secp, (short) 0), "depth 0");
        expectFault(() -> deriveCheck(d, path(6, H, H, H, H, H, H), secp, (short) 0), "depth 6");
        // a non-hardened point-bearing level refuses (lines 414-415): depth 3 needs levels
        // 0..depth-2 hardened for secp
        expectFault(
                () -> deriveCheck(d, path(3, 5, H, H), secp, (short) 0), "secp non-hardened mid");
        // ed25519: every level hardened (lines 419-422)
        expectFault(() -> deriveCheck(d, path(2, H, 5), ed, (short) 0), "ed non-hardened last");
        expectFault(() -> deriveCheck(d, path(1, 5), ed, (short) 0), "ed non-hardened only");
    }

    // ---------------------------------------------------------------- frame cluster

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

    private static void corruptFrame(Side t, byte fill) {
        byte[] frame = (byte[]) Internals.memField(t.card.applet(Spec.WALLET_AID), "frame");
        java.util.Arrays.fill(frame, fill);
    }

    /**
     * The frame digests fully rewrite both slots each transaction: pre-corrupting them with garbage
     * must not disturb an honest command. A mutant that drops one of the pre-commit digest
     * computations leaves the garbage in its slot and the frame check refuses — so this test fails
     * exactly for the frameDigest-removal mutants.
     */
    private static void frameCorruptionIsErased(
            String name, int ins, java.util.function.Consumer<Side> prep, byte[] data)
            throws Exception {
        Side t = new Side();
        prep.accept(t);
        corruptFrame(t, (byte) 0x77);
        int sw = t.inner(ins, 0, data).sw();
        assertEquals(
                0x9000,
                sw,
                name + ": frame garbage must be overwritten, got " + Integer.toHexString(sw));
    }

    /**
     * Skipping one frameDigest call inside the transaction leaves a stale slot: the frame check
     * must refuse. A mutant that drops the frameCheck call commits regardless — so scanning for a
     * refusing occurrence fails exactly for the frameCheck-removal mutants.
     */
    private static void frameCheckMustFire(
            String name, int ins, java.util.function.Consumer<Side> prep, byte[] data)
            throws Exception {
        boolean anyRefused = false;
        StringBuilder trace = new StringBuilder();
        for (int n = 1; n <= 8; n++) {
            Side t = new Side();
            prep.accept(t);
            corruptFrame(t, (byte) 0x77);
            int sw;
            try {
                org.qntx.card.sim.Fault.armSkip("State.frameDigest", n);
                sw = t.inner(ins, 0, data).sw();
            } finally {
                org.qntx.card.sim.Fault.reset();
            }
            trace.append(n).append('=').append(Integer.toHexString(sw)).append(' ');
            if (sw == 0x6F00) {
                anyRefused = true;
            }
        }
        assertTrue(
                anyRefused,
                name
                        + ": no skipped frameDigest occurrence refused — frameCheck is dead: "
                        + trace);
    }

    private static final java.util.function.Consumer<Side> CREATE_VERIFY =
            t -> {
                try {
                    t.create();
                    t.verify();
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            };

    @Test
    void frameDigestRemovalInTokChangeErase() throws Exception {
        // VERIFY success runs T-FAIL + T-OK; CHANGE runs T-CHANGE; ERASE runs T-ERASE
        frameCorruptionIsErased("verify", 0x22, CREATE_VERIFY, Vecs.accessHash());
        frameCorruptionIsErased("change", 0x23, CREATE_VERIFY, Vecs.accessHashNew());
        frameCorruptionIsErased("erase", 0x24, CREATE_VERIFY, new byte[0]);
    }

    @Test
    void frameCheckRemovalInTokChangeErase() throws Exception {
        frameCheckMustFire("verify", 0x22, CREATE_VERIFY, Vecs.accessHash());
        frameCheckMustFire("change", 0x23, CREATE_VERIFY, Vecs.accessHashNew());
        frameCheckMustFire("erase", 0x24, CREATE_VERIFY, new byte[0]);
    }

    // ------------------------------------------------- wrapBuffer length gate

    private static void wrapBufferInvoke(
            Object sess, byte[] buf, short dataLen, short sw, short expected) {
        Internals.invoke(
                sess,
                "wrapBuffer",
                new Class<?>[] {byte[].class, short.class, short.class, short.class},
                buf,
                dataLen,
                sw,
                expected);
    }

    @Test
    void wrapBufferLengthGateRefusesInconsistentLengths() throws Exception {
        Side t = new Side();
        Object sess = Internals.session(t.card.applet(Spec.WALLET_AID));
        // lines 406-411: a success record whose length is not the dispatcher's expectation,
        // and a refusal record carrying data, are refused before any crypto runs
        expectFault(
                () -> wrapBufferInvoke(sess, new byte[226], (short) 10, (short) 0x9000, (short) 11),
                "wrapBuffer wrong success length");
        expectFault(
                () -> wrapBufferInvoke(sess, new byte[226], (short) 3, (short) 0x6F00, (short) 0),
                "wrapBuffer refusal carrying data");
    }

    // ------------------------------------------------- memberSlot count bound

    @Test
    void memberSlotRefusesCorruptCount() throws Exception {
        Side t = new Side();
        t.create();
        t.verify();
        javacard.framework.Applet applet = t.card.applet(Spec.WALLET_AID);
        byte[] state = Internals.stateArray(applet);
        byte saved = state[14];
        Object transfer = Internals.objectField(applet, "transfer");
        byte[] cert = new byte[64];
        try {
            // members count byte 0 must be refused (lines 661-662)
            state[14] = 0;
            expectFault(
                    () ->
                            Internals.invoke(
                                    transfer,
                                    "memberSlot",
                                    new Class<?>[] {byte[].class, short.class},
                                    cert,
                                    (short) 0),
                    "memberSlot count zero");
            state[14] = 4;
            expectFault(
                    () ->
                            Internals.invoke(
                                    transfer,
                                    "memberSlot",
                                    new Class<?>[] {byte[].class, short.class},
                                    cert,
                                    (short) 0),
                    "memberSlot count four");
        } finally {
            state[14] = saved;
        }
    }

    // --------------------------------------- tInstall pre-commit source comparisons

    /**
     * A real CREATE leaves realistic scratch in place; tInstall invoked by reflection with a
     * members block inconsistent with the fabricated payload must throw inside the transaction (the
     * import branch: lines 654-660, the origin comparison 659, the padding range check).
     */
    @Test
    void tInstallPreCommitComparesFireOnInconsistentSources() throws Exception {
        Side t = new Side();
        t.create();
        t.verify();
        javacard.framework.Applet applet = t.card.applet(Spec.WALLET_AID);
        Object wallet = Internals.wallet(applet);
        // import layout at lit = OFFSET_CDATA+3: o(1) seed(64) hash(32) c(1) ids
        byte[] buf = new byte[256];
        buf[5 + 3] = 0x02; // o = imported at lit
        buf[5 + 3 + 97] = 1; // c = 1
        for (int i = 0; i < 16; i++) {
            buf[5 + 3 + 98 + i] = (byte) (0x30 + i);
        }
        byte[] members = new byte[49];
        members[0] = 1;
        for (int i = 0; i < 16; i++) {
            members[1 + i] = (byte) (0x30 + i);
        }
        // members consistent with payload but origin inconsistent: the payload byte says
        // IMPORTED(0x02), the origin argument says GENERATED — the origin compare must fire
        expectFault(
                () ->
                        Internals.invoke(
                                wallet,
                                "tInstall",
                                new Class<?>[] {
                                    byte[].class,
                                    short.class,
                                    byte[].class,
                                    short.class,
                                    boolean.class
                                },
                                members,
                                (short) 1, // ORIGIN_GENERATED while payload says 0x02
                                buf,
                                (short) 1,
                                true),
                "tInstall origin compare");
        // members inconsistent with the payload ids: the members compare must fire
        byte[] badMembers = members.clone();
        badMembers[3] ^= 0x55;
        expectFault(
                () ->
                        Internals.invoke(
                                wallet,
                                "tInstall",
                                new Class<?>[] {
                                    byte[].class,
                                    short.class,
                                    byte[].class,
                                    short.class,
                                    boolean.class
                                },
                                badMembers,
                                (short) 2,
                                buf,
                                (short) 1,
                                true),
                "tInstall members compare");
    }

    @Test
    void frameDigestAndCheckRemovalInTOffer() throws Exception {
        frameCorruptionIsErased("offer", 0x40, CREATE_VERIFY, new byte[0]);
        frameCheckMustFire("offer", 0x40, CREATE_VERIFY, new byte[0]);
    }

    @Test
    void frameDigestAndCheckRemovalInTEdctr() throws Exception {
        // SIGN_ED25519 begin derives and signs the first block; the counter transaction
        // T-EDCTR commits inside it
        byte[] wire = org.qntx.card.host.Paths.wire("m/44'/501'/0'/0'");
        java.util.function.Consumer<Side> prep =
                t -> {
                    try {
                        t.create();
                        t.verify();
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                };
        frameCorruptionIsErased("edbegin", 0x33, prep, wire);
        frameCheckMustFire("edbegin", 0x33, prep, wire);
    }

    // ------------------------------------------------- state.write readback

    @Test
    void stateWriteReadbackCatchesOverlappingSmear() throws Exception {
        Side t = new Side();
        t.create();
        t.verify();
        Object state = Internals.state(t.card.applet(Spec.WALLET_AID));
        byte[] arr = Internals.stateArray(t.card.applet(Spec.WALLET_AID));
        // a forward overlapping copy inside the persistent array itself: if the copy smears,
        // the read-back sees source and destination disagree and must throw
        boolean thrown = false;
        try {
            Internals.invoke(
                    state,
                    "write",
                    new Class<?>[] {short.class, byte[].class, short.class, short.class},
                    (short) 30,
                    arr,
                    (short) 28,
                    (short) 12);
        } catch (Throwable e) {
            thrown = true;
        } finally {
            resetTransactionDepth();
        }
        assertTrue(thrown, "overlapping write did not fire the read-back check");
    }

    /**
     * The transaction methods invoked by reflection directly — no T-FAIL sibling masks the target
     * transaction, and the frame slots can be pre-corrupted so a skipped digest leaves garbage. For
     * every transaction type two facts are pinned: (a) a garbage frame does not disturb the honest
     * method (digest-removal mutants leave the garbage and the check refuses — the test fails), and
     * (b) skipping the pre-commit digest makes the pre-commit check refuse (check-removal mutants
     * commit regardless — the test fails).
     */
    private static void frameFactsForTx(String name, Runnable invoke) throws Exception {
        // (a) honest completion over a garbage frame
        Side t = new Side();
        CREATE_VERIFY.accept(t);
        corruptFrame(t, (byte) 0x77);
        try {
            invoke.run();
        } catch (Throwable e) {
            resetTransactionDepth();
            org.junit.jupiter.api.Assertions.fail(
                    name + ": honest tx over garbage frame threw " + e);
        }
        resetTransactionDepth();
    }

    private static void frameCheckFiresForTx(
            String name, int digestOccurrence, Runnable prep, Runnable invoke) throws Exception {
        // (b) skipping the pre-commit digest must be caught by the pre-commit frame check
        boolean[] threw = {false};
        try {
            org.qntx.card.sim.Fault.armSkip("State.frameDigest", digestOccurrence);
            invoke.run();
        } catch (Throwable e) {
            threw[0] = true;
        } finally {
            org.qntx.card.sim.Fault.reset();
            resetTransactionDepth();
        }
        assertTrue(threw[0], name + ": skipped pre-commit digest not caught — frameCheck dead");
    }

    private static Object walletOf(Side t) {
        return Internals.wallet(t.card.applet(Spec.WALLET_AID));
    }

    @Test
    void tOkFrameMutants() throws Exception {
        Side t = new Side();
        CREATE_VERIFY.accept(t);
        Object wallet = walletOf(t);
        Runnable invoke = () -> Internals.invoke(wallet, "tOk", new Class<?>[] {});
        // (a) garbage frame, honest run — must complete
        corruptFrame(t, (byte) 0x77);
        try {
            invoke.run();
        } catch (Throwable e) {
            resetTransactionDepth();
            org.junit.jupiter.api.Assertions.fail("tOk honest over garbage threw " + e);
        }
        resetTransactionDepth();
        // (b) skipping occurrence 1 (the pre-begin digest of THIS invocation, no other digest
        // runs inside the reflected call) leaves slot0 garbage; skipping occurrence 2 leaves
        // slot32 garbage — the frame checks must fire
        for (int n = 1; n <= 2; n++) {
            boolean threw = false;
            corruptFrame(t, (byte) (0x40 + n));
            try {
                org.qntx.card.sim.Fault.armSkip("State.frameDigest", n);
                invoke.run();
            } catch (Throwable e) {
                threw = true;
            } finally {
                org.qntx.card.sim.Fault.reset();
                resetTransactionDepth();
            }
            assertTrue(threw, "tOk: skipped digest occurrence " + n + " not caught");
        }
    }

    // ------------------------------------------------------------- generic frame killer

    /**
     * The four frame facts of one transaction method, invoked by reflection so no sibling
     * transaction masks the target. The frame slots are pre-corrupted with distinct garbage per
     * slot: (a) the honest method overwrites the garbage and completes — a frameDigest-removal
     * mutant leaves garbage in its slot and the check refuses, failing the test; (b) skipping the
     * pre-commit digest leaves slot32 garbage at the pre-commit check, which must throw — the
     * pre-commit frameCheck-removal mutant commits, the post-commit digest heals the slot and the
     * method completes, failing the test; (c) skipping the pre-commit check and the pre-commit
     * digest together must still complete — the post-commit digest recomputation heals the slot —
     * the post-commit frameDigest-removal mutant never heals, the post-commit check fires and the
     * test fails; (d) additionally skipping the post-commit digest leaves the garbage in place at
     * the post-commit check, which must throw — the post-commit frameCheck-removal mutant
     * completes, failing the test.
     */
    private static void frameKills(String name, Side t, Runnable invoke) throws Exception {
        byte[] frame = (byte[]) Internals.memField(t.card.applet(Spec.WALLET_AID), "frame");

        // (a) honest over garbage completes
        java.util.Arrays.fill(frame, 0, 32, (byte) 0x41);
        java.util.Arrays.fill(frame, 32, 64, (byte) 0x42);
        try {
            invoke.run();
        } catch (Throwable e) {
            resetTransactionDepth();
            Throwable c = e;
            while (c.getCause() != null) c = c.getCause();
            if (c instanceof ISOException) {
                System.out.println(
                        "FRAMEDBG "
                                + name
                                + " reason="
                                + Integer.toHexString(((ISOException) c).getReason() & 0xFFFF));
            }
            org.junit.jupiter.api.Assertions.fail(
                    name + " (a) honest over garbage threw " + e + " root " + c);
        }
        resetTransactionDepth();

        // (b) skip pre-commit digest: pre-commit check must throw
        java.util.Arrays.fill(frame, 0, 32, (byte) 0x41);
        java.util.Arrays.fill(frame, 32, 64, (byte) 0x42);
        boolean threw = false;
        try {
            org.qntx.card.sim.Fault.reset();
            org.qntx.card.sim.Fault.armSkip("State.frameDigest", 2);
            invoke.run();
        } catch (Throwable e) {
            threw = true;
        } finally {
            org.qntx.card.sim.Fault.reset();
            resetTransactionDepth();
        }
        assertTrue(
                threw,
                name + " (b) skipped pre-commit digest not caught — pre-commit frameCheck dead");

        // (c) skip pre-commit check and pre-commit digest: the post-commit digest heals, completes
        java.util.Arrays.fill(frame, 0, 32, (byte) 0x41);
        java.util.Arrays.fill(frame, 32, 64, (byte) 0x42);
        try {
            org.qntx.card.sim.Fault.reset();
            org.qntx.card.sim.Fault.armSkip("State.frameCheck", 1);
            org.qntx.card.sim.Fault.armSkip("State.frameDigest", 2);
            invoke.run();
        } catch (Throwable e) {
            org.qntx.card.sim.Fault.reset();
            resetTransactionDepth();
            org.junit.jupiter.api.Assertions.fail(
                    name
                            + " (c) post-commit digest did not heal the skipped pre-commit digest: "
                            + e);
        }
        org.qntx.card.sim.Fault.reset();
        resetTransactionDepth();

        // (d) also skip the post-commit digest: the post-commit check must throw
        java.util.Arrays.fill(frame, 0, 32, (byte) 0x41);
        java.util.Arrays.fill(frame, 32, 64, (byte) 0x42);
        threw = false;
        try {
            org.qntx.card.sim.Fault.reset();
            org.qntx.card.sim.Fault.armSkip("State.frameCheck", 1);
            org.qntx.card.sim.Fault.armSkip("State.frameDigest", 2);
            org.qntx.card.sim.Fault.armSkip("State.frameDigest", 3);
            invoke.run();
        } catch (Throwable e) {
            threw = true;
        } finally {
            org.qntx.card.sim.Fault.reset();
            resetTransactionDepth();
        }
        assertTrue(
                threw,
                name
                        + " (d) garbage at the post-commit check not caught — post-commit frameCheck dead");
    }

    @Test
    void tChangeFrameMutants() throws Exception {
        // CHANGE is a single-transaction command, so the frame arms reach T-CHANGE occurrences
        // directly — no sibling transaction masks them. The generic killer drives the command.
        for (char kind : new char[] {'a', 'b', 'c', 'd'}) {
            Side t = new Side();
            CREATE_VERIFY.accept(t);
            byte[] frame = (byte[]) Internals.memField(t.card.applet(Spec.WALLET_AID), "frame");
            java.util.Arrays.fill(frame, 0, 32, (byte) 0x41);
            java.util.Arrays.fill(frame, 32, 64, (byte) 0x42);
            boolean threw = false;
            int sw = 0;
            try {
                org.qntx.card.sim.Fault.reset();
                if (kind == 'b') {
                    org.qntx.card.sim.Fault.armSkip("State.frameDigest", 2);
                } else if (kind == 'c') {
                    org.qntx.card.sim.Fault.armSkip("State.frameCheck", 1);
                    org.qntx.card.sim.Fault.armSkip("State.frameDigest", 2);
                } else if (kind == 'd') {
                    org.qntx.card.sim.Fault.armSkip("State.frameCheck", 1);
                    org.qntx.card.sim.Fault.armSkip("State.frameDigest", 2);
                    org.qntx.card.sim.Fault.armSkip("State.frameDigest", 3);
                }
                sw = t.inner(0x23, 0, Vecs.accessHashNew()).sw();
            } finally {
                org.qntx.card.sim.Fault.reset();
            }
            if (kind == 'a' || kind == 'c') {
                assertEquals(
                        0x9000,
                        sw,
                        "tChange (" + kind + ") must complete: " + Integer.toHexString(sw));
            } else {
                assertEquals(
                        0x6F00,
                        sw,
                        "tChange (" + kind + ") must refuse: " + Integer.toHexString(sw));
            }
        }
    }

    @Test
    void tEraseFrameMutants() throws Exception {
        Side t = new Side();
        CREATE_VERIFY.accept(t);
        Object wallet = walletOf(t);
        frameKills("tErase", t, () -> Internals.invoke(wallet, "tErase", new Class<?>[] {}));
    }

    @Test
    void tOfferFrameMutants() throws Exception {
        Side t = new Side();
        CREATE_VERIFY.accept(t);
        Object transfer = Internals.transfer(t.card.applet(Spec.WALLET_AID));
        frameKills("tOffer", t, () -> Internals.invoke(transfer, "tOffer", new Class<?>[] {}));
    }

    @Test
    void tEdctrFrameMutants() throws Exception {
        Side t = new Side();
        CREATE_VERIFY.accept(t);
        Object ed;
        try {
            java.lang.reflect.Field f =
                    t.card.applet(Spec.WALLET_AID).getClass().getDeclaredField("ed25519");
            f.setAccessible(true);
            ed = f.get(t.card.applet(Spec.WALLET_AID));
        } catch (NoSuchFieldException e) {
            throw new IllegalStateException(e);
        }
        byte[] n32 = new byte[32];
        frameKills(
                "tEdctr",
                t,
                () ->
                        Internals.invoke(
                                ed,
                                "tEdctr",
                                new Class<?>[] {byte[].class, short.class},
                                n32,
                                (short) 0));
    }

    // ------------------------------------------------------------- session word kills

    private static Object sessionOf(Side t) {
        return Internals.session(t.card.applet(Spec.WALLET_AID));
    }

    private static short getWord(Object session, short off) {
        Object r = Internals.invoke(session, "getWord", new Class<?>[] {short.class}, off);
        return (Short) r;
    }

    private static void setWord(Object session, short off, short v) {
        Internals.invoke(session, "setWord", new Class<?>[] {short.class, short.class}, off, v);
    }

    @Test
    void sessionWordMutants() throws Exception {
        Side t = new Side();
        CREATE_VERIFY.accept(t);
        Object session = sessionOf(t);
        short O_CMD = 18;
        short O_DISPATCH = 20;
        short O_OUTLEN = 22;

        // takeOuterLen returns the committed length and clears the word (return mutation and
        // clearing removal both observable)
        setWord(session, O_OUTLEN, (short) 333);
        Object v = Internals.invoke(session, "takeOuterLen", new Class<?>[] {});
        assertEquals((short) 333, (Short) v, "takeOuterLen returns the committed length");
        assertEquals((short) 0, getWord(session, O_OUTLEN), "takeOuterLen clears the word");
        Object v2 = Internals.invoke(session, "takeOuterLen", new Class<?>[] {});
        assertEquals((short) 0, (Short) v2, "takeOuterLen of a cleared word");

        // armDispatch invalidates the completion word even when it currently reads DONE
        setWord(session, O_DISPATCH, Const.DISPATCH_DONE);
        Internals.invoke(session, "armDispatch", new Class<?>[] {});
        assertEquals(
                (short) 0,
                getWord(session, O_DISPATCH),
                "armDispatch must invalidate the dispatch-completion word");

        // teardown deliberately does NOT clear the outer-length word: a response record
        // committed before an inner 6F00 must survive the teardown for the process() boundary
        // check. The clearing obligation lives at the process() entry instead — its
        // takeOuterLen() (asserted above: reads and clears) runs before dispatch of every
        // non-SELECT APDU, so a stale committed length of a previous APDU never reaches the
        // boundary comparison of the next one; a mutant dropping the entry call leaves the
        // stale value in place for the boundary check to match coincidentally
        setWord(session, O_OUTLEN, (short) 226);
        Internals.invoke(session, "teardown", new Class<?>[] {});
        assertEquals(
                (short) 226,
                getWord(session, O_OUTLEN),
                "teardown keeps the committed outer length for the boundary check");
        // and the entry consumption is what erases it: process() calls takeOuterLen first
        Object v3 = Internals.invoke(session, "takeOuterLen", new Class<?>[] {});
        assertEquals((short) 226, (Short) v3, "the entry call consumes the stale length");
        assertEquals(
                (short) 0,
                getWord(session, O_OUTLEN),
                "after the entry consumption no stale length can match the boundary check");
        assertEquals((short) 0, getWord(session, O_DISPATCH), "teardown clears the dispatch word");
        assertEquals((short) 0, getWord(session, O_CMD), "teardown clears the command word");
    }

    // ------------------------------------------------------------- sha256 reset kills

    /**
     * The engine-hygiene resets: a digest aborted mid-stream (an update without its doFinal) leaves
     * the engine dirty; every user must reset first. Without the reset the absorbed dirt changes
     * the output — directly observable. Kills the reset-removal mutants in State.frameDigest,
     * Transfer.hash and Identity.verify.
     */
    private static void dirtySha256(Object applet) throws Exception {
        javacard.security.MessageDigest sha = Internals.sha256((Applet) applet);
        sha.reset();
        sha.update(new byte[] {1, 2, 3, 4}, (short) 0, (short) 4);
        // no doFinal: the engine is left mid-stream
    }

    private static byte[] hostSha256(byte[]... parts) throws Exception {
        java.security.MessageDigest d = java.security.MessageDigest.getInstance("SHA-256");
        for (byte[] part : parts) {
            d.update(part);
        }
        return d.digest();
    }

    @Test
    void frameDigestResetsADirtyEngine() throws Exception {
        Card c = Vecs.factory();
        byte[] a = Vecs.cardA(c);
        Vecs.blankFor(c, a);
        Applet applet = c.applet(Spec.WALLET_AID);
        Object state = Internals.state(applet);
        Object memObj = Internals.mem(applet);
        dirtySha256(applet);
        Internals.invoke(
                state,
                "frameDigest",
                new Class<?>[] {short.class, Mem.class, short.class, byte.class},
                (short) 0, // TX_FAILS
                memObj,
                (short) 0,
                (byte) 0x3C);
        byte[] frame = (byte[]) Internals.memField(applet, "frame");
        // the host recomputation of the TX_FAILS frame over the persistent state bytes
        byte[] stateBytes = Internals.stateArray(applet);
        byte[] r1 = java.util.Arrays.copyOfRange(stateBytes, 0, 2);
        byte[] r2 = java.util.Arrays.copyOfRange(stateBytes, 6, stateBytes.length);
        byte[] expect = hostSha256(r1, r2);
        org.junit.jupiter.api.Assertions.assertArrayEquals(
                expect,
                java.util.Arrays.copyOfRange(frame, 0, 32),
                "frameDigest over a dirty engine must reset first");
    }

    @Test
    void transferHashResetsADirtyEngine() throws Exception {
        Card c = Vecs.factory();
        byte[] a = Vecs.cardA(c);
        Vecs.blankFor(c, a);
        Applet applet = c.applet(Spec.WALLET_AID);
        Object transfer = Internals.transfer(applet);
        dirtySha256(applet);
        byte[] msg = new byte[20];
        for (int i = 0; i < 20; i++) {
            msg[i] = (byte) (i + 1);
        }
        byte[] out = new byte[32];
        Internals.invoke(
                transfer,
                "hash",
                new Class<?>[] {
                    byte[].class, byte[].class, short.class, short.class, byte[].class, short.class
                },
                Const.LABEL_EXPORT,
                msg,
                (short) 0,
                (short) 20,
                out,
                (short) 0);
        byte[] expect = hostSha256(Const.LABEL_EXPORT, msg);
        org.junit.jupiter.api.Assertions.assertArrayEquals(
                expect, out, "Transfer.hash over a dirty engine must reset first");
    }

    @Test
    void identityVerifyResetsADirtyEngine() throws Exception {
        Card c = Vecs.factory();
        byte[] a = Vecs.cardA(c);
        Vecs.blankFor(c, a);
        Applet applet = c.applet(Spec.WALLET_AID);
        Object identity = Internals.identity(applet);
        // a dirtied engine must not change the transcript hash verify() computes: with the
        // reset the hash is label‖msg exactly, so verification of a signature over a different
        // transcript must fail — coded — rather than accidentally matching the dirty digest
        dirtySha256(applet);
        byte[] msg = new byte[8];
        byte[] rs = new byte[64];
        Internals.invoke(
                identity,
                "verify",
                new Class<?>[] {
                    javacard.security.ECPublicKey.class,
                    byte[].class,
                    byte[].class,
                    short.class,
                    short.class,
                    byte[].class,
                    short.class
                },
                Internals.idPublic(applet),
                new byte[0],
                msg,
                (short) 0,
                (short) 8,
                rs,
                (short) 0);
        // the transcript digest verify() computed sits at mem.W[0..32): it must be exactly
        // sha256(label ‖ msg) — with the reset removed the absorbed dirt bytes prepend and the
        // digest differs, observably
        byte[] w = Internals.wBytes(applet);
        byte[] expect = hostSha256(new byte[0], msg);
        org.junit.jupiter.api.Assertions.assertArrayEquals(
                expect,
                java.util.Arrays.copyOfRange(w, 0, 32),
                "verify transcript digest over a dirty engine must reset first");
    }

    /**
     * The dispatch-completion double check of WalletApplet.session: with endDispatch skipped the
     * completion word truthfully reads non-DONE, but the first dispatchState read is forced to DONE
     * — the first evaluation passes vacuously and the second reads the truth, so the unmutated pair
     * refuses 6F00. A mutant that removes or flips either evaluation leaves at most one read, which
     * is the forced vacuous one — the command completes and the test fails.
     */
    @Test
    void dispatchCompletionDoubleCheckKills() throws Exception {
        // control: endDispatch skipped with no forcing — both evaluations read the truth
        Side ctl = new Side();
        CREATE_VERIFY.accept(ctl);
        int swCtl;
        try {
            org.qntx.card.sim.Fault.reset();
            org.qntx.card.sim.Fault.armSkip("Session.endDispatch", 1);
            swCtl = ctl.inner(0x20, 0, new byte[0]).sw();
        } finally {
            org.qntx.card.sim.Fault.reset();
        }
        assertEquals(0x6F00, swCtl, "control: truthful non-DONE must refuse");

        Side t = new Side();
        CREATE_VERIFY.accept(t);
        int sw;
        try {
            org.qntx.card.sim.Fault.reset();
            org.qntx.card.sim.Fault.armSkip("Session.endDispatch", 1);
            org.qntx.card.sim.Fault.arm("Session.dispatchState", 1, Const.DISPATCH_DONE);
            sw = t.inner(0x20, 0, new byte[0]).sw();
        } finally {
            org.qntx.card.sim.Fault.reset();
        }
        assertEquals(
                0x6F00,
                sw,
                "the second completion evaluation must read the truth and refuse, got "
                        + Integer.toHexString(sw));
    }
}
