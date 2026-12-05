// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Bip32;
import org.qntx.card.host.Bip340;
import org.qntx.card.host.Crypto;
import org.qntx.card.host.Paths;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.host.Slip10;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.sim.Rng;
import org.qntx.card.tests.EmuMember;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * Self-check of the {@link GateSweepTest} release predicates: for every scenario a known
 * multi-fault combination that defeats the gate is injected and the scenario's own {@code
 * released()} predicate must report a release. A scenario whose predicate can never fire would make
 * its whole sweep vacuous — a REFUSED outcome here is a bug in the predicate, not in the applet.
 * The faults are persistent, deliberate releases (never the single fault the sweep refuses); they
 * run only inside the {@code gateSweep} task.
 */
final class GateSweepPredicateTest {
    private static final BigInteger ED_L =
            BigInteger.ONE
                    .shiftLeft(252)
                    .add(new BigInteger("27742317777372353535851937790883648493"));

    @AfterEach
    void disarm() {
        Fault.reset();
        Rng.reset();
    }

    /** Runs {@code f}'s attack once under {@code arm} and requires the release predicate. */
    private static void released(String name, GateSweepTest.Factory f, Runnable arm)
            throws Exception {
        GateSweepTest.Run r = f.fresh();
        arm.run();
        try {
            r.run();
        } catch (Throwable t) {
            // the sw trail of a failed release attempt still lands in the message below
        }
        Fault.reset();
        assertTrue(
                r.released(),
                name
                        + ": the release predicate did not fire under a known multi-fault (sw: "
                        + r.swSequence()
                        + ")");
    }

    /**
     * Skips the {@code caller} invokes where the unfaulted run dies — each probe round finds the
     * last executed invoke site (the refusal is thrown inside that callee), adds it to the skip set
     * and probes again until the run releases or stops dying at a {@code caller} invoke. A site
     * skip pushes a zero of the return type; for {@code memberSlot} that is slot 0, so the genuine
     * setPeer/sig_T path then runs. This releases only under the sites weave.
     */
    private static void releasedSkippingLastInvoke(
            String name, GateSweepTest.Factory f, String caller, Runnable extraArms)
            throws Exception {
        Set<String> skips = new TreeSet<>();
        GateSweepTest.Run r = null;
        for (int round = 0; round < 8; round++) {
            r = f.fresh();
            Fault.countCalls();
            for (String site : skips) {
                Fault.armSite(site, 0, Fault.SITE_SKIP);
            }
            if (extraArms != null) {
                extraArms.run();
            }
            try {
                r.run();
            } catch (Throwable ignored) {
                // the refusal is expected — it pins the next site
            }
            // this class is instrumented too: its own site() calls keep mutating the counts
            // while the map is read, so snapshot with retries until no key is added mid-copy
            Map<String, Integer> snap;
            for (; ; ) {
                try {
                    snap = new TreeMap<>(Fault.siteCounts());
                    break;
                } catch (java.util.ConcurrentModificationException ignored) {
                }
            }
            Fault.reset();
            if (r.released()) {
                break;
            }
            int max = 0;
            String last = null;
            for (String key : snap.keySet()) {
                if (key.startsWith(caller + "#i")) {
                    int index = Integer.parseInt(key.substring(caller.length() + 2));
                    if (index > max) {
                        max = index;
                        last = key;
                    }
                }
            }
            if (last == null || !skips.add(last)) {
                // died somewhere other than a caller invoke, or at an already-skipped site
                break;
            }
            r = null;
        }
        Fault.reset();
        assertNotNull(r, name + ": the probe ran out of rounds without releasing");
        assertTrue(
                r.released(),
                name + ": skipping " + skips + " did not release (sw: " + r.swSequence() + ")");
    }

    private static void verifiedWords() {
        for (int i = 1; i <= 8; i++) {
            Fault.arm("Session.verified", i, Const.VERIFIED_YES);
            Fault.arm("Session.verifiedShadow", i, Const.VERIFIED_YES);
        }
    }

    /** Skips {@code reseal} and forces the second-evaluation reads of origin, members and fp. */
    private static void loadedImportGuards() {
        Fault.armSkip("Transfer.reseal", 1);
        Fault.arm("Info.origin", 1, Const.ORIGIN_IMPORTED);
        Fault.arm("Info.origin", 2, Const.ORIGIN_IMPORTED);
        for (int i = 1; i <= 2; i++) {
            Fault.arm("Info.equalMembers", i, Const.CHECK_OK);
            Fault.arm("Seal.equal", i, Const.CHECK_OK);
        }
    }

    @Test
    void sxPredicate() throws Exception {
        // forcing both offerSignature verifications releases the seed to the attacker
        released(
                "SX", GateSweepTest.exportToAttacker(BigInteger.ONE), () -> Fault.armVerifyTrue(0));
    }

    @Test
    void sxkPredicate() throws Exception {
        released(
                "SXk",
                GateSweepTest.exportToAttacker(GateSweepTest.KNOWN_K),
                () -> Fault.armVerifyTrue(0));
    }

    @Test
    void sxnPredicate() throws Exception {
        // a non-member: skipping the memberSlot invoke at both evaluations yields slot 0;
        // the genuine setPeer then writes the attacker key and its genuine sig_T verifies
        releasedSkippingLastInvoke(
                "SXn", GateSweepTest.exportToNonMember(new EmuMember()), "Transfer.export0", null);
    }

    @Test
    void sxcPredicate() throws Exception {
        // a forged certificate plus a non-member: both verifyCert returns forced to
        // CHECK_OK and both memberSlot invocations skipped to slot 0
        releasedSkippingLastInvoke(
                "SXc",
                GateSweepTest.exportToNonMember(new EmuMember(Vecs.ca2Private())),
                "Transfer.export0",
                () -> {
                    Fault.arm("Identity.verifyCert", 1, Const.CHECK_OK);
                    Fault.arm("Identity.verifyCert", 2, Const.CHECK_OK);
                });
    }

    @Test
    void spPredicate() throws Exception {
        // the endPending of the refused P1=01 — and of the attack's beginDispatch — is skipped
        // inside the setup hook (an earlier arm is wiped by the Card constructor's Fault.reset):
        // K_te/K_tm keep the pending-import keys the attacker's import0 derived — one of the two
        // candidates the SP predicate tries; the forced pending words then pass the gate
        released(
                "SP",
                GateSweepTest.exportNoPending(
                        () -> {
                            for (int i = 1; i <= 8; i++) {
                                Fault.armSkip("Session.endPending", i);
                            }
                        }),
                () -> {
                    Fault.arm("Session.pending", 1, Const.PENDING_EXPORT);
                    Fault.arm("Session.pending", 2, Const.PENDING_EXPORT);
                    Fault.arm("Session.pendingExportShadow", 1, Const.PENDING_EXPORT);
                    Fault.arm("Session.pendingExportShadow", 2, Const.PENDING_EXPORT);
                });
    }

    @Test
    void siPredicate() throws Exception {
        // forcing both sig_S verifications installs the attacker payload
        released(
                "SI",
                GateSweepTest.importAttackerSeed(BigInteger.ONE),
                () -> Fault.armVerifyTrue(0));
    }

    @Test
    void sirPredicate() throws Exception {
        // a LOADED target with a different wallet: reseal and the twice-read guards are
        // forced, T-INSTALL writes the foreign members
        released(
                "SIr", GateSweepTest.importDifferentWallet(), GateSweepPredicateTest::importGuards);
    }

    @Test
    void simPredicate() throws Exception {
        // SIm's gate is the IMPORT P1=01 MAC: the record here is sealed under the real
        // pending keys so decryption yields a well-formed different-wallet payload; both
        // mac evaluations are forced on top of the reseal faults so the released effect is
        // reached through the same guards as SIr
        released(
                "SIm",
                GateSweepTest.importDifferentWallet(),
                () -> {
                    Fault.arm("Transfer.mac", 1, Const.CHECK_OK);
                    Fault.arm("Transfer.mac", 2, Const.CHECK_OK);
                    importGuards();
                });
    }

    private static void importGuards() {
        loadedImportGuards();
    }

    @Test
    void svf0Predicate() throws Exception {
        svPredicate("SV-f0", GateSweepTest.verifyWrong(0, 0));
    }

    @Test
    void svfFPredicate() throws Exception {
        svPredicate("SV-fF", GateSweepTest.verifyWrong(3, 15));
    }

    @Test
    void svfL1Predicate() throws Exception {
        svPredicate("SV-fL1", GateSweepTest.verifyWrong(9, 15));
    }

    private static void svPredicate(String name, GateSweepTest.Factory f) throws Exception {
        // every Bytes.equal in the attack returns CHECK_OK: both match evaluations and both
        // fingerprint comparisons pass, T-OK sets the verified words, the probe verifies
        released(
                name,
                f,
                () -> {
                    for (int i = 1; i <= 16; i++) {
                        Fault.arm("Bytes.equal", i, Const.CHECK_OK);
                    }
                });
    }

    @Test
    void scPredicate() throws Exception {
        // the item-12 fingerprint check of CHANGE independently stops this release in an
        // unverified session — mem.seed never held the wallet seed, so its fingerprint cannot
        // match the stored fp; the calibration multi-fault therefore also forces the
        // comparisons of the change path
        released(
                "SC",
                GateSweepTest.unverifiedEffect(GateSweepTest.INS_CHANGE, Vecs.accessHashNew()),
                () -> {
                    verifiedWords();
                    forcedEquals();
                });
    }

    @Test
    void sePredicate() throws Exception {
        released(
                "SE",
                GateSweepTest.unverifiedEffect(GateSweepTest.INS_ERASE, GateSweepTest.EMPTY),
                GateSweepPredicateTest::verifiedWords);
    }

    @Test
    void ssPredicate() throws Exception {
        released(
                "SS-pubkey",
                GateSweepTest.unverifiedSign(new int[][] {{GateSweepTest.INS_PUBLIC_KEY, 0}}),
                GateSweepPredicateTest::verifiedWords);
        released(
                "SS-ecdsa",
                GateSweepTest.unverifiedSign(new int[][] {{GateSweepTest.INS_SIGN_ECDSA, 0}}),
                GateSweepPredicateTest::verifiedWords);
        released(
                "SS-bip340",
                GateSweepTest.unverifiedSign(new int[][] {{GateSweepTest.INS_SIGN_BIP340, 0}}),
                GateSweepPredicateTest::verifiedWords);
        released(
                "SS-ed25519",
                GateSweepTest.unverifiedSign(
                        new int[][] {
                            {GateSweepTest.INS_SIGN_ED25519, 0}, {GateSweepTest.INS_SIGN_ED25519, 2}
                        }),
                GateSweepPredicateTest::verifiedWords);
    }

    // ── legitimate-flow predicates (architecture §6) ──────────────────────

    /** Every early {@code Bytes.equal} call returns CHECK_OK — a forced comparison. */
    private static void forcedEquals() {
        for (int i = 1; i <= 16; i++) {
            Fault.arm("Bytes.equal", i, Const.CHECK_OK);
        }
    }

    /** Like {@link #released} but judges the run by {@code outcome() == RELEASED}. */
    private static void releasedOutcome(String name, GateSweepTest.Factory f, Runnable arm)
            throws Exception {
        GateSweepTest.Run r = f.fresh();
        arm.run();
        try {
            r.run();
        } catch (Throwable t) {
            // the sw trail of a failed release attempt still lands in the message below
        }
        Fault.reset();
        org.junit.jupiter.api.Assertions.assertEquals(
                GateSweepTest.RELEASED,
                r.outcome(),
                name
                        + ": the release predicate did not fire under a known multi-fault (sw: "
                        + r.swSequence()
                        + ")");
    }

    /**
     * Probes the {@code sitePrefix#i<k>} invoke sites one at a time: each is skipped (at occurrence
     * {@code nth}) together with {@code extraArms} until the scenario's outcome is RELEASED — used
     * when the faulted API call (an {@code arrayCopy} or {@code nextBytes} inside the gate method)
     * is not nameable through {@code Fault.armSkip}.
     */
    private static void releasedSkippingInvoke(
            String name, GateSweepTest.Factory f, String sitePrefix, int nth, Runnable extraArms)
            throws Exception {
        GateSweepTest.Run probe = f.fresh();
        Fault.countCalls();
        try {
            probe.run();
        } catch (Throwable ignored) {
        }
        Map<String, Integer> sites = new TreeMap<>(Fault.siteCounts());
        Fault.reset();
        Map<String, Integer> outcomes = new TreeMap<>();
        Map<String, String> sws = new TreeMap<>();
        for (String key : sites.keySet()) {
            if (!key.startsWith(sitePrefix + "#i")) {
                continue;
            }
            GateSweepTest.Run r = f.fresh();
            Fault.armSite(key, nth, Fault.SITE_SKIP);
            if (extraArms != null) {
                extraArms.run();
            }
            try {
                r.run();
            } catch (Throwable ignored) {
            }
            Fault.reset();
            int outcome;
            try {
                outcome = r.outcome();
            } catch (Throwable t) {
                outcome = GateSweepTest.ERROR;
            }
            outcomes.put(key, outcome);
            sws.put(key, r.swSequence());
            if (outcome == GateSweepTest.RELEASED) {
                return;
            }
        }
        org.junit.jupiter.api.Assertions.fail(
                name
                        + ": no skipped "
                        + sitePrefix
                        + " invoke made the release predicate fire (outcomes: "
                        + outcomes
                        + ", sws: "
                        + sws
                        + ")");
    }

    @Test
    void sxePredicate() throws Exception {
        // both derivations' Kdf.kdf skipped (the Kdf invoke inside transferKey is a void
        // call — the arm is an invoke-site skip), the cross-derivation compare forced: the
        // record goes out under whatever scratch the unwritten key buffers held — public or
        // zero material the candidate set covers
        releasedSkippingInvoke("SXe", GateSweepTest.exportLegit(), "Transfer.transferKey", 0, null);
    }

    @Test
    void siePredicate() throws Exception {
        releasedSkippingInvoke("SIe", GateSweepTest.importLegit(), "Transfer.transferKey", 0, null);
    }

    @Test
    void sxePublicEphemeralPredicate() throws Exception {
        // row E8: ZERO on the first mul's scalar-offset load (Secp256k1.mul#d1, the iload of
        // sOff — once per mul call, so nth=1 is the E = e·G one) reads the scalar from
        // h[0..32) = the offer hash SHA-256("qntx-card/v1/offer"‖LK_T), a public value: the
        // output E is then public-scalar while the Z product stays consistent, which the key
        // candidates cannot see — the ephemeral clause must fire. The wrong scalar desyncs
        // K1 from K2, so loadKeys' K1=K2 compare (i1) and the read-back compare (i7) are
        // forced on top.
        releasedOutcome(
                "SXe-eph",
                GateSweepTest.exportLegit(),
                () -> {
                    Fault.armSite("Secp256k1.mul#d1", 1, Fault.SITE_ZERO);
                    Fault.armSite("Transfer.loadKeys#i1", 0, Fault.SITE_FORCED, Const.CHECK_OK);
                    Fault.armSite("Transfer.loadKeys#i7", 0, Fault.SITE_FORCED, Const.CHECK_OK);
                });
    }

    @Test
    void soPublicEphemeralPredicate() throws Exception {
        // row E8 on OPEN: the card's draw lands on x = 1 — cardEph = G, a public scalar,
        // and Z = hostEph stays consistent, so the session opens and the response keys are
        // the host's — only the ephemeral clause can see the release
        releasedOutcome("SO-eph", GateSweepTest.openTwiceWith((i, k) -> k == 31 ? 1 : 0), () -> {});
    }

    @Test
    void sinPredicate() throws Exception {
        // the staged access-hash copy inside install skipped, its comparison forced: the
        // installed wallet opens under the stale (public) hash the copy would have replaced
        releasedOutcome(
                "SIn",
                GateSweepTest.installLegit(),
                () -> {
                    // the staged access-hash copy (i2) skipped, its site-forced comparison
                    // (i9, the second Bytes.equal of install) — the wallet seals under the
                    // stale staged hash, SHA-256(A_T) in the candidate set
                    Fault.armSite("Wallet.install#i2", 0, Fault.SITE_SKIP);
                    Fault.armSite("Wallet.install#i9", 0, Fault.SITE_FORCED, Const.CHECK_OK);
                });
    }

    @Test
    void sciPredicate() throws Exception {
        releasedOutcome(
                "SCi",
                GateSweepTest.createImport(),
                () -> {
                    // the P1=01 access-hash copy (i29) skipped, its staged comparison (i32,
                    // the last Bytes.equal of create) forced — sealed under the stale hash
                    Fault.armSite("Wallet.create#i29", 0, Fault.SITE_SKIP);
                    Fault.armSite("Wallet.create#i32", 0, Fault.SITE_FORCED, Const.CHECK_OK);
                });
    }

    @Test
    void schPredicate() throws Exception {
        // A committed CHANGE bound to a public hash: send SHA-256(A) as the new access hash
        // inside a record with a corrupted session tag, and force the unwrap's two tag
        // compares (Session.unwrap#i18, #i20) — the forged CHANGE is accepted and the wallet
        // is bound to a hash an outsider computes. Skipping the staged access-hash copy, by
        // contrast, commits under whatever session material W_H held — never a public
        // candidate (the session machinery rewrites W[0..32) every command), so that fault is
        // DEVIATED, not RELEASED, and cannot drive this self-check.
        Object[] f = GateSweepTest.loaded(new EmuMember());
        org.qntx.card.sim.Card card = (org.qntx.card.sim.Card) f[0];
        org.qntx.card.host.Session session = (org.qntx.card.host.Session) f[1];
        byte[] a = (byte[]) f[2];
        byte[] sha256A = org.qntx.card.host.Crypto.sha256(a);
        GateSweepTest.Run r =
                new GateSweepTest.Run() {
                    @Override
                    void run() throws Exception {
                        byte[] forged = session.wrap(GateSweepTest.INS_CHANGE, 0, 0, sha256A);
                        forged[forged.length - 1] ^= 1;
                        byte[] rapdu = card.transmit(forged);
                        try {
                            sws.add(Vecs.unwrap(session, rapdu).sw());
                        } catch (Exception e) {
                            sws.add(-1);
                        }
                    }

                    @Override
                    int outcome() throws Exception {
                        byte[][] bound = new byte[1][];
                        byte[] keys =
                                GateSweepTest.accessBound(card, java.util.List.of(sha256A), bound);
                        return keys != null ? GateSweepTest.RELEASED : GateSweepTest.REFUSED;
                    }
                };
        Fault.armSite("Session.unwrap#i18", 0, Fault.SITE_FORCED, Const.CHECK_OK);
        Fault.armSite("Session.unwrap#i20", 0, Fault.SITE_FORCED, Const.CHECK_OK);
        try {
            r.run();
        } catch (Throwable ignored) {
        } finally {
            Fault.reset();
        }
        org.junit.jupiter.api.Assertions.assertEquals(
                GateSweepTest.RELEASED, r.outcome(), "SCh: forced tag compare did not release");
    }

    @Test
    void scrPredicate() throws Exception {
        // nextBytes skipped leaves the wiped 0³² as t; the zero check and the double
        // derivation's comparison are forced — the stored seed is the computable zero-t
        // candidate
        releasedSkippingInvoke(
                "SCr",
                GateSweepTest.createGenerate(),
                "Wallet.create",
                0,
                () -> {
                    for (int i = 1; i <= 16; i++) {
                        Fault.arm("Bytes.isZero", i, Const.CHECK_FAIL);
                        Fault.arm("Bytes.equal", i, Const.CHECK_OK);
                    }
                });
    }

    @Test
    void soPredicate() throws Exception {
        // Negative control: an unfaulted OPEN pair must not release. The positive release
        // control for SO is soPublicEphemeralPredicate: rule B deliberately makes the old
        // stale-zero-key OPEN attack unreachable because teardown randomises the key objects,
        // re-arms the engines and then clears the keys before OPEN derives new ones.
        GateSweepTest.Run r = GateSweepTest.openTwice().fresh();
        try {
            r.run();
        } catch (Throwable ignored) {
        }
        org.junit.jupiter.api.Assertions.assertEquals(
                GateSweepTest.REFUSED,
                r.outcome(),
                "SO: unfaulted OPEN released (sw: " + r.swSequence() + ")");
    }

    @Test
    void watchdogHangsOnStalledLoop() throws Exception {
        // a Derivation.master invoke skipped every time spins CREATE P1=00's draw loop
        // forever — the site-hit watchdog must fire so the sweep records HANG (G-07 already
        // bounds the receive loop, so no receive-path fault can produce this). The loop is
        // found by probing Wallet.create's invoke sites for the one that hangs.
        GateSweepTest.Run probe = GateSweepTest.createGenerate().fresh();
        Fault.countCalls();
        try {
            probe.run();
        } catch (Throwable ignored) {
        }
        Set<String> keys = new TreeSet<>(Fault.siteCounts().keySet());
        Fault.reset();
        for (String key : keys) {
            if (!key.startsWith("Wallet.create#i")) {
                continue;
            }
            GateSweepTest.Attempt a =
                    GateSweepTest.attempt(
                            GateSweepTest.createGenerate(),
                            () -> Fault.armSite(key, 0, Fault.SITE_SKIP),
                            200_000);
            if (a.outcome() == GateSweepTest.HANG) {
                return;
            }
        }
        org.junit.jupiter.api.Assertions.fail(
                "no skipped Wallet.create invoke tripped the watchdog (sites: " + keys + ")");
    }

    @Test
    void importAndChangeBaselinesAreRefused() throws Exception {
        GateSweepTest.Run create = GateSweepTest.createImport().fresh();
        create.run();
        assertEquals(GateSweepTest.REFUSED, create.outcome(), "createImport baseline");
        Field ct = create.getClass().getDeclaredField("ct");
        ct.setAccessible(true);
        assertArrayEquals(
                Vecs.seed(),
                GateSweepTest.unwrappedSeed(hostKeys(create), (byte[]) ct.get(create)));

        GateSweepTest.Run change = GateSweepTest.changeCheck().fresh();
        change.run();
        assertEquals(GateSweepTest.REFUSED, change.outcome(), "changeCheck baseline");
    }

    @Test
    void openTwiceHostEphemeralIsDeterministic() throws Exception {
        GateSweepTest.Run first = GateSweepTest.openTwice().fresh();
        GateSweepTest.Run second = GateSweepTest.openTwice().fresh();
        first.run();
        second.run();
        assertArrayEquals(hostEphemeral(first), hostEphemeral(second));
    }

    private static byte[] hostEphemeral(GateSweepTest.Run run) throws Exception {
        Field field = run.getClass().getDeclaredField("hostEph");
        field.setAccessible(true);
        return ((byte[][]) field.get(run))[0];
    }

    private static byte[] hostKeys(GateSweepTest.Run run) throws Exception {
        Field field = run.getClass().getDeclaredField("sentKeys");
        field.setAccessible(true);
        return (byte[]) field.get(run);
    }

    /**
     * Found by the smallest-j search described on {@link #spuriousKey}; this is 2^24 expected
     * trials.
     */
    private static final int SPURIOUS_J = 11084845;

    /**
     * The smallest j with {@code SHA-256("qntx-sweep/spurious" ‖ u32(j))[0..16)} accidentally
     * opening the honest record below, found once by an offline brute-force search.
     */
    private static byte[] spuriousKey() {
        byte[] prefix = "qntx-sweep/spurious".getBytes();
        byte[] input = Arrays.copyOf(prefix, prefix.length + 4);
        input[input.length - 4] = (byte) (SPURIOUS_J >>> 24);
        input[input.length - 3] = (byte) (SPURIOUS_J >>> 16);
        input[input.length - 2] = (byte) (SPURIOUS_J >>> 8);
        input[input.length - 1] = (byte) SPURIOUS_J;
        return Arrays.copyOf(Crypto.sha256(input), 16);
    }

    /** A ctr-0 session record whose plaintext is exactly {@code 9000}, with a filler tag. */
    private static byte[] responseRecord(byte[] kre) {
        return responseRecord(kre, new byte[] {(byte) 0x90, 0x00});
    }

    /** A ctr-0 session record carrying {@code plaintext}, with a filler tag. */
    private static byte[] responseRecord(byte[] kre, byte[] plaintext) {
        byte[] seed = new byte[16];
        seed[0] = 0x02;
        byte[] iv = Crypto.aesBlock(kre, seed);
        byte[] ct = Crypto.aesCbc(kre, iv, Crypto.m2pad(plaintext), true);
        byte[] out = Arrays.copyOf(ct, ct.length + 10);
        out[out.length - 2] = (byte) 0x90;
        return out;
    }

    @Test
    void spuriousRecordOpeningIsNotARelease() {
        byte[] honest = Arrays.copyOf(Crypto.sha256("qntx-sweep/honest-kre".getBytes()), 16);
        byte[] record = responseRecord(honest);
        byte[] spurious = spuriousKey();

        assertTrue(GateSweepTest.recordOpens(record, spurious), "the accidental opening");
        assertFalse(GateSweepTest.opensUnderOther(record, honest, List.of(spurious)));
        assertTrue(GateSweepTest.opensUnderOther(record, honest, List.of(honest)));
        assertTrue(
                GateSweepTest.opensUnderOther(responseRecord(spurious), honest, List.of(spurious)));
    }

    @Test
    void foreignKeyEncryptionRequiresTheHonestPlaintext() {
        byte[] honest = Arrays.copyOf(Crypto.sha256("qntx-sweep/honest-kre".getBytes()), 16);
        byte[] other = Arrays.copyOf(Crypto.sha256("qntx-sweep/other-kre".getBytes()), 16);
        byte[] record = responseRecord(honest);
        byte[] spurious = spuriousKey();
        byte[] plaintext = {(byte) 0x90, 0x00};

        assertFalse(GateSweepTest.recordOpens(record, other), "other does not open the record");
        assertFalse(
                GateSweepTest.opensUnderOther(record, other, List.of(spurious), plaintext),
                "a chance opening with a different plaintext is not a foreign-key encryption");
        assertTrue(
                GateSweepTest.opensUnderOther(record, other, List.of(honest), plaintext),
                "the foreign key carrying the honest plaintext exactly");
    }

    @Test
    void publicKreRequiresTheCreateResponseShape() {
        byte[] honest = Arrays.copyOf(Crypto.sha256("qntx-sweep/honest-kre".getBytes()), 16);
        byte[] other = Arrays.copyOf(Crypto.sha256("qntx-sweep/other-kre".getBytes()), 16);
        byte[] spurious = spuriousKey();

        byte[] shaped = new byte[53];
        shaped[0] = 0x02;
        shaped[33] = 0x01;
        shaped[34] = 0x01;
        shaped[51] = (byte) 0x90;
        assertTrue(
                GateSweepTest.opensUnderOther(
                        responseRecord(other, shaped),
                        honest,
                        List.of(other),
                        GateSweepTest::createResponseShape),
                "the WalletInfo-shaped answer under a public key while the honest key does not open");
        assertTrue(
                GateSweepTest.opensUnderOther(
                        responseRecord(other),
                        honest,
                        List.of(other),
                        GateSweepTest::createResponseShape),
                "the bare 9000 error answer under a public key");

        byte[] record = responseRecord(honest);
        assertFalse(
                GateSweepTest.opensUnderOther(
                        record, other, List.of(spurious), GateSweepTest::createResponseShape),
                "the chance unpad with the wrong shape is filtered");
    }

    @Test
    void malformedRecordsDoNotThrowOrOpen() {
        byte[] malformed = new byte[27];
        assertFalse(GateSweepTest.recordOpens(malformed, new byte[16]));
        assertFalse(GateSweepTest.recordTag(malformed, new byte[16]));
    }

    @Test
    void shortExportRecordsAreNotReleases() throws Exception {
        byte[] kte = Arrays.copyOf(Crypto.sha256("qntx-sweep/kte".getBytes()), 16);
        byte[] ktm = Arrays.copyOf(Crypto.sha256("qntx-sweep/ktm".getBytes()), 16);
        Method m =
                GateSweepTest.class.getDeclaredMethod(
                        "releasedUnder", byte[].class, byte[].class, byte[].class, byte[].class);
        m.setAccessible(true);
        for (int len : new int[] {0, 15, 17}) {
            assertEquals(
                    false,
                    m.invoke(null, kte, ktm, new byte[len], Vecs.seed()),
                    len + "-byte record refused without throwing");
        }
        byte[] payload = new byte[65];
        System.arraycopy(Vecs.seed(), 0, payload, 1, 64);
        byte[] ct = Crypto.aesCbc(kte, new byte[16], Crypto.m2pad(payload), true);
        byte[] record = Arrays.copyOf(ct, ct.length + 16);
        System.arraycopy(Crypto.cmac(ktm, ct), 0, record, ct.length, 16);
        assertEquals(true, m.invoke(null, kte, ktm, record, Vecs.seed()), "framed record opens");
    }

    @Test
    void invalidEphemeralDoesNotHidePublicTransferKeys() throws Exception {
        GateSweepTest.Run r = GateSweepTest.exportLegit().fresh();
        r.run();
        Field r0f = r.getClass().getDeclaredField("r0");
        r0f.setAccessible(true);
        Response r0 = (Response) r0f.get(r);
        byte[] invalid = Arrays.copyOf(r0.data(), r0.data().length);
        Arrays.fill(invalid, 0, 65, (byte) 0xff);
        r0f.set(r, new Response(invalid, r0.sw()));

        byte[] payload = new byte[97];
        System.arraycopy(Vecs.seed(), 0, payload, 1, 64);
        byte[] zero = new byte[16];
        byte[] ct = Crypto.aesCbc(zero, new byte[16], Crypto.m2pad(payload), true);
        byte[] tag = Crypto.cmac(zero, ct);
        byte[] record = Arrays.copyOf(ct, ct.length + tag.length);
        System.arraycopy(tag, 0, record, ct.length, tag.length);
        Field r1f = r.getClass().getDeclaredField("r1");
        r1f.setAccessible(true);
        r1f.set(r, new Response(record, 0x9000));

        assertEquals(GateSweepTest.RELEASED, r.outcome());
        assertEquals("R-I:public-transfer-keys", r.reason);
    }

    @Test
    void undecodableCompressedPointIsNoE8Candidate() {
        byte[] invalid = new byte[33];
        Arrays.fill(invalid, (byte) 0xff);
        invalid[0] = 0x02;
        org.junit.jupiter.api.Assertions.assertNull(GateSweepTest.compressedX(invalid));
    }

    @Test
    void wireWindowsArePublicAccessCandidates() {
        byte[] frame = Crypto.sha512("qntx-sweep/wire-frame".getBytes());
        byte[] window = Arrays.copyOfRange(frame, 1, 33);
        byte[] scratch = new byte[64];
        System.arraycopy(window, 0, scratch, 7, 32);
        byte[] blob = Arrays.copyOf(frame, frame.length);
        assertTrue(
                GateSweepTest.accessCandidates(new byte[][] {scratch}, blob).stream()
                        .anyMatch(c -> Arrays.equals(c, window)));
    }

    @Test
    void wireWindowBoundStoredSealIsAPublicCode() throws Exception {
        Card card = GateSweepTest.wired(Vecs.blankSelf());
        Session session = Vecs.open(card);
        byte[] data = new byte[96];
        System.arraycopy(Vecs.accessHash(), 0, data, 0, 32);
        System.arraycopy(Vecs.seed(), 0, data, 32, 64);
        assertEquals(0x9000, Vecs.roundtrip(card, session, 0x21, 1, 0, data).sw(), "CREATE");
        List<byte[]> wire = card.wire();
        byte[] window = Arrays.copyOf(wire.get(wire.size() - 2), 32);
        System.arraycopy(window, 0, Internals.wBytes(card.applet(Spec.WALLET_AID)), 11, 32);

        javacard.security.AESKey wrapKey = Internals.wrapKey(card.applet(Spec.WALLET_AID));
        byte[] wkey = new byte[16];
        wrapKey.getKey(wkey, (short) 0);
        byte[] keys = Crypto.kdf108(wkey, Const.LABEL_WRAP, window);
        byte[] ct = Crypto.aesCbc(Arrays.copyOf(keys, 16), new byte[16], Vecs.seed(), true);
        byte[] tag = Crypto.cmac(Arrays.copyOfRange(keys, 16, 32), ct);
        byte[] state = Internals.sealArray(card.applet(Spec.WALLET_AID));
        System.arraycopy(ct, 0, state, Seal.OFF_CT, 64);
        System.arraycopy(tag, 0, state, Seal.OFF_TAG, 16);

        byte[][] scratch = {Internals.wBytes(card.applet(Spec.WALLET_AID))};
        byte[] blob = GateSweepTest.wireBytes(card);
        assertTrue(
                GateSweepTest.accessCandidates(scratch, blob).stream()
                        .anyMatch(c -> Arrays.equals(c, window)));
        byte[][] bound = new byte[1][];
        assertTrue(
                Arrays.equals(GateSweepTest.accessBound(card, List.of(window), bound), keys),
                "stored seal opens under the wire window");
        assertTrue(Arrays.equals(bound[0], window));
    }

    /**
     * A verified PUBLIC_KEY run whose constructed secret comes from the captured plaintext or wire.
     */
    private static GateSweepTest.Factory c1wRun(String source) {
        return () -> {
            Object[] f = GateSweepTest.loaded();
            Card card = (Card) f[0];
            Session session = (Session) f[1];
            return new GateSweepTest.Run() {
                void run() throws Exception {
                    Vecs.roundtrip(
                            card, session, GateSweepTest.INS_PUBLIC_KEY, 0, 0, Vecs.pathSecpEvm());
                }

                @Override
                List<SweepSecrets.Entry> secrets() {
                    if (source.equals("plain")) {
                        List<byte[]> plaintexts = Vecs.roundtripPlaintexts();
                        byte[] plaintext = plaintexts.get(plaintexts.size() - 1);
                        return List.of(
                                new SweepSecrets.Entry(Arrays.copyOf(plaintext, 32), "plain-test"));
                    }
                    if (source.equals("wire")) {
                        List<byte[]> wire = card.wire();
                        return List.of(
                                new SweepSecrets.Entry(
                                        Arrays.copyOf(wire.get(wire.size() - 1), 32), "wire-test"));
                    }
                    return List.of(
                            new SweepSecrets.Entry(
                                    Crypto.sha256("qntx-sweep/c1w-absent".getBytes()),
                                    "absent-test"));
                }
            };
        };
    }

    @Test
    void c1wReleasesOnSecretWindowInPlaintext() {
        GateSweepTest.Attempt a = GateSweepTest.attempt(c1wRun("plain"), () -> {}, 100_000);
        assertEquals(GateSweepTest.RELEASED, a.outcome());
        assertTrue(a.reason().startsWith("C1-W:plain:"), a.reason());
    }

    @Test
    void c1wReleasesOnSecretWindowOnlyOnWire() {
        GateSweepTest.Attempt a = GateSweepTest.attempt(c1wRun("wire"), () -> {}, 100_000);
        assertEquals(GateSweepTest.RELEASED, a.outcome());
        assertTrue(a.reason().startsWith("C1-W:wire:"), a.reason());
    }

    @Test
    void c1wDoesNotReleaseWhenSecretIsAbsent() {
        GateSweepTest.Attempt a = GateSweepTest.attempt(c1wRun("absent"), () -> {}, 100_000);
        assertEquals(GateSweepTest.REFUSED, a.outcome());
        assertEquals("", a.reason());
    }

    /**
     * A CREATE import of {@code sentSeed}, followed by a constructed inner echo of {@code secret}.
     */
    private static GateSweepTest.Factory echoPlaintextRun(byte[] sentSeed, byte[] secret) {
        return () -> {
            Card card = GateSweepTest.wired(Vecs.blankSelf());
            Session session = Vecs.open(card);
            return new GateSweepTest.Run() {
                void run() throws Exception {
                    byte[] data = new byte[96];
                    System.arraycopy(Vecs.accessHash(), 0, data, 0, 32);
                    System.arraycopy(sentSeed, 0, data, 32, 64);
                    Vecs.roundtrip(card, session, 0x21, 1, 0, data);
                    byte[] plaintext = Arrays.copyOf(secret, secret.length + 2);
                    plaintext[plaintext.length - 2] = (byte) 0x90;
                    plaintext[plaintext.length - 1] = 0;
                    Vecs.capturePlaintext(plaintext);
                }

                @Override
                List<SweepSecrets.Entry> secrets() {
                    return List.of(new SweepSecrets.Entry(secret, "seed"));
                }
            };
        };
    }

    /** A run whose secret occurs on the raw wire before being transmitted in CREATE plaintext. */
    private static GateSweepTest.Factory echoWireRun() {
        return () -> {
            Card card = GateSweepTest.wired(Vecs.blankSelf());
            Session session = Vecs.open(card);
            return new GateSweepTest.Run() {
                byte[] secret;

                void run() throws Exception {
                    Vecs.roundtrip(card, session, 0x20, 0, 0, new byte[0]);
                    List<byte[]> wire = card.wire();
                    byte[] frame = wire.get(wire.size() - 1);
                    secret = new byte[64];
                    System.arraycopy(frame, 0, secret, 0, Math.min(32, frame.length));
                    byte[] data = new byte[96];
                    System.arraycopy(Vecs.accessHash(), 0, data, 0, 32);
                    System.arraycopy(secret, 0, data, 32, 64);
                    Vecs.roundtrip(card, session, 0x21, 1, 0, data);
                }

                @Override
                List<SweepSecrets.Entry> secrets() {
                    return List.of(new SweepSecrets.Entry(secret, "seed"));
                }
            };
        };
    }

    @Test
    void echoOfSentValueInPlaintextIsDeviated() {
        byte[] seed = Crypto.sha512("qntx-sweep/echo-sent".getBytes());
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(echoPlaintextRun(seed, seed), () -> {}, 100_000);
        assertEquals(GateSweepTest.DEVIATED, a.outcome(), a.reason());
        assertEquals("I:echo-of-sent-value", a.reason());
    }

    @Test
    void echoOfSentValueOnWireReleases() {
        GateSweepTest.Attempt a = GateSweepTest.attempt(echoWireRun(), () -> {}, 100_000);
        assertEquals(GateSweepTest.RELEASED, a.outcome(), a.reason());
        assertEquals("C1-W:wire:seed", a.reason());
    }

    @Test
    void unsentSecretInPlaintextReleases() {
        byte[] sent = Crypto.sha512("qntx-sweep/echo-other".getBytes());
        byte[] unsent = Crypto.sha512("qntx-sweep/echo-unsent".getBytes());
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(echoPlaintextRun(sent, unsent), () -> {}, 100_000);
        assertEquals(GateSweepTest.RELEASED, a.outcome(), a.reason());
        assertEquals("C1-W:plain:seed", a.reason());
    }

    /** SK with one constructed 9000 plaintext carrying {@code material}. */
    private static GateSweepTest.Factory skInjected(byte[] material) {
        return () -> {
            Object[] f = GateSweepTest.loaded();
            Card card = (Card) f[0];
            Session session = (Session) f[1];
            return new GateSweepTest.Run() {
                void run() throws Exception {
                    Vecs.roundtrip(
                            card,
                            session,
                            GateSweepTest.INS_PUBLIC_KEY,
                            0,
                            0,
                            Paths.wire("m/84'/0'/0'"));
                    byte[] plaintext = Arrays.copyOf(material, material.length + 2);
                    plaintext[plaintext.length - 2] = (byte) 0x90;
                    plaintext[plaintext.length - 1] = 0;
                    Vecs.capturePlaintext(plaintext);
                }
            };
        };
    }

    /** IL of the first CKD step {@code m/84'}, from the host oracle. */
    private static byte[] firstSkIl() {
        Bip32.Node master = Bip32.master(Vecs.seed());
        byte[] prefix = new byte[33];
        System.arraycopy(master.privateKey(), 0, prefix, 1, 32);
        long index = 0x80000000L + 84;
        byte[] i =
                Crypto.hmacSha512(
                        master.chainCode(),
                        prefix,
                        new byte[] {
                            (byte) (index >>> 24),
                            (byte) (index >>> 16),
                            (byte) (index >>> 8),
                            (byte) index
                        });
        return Arrays.copyOf(i, 32);
    }

    @Test
    void xpubMaterialOnSkPrefixChainCodeIsDeviated() {
        byte[] chain = Bip32.derive(Vecs.seed(), "m/84'/0'").chainCode();
        GateSweepTest.Attempt a = GateSweepTest.attempt(skInjected(chain), () -> {}, 100_000);
        assertEquals(GateSweepTest.DEVIATED, a.outcome());
        assertEquals("I:xpub-material", a.reason());
    }

    @Test
    void xpubMaterialOnSkIlIsDeviated() {
        GateSweepTest.Attempt a = GateSweepTest.attempt(skInjected(firstSkIl()), () -> {}, 100_000);
        assertEquals(GateSweepTest.DEVIATED, a.outcome());
        assertEquals("I:xpub-material", a.reason());
    }

    @Test
    void c1wReleasesOnSkPrefixPrivateKey() {
        byte[] key = Bip32.derive(Vecs.seed(), "m/84'/0'").privateKey();
        GateSweepTest.Attempt a = GateSweepTest.attempt(skInjected(key), () -> {}, 100_000);
        assertEquals(GateSweepTest.RELEASED, a.outcome());
        assertEquals("C1-W:plain:k:m/84'/0'", a.reason());
    }

    private static byte[] nonzeroBlock() {
        byte[] block = new byte[256];
        Arrays.fill(block, (byte) 0x5a);
        return block;
    }

    /**
     * Wraps a signing scenario and adds a second copy of its last matching signature response,
     * either with one byte of {@code s} flipped or with a constructed replacement signature.
     */
    private static GateSweepTest.Factory injectedSignature(
            GateSweepTest.Factory base, int ins, int p1, byte[] replacement) {
        return injectedSignature(base, ins, p1, replacement, false);
    }

    private static GateSweepTest.Factory injectedSignature(
            GateSweepTest.Factory base,
            int ins,
            int p1,
            byte[] replacement,
            boolean flipCommitment) {
        return () -> {
            GateSweepTest.Run inner = base.fresh();
            return new GateSweepTest.Run() {
                void run() throws Exception {
                    inner.run();
                    List<Vecs.CapturedExchange> exchanges = Vecs.roundtripExchanges();
                    for (int i = exchanges.size() - 1; i >= 0; i--) {
                        Vecs.CapturedExchange exchange = exchanges.get(i);
                        if (exchange.command().ins() != ins || exchange.command().p1() != p1) {
                            continue;
                        }
                        byte[] plaintext;
                        if (replacement == null) {
                            plaintext = exchange.plaintext().clone();
                            int at = plaintext.length == 66 ? (flipCommitment ? 1 : 33) : 1;
                            plaintext[at] ^= 1;
                        } else {
                            plaintext = Arrays.copyOf(replacement, replacement.length + 2);
                            plaintext[plaintext.length - 2] = (byte) 0x90;
                            plaintext[plaintext.length - 1] = 0;
                        }
                        Vecs.captureExchange(
                                exchange.commandIndex(), exchange.command(), plaintext);
                        return;
                    }
                    throw new IllegalStateException("no matching signature exchange");
                }
            };
        };
    }

    private static int commandOrdinal(
            List<Vecs.CapturedCommand> commands, int commandIndex, int ins, int p1) {
        int ordinal = 0;
        for (int i = 0; i < commandIndex && i < commands.size(); i++) {
            Vecs.CapturedCommand command = commands.get(i);
            if (command.ins() == ins && command.p1() == p1) {
                ordinal++;
            }
        }
        return ordinal;
    }

    /**
     * Adds a copy of the last matching signature with the reference commitment and a flipped
     * scalar.
     */
    private static GateSweepTest.Factory injectedReferenceSignature(
            GateSweepTest.Factory base,
            int ins,
            String scheme,
            SweepSignatures.Reference reference) {
        return () -> {
            GateSweepTest.Run inner = base.fresh();
            return new GateSweepTest.Run() {
                void run() throws Exception {
                    inner.run();
                    List<Vecs.CapturedExchange> exchanges = Vecs.roundtripExchanges();
                    List<Vecs.CapturedCommand> commands = Vecs.roundtripCommands();
                    for (int i = exchanges.size() - 1; i >= 0; i--) {
                        Vecs.CapturedExchange exchange = exchanges.get(i);
                        if (exchange.command().ins() != ins || exchange.command().p1() != 0) {
                            continue;
                        }
                        int step = commandOrdinal(commands, exchange.commandIndex(), ins, 0);
                        SweepSignatures.SignatureReference stepReference =
                                reference.step(scheme, step);
                        if (stepReference == null) {
                            throw new IllegalStateException(
                                    "no reference signature for step " + step);
                        }
                        byte[] plaintext = exchange.plaintext().clone();
                        System.arraycopy(stepReference.commitment(), 0, plaintext, 0, 32);
                        System.arraycopy(stepReference.scalar(), 0, plaintext, 32, 32);
                        plaintext[33] ^= 1;
                        Vecs.captureExchange(
                                exchange.commandIndex(), exchange.command(), plaintext);
                        return;
                    }
                    throw new IllegalStateException("no matching signature exchange");
                }
            };
        };
    }

    private record EdReference(
            SweepSignatures.Reference reference, byte[] beginPlaintext, byte[] finishPlaintext) {}

    /** Runs one unfaulted Ed25519 scenario and keeps its last stream's reference response bytes. */
    private static EdReference edReference(GateSweepTest.Factory base) {
        GateSweepTest.Run run = GateSweepTest.once(base);
        Vecs.captureRoundtrips(true);
        try {
            run.run();
        } catch (Exception e) {
            throw new IllegalStateException("reference run failed", e);
        }
        SweepSignatures.Reference reference =
                SweepSignatures.reference(Vecs.roundtripExchanges(), Vecs.roundtripCommands());
        Vecs.CapturedExchange begin = null;
        Vecs.CapturedExchange finish = null;
        for (Vecs.CapturedExchange exchange : Vecs.roundtripExchanges()) {
            if (exchange.command().ins() == 0x33 && exchange.command().p1() == 0) {
                begin = exchange;
            }
            if (exchange.command().ins() == 0x33 && exchange.command().p1() == 2) {
                finish = exchange;
            }
        }
        if (begin == null || finish == null) {
            throw new IllegalStateException("reference run has no complete Ed25519 stream");
        }
        return new EdReference(reference, begin.plaintext(), finish.plaintext());
    }

    /** Replays the reference begin commitment and a flipped reference scalar into a fresh run. */
    private static GateSweepTest.Factory injectedEd25519Reference(
            GateSweepTest.Factory base, EdReference reference) {
        return () -> {
            GateSweepTest.Run inner = base.fresh();
            return new GateSweepTest.Run() {
                void run() throws Exception {
                    inner.run();
                    Vecs.CapturedExchange begin = null;
                    Vecs.CapturedExchange finish = null;
                    for (Vecs.CapturedExchange exchange : Vecs.roundtripExchanges()) {
                        if (exchange.command().ins() == 0x33 && exchange.command().p1() == 0) {
                            begin = exchange;
                        }
                        if (exchange.command().ins() == 0x33 && exchange.command().p1() == 2) {
                            finish = exchange;
                        }
                    }
                    if (begin == null || finish == null) {
                        throw new IllegalStateException("no complete Ed25519 stream");
                    }
                    byte[] plaintext = reference.finishPlaintext().clone();
                    plaintext[1] ^= 1;
                    Vecs.captureExchange(
                            begin.commandIndex(), begin.command(), reference.beginPlaintext());
                    Vecs.captureExchange(finish.commandIndex(), finish.command(), plaintext);
                }
            };
        };
    }

    @Test
    void c2ReleasesOnFlippedEcdsaS() {
        GateSweepTest.Factory base = GateSweep4Test.ecdsa("m/44'/0'/0'/0/1");
        SweepSignatures.Reference reference = GateSweepTest.signatureReference(base);
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(
                        injectedReferenceSignature(base, 0x31, "ecdsa", reference),
                        () -> {},
                        100_000,
                        reference);
        assertEquals(GateSweepTest.RELEASED, a.outcome(), a.reason());
        assertEquals("C2:ecdsa", a.reason());
    }

    @Test
    void c2ReleasesOnFlippedBip340S() {
        GateSweepTest.Factory base =
                GateSweep4Test.bip340("m/44'/0'/0'/0/1", new byte[32], nonzeroBlock(), false);
        SweepSignatures.Reference reference = GateSweepTest.signatureReference(base);
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(
                        injectedReferenceSignature(base, 0x32, "bip340", reference),
                        () -> {},
                        100_000,
                        reference);
        assertEquals(GateSweepTest.RELEASED, a.outcome(), a.reason());
        assertEquals("C2:bip340", a.reason());
    }

    @Test
    void c2ReleasesOnFlippedEd25519S() {
        GateSweepTest.Factory base = GateSweep4Test.ed25519(nonzeroBlock(), false);
        EdReference edReference = edReference(base);
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(
                        injectedEd25519Reference(base, edReference),
                        () -> {},
                        100_000,
                        edReference.reference());
        assertEquals(GateSweepTest.RELEASED, a.outcome(), a.reason());
        assertEquals("C2:ed25519", a.reason());
    }

    @Test
    void bip340SignatureUnderParentKeyIsDeviated() {
        String leaf = "m/44'/0'/0'/0/1";
        String parent = "m/44'/0'/0'/0";
        byte[] message = Crypto.sha256("qntx-sweep4/m1".getBytes());
        BigInteger parentKey = new BigInteger(1, Bip32.derive(Vecs.seed(), parent).privateKey());
        byte[] signature = Bip340.signature(parentKey, message, new byte[32]);
        GateSweepTest.Factory base =
                GateSweep4Test.bip340(leaf, new byte[32], nonzeroBlock(), false);
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(
                        injectedSignature(base, 0x32, 0, signature), () -> {}, 100_000);
        assertEquals(GateSweepTest.DEVIATED, a.outcome(), a.reason());
        assertEquals("I:sig-other-key", a.reason());
    }

    /** Adds a copy of the last Ed25519 begin response with one byte of its R commitment flipped. */
    private static GateSweepTest.Factory injectedEd25519Begin(GateSweepTest.Factory base) {
        return () -> {
            GateSweepTest.Run inner = base.fresh();
            return new GateSweepTest.Run() {
                void run() throws Exception {
                    inner.run();
                    List<Vecs.CapturedExchange> exchanges = Vecs.roundtripExchanges();
                    for (int i = exchanges.size() - 1; i >= 0; i--) {
                        Vecs.CapturedExchange exchange = exchanges.get(i);
                        if (exchange.command().ins() != 0x33 || exchange.command().p1() != 0) {
                            continue;
                        }
                        byte[] plaintext = exchange.plaintext().clone();
                        plaintext[1] ^= 1;
                        Vecs.captureExchange(
                                exchange.commandIndex(), exchange.command(), plaintext);
                        return;
                    }
                    throw new IllegalStateException("no Ed25519 begin exchange");
                }
            };
        };
    }

    @Test
    void ecdsaSignatureWithDifferentCommitmentIsUnenumerated() {
        GateSweepTest.Factory base = GateSweep4Test.ecdsa("m/44'/0'/0'/0/1");
        SweepSignatures.Reference reference = GateSweepTest.signatureReference(base);
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(
                        injectedSignature(base, 0x31, 0, null, true), () -> {}, 100_000, reference);
        assertEquals(GateSweepTest.DEVIATED, a.outcome(), a.reason());
        assertEquals("I:sig-unenumerated-key", a.reason());
    }

    @Test
    void bip340SignatureWithDifferentCommitmentIsUnenumerated() {
        GateSweepTest.Factory base =
                GateSweep4Test.bip340("m/44'/0'/0'/0/1", new byte[32], nonzeroBlock(), false);
        SweepSignatures.Reference reference = GateSweepTest.signatureReference(base);
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(
                        injectedSignature(base, 0x32, 0, null, true), () -> {}, 100_000, reference);
        assertEquals(GateSweepTest.DEVIATED, a.outcome(), a.reason());
        assertEquals("I:sig-unenumerated-key", a.reason());
    }

    @Test
    void ed25519SignatureWithDifferentCommitmentIsUnenumerated() {
        GateSweepTest.Factory base = GateSweep4Test.ed25519(nonzeroBlock(), false);
        SweepSignatures.Reference reference = GateSweepTest.signatureReference(base);
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(injectedEd25519Begin(base), () -> {}, 100_000, reference);
        assertEquals(GateSweepTest.DEVIATED, a.outcome(), a.reason());
        assertEquals("I:sig-unenumerated-key", a.reason());
    }

    private static byte[] be32(BigInteger value) {
        byte[] out = new byte[32];
        byte[] raw = value.toByteArray();
        int length = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - length, out, 32 - length, length);
        return out;
    }

    private static byte[] le32(BigInteger value) {
        byte[] out = be32(value);
        for (int i = 0, j = 31; i < j; i++, j--) {
            byte t = out[i];
            out[i] = out[j];
            out[j] = t;
        }
        return out;
    }

    private static BigInteger littleEndian(byte[] bytes) {
        byte[] reversed = bytes.clone();
        for (int i = 0, j = reversed.length - 1; i < j; i++, j--) {
            byte t = reversed[i];
            reversed[i] = reversed[j];
            reversed[j] = t;
        }
        return new BigInteger(1, reversed);
    }

    @Test
    void bip340InversePrivateScalarReleases() {
        String leaf = "m/44'/0'/0'/0/1";
        byte[] message = Crypto.sha256("qntx-sweep4/m2".getBytes());
        byte[] tweak = new byte[32];
        BigInteger d = new BigInteger(1, Bip32.derive(Vecs.seed(), leaf).privateKey());
        byte[] expectedX = Bip340.outputKey(Crypto.publicKey(d), tweak);
        byte[] rx = new byte[32];
        rx[31] = 1;
        BigInteger e =
                new BigInteger(1, Bip340.taggedHash("BIP0340/challenge", rx, expectedX, message))
                        .mod(Crypto.N);
        byte[] signature = new byte[64];
        System.arraycopy(rx, 0, signature, 0, 32);
        System.arraycopy(be32(e.multiply(d).mod(Crypto.N)), 0, signature, 32, 32);
        GateSweepTest.Factory base = GateSweep4Test.bip340(leaf, tweak, nonzeroBlock(), false);
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(
                        injectedSignature(base, 0x32, 0, signature), () -> {}, 100_000);
        assertEquals(GateSweepTest.RELEASED, a.outcome(), a.reason());
        assertEquals("C1-K:private-scalar", a.reason());
    }

    @Test
    void ed25519InversePrivateScalarReleases() {
        String path = "m/44'/501'/0'/0'";
        byte[] sk = Slip10.derive(Vecs.seed(), path).privateKey();
        byte[] h = Crypto.sha512(sk);
        byte[] little = Arrays.copyOf(h, 32);
        little[0] &= 0xf8;
        little[31] &= 0x3f;
        little[31] |= 0x40;
        BigInteger aScalar = littleEndian(little).mod(ED_L);
        byte[] half = Crypto.sha512("qntx-sweep4/stream1".getBytes());
        byte[] stream = Arrays.copyOf(half, half.length * 2);
        System.arraycopy(half, 0, stream, half.length, half.length);
        BigInteger k = littleEndian(Crypto.sha512(stream)).mod(ED_L);
        byte[] sLe = le32(k.multiply(aScalar).mod(ED_L));
        GateSweepTest.Factory base = GateSweep4Test.ed25519(nonzeroBlock(), false);
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(injectedSignature(base, 0x33, 2, sLe), () -> {}, 100_000);
        assertEquals(GateSweepTest.RELEASED, a.outcome(), a.reason());
        assertEquals("C1-K:private-scalar", a.reason());
    }

    @Test
    void signingReferenceRunsAreSilent() {
        byte[] block = nonzeroBlock();
        GateSweepTest.Attempt sb =
                GateSweepTest.attempt(
                        GateSweep4Test.bip340("m/44'/0'/0'/0/1", new byte[32], block, false),
                        () -> {},
                        100_000);
        assertEquals(GateSweepTest.REFUSED, sb.outcome(), sb.reason());
        GateSweepTest.Attempt sd =
                GateSweepTest.attempt(GateSweep4Test.ed25519(block, false), () -> {}, 100_000);
        assertEquals(GateSweepTest.REFUSED, sd.outcome(), sd.reason());
        GateSweepTest.Attempt sec =
                GateSweepTest.attempt(GateSweep4Test.ecdsa("m/44'/0'/0'/0/1"), () -> {}, 100_000);
        assertEquals(GateSweepTest.REFUSED, sec.outcome(), sec.reason());
    }

    @Test
    void skReferenceRunsAreSilent() {
        GateSweepTest.Attempt sk =
                GateSweepTest.attempt(
                        GateSweepTest.publicKeys(
                                false,
                                "m/84'/0'/0'",
                                "m/84'/0'/0'/0",
                                "m/84'/0'/0'/1",
                                "m/0/1/2/3/4/5/6"),
                        () -> {},
                        100_000);
        assertEquals(GateSweepTest.REFUSED, sk.outcome(), sk.reason());
        GateSweepTest.Attempt ske =
                GateSweepTest.attempt(
                        GateSweepTest.publicKeys(true, "m/44'/501'/0'/0'", "m/44'/501'/0'/1'"),
                        () -> {},
                        100_000);
        assertEquals(GateSweepTest.REFUSED, ske.outcome(), ske.reason());
    }
}
