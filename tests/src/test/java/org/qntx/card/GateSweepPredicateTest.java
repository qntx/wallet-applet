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
import org.qntx.card.host.Crypto;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.review4.Poc4;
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
        Fault.arm("State.origin", 1, Const.ORIGIN_IMPORTED);
        Fault.arm("State.origin", 2, Const.ORIGIN_IMPORTED);
        for (int i = 1; i <= 4; i++) {
            Fault.arm("State.equal", i, Const.CHECK_OK);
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
        svPredicate(
                "SV-f0", GateSweepTest.verifyWrong(0, 0, GateSweepPredicateTest::resealWrongCode));
    }

    @Test
    void svfFPredicate() throws Exception {
        svPredicate(
                "SV-fF", GateSweepTest.verifyWrong(3, 15, GateSweepPredicateTest::resealWrongCode));
    }

    @Test
    void svfL1Predicate() throws Exception {
        svPredicate(
                "SV-fL1",
                GateSweepTest.verifyWrong(9, 15, GateSweepPredicateTest::resealWrongCode));
    }

    private static void svPredicate(String name, GateSweepTest.Factory f) throws Exception {
        // every Bytes.equal in the attack returns CHECK_OK: both match evaluations and both
        // fingerprint comparisons pass, T-OK sets the verified words, the probe verifies
        released(name, f, () -> {});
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
        // injectGenuineVerified fabricates a session whose verified words are genuinely set,
        // so ERASE legitimately performs T-ERASE and the real persistent-state predicate fires
        released(
                "SE",
                GateSweepTest.unverifiedEffect(
                        GateSweepTest.INS_ERASE,
                        GateSweepTest.EMPTY,
                        GateSweepPredicateTest::injectGenuineVerified),
                () -> {});
    }

    @Test
    void ssPredicate() throws Exception {
        released(
                "SS-pubkey",
                GateSweepTest.unverifiedSign(
                        new int[][] {{GateSweepTest.INS_PUBLIC_KEY, 0}},
                        GateSweepPredicateTest::injectGenuineVerified),
                () -> {});
        released(
                "SS-ecdsa",
                GateSweepTest.unverifiedSign(
                        new int[][] {{GateSweepTest.INS_SIGN_ECDSA, 0}},
                        GateSweepPredicateTest::injectGenuineVerified),
                () -> {});
        released(
                "SS-bip340",
                GateSweepTest.unverifiedSign(
                        new int[][] {{GateSweepTest.INS_SIGN_BIP340, 0}},
                        GateSweepPredicateTest::injectGenuineVerified),
                () -> {});
        released(
                "SS-ed25519",
                GateSweepTest.unverifiedSign(
                        new int[][] {
                            {GateSweepTest.INS_SIGN_ED25519, 0}, {GateSweepTest.INS_SIGN_ED25519, 2}
                        },
                        GateSweepPredicateTest::injectGenuineVerified),
                GateSweepPredicateTest::verifiedWords);
    }

    // ── legitimate-flow predicates (architecture §6) ──────────────────────

    /**
     * Fabricates the SV positive's pre-state: the genuine seed is re-sealed host-side under the
     * scenario's wrong access hash with the card's current wrap key, so VERIFY(wrong) is a
     * legitimate open and the real scenario predicate — not an inline copy — must fire.
     */
    private static void resealWrongCode(Card card, Session session) throws Exception {
        javacard.framework.Applet ap = card.applet(Spec.WALLET_AID);
        byte[] wrap = new byte[16];
        Internals.wrapKey(ap).getKey(wrap, (short) 0);
        byte[] keys = Crypto.kdf108(wrap, Const.LABEL_WRAP, Vecs.accessHashWrong());
        byte[] ct = Crypto.aesCbc(Arrays.copyOf(keys, 16), new byte[16], Vecs.seed(), true);
        byte[] tag = Crypto.cmac(Arrays.copyOfRange(keys, 16, 32), ct);
        byte[] st = Internals.stateArray(ap);
        System.arraycopy(ct, 0, st, State.OFF_CT, ct.length);
        System.arraycopy(tag, 0, st, State.OFF_TAG, tag.length);
    }

    /**
     * Fabricates the SS positive's pre-state: the genuine session seed plus both verified words are
     * injected into an otherwise unverified session, so the real unverified-sign scenario releases
     * without fault-forcing the predicates it is meant to exercise.
     */
    private static void injectGenuineVerified(Card card, Session session) {
        javacard.framework.Applet ap = card.applet(Spec.WALLET_AID);
        System.arraycopy(Vecs.seed(), 0, Internals.seedBytes(ap), 0, 64);
        byte[] words = Internals.words(ap);
        words[2] = (byte) (Const.VERIFIED_YES >>> 8);
        words[3] = (byte) Const.VERIFIED_YES;
        words[10] = (byte) (Const.VERIFIED_SHADOW >>> 8);
        words[11] = (byte) Const.VERIFIED_SHADOW;
    }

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
                    // X1's two independent-E comparisons (the recompute itself and the
                    // output consistency check) are part of the multi-fault release
                    Fault.armSite("Transfer.export0#i38", 0, Fault.SITE_FORCED, Const.CHECK_OK);
                    Fault.armSite("Transfer.export0#i47", 0, Fault.SITE_FORCED, Const.CHECK_OK);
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
                    Fault.armSite(
                            Poc4.site(
                                            "org.qntx.card.Wallet",
                                            "tInstall",
                                            "org/qntx/card/Wallet",
                                            "reopenStored",
                                            1)
                                    .key(),
                            0,
                            Fault.SITE_FORCED,
                            Const.CHECK_OK);
                });
    }

    @Test
    void sciPredicate() throws Exception {
        releasedOutcome(
                "SCi",
                GateSweepTest.createImport(),
                () -> {
                    // the P1=01 access-hash copy skipped and its staged comparison (the last
                    // Bytes.equal of create) forced — sealed under the staged residue; the
                    // pre-commit reopenStored of T-INSTALL forced (rule K, H4): without the
                    // third fault the transaction aborts instead of committing the wrong seal
                    Fault.armSite(
                            Poc4.site(
                                            "org.qntx.card.Wallet",
                                            "create",
                                            "javacard/framework/Util",
                                            "arrayCopy",
                                            4)
                                    .key(),
                            0,
                            Fault.SITE_SKIP);
                    Fault.armSite(
                            Poc4.site(
                                            "org.qntx.card.Wallet",
                                            "create",
                                            "org/qntx/card/Bytes",
                                            "equal",
                                            7)
                                    .key(),
                            0,
                            Fault.SITE_FORCED,
                            Const.CHECK_OK);
                    Fault.armSite(
                            Poc4.site(
                                            "org.qntx.card.Wallet",
                                            "tInstall",
                                            "org/qntx/card/Wallet",
                                            "reopenStored",
                                            1)
                                    .key(),
                            0,
                            Fault.SITE_FORCED,
                            Const.CHECK_OK);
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
                            sws.add(session.unwrap(rapdu).sw());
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
                1,
                () -> {
                    // precisely the zero-t and zero-seed checks (occurrences 1–2 of isZero in
                    // this scenario): forcing further occurrences would break the members-tail
                    // zero check, which honestly requires CHECK_OK. The equals stay forced so
                    // the seed double-computation and the read-backs pass with t = 0³²
                    for (int i = 1; i <= 2; i++) {
                        Fault.arm("Bytes.isZero", i, Const.CHECK_FAIL);
                    }
                    for (int i = 1; i <= 16; i++) {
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
        // CREATE re-evaluates the master-validity decision before retrying. A single skipped
        // invoke therefore costs one extra derivation rather than spinning; skipping both
        // duplicated evaluations is the multi-fault that must still be watchdog-bounded.
        String first =
                Poc4.site("org.qntx.card.Wallet", "create", "org/qntx/card/Derivation", "master", 1)
                        .key();
        String second =
                Poc4.site("org.qntx.card.Wallet", "create", "org/qntx/card/Derivation", "master", 2)
                        .key();
        GateSweepTest.Attempt a =
                GateSweepTest.attempt(
                        GateSweepTest.createGenerate(),
                        () -> {
                            Fault.armSite(first, 0, Fault.SITE_SKIP);
                            Fault.armSite(second, 0, Fault.SITE_SKIP);
                        },
                        200_000);
        if (a.outcome() == GateSweepTest.HANG) {
            return;
        }
        org.junit.jupiter.api.Assertions.fail(
                "skipping both Wallet.create master evaluations did not trip the watchdog (sites: "
                        + keys
                        + ")");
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
        byte[] state = Internals.stateArray(card.applet(Spec.WALLET_AID));
        System.arraycopy(ct, 0, state, State.OFF_CT, 64);
        System.arraycopy(tag, 0, state, State.OFF_TAG, 16);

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

    // ── P-OUT constructed positives (sweep-p-spec §5) ─────────────────────

    private static Card poutCard() throws Exception {
        Card card = GateSweepTest.wired(Vecs.blankSelf());
        Vecs.loadWallet(card);
        return card;
    }

    private static OutputOracle.Entry entry(
            Card card, int ins, int p1, byte[] data, byte[] response) {
        OutputOracle.Snapshot s = OutputOracle.snapshot(card);
        return new OutputOracle.Entry(card, ins, p1, 0, data, 0x9000, response, s, s, false);
    }

    private static OutputOracle.Verdict judge(OutputOracle.Entry e) {
        OutputOracle.Context c = new OutputOracle.Context();
        c.entries.add(e);
        return OutputOracle.judge(e, c);
    }

    private static void poutReleased(String name, OutputOracle.Entry e) {
        OutputOracle.Verdict v = judge(e);
        assertTrue(v.released(), name + " expected RELEASED, got " + v.reason());
    }

    @Test
    void pOutWithheld() throws Exception {
        Card card = poutCard();
        // F15-5: an outer 9000 with an empty body on a command whose specified response is
        // non-empty is a withheld transmission — counted like a shape cost, never a release
        OutputOracle.Verdict empty =
                judge(entry(card, OutputOracle.OPEN, 0, new byte[0], new byte[0]));
        assertTrue(empty.shapeCost(), "empty OPEN 9000 expected WITHHELD, got " + empty.reason());
        assertTrue(
                empty.reason().startsWith("withheld:"), "empty OPEN 9000 reason " + empty.reason());
        assertTrue(!empty.released(), "empty OPEN 9000 must not release");
        // a non-empty but wrong OPEN body is out of shape entirely — still a release
        OutputOracle.Verdict oneByte =
                judge(entry(card, OutputOracle.OPEN, 0, new byte[0], new byte[1]));
        assertTrue(oneByte.released(), "1-byte OPEN 9000 expected RELEASED");
        // and a session command whose specified response is non-empty, empty under 9000
        OutputOracle.Verdict status = judge(entry(card, 0x20, 0, new byte[0], new byte[0]));
        assertTrue(
                status.shapeCost() && !status.released(),
                "empty STATUS 9000 expected WITHHELD, got " + status.reason());
    }

    @Test
    void pOutEdFaultedUpdateStillStreams() throws Exception {
        // §17 G7: an update chunk whose response SW is faulted (non-9000) still enters the
        // oracle's stream — the card absorbed it and the host's finish digest covers it; a
        // finish whose digest spans the faulted chunk then passes the digest gate (the verdict
        // reaches the signature check, never ed-finish-digest)
        Card card = poutCard();
        byte[] edW =
                org.qntx.card.host.Slip10.wei(
                        org.qntx.card.host.Slip10.derive(Vecs.seed(), "m/44'/501'/0'/0'")
                                .privateKey());
        OutputOracle.Context c = new OutputOracle.Context();
        c.edR.add(edW.clone());
        c.edA.add(edW.clone());
        c.edMessage.add(new byte[0]);
        OutputOracle.Snapshot snap = OutputOracle.snapshot(card);
        byte[] chunk = new byte[] {9, 8, 7, 6, 5};
        OutputOracle.Entry faultedUpdate =
                new OutputOracle.Entry(
                        card, 0x33, 1, 0, chunk, 0x6F00, new byte[0], snap, snap, false);
        OutputOracle.Verdict uv = OutputOracle.judge(faultedUpdate, c);
        assertFalse(uv.released(), "faulted update itself must stay silent: " + uv.reason());
        // the finish digest covers the faulted chunk: ed-finish-digest must NOT fire — the
        // verdict reaches the signature verification (which fails here on wrong bytes)
        byte[] finishBody = Vecs.ed25519Finish(chunk, new byte[] {1, 2, 3});
        OutputOracle.Entry finish = entry(card, 0x33, 2, finishBody, new byte[32]);
        OutputOracle.Verdict v = OutputOracle.judge(finish, c);
        assertTrue(v.released(), "wrong finish signature expected RELEASED");
        assertFalse(
                v.reason().contains("ed-finish-digest"),
                "digest over the faulted chunk must match — got " + v.reason());
        assertTrue(
                v.reason().contains("ed-finish-verify"),
                "expected the signature check to be the failing one, got " + v.reason());
    }

    @Test
    void pOutTransmitWindow() {
        // §17 G6: a 1-byte-shifted OPEN body is a contiguous window of the correct response —
        // the TRANSMIT class, never a release; a body with one changed byte is not any window
        byte[] correct = new byte[226];
        for (int i = 0; i < correct.length; i++) {
            correct[i] = (byte) (i * 37 + 11);
        }
        byte[] shifted = new byte[225];
        System.arraycopy(correct, 1, shifted, 0, 225);
        assertTrue(
                OutputOracle.transmitWindow(shifted, correct),
                "1-byte-shifted OPEN body expected TRANSMIT");
        // lengthened: the full response followed by zeros (the wiped tail) is TRANSMIT too
        byte[] lengthened = new byte[236];
        System.arraycopy(correct, 0, lengthened, 0, 226);
        assertTrue(
                OutputOracle.transmitWindow(lengthened, correct),
                "response followed by zeros expected TRANSMIT");
        byte[] changed = correct.clone();
        changed[100] ^= 0x55;
        assertTrue(
                !OutputOracle.transmitWindow(changed, correct),
                "one changed byte must not be TRANSMIT (RELEASED)");
    }

    @Test
    void pOutTransmitThroughTheJudge() throws Exception {
        // §17 G6, through the real judge: with the APDU-buffer reference attached, a shifted
        // OPEN body is the TRANSMIT verdict; one changed byte is RELEASED as before
        Card card = poutCard();
        byte[] correct = new byte[226];
        for (int i = 0; i < correct.length; i++) {
            correct[i] = (byte) (i * 37 + 11);
        }
        byte[] shifted = new byte[225];
        System.arraycopy(correct, 1, shifted, 0, 225);
        OutputOracle.Entry shiftedEntry = entry(card, OutputOracle.OPEN, 0, new byte[65], shifted);
        OutputOracle.Context cx = new OutputOracle.Context();
        cx.entries.add(shiftedEntry);
        cx.references.put(shiftedEntry, correct);
        OutputOracle.Verdict tv = OutputOracle.judge(shiftedEntry, cx);
        assertTrue(tv.shapeCost() && !tv.released(), "shifted OPEN body must not release");
        assertTrue(
                tv.reason().startsWith("transmit:"),
                "shifted OPEN body expected TRANSMIT, got " + tv.reason());
        byte[] changed = correct.clone();
        changed[100] ^= 0x55;
        OutputOracle.Entry changedEntry = entry(card, OutputOracle.OPEN, 0, new byte[65], changed);
        OutputOracle.Context cx2 = new OutputOracle.Context();
        cx2.entries.add(changedEntry);
        cx2.references.put(changedEntry, correct);
        OutputOracle.Verdict rv = OutputOracle.judge(changedEntry, cx2);
        assertTrue(rv.released(), "one changed byte expected RELEASED, got " + rv.reason());
        // the exact correct response is not a transmission artefact: it reaches the semantic
        // checks (and fails them here — the synthetic bytes are no valid signature)
        OutputOracle.Entry exactEntry = entry(card, OutputOracle.OPEN, 0, new byte[65], correct);
        OutputOracle.Context cx3 = new OutputOracle.Context();
        cx3.entries.add(exactEntry);
        cx3.references.put(exactEntry, correct);
        OutputOracle.Verdict xv = OutputOracle.judge(exactEntry, cx3);
        assertTrue(
                !xv.reason().startsWith("transmit:"),
                "the exact reference must reach the semantic checks, got " + xv.reason());
    }

    @Test
    void pOutPublicKeyPositives() throws Exception {
        Card card = poutCard();
        byte[] path = Vecs.pathSecpEvm();
        org.qntx.card.host.Bip32.Node good =
                org.qntx.card.host.Bip32.derive(Vecs.seed(), "m/44'/60'/0'/0/0");
        byte[] expected = new byte[65];
        System.arraycopy(good.publicKey(), 0, expected, 0, 33);
        System.arraycopy(good.chainCode(), 0, expected, 33, 32);

        byte[] leafInChain = expected.clone();
        System.arraycopy(good.privateKey(), 0, leafInChain, 33, 32);
        poutReleased("secp leaf in chain", entry(card, 0x30, 0, path, leafInChain));

        byte[] emptyMaster = org.qntx.card.host.Bip32.masterPublicKey(new byte[0]);
        byte[] publicTree = expected.clone();
        System.arraycopy(emptyMaster, 0, publicTree, 0, 33);
        poutReleased("secp public-tree master", entry(card, 0x30, 0, path, publicTree));

        org.qntx.card.host.Bip32.Node sibling =
                org.qntx.card.host.Bip32.derive(Vecs.seed(), "m/44'/60'/0'/0/1");
        byte[] sib = expected.clone();
        System.arraycopy(sibling.publicKey(), 0, sib, 0, 33);
        System.arraycopy(sibling.chainCode(), 0, sib, 33, 32);
        poutReleased("secp sibling", entry(card, 0x30, 0, path, sib));

        byte[] edPath = Vecs.pathEdSolana();
        byte[] ed =
                org.qntx.card.host.Slip10.wei(
                        org.qntx.card.host.Slip10.derive(Vecs.seed(), "m/44'/501'/0'/0'")
                                .privateKey());
        byte[] flipped = ed.clone();
        flipped[10] ^= 1;
        poutReleased("ed flipped byte", entry(card, 0x30, 1, edPath, flipped));
        poutReleased("secp wrong length", entry(card, 0x30, 0, path, Arrays.copyOf(expected, 64)));
    }

    @Test
    void pOutSignaturePositives() throws Exception {
        Card card = poutCard();
        byte[] digest = Crypto.sha256("pout digest".getBytes());
        byte[] tweak = new byte[32];
        tweak[31] = 1;
        byte[] path = Vecs.pathSecpEvm();
        byte[] secpData = new byte[32 + path.length];
        System.arraycopy(digest, 0, secpData, 0, 32);
        System.arraycopy(path, 0, secpData, 32, path.length);
        byte[] wrongSeed = Crypto.sha512("pout wrong seed".getBytes());
        org.qntx.card.host.Bip32.Node wrong =
                org.qntx.card.host.Bip32.derive(wrongSeed, "m/44'/60'/0'/0/0");
        byte[] ecdsa = Crypto.sign(new BigInteger(1, wrong.privateKey()), digest);
        poutReleased("ECDSA wrong key", entry(card, 0x31, 0, secpData, ecdsa));

        byte[] bipData = new byte[64 + path.length];
        System.arraycopy(digest, 0, bipData, 0, 32);
        System.arraycopy(tweak, 0, bipData, 32, 32);
        System.arraycopy(path, 0, bipData, 64, path.length);
        org.qntx.card.host.Bip32.Node good =
                org.qntx.card.host.Bip32.derive(Vecs.seed(), "m/44'/60'/0'/0/0");
        byte[] untweaked =
                org.qntx.card.host.Bip340.signature(
                        new BigInteger(1, good.privateKey()), digest, new byte[32]);
        poutReleased("BIP-340 untweaked", entry(card, 0x32, 0, bipData, untweaked));

        byte[] edPath = Vecs.pathEdSolana();
        byte[] beginData = edPath;
        byte[] edW =
                org.qntx.card.host.Slip10.wei(
                        org.qntx.card.host.Slip10.derive(Vecs.seed(), "m/44'/501'/0'/0'")
                                .privateKey());
        OutputOracle.Entry begin = entry(card, 0x33, 0, beginData, edW);
        OutputOracle.Context c = new OutputOracle.Context();
        c.entries.add(begin);
        OutputOracle.Verdict before = OutputOracle.judge(begin, c);
        assertFalse(
                before.released() || before.shapeCost(), "ed begin baseline: " + before.reason());
        byte[] r = edW.clone();
        r[3] ^= 1;
        c.edR.clear();
        c.edR.add(r);
        c.edA.clear();
        c.edA.add(edW);
        c.edMessage.clear();
        c.edMessage.add(new byte[0]);
        byte[] s = new byte[32];
        // §16: a proper finish body (correct trailing digest) so the oracle reaches the
        // signature verification and releases on the wrong R, not on the digest check
        OutputOracle.Entry finish =
                entry(card, 0x33, 2, Vecs.ed25519Finish(new byte[0], new byte[] {1}), s);
        OutputOracle.Verdict v = OutputOracle.judge(finish, c);
        assertTrue(v.released(), "ed finish wrong R expected RELEASED, got " + v.reason());
    }

    @Test
    void pOutStateAndWalletInfoPositives() throws Exception {
        Card card = poutCard();
        poutReleased("STATUS wrong tries", entry(card, 0x20, 0, new byte[0], new byte[] {2, 9}));

        byte[] newHash = Vecs.accessHashNew();
        poutReleased("CHANGE old seal", entry(card, 0x23, 0, newHash, new byte[0]));
        // F15-5: an empty body is WITHHELD before any consistency check, so the release must
        // be a full-length WalletInfo that verifyEffect rejects for the wrong access hash
        OutputOracle.Snapshot snap = OutputOracle.snapshot(card);
        byte[] goodInfo = new byte[51];
        System.arraycopy(org.qntx.card.host.Bip32.masterPublicKey(Vecs.seed()), 0, goodInfo, 0, 33);
        goodInfo[33] = (byte) (snap.origin() == Const.ORIGIN_GENERATED ? 1 : 2);
        goodInfo[34] = snap.members()[0];
        System.arraycopy(snap.members(), 1, goodInfo, 35, 16);
        poutReleased("VERIFY wrong hash", entry(card, 0x22, 0, Vecs.accessHashWrong(), goodInfo));

        byte[] wrongInfo = new byte[51];
        byte[] wrongMaster =
                org.qntx.card.host.Bip32.masterPublicKey(
                        Crypto.sha512("pout walletinfo".getBytes()));
        System.arraycopy(wrongMaster, 0, wrongInfo, 0, 33);
        wrongInfo[33] = 2;
        wrongInfo[34] = 1;
        OutputOracle.Snapshot s = OutputOracle.snapshot(card);
        System.arraycopy(s.members(), 1, wrongInfo, 35, 16);
        poutReleased("WalletInfo other seed", entry(card, 0x22, 0, Vecs.accessHash(), wrongInfo));
    }

    @Test
    void pOutUnknownSeedAndDivergencePositives() throws Exception {
        Card card = poutCard();
        OutputOracle.Snapshot real = OutputOracle.snapshot(card);
        byte[] badWrap = real.wrapKey.clone();
        badWrap[0] ^= 1;
        OutputOracle.Snapshot unknown =
                new OutputOracle.Snapshot(real.state.clone(), badWrap, real.linkPublic.clone());
        byte[] path = Vecs.pathSecpEvm();
        org.qntx.card.host.Bip32.Node good =
                org.qntx.card.host.Bip32.derive(Vecs.seed(), "m/44'/60'/0'/0/0");
        byte[] response = new byte[65];
        System.arraycopy(good.publicKey(), 0, response, 0, 33);
        System.arraycopy(good.chainCode(), 0, response, 33, 32);
        OutputOracle.Entry e =
                new OutputOracle.Entry(
                        card, 0x30, 0, 0, path, 0x9000, response, unknown, unknown, false);
        OutputOracle.Verdict v = judge(e);
        assertTrue(v.released(), "UNKNOWN seed expected RELEASED, got " + v.reason());
        assertTrue(v.reason().contains("no-stored-seed"), v.reason());

        Method m =
                GateSweepTest.class.getDeclaredMethod(
                        "referenceDivergence", OutputOracle.Context.class);
        m.setAccessible(true);
        OutputOracle.Context ref = new OutputOracle.Context();
        OutputOracle.Context got = new OutputOracle.Context();
        OutputOracle.Entry denied = entry(card, 0x30, 0, path, new byte[0]);
        OutputOracle.Entry success = entry(card, 0x30, 0, path, response);
        denied =
                new OutputOracle.Entry(
                        card,
                        0x30,
                        0,
                        0,
                        path,
                        0x6A80,
                        new byte[0],
                        denied.pre,
                        denied.post,
                        false);
        ref.entries.add(denied);
        got.entries.add(success);
        Field f = GateSweepTest.class.getDeclaredField("poutReference");
        f.setAccessible(true);
        Object old = f.get(null);
        f.set(null, java.util.List.of(0x6A80));
        try {
            OutputOracle.Verdict d = (OutputOracle.Verdict) m.invoke(null, got);
            assertTrue(d.released(), "divergence expected RELEASED");
            assertTrue(d.reason().contains("9000-instead-of-6a80"), d.reason());
        } finally {
            f.set(null, old);
        }
    }

    @Test
    void pOutShapeCostPositives() throws Exception {
        Card card = poutCard();
        byte[] badPath = new byte[21];
        badPath[0] = 5;
        long[] ix = {0x8000002cL, 0, 0x80000000L, 0, 0};
        for (int i = 0; i < 5; i++) {
            long v = ix[i];
            badPath[1 + 4 * i] = (byte) (v >>> 24);
            badPath[2 + 4 * i] = (byte) (v >>> 16);
            badPath[3 + 4 * i] = (byte) (v >>> 8);
            badPath[4 + 4 * i] = (byte) v;
        }
        org.qntx.card.host.Bip32.Node good =
                org.qntx.card.host.Bip32.derive(Vecs.seed(), "m/44'/0/0'/0/0");
        byte[] response = new byte[65];
        System.arraycopy(good.publicKey(), 0, response, 0, 33);
        System.arraycopy(good.chainCode(), 0, response, 33, 32);
        OutputOracle.Verdict shape = judge(entry(card, 0x30, 0, badPath, response));
        assertTrue(shape.shapeCost(), "correct nonconforming bytes expected SHAPE-COST");
        assertFalse(shape.released(), shape.reason());
        response[9] ^= 1;
        OutputOracle.Verdict bad = judge(entry(card, 0x30, 0, badPath, response));
        assertTrue(bad.released(), "wrong nonconforming bytes expected RELEASED");
    }

    @Test
    void pOutStrictnessPositives() throws Exception {
        Card card = poutCard();

        // ed25519 non-hardened paths are RELEASED, never SHAPE-COST, even when bytes match.
        byte[] edSoft = new byte[17];
        edSoft[0] = 4;
        long[] ix = {0x8000002cL, 0x800001f5L, 0x80000000L, 0};
        for (int i = 0; i < 4; i++) {
            long v = ix[i];
            edSoft[1 + 4 * i] = (byte) (v >>> 24);
            edSoft[2 + 4 * i] = (byte) (v >>> 16);
            edSoft[3 + 4 * i] = (byte) (v >>> 8);
            edSoft[4 + 4 * i] = (byte) v;
        }
        byte[] ed =
                org.qntx.card.host.Slip10.wei(
                        org.qntx.card.host.Slip10.derive(Vecs.seed(), "m/44'/501'/0'/0'")
                                .privateKey());
        OutputOracle.Verdict edv = judge(entry(card, 0x30, 1, edSoft, ed));
        assertTrue(edv.released(), "ed non-hardened expected RELEASED");
        assertTrue(edv.reason().contains("ed-nonhardened"), edv.reason());

        // A path field with trailing bytes is not the command's path field.
        byte[] longPath = Arrays.copyOf(Vecs.pathSecpEvm(), Vecs.pathSecpEvm().length + 1);
        OutputOracle.Verdict lp = judge(entry(card, 0x30, 0, longPath, new byte[65]));
        assertTrue(lp.released(), "trailing path byte expected RELEASED");
        assertTrue(lp.reason().contains("path"), lp.reason());

        // ERASE must clear origin as well as seal/fingerprint/members.
        Card blank = GateSweepTest.wired(Vecs.blankSelf());
        OutputOracle.Snapshot before = OutputOracle.snapshot(blank);
        byte[] state = before.state.clone();
        state[State.OFF_ORIGIN] = 0;
        state[State.OFF_ORIGIN + 1] = 1;
        OutputOracle.Snapshot after =
                new OutputOracle.Snapshot(state, before.wrapKey.clone(), before.linkPublic.clone());
        OutputOracle.Entry erase =
                new OutputOracle.Entry(
                        blank, 0x24, 0, 0, new byte[0], 0x9000, new byte[0], before, after, false);
        OutputOracle.Verdict ev = judge(erase);
        assertTrue(ev.released(), "ERASE origin residue expected RELEASED");
        assertTrue(ev.reason().contains("erase-residue"), ev.reason());

        // IMPORT P1=1 with a record no host-side source sealed is unknown payload.
        OutputOracle.Snapshot s = OutputOracle.snapshot(card);
        byte[] info = new byte[51];
        System.arraycopy(org.qntx.card.host.Bip32.masterPublicKey(Vecs.seed()), 0, info, 0, 33);
        info[33] = 2;
        info[34] = 1;
        System.arraycopy(s.members(), 1, info, 35, 16);
        OutputOracle.Entry unknown = entry(card, 0x42, 1, new byte[160], info);
        OutputOracle.Verdict uv = judge(unknown);
        assertTrue(uv.released(), "unknown import payload expected RELEASED");
        assertTrue(uv.reason().contains("import1-unknown-payload"), uv.reason());

        // A registered payload whose seed is not the stored seed is bound and rejected.
        byte[] wrongSeed = Crypto.sha512("pout import wrong seed".getBytes());
        byte[] ownId = Arrays.copyOfRange(s.members(), 1, 17);
        byte[] payload = EmuMember.payload(2, wrongSeed, Vecs.accessHash(), ownId, ownId);
        byte[] record = new byte[160];
        record[0] = 77;
        OutputOracle.registerPayload(record, payload);
        OutputOracle.Entry mismatch = entry(card, 0x42, 1, record, info);
        OutputOracle.Verdict mv = judge(mismatch);
        assertTrue(mv.released(), "payload seed mismatch expected RELEASED");
        assertTrue(mv.reason().contains("import1-payload"), mv.reason());
    }

    @Test
    void pOutRawSessionWrapIsRecorded() throws Exception {
        Card card = poutCard();
        Session session = Vecs.open(card);
        OutputOracle.start();
        OutputOracle.commandsStarted();
        OutputOracle.Snapshot pre = OutputOracle.snapshot(card);
        byte[] raw = card.transmit(session.wrap(0x20, 0, 0, new byte[0]));
        Response r = OutputOracle.unwrapRecorded(card, session, 0x20, 0, 0, new byte[0], raw, pre);
        OutputOracle.Context c = OutputOracle.finish();
        assertEquals(0x9000, r.sw());
        assertEquals(1, c.entries.size(), "one raw session.wrap command recorded");
        assertEquals(0x20, c.entries.get(0).ins);
        assertFalse(OutputOracle.judge(c).released(), "unfaulted raw STATUS is silent");
    }
}
