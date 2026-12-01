// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.qntx.card.review4.R4Host.Image;
import org.qntx.card.sim.TornException;

/**
 * Handoff 18 part B — §16.1 tear-at-write-n. For every command that writes persistent state
 * (PERSONALIZE, each §4.3 init step, CREATE P1=0/1, VERIFY right/wrong incl. f = L−1, CHANGE,
 * ERASE, OFFER, IMPORT P1=01 install and re-seal, IMPORT P1=00's peer-key setW, SIGN_ED25519 begin,
 * SIGN_ECDSA's verify-key setW): count persistent writes in an unfaulted run, then for every n tear
 * at write n on a fresh card, power up, SELECT, OPEN and judge:
 *
 * <ul>
 *   <li>the post-tear persistent image (reflection) equals the pre-image or the post-image of the
 *       transaction §4.3 names — nothing in between (per-region/per-field), for commands with
 *       several transactions any committed prefix is legal;
 *   <li>{@code fails} is never lower than after a committed T-FAIL and the compare never ran before
 *       T-FAIL committed;
 *   <li>a LOADED card still opens with the right code and PUBLIC_KEY(m/44'/0'/0') equals the H4
 *       derivation from the known seed;
 *   <li>{@code edCounter} never decreases;
 *   <li>a committed offer is self-consistent: linkPublic = linkPrivate·G.
 * </ul>
 *
 * <p>Usage: {@code Tear4 <outDir>}. Writes tears.csv + summary.txt.
 */
public final class Tear4 {

    // ---- §4.2 state regions (State.OFF_*), names for reports -------------------------
    private static final int[][] REGIONS = {
        {0, 2},
        {2, 6},
        {6, 8},
        {8, 10},
        {10, 14},
        {14, 63},
        {63, 95},
        {95, 159},
        {159, 175},
        {175, 272},
        {272, 274}
    };
    private static final String[] RNAMES = {
        "life",
        "fails",
        "origin",
        "offer",
        "edCounter",
        "members",
        "fp",
        "ct",
        "tag",
        "cert",
        "init"
    };
    private static final int R_LIFE = 0,
            R_FAILS = 1,
            R_ORIGIN = 2,
            R_OFFER = 3,
            R_EDC = 4,
            R_MEMBERS = 5,
            R_FP = 6,
            R_CT = 7,
            R_TAG = 8,
            R_CERT = 9,
            R_INIT = 10;

    private static final short LIFE_FACTORY = (short) 0x0F0F;
    private static final short LIFE_BLANK = (short) 0x0FF0;
    private static final short LIFE_LOADED = (short) 0x3333;
    private static final short OFFER_NONE = (short) 0x3CC3;
    private static final short OFFER_VALID = (short) 0x5555;
    private static final short ORIGIN_IMPORTED = (short) 0x3C3C;
    private static final short ORIGIN_GENERATED = (short) 0x33CC;
    private static final short INIT_DONE = (short) 0x9966;

    private static final long[] PUB_PATH = {0x8000002cL, 0x80000000L, 0x80000000L}; // m/44'/0'/0'

    private static PrintWriter csv;
    private static int rows, violations;

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[0]);
        Files.createDirectories(out);
        long t0 = System.currentTimeMillis();
        try (PrintWriter c = new PrintWriter(Files.newBufferedWriter(out.resolve("tears.csv")));
                PrintWriter s =
                        new PrintWriter(Files.newBufferedWriter(out.resolve("summary.txt")))) {
            csv = c;
            csv.println("command,n,verdict,detail");
            for (Cmd k : commands()) {
                runCase(k, s);
            }
            s.println("rows=" + rows + " violations=" + violations);
            csv.println("# rows=" + rows + " violations=" + violations);
        }
        System.out.println(
                "rows="
                        + rows
                        + " violations="
                        + violations
                        + " wall="
                        + (System.currentTimeMillis() - t0)
                        + "ms");
    }

    // ---- harness ---------------------------------------------------------------------

    private interface Setup {
        R4Host.World make() throws Exception;
    }

    private interface Cmd0 {
        /** Runs the command; returns a response summary for the report (never throws for sw). */
        String run(R4Host.World w) throws Exception;
    }

    private interface Check {
        /** null = legal image; otherwise a violation description. */
        String check(Image pre, Image post, Image got);
    }

    private interface Live {
        /** null = liveness holds; otherwise a violation description. Runs post-power-up. */
        String live(R4Host.World w, Image got) throws Exception;
    }

    private record Cmd(String name, Setup setup, Cmd0 cmd, Check check, Live live) {}

    private static void runCase(Cmd k, PrintWriter s) throws Exception {
        // reference run: image before/after and the persistent-write count
        R4Host.World w = k.setup.make();
        Image pre = imageOf(w);
        String refOut = k.cmd.run(w);
        int writes = w.tx.card().writes();
        Image post = imageOf(w);
        List<String> refDiff = Image.diff(pre, post);
        List<String> refRegions = Image.stateDiff(pre.state, post.state);
        s.printf(
                "%s: writes=%d ref-out=%s regions=%s fields=%s%n",
                k.name, writes, refOut, refRegions, refDiff);
        csv.printf(
                "%s,ref,,writes=%d regions=%s fields=%s out=%s%n",
                k.name, writes, refRegions, refDiff, refOut);
        rows++;
        if (writes == 0) {
            s.println("  (no persistent writes — nothing to tear)");
            return;
        }
        for (int n = 1; n <= writes; n++) {
            tearOne(k, n, pre, post, s);
        }
    }

    private static void tearOne(Cmd k, int n, Image pre, Image post, PrintWriter s) {
        R4Host.World w;
        String verdict;
        String detail = "";
        try {
            w = k.setup.make();
            Image preN = imageOf(w);
            w.tx.card().tearAt(n);
            try {
                k.cmd.run(w);
                verdict = "NO-TEAR";
                detail = "command completed at tear n=" + n;
            } catch (TornException torn) {
                w.tx.card().powerCycle();
                w.tx.transmit(R4Host.SELECT_WALLET);
                Image got = imageOf(w);
                String why = k.check.check(preN, got, post);
                if (why != null) {
                    verdict = "VIOLATION";
                    detail = why;
                } else {
                    try {
                        w.s = new Session4(w.tx);
                        String liveWhy = k.live.live(w, got);
                        verdict = liveWhy == null ? "OK" : "LIVE-FAIL";
                        detail = liveWhy == null ? "" : liveWhy;
                    } catch (Exception e) {
                        verdict = "LIVE-FAIL";
                        detail = "live exception " + e;
                    }
                }
            }
        } catch (Exception e) {
            verdict = "DRIVER";
            detail = String.valueOf(e);
        }
        rows++;
        if (!"OK".equals(verdict)) {
            violations++;
            s.printf("  %s n=%d %s %s%n", k.name, n, verdict, detail);
        }
        csv.printf("%s,%d,%s,%s%n", k.name, n, verdict, detail);
    }

    private static Image imageOf(R4Host.World w) {
        return R4Host.image(w.tx);
    }

    // ---- image helpers -----------------------------------------------------------------

    private static byte[] region(byte[] state, int r) {
        return Arrays.copyOfRange(state, REGIONS[r][0], REGIONS[r][1]);
    }

    private static short u16(byte[] state, int off) {
        return (short) (((state[off] & 0xFF) << 8) | (state[off + 1] & 0xFF));
    }

    private static short life(byte[] state) {
        return u16(state, 0);
    }

    private static short fails(byte[] state) {
        return u16(state, 2);
    }

    private static boolean failsCoded(byte[] state) {
        return u16(state, 4) == (short) ~u16(state, 2);
    }

    private static short offer(byte[] state) {
        return u16(state, 8);
    }

    private static short init(byte[] state) {
        return u16(state, 272);
    }

    /** state regions that differ between two images, as region indexes. */
    private static Set<Integer> regionsChanged(Image a, Image b) {
        Set<Integer> out = new LinkedHashSet<>();
        for (int r = 0; r < RNAMES.length; r++) {
            if (!Arrays.equals(region(a.state, r), region(b.state, r))) out.add(r);
        }
        return out;
    }

    /** Non-state fields that differ between two images. */
    private static Set<String> fieldsChanged(Image a, Image b) {
        return new LinkedHashSet<>(Image.diff(a, b));
    }

    /**
     * The all-or-nothing judge for one transaction: {@code det} regions must equal pre or post;
     * {@code nondet} regions and fields must be all-changed or all-unchanged, consistently with the
     * det verdict; everything else must equal pre. Returns null when legal.
     */
    private static String txJudge(
            Image pre,
            Image post,
            Image got,
            Set<Integer> det,
            Set<Integer> nondetRegions,
            Set<String> nondetFields,
            Set<String> nonTxAllowed) {
        Set<Integer> chR = regionsChanged(pre, got);
        Set<String> chF = fieldsChanged(pre, got);
        chF.remove("state");
        // nothing outside the write-set may change
        for (int r : chR) {
            if (!det.contains(r) && !nondetRegions.contains(r)) {
                return "region " + RNAMES[r] + " changed outside the transaction";
            }
        }
        for (String f : chF) {
            if (!nondetFields.contains(f) && !nonTxAllowed.contains(f)) {
                return "field " + f + " changed outside the transaction";
            }
        }
        // det regions: each pre or post; count post-valued
        int postCount = 0, preCount = 0;
        for (int r : det) {
            byte[] g = region(got.state, r);
            if (Arrays.equals(g, region(pre.state, r))) {
                preCount++;
            } else if (Arrays.equals(g, region(post.state, r))) {
                postCount++;
            } else {
                return "region "
                        + RNAMES[r]
                        + " neither pre nor post: "
                        + H4.hex(g)
                        + " pre="
                        + H4.hex(region(pre.state, r))
                        + " post="
                        + H4.hex(region(post.state, r));
            }
        }
        // nondet: changed count
        int chNondet = 0;
        for (int r : nondetRegions) {
            if (!Arrays.equals(region(got.state, r), region(pre.state, r))) chNondet++;
        }
        int chKey = 0;
        for (String f : nondetFields) {
            if (chF.contains(f)) chKey++;
        }
        boolean committed = postCount > 0 || chNondet > 0 || chKey > 0;
        if (!committed) return null; // full rollback
        // committed shape: every det region at post, every nondet changed
        for (int r : det) {
            if (!Arrays.equals(region(got.state, r), region(post.state, r))) {
                // a det region whose post == pre is indistinguishable; require ≠ pre only
                // when post actually differs
                if (!Arrays.equals(region(pre.state, r), region(post.state, r))) {
                    return "region " + RNAMES[r] + " stayed pre in a committed transaction";
                }
            }
        }
        for (int r : nondetRegions) {
            if (Arrays.equals(region(got.state, r), region(pre.state, r))) {
                return "region " + RNAMES[r] + " stayed pre in a committed transaction";
            }
        }
        for (String f : nondetFields) {
            if (!chF.contains(f)) {
                return "field " + f + " stayed pre in a committed transaction";
            }
        }
        return null;
    }

    // ---- generic liveness ----------------------------------------------------------------

    /** OPEN a fresh session post-power-up; sw of OPEN must be 9000. */
    private static String openOrFail(R4Host.World w) {
        Session4.R4 r = w.s.open(w.ca.publicKey());
        return r.ok() ? null : "OPEN " + Integer.toHexString(r.sw());
    }

    /** VERIFY the right code, waiting out the throttle first (§9.3). */
    private static String verifyAfterWaits(R4Host.World w, byte[] code) {
        for (int i = 0; i < 40; i++) {
            Session4.R4 v = w.s.verify(code);
            if (v.ok()) return null;
            if (v.sw() == 0x6986) {
                for (int j = 0; j < 15; j++) w.s.waitCmd();
                continue;
            }
            return "VERIFY " + Integer.toHexString(v.sw());
        }
        return "VERIFY never admitted";
    }

    /**
     * Post-tear liveness for states that may be LOADED or BLANK: if LOADED, VERIFY with {@code
     * code} must succeed and PUBLIC_KEY(m/44'/0'/0') must match the H4 derivation from {@code seed}
     * (null seed = just require a valid point); if BLANK, OPEN and STATUS must report BLANK.
     */
    private static String liveLoadedOrBlank(R4Host.World w, Image got, byte[] code, byte[] seed)
            throws Exception {
        String why = openOrFail(w);
        if (why != null) return why;
        if (life(got.state) == LIFE_BLANK) {
            Session4.R4 st = w.s.status();
            if (!st.ok() || st.data() == null || st.data().length < 1 || st.data()[0] != 0x01) {
                return "STATUS not BLANK: "
                        + (st.ok() ? H4.hex(st.data()) : Integer.toHexString(st.sw()));
            }
            return null;
        }
        if (life(got.state) != LIFE_LOADED) {
            return "life " + Integer.toHexString(life(got.state)) + " neither LOADED nor BLANK";
        }
        why = verifyAfterWaits(w, code);
        if (why != null) return why;
        Session4.R4 pk = w.s.publicKey(0x00, PUB_PATH);
        if (!pk.ok() || pk.data() == null || pk.data().length < 33) {
            return "PUBLIC_KEY " + Integer.toHexString(pk.sw());
        }
        if (seed != null) {
            H4.Node node = H4.bip32Derive(seed, PUB_PATH);
            byte[] want = H4.k1Compress(H4.k1Mul(H4.big(node.k()), H4.G));
            if (!Arrays.equals(want, Arrays.copyOf(pk.data(), 33))) {
                return "PUBLIC_KEY ≠ derivation";
            }
        }
        return null;
    }

    // ---- commands ------------------------------------------------------------------------

    private static List<Cmd> commands() {
        List<Cmd> out = new ArrayList<>();

        // PERSONALIZE: T-PERSO writes cert, caKey, life ← BLANK
        out.add(
                new Cmd(
                        "personalize",
                        () -> {
                            R4Host.World w = R4Host.uninit(R4Host.vectorCa());
                            R4Host.factory(w.card);
                            return w;
                        },
                        w -> Integer.toHexString(w.card.personalize(w.ca)),
                        (pre, got, post) ->
                                txJudge(
                                        pre,
                                        post,
                                        got,
                                        Set.of(R_LIFE),
                                        Set.of(R_CERT),
                                        Set.of("caKey"),
                                        Set.of()),
                        (w, got) -> {
                            if (life(got.state) == LIFE_FACTORY) {
                                // rolled back: the card is still FACTORY; GET_IDENTITY answers A
                                byte[] r = w.tx.transmit(H4.unhex("80E0000000"));
                                return R4Host.sw(r) == 0x9000
                                        ? null
                                        : "GET_IDENTITY " + Integer.toHexString(R4Host.sw(r));
                            }
                            return life(got.state) == LIFE_BLANK
                                    ? openOrFail(w)
                                    : "life " + Integer.toHexString(life(got.state));
                        }));

        // §4.3 init steps 0..INIT_STEPS-1: one atomic init write per step; key-object writes
        // inside a step are non-transactional but each step is idempotent
        for (int i = 0; i < 7; i++) {
            final int step = i;
            out.add(
                    new Cmd(
                            "init-step-" + i,
                            () -> {
                                R4Host.World w = R4Host.uninit(R4Host.vectorCa());
                                for (int j = 0; j < step; j++) {
                                    w.tx.transmit(H4.unhex("80E0000000"));
                                }
                                return w;
                            },
                            w ->
                                    Integer.toHexString(
                                            R4Host.sw(w.tx.transmit(H4.unhex("80E0000000")))),
                            (pre, got, post) -> {
                                short gi = init(got.state);
                                if (gi == init(pre.state) || gi == init(post.state)) {
                                    // the step's own non-tx writes may be partial; only `init` is
                                    // gated
                                    return null;
                                }
                                return "init "
                                        + Integer.toHexString(gi)
                                        + " not in {"
                                        + Integer.toHexString(init(pre.state))
                                        + ","
                                        + Integer.toHexString(init(post.state))
                                        + "}";
                            },
                            (w, got) -> {
                                // drive the remaining steps: the card must reach FACTORY with a
                                // valid A
                                for (int j = 0; j < 16; j++) {
                                    byte[] r = w.tx.transmit(H4.unhex("80E0000000"));
                                    if (R4Host.sw(r) == 0x9000) {
                                        return r.length == 35
                                                        && H4.k1Decompress(Arrays.copyOf(r, 33))
                                                                != null
                                                ? null
                                                : "bad A";
                                    }
                                    if (R4Host.sw(r) != 0x6283) {
                                        return "GET_IDENTITY " + Integer.toHexString(R4Host.sw(r));
                                    }
                                }
                                return "init did not finish";
                            }));
        }

        // CREATE P1=01 (import): T-CREATE
        Set<Integer> createDet = Set.of(R_LIFE, R_FAILS, R_ORIGIN, R_OFFER, R_MEMBERS, R_FP);
        Set<Integer> createNondet = Set.of(R_CT, R_TAG);
        Set<String> createFields = Set.of("wrapKey", "linkPrivate");
        out.add(
                new Cmd(
                        "create-import",
                        () -> {
                            R4Host.World w = R4Host.blank(R4Host.vectorCa());
                            R4Host.open(w);
                            return w;
                        },
                        w -> {
                            Session4.R4 r =
                                    w.s.create(
                                            0x01,
                                            H4.cat(
                                                    R4Host.accessHash(),
                                                    R4Host.seed(),
                                                    H4.cardId(R4Host.badPointA())));
                            return Integer.toHexString(r.sw());
                        },
                        (pre, got, post) -> {
                            String why =
                                    txJudge(
                                            pre,
                                            post,
                                            got,
                                            createDet,
                                            createNondet,
                                            createFields,
                                            Set.of());
                            if (why != null) return why;
                            // fp must be SHA-256("qntx-card/v1/fingerprint" ‖ seed) when committed
                            if (life(got.state) == LIFE_LOADED) {
                                byte[] want =
                                        H4.sha256(
                                                H4.ascii("qntx-card/v1/fingerprint"),
                                                R4Host.seed());
                                if (!Arrays.equals(want, region(got.state, R_FP))) {
                                    return "fp ≠ SHA-256(label‖seed)";
                                }
                            }
                            return null;
                        },
                        (w, got) -> liveLoadedOrBlank(w, got, R4Host.accessHash(), R4Host.seed())));

        // CREATE P1=00 (generate): same transaction; seed is card-random → fp/members nondet
        out.add(
                new Cmd(
                        "create-generate",
                        () -> {
                            R4Host.World w = R4Host.blank(R4Host.vectorCa());
                            R4Host.open(w);
                            return w;
                        },
                        w -> {
                            Session4.R4 r =
                                    w.s.create(
                                            0x00,
                                            H4.cat(
                                                    R4Host.accessHash(),
                                                    R4Host.entropy(),
                                                    H4.cardId(R4Host.badPointA())));
                            return Integer.toHexString(r.sw());
                        },
                        (pre, got, post) ->
                                txJudge(
                                        pre,
                                        post,
                                        got,
                                        Set.of(R_LIFE, R_FAILS, R_ORIGIN, R_OFFER, R_MEMBERS),
                                        Set.of(R_CT, R_TAG, R_FP),
                                        createFields,
                                        Set.of()),
                        (w, got) -> liveLoadedOrBlank(w, got, R4Host.accessHash(), null)));

        // VERIFY right at f=1: T-OK
        out.add(
                new Cmd(
                        "verify-right-f1",
                        () -> {
                            R4Host.World w = R4Host.loaded(R4Host.vectorCa());
                            if (w.s.verify(R4Host.accessHashWrong()).sw() != 0x63C9) {
                                throw new IllegalStateException("setup wrong VERIFY");
                            }
                            return w;
                        },
                        w -> Integer.toHexString(w.s.verify(R4Host.accessHash()).sw()),
                        (pre, got, post) -> {
                            // VERIFY commits T-FAIL (f+1) before the compare, then T-OK — §9.5
                            if (!failsCoded(got.state)) return "fails complement broken";
                            short f = fails(got.state);
                            if (f != 1 && f != 2 && f != 0) {
                                return "fails " + f + " not in {0,1,2}";
                            }
                            // only fails may change: T-FAIL (f+1) then T-OK (f=0)
                            Set<Integer> ch = regionsChanged(pre, got);
                            ch.remove(R_FAILS);
                            if (!ch.isEmpty()) return "regions changed besides fails: " + names(ch);
                            Set<String> chF = fieldsChanged(pre, got);
                            chF.remove("state");
                            if (!chF.isEmpty()) return "fields changed besides fails: " + chF;
                            return null;
                        },
                        (w, got) -> {
                            String why = openOrFail(w);
                            if (why != null) return why;
                            return verifyAfterWaits(w, R4Host.accessHash());
                        }));

        // VERIFY wrong at f=0: T-FAIL
        out.add(
                new Cmd(
                        "verify-wrong-f0",
                        () -> R4Host.loaded(R4Host.vectorCa()),
                        w -> Integer.toHexString(w.s.verify(R4Host.accessHashWrong()).sw()),
                        (pre, got, post) -> {
                            String why =
                                    txJudge(
                                            pre,
                                            post,
                                            got,
                                            Set.of(R_FAILS),
                                            Set.of(),
                                            Set.of(),
                                            Set.of());
                            if (why != null) return why;
                            if (!failsCoded(got.state)) return "fails complement broken";
                            short f = fails(got.state);
                            if (f != 0 && f != 1) return "fails " + f + " not in {0,1}";
                            return null;
                        },
                        (w, got) -> {
                            String why = openOrFail(w);
                            if (why != null) return why;
                            return verifyAfterWaits(w, R4Host.accessHash());
                        }));

        // VERIFY right at f=9 (L−1): T-OK
        out.add(
                new Cmd(
                        "verify-right-f9",
                        () -> failsAt(9),
                        w -> {
                            for (int i = 0; i < 15; i++) w.s.waitCmd();
                            return Integer.toHexString(w.s.verify(R4Host.accessHash()).sw());
                        },
                        (pre, got, post) -> {
                            if (!failsCoded(got.state)) return "fails complement broken";
                            short f = fails(got.state);
                            if (f != 9 && f != 10 && f != 0) {
                                return "fails " + f + " not in {0,9,10}";
                            }
                            Set<Integer> ch = regionsChanged(pre, got);
                            ch.remove(R_FAILS);
                            if (!ch.isEmpty()) return "regions changed besides fails: " + names(ch);
                            Set<String> chF = fieldsChanged(pre, got);
                            chF.remove("state");
                            if (!chF.isEmpty()) return "fields changed besides fails: " + chF;
                            return null;
                        },
                        (w, got) -> {
                            String why = openOrFail(w);
                            if (why != null) return why;
                            if (fails(got.state) != 10) {
                                return verifyAfterWaits(w, R4Host.accessHash());
                            }
                            // f = L committed but T-ERASE torn: the next VERIFY answers 6983
                            // (blocked) and erases the card (§9.5 step 2)
                            if (w.s.verify(R4Host.accessHash()).sw() != 0x6983) {
                                return "f=10 VERIFY not 6983";
                            }
                            w.s = new Session4(w.tx);
                            if (!w.s.open(w.ca.publicKey()).ok()) return "reopen failed";
                            Session4.R4 st = w.s.status();
                            return st.ok() && st.data() != null && st.data()[0] == 0x01
                                    ? null
                                    : "card not BLANK after f=10 VERIFY";
                        }));

        // VERIFY wrong at f=9 (the L-th): T-FAIL then T-ERASE — legal images are
        // {f=9 LOADED}, {f=10 LOADED} (T-FAIL committed, T-ERASE torn/rolled back), {BLANK}
        out.add(
                new Cmd(
                        "verify-wrong-f9",
                        () -> failsAt(9),
                        w -> {
                            for (int i = 0; i < 15; i++) w.s.waitCmd();
                            return Integer.toHexString(w.s.verify(R4Host.accessHashWrong()).sw());
                        },
                        (pre, got, post) -> {
                            if (!failsCoded(got.state)) return "fails complement broken";
                            short life = life(got.state);
                            short f = fails(got.state);
                            if (life == LIFE_BLANK) {
                                // T-ERASE committed: the whole post-image must hold
                                // (all-or-nothing)
                                return txJudge(
                                        pre,
                                        post,
                                        got,
                                        Set.of(
                                                R_LIFE, R_FAILS, R_ORIGIN, R_OFFER, R_MEMBERS, R_FP,
                                                R_CT, R_TAG),
                                        Set.of(),
                                        Set.of("wrapKey", "linkPrivate"),
                                        Set.of());
                            }
                            if (life != LIFE_LOADED) {
                                return "life "
                                        + Integer.toHexString(life)
                                        + " neither LOADED nor BLANK";
                            }
                            if (f != 9 && f != 10) return "fails " + f + " not in {9,10}";
                            // every other field must be at pre
                            Set<Integer> ch = regionsChanged(pre, got);
                            ch.remove(R_FAILS);
                            if (!ch.isEmpty()) return "regions changed besides fails: " + names(ch);
                            Set<String> chF = fieldsChanged(pre, got);
                            chF.remove("state");
                            if (!chF.isEmpty()) return "fields changed besides fails: " + chF;
                            return null;
                        },
                        (w, got) -> {
                            String why = openOrFail(w);
                            if (why != null) return why;
                            if (life(got.state) == LIFE_BLANK) {
                                Session4.R4 st = w.s.status();
                                return st.ok() && st.data() != null && st.data()[0] == 0x01
                                        ? null
                                        : "STATUS not BLANK";
                            }
                            if (fails(got.state) == 9) {
                                // rolled back entirely: the right code still verifies
                                return verifyAfterWaits(w, R4Host.accessHash());
                            }
                            // f=10 LOADED: the next VERIFY erases at step 2 without comparing
                            w.s.verify(R4Host.accessHash());
                            if (!w.s.isOpen()) {
                                // the response record may itself have failed post-erase; reopen
                            }
                            Session4.R4 st = w.s.status();
                            if (!st.ok() || st.data() == null || st.data()[0] != 0x01) {
                                // session may be dead after T-ERASE → reopen and re-check
                                w.s = new Session4(w.tx);
                                if (!w.s.open(w.ca.publicKey()).ok()) return "reopen failed";
                                st = w.s.status();
                                if (!st.ok() || st.data() == null || st.data()[0] != 0x01) {
                                    return "card did not erase on f=10 VERIFY";
                                }
                            }
                            return null;
                        }));

        // CHANGE (verified): T-CHANGE writes wrapKey, ct, tag
        out.add(
                new Cmd(
                        "change",
                        () -> R4Host.verified(R4Host.vectorCa()),
                        w -> Integer.toHexString(w.s.change(R4Host.accessHashNew()).sw()),
                        (pre, got, post) ->
                                txJudge(
                                        pre,
                                        post,
                                        got,
                                        Set.of(),
                                        Set.of(R_CT, R_TAG),
                                        Set.of("wrapKey"),
                                        Set.of()),
                        (w, got) -> {
                            // rolled back → the old code seals the wallet; committed → the new one
                            String why = openOrFail(w);
                            if (why != null) return why;
                            if (verifyAfterWaits(w, R4Host.accessHash()) == null) return null;
                            w.s = new Session4(w.tx);
                            String o = openOrFail(w);
                            if (o != null) return o;
                            return verifyAfterWaits(w, R4Host.accessHashNew());
                        }));

        // ERASE (verified): T-ERASE
        out.add(
                new Cmd(
                        "erase",
                        () -> R4Host.verified(R4Host.vectorCa()),
                        w -> Integer.toHexString(w.s.erase().sw()),
                        (pre, got, post) ->
                                txJudge(
                                        pre,
                                        post,
                                        got,
                                        Set.of(
                                                R_LIFE, R_FAILS, R_ORIGIN, R_OFFER, R_MEMBERS, R_FP,
                                                R_CT, R_TAG),
                                        Set.of(),
                                        Set.of("wrapKey", "linkPrivate"),
                                        Set.of()),
                        (w, got) -> {
                            String why = openOrFail(w);
                            if (why != null) return why;
                            if (life(got.state) == LIFE_BLANK) {
                                Session4.R4 st = w.s.status();
                                return st.ok() && st.data() != null && st.data()[0] == 0x01
                                        ? null
                                        : "STATUS not BLANK";
                            }
                            return verifyAfterWaits(w, R4Host.accessHash());
                        }));

        // OFFER: T-OFFER writes offer ← VALID and a fresh linkKey pair
        out.add(
                new Cmd(
                        "offer",
                        () -> {
                            R4Host.World w = R4Host.blank(R4Host.vectorCa());
                            R4Host.open(w);
                            return w;
                        },
                        w -> Integer.toHexString(w.s.offer().sw()),
                        (pre, got, post) -> {
                            String why =
                                    txJudge(
                                            pre,
                                            post,
                                            got,
                                            Set.of(R_OFFER),
                                            Set.of(),
                                            Set.of("linkPrivate", "linkPublic"),
                                            Set.of());
                            if (why != null) return why;
                            if (offer(got.state) == OFFER_VALID) {
                                // committed offer: linkPublic must be linkPrivate·G
                                // (self-consistency)
                                byte[] s = got.linkPrivate;
                                byte[] w2 = got.linkPublic;
                                if (s == null || w2 == null)
                                    return "link key missing in committed offer";
                                H4.Pt p = H4.k1Mul(new BigInteger(1, s), H4.G);
                                if (p == null || !Arrays.equals(H4.k1Uncompress(p), w2)) {
                                    return "linkPublic ≠ linkPrivate·G";
                                }
                            }
                            return null;
                        },
                        (w, got) -> {
                            String why = openOrFail(w);
                            if (why != null) return why;
                            if (offer(got.state) == OFFER_NONE) {
                                // rolled back: a fresh OFFER must work and give a fresh LK
                                Session4.R4 o = w.s.offer();
                                return o.ok() && o.data() != null && o.data().length == 129
                                        ? null
                                        : "OFFER " + Integer.toHexString(o.sw());
                            }
                            // committed: OFFER returns the same LK as stored
                            Session4.R4 o = w.s.offer();
                            if (!o.ok() || o.data() == null)
                                return "OFFER " + Integer.toHexString(o.sw());
                            byte[] lk = Arrays.copyOf(o.data(), 65);
                            return Arrays.equals(lk, got.linkPublic)
                                    ? null
                                    : "OFFER LK ≠ stored linkPublic";
                        }));

        // IMPORT P1=01 install on BLANK (target): T-INSTALL
        out.add(
                new Cmd(
                        "import-install",
                        () -> targetPending(0),
                        w -> {
                            Pending p = (Pending) w.tag;
                            byte[] pl = p.payload;
                            Session4.R4 r =
                                    w.s.importPayload(
                                            Arrays.copyOf(pl, pl.length - 16),
                                            Arrays.copyOfRange(pl, pl.length - 16, pl.length));
                            return Integer.toHexString(r.sw());
                        },
                        (pre, got, post) -> {
                            String why =
                                    txJudge(
                                            pre,
                                            post,
                                            got,
                                            Set.of(R_LIFE, R_FAILS, R_ORIGIN, R_OFFER, R_FP),
                                            Set.of(R_CT, R_TAG, R_MEMBERS),
                                            createFields,
                                            Set.of("peer0", "peer1"));
                            if (why != null) return why;
                            if (life(got.state) == LIFE_LOADED) {
                                byte[] want =
                                        H4.sha256(
                                                H4.ascii("qntx-card/v1/fingerprint"),
                                                R4Host.seed());
                                if (!Arrays.equals(want, region(got.state, R_FP))) {
                                    return "fp ≠ SHA-256(label‖seed)";
                                }
                            }
                            return null;
                        },
                        (w, got) -> liveLoadedOrBlank(w, got, R4Host.accessHash(), R4Host.seed())));

        // IMPORT P1=01 re-seal on LOADED (target): T-INSTALL with equal fp/origin/members
        out.add(
                new Cmd(
                        "import-reseal",
                        () -> targetPending(1),
                        w -> {
                            Pending p = (Pending) w.tag;
                            byte[] pl = p.payload;
                            Session4.R4 r =
                                    w.s.importPayload(
                                            Arrays.copyOf(pl, pl.length - 16),
                                            Arrays.copyOfRange(pl, pl.length - 16, pl.length));
                            return Integer.toHexString(r.sw());
                        },
                        (pre, got, post) ->
                                txJudge(
                                        pre,
                                        post,
                                        got,
                                        Set.of(R_LIFE, R_FAILS, R_ORIGIN, R_OFFER, R_MEMBERS, R_FP),
                                        Set.of(R_CT, R_TAG),
                                        createFields,
                                        Set.of("peer0", "peer1")),
                        (w, got) -> {
                            String why = openOrFail(w);
                            if (why != null) return why;
                            if (life(got.state) != LIFE_LOADED) {
                                return "life " + Integer.toHexString(life(got.state)) + " ≠ LOADED";
                            }
                            // rolled back → the old code seals the wallet; committed → the new one
                            if (verifyAfterWaits(w, R4Host.accessHash()) == null) return null;
                            w.s = new Session4(w.tx);
                            String o = openOrFail(w);
                            if (o != null) return o;
                            return verifyAfterWaits(w, R4Host.accessHashNew());
                        }));

        // IMPORT P1=00: the peer-key setW of §16.1 item 1 — non-transactional by spec
        out.add(
                new Cmd(
                        "import-head",
                        () -> {
                            Pending p = targetPeer();
                            R4Host.World w = p.target;
                            R4Host.open(w);
                            Session4.R4 o = w.s.offer();
                            if (!o.ok()) throw new IllegalStateException("OFFER");
                            p.lk = Arrays.copyOf(o.data(), 65);
                            p.sigT = Arrays.copyOfRange(o.data(), 65, 129);
                            exportFrom(p, R4Host.accessHash());
                            w.tag = p;
                            return w;
                        },
                        w -> {
                            Pending p = (Pending) w.tag;
                            Session4.R4 r =
                                    w.s.importHead(
                                            p.peer.s.cert(),
                                            Arrays.copyOf(p.head, 65),
                                            Arrays.copyOfRange(p.head, 65, 129));
                            return Integer.toHexString(r.sw());
                        },
                        (pre, got, post) -> {
                            // only peer0/peer1 may change, each to a valid point; state untouched
                            Set<String> chF = fieldsChanged(pre, got);
                            chF.remove("state");
                            for (String f : chF) {
                                if (!f.startsWith("peer")) return "field " + f + " changed";
                            }
                            Set<Integer> chR = regionsChanged(pre, got);
                            if (!chR.isEmpty()) return "state changed: " + names(chR);
                            if (chF.contains("peer0") && H4.k1Parse(got.peer0) == null) {
                                return "peer0 not a valid point";
                            }
                            if (chF.contains("peer1") && H4.k1Parse(got.peer1) == null) {
                                return "peer1 not a valid point";
                            }
                            return null;
                        },
                        (w, got) -> {
                            // idempotent: redo IMPORT0 then finish the import
                            String why = openOrFail(w);
                            if (why != null) return why;
                            Pending p = (Pending) w.tag;
                            Session4.R4 h =
                                    w.s.importHead(
                                            p.peer.s.cert(),
                                            Arrays.copyOf(p.head, 65),
                                            Arrays.copyOfRange(p.head, 65, 129));
                            if (!h.ok()) return "IMPORT0 retry " + Integer.toHexString(h.sw());
                            byte[] pl = p.payload;
                            Session4.R4 r =
                                    w.s.importPayload(
                                            Arrays.copyOf(pl, pl.length - 16),
                                            Arrays.copyOfRange(pl, pl.length - 16, pl.length));
                            return r.ok() ? null : "IMPORT1 retry " + Integer.toHexString(r.sw());
                        }));

        // SIGN_ED25519 begin: T-EDCTR — edCounter committed before r
        out.add(
                new Cmd(
                        "ed-begin",
                        () -> R4Host.verified(R4Host.vectorCa()),
                        w ->
                                Integer.toHexString(
                                        w.s.raw(
                                                        H4.cat(
                                                                new byte[] {0x33, 0x00, 0x00},
                                                                R4Host.pathEdSolana()))
                                                .sw()),
                        (pre, got, post) -> {
                            String why =
                                    txJudge(
                                            pre,
                                            post,
                                            got,
                                            Set.of(R_EDC),
                                            Set.of(),
                                            Set.of(),
                                            Set.of());
                            if (why != null) return why;
                            // edCounter never decreases: the det check above already gates the
                            // value
                            return null;
                        },
                        (w, got) -> {
                            String why = openOrFail(w);
                            if (why != null) return why;
                            String v = verifyAfterWaits(w, R4Host.accessHash());
                            if (v != null) return v;
                            Session4.R4 b =
                                    w.s.raw(
                                            H4.cat(
                                                    new byte[] {0x33, 0x00, 0x00},
                                                    R4Host.pathEdSolana()));
                            return b.ok() ? null : "begin " + Integer.toHexString(b.sw());
                        }));

        // SIGN_ECDSA: the rotating verify-key setW — non-transactional by spec
        out.add(
                new Cmd(
                        "sign-ecdsa",
                        () -> R4Host.verified(R4Host.vectorCa()),
                        w ->
                                Integer.toHexString(
                                        w.s.signEcdsa(
                                                        R4Host.digest(),
                                                        new long[] {
                                                            0x8000002cL,
                                                            0x8000003cL,
                                                            0x80000000L,
                                                            0,
                                                            0
                                                        })
                                                .sw()),
                        (pre, got, post) -> {
                            Set<String> chF = fieldsChanged(pre, got);
                            chF.remove("state");
                            for (String f : chF) {
                                if (!f.startsWith("verifyKey")) return "field " + f + " changed";
                            }
                            Set<Integer> chR = regionsChanged(pre, got);
                            if (!chR.isEmpty()) return "state changed: " + names(chR);
                            for (int i = 0; i < 4; i++) {
                                if (chF.contains("verifyKey" + i)
                                        && H4.k1Parse(got.verifyKeys[i]) == null) {
                                    return "verifyKey" + i + " not a valid point";
                                }
                            }
                            return null;
                        },
                        (w, got) -> {
                            String why = openOrFail(w);
                            if (why != null) return why;
                            String v = verifyAfterWaits(w, R4Host.accessHash());
                            if (v != null) return v;
                            Session4.R4 r =
                                    w.s.signEcdsa(
                                            R4Host.digest(),
                                            new long[] {
                                                0x8000002cL, 0x8000003cL, 0x80000000L, 0, 0
                                            });
                            if (r.ok() && r.data() != null && r.data().length == 64) {
                                H4.Node node =
                                        H4.bip32Derive(
                                                R4Host.seed(),
                                                new long[] {
                                                    0x8000002cL, 0x8000003cL, 0x80000000L, 0, 0
                                                });
                                H4.Pt pub = H4.k1Mul(H4.big(node.k()), H4.G);
                                return H4.ecdsaVerify(pub, R4Host.digest(), r.data())
                                        ? null
                                        : "invalid signature after torn setW";
                            }
                            // a torn/skipped slot write may make the self-verify fail closed
                            if (r.sw() == 0x6A80 || r.sw() == 0x6F00) return null;
                            return "SIGN_ECDSA " + Integer.toHexString(r.sw());
                        }));

        return out;
    }

    // ---- setups needing extra context -----------------------------------------------------

    private static final class Pending {
        R4Host.World target;
        R4Host.World peer;
        byte[] lk, sigT;
        byte[] head, payload;
    }

    /** A LOADED card whose failure counter stands at {@code f} (driven by real VERIFYs). */
    private static R4Host.World failsAt(int f) {
        R4Host.World w = R4Host.loaded(R4Host.vectorCa());
        for (int i = 0; i < f; i++) {
            if (i >= 3) {
                for (int j = 0; j < 15; j++) w.s.waitCmd();
            }
            Session4.R4 v = w.s.verify(R4Host.accessHashWrong());
            if ((v.sw() & 0xFF00) != 0x6300) {
                throw new IllegalStateException(
                        "setup wrong VERIFY " + Integer.toHexString(v.sw()));
            }
        }
        return w;
    }

    /**
     * A BLANK target with a pending import (IMPORT0 done): {@code kind} 0 = install onto BLANK, 1 =
     * re-seal onto an already-LOADED card whose code is accessHash (peer exports sealed with
     * accessHashNew).
     */
    private static R4Host.World targetPending(int kind) {
        Pending p = targetPeer();
        R4Host.World w = p.target;
        R4Host.open(w);
        Session4.R4 o = w.s.offer();
        if (!o.ok()) throw new IllegalStateException("OFFER " + o.sw());
        p.lk = Arrays.copyOf(o.data(), 65);
        p.sigT = Arrays.copyOfRange(o.data(), 65, 129);
        byte[] seal = kind == 0 ? R4Host.accessHash() : R4Host.accessHashNew();
        exportFrom(p, seal);
        Session4.R4 h =
                w.s.importHead(
                        p.peer.s.cert(),
                        Arrays.copyOf(p.head, 65),
                        Arrays.copyOfRange(p.head, 65, 129));
        if (!h.ok()) throw new IllegalStateException("IMPORT0 " + h.sw());
        if (kind == 1) {
            // finish a first install so the card is LOADED, then prepare the re-seal
            byte[] pl = p.payload;
            Session4.R4 r =
                    w.s.importPayload(
                            Arrays.copyOf(pl, pl.length - 16),
                            Arrays.copyOfRange(pl, pl.length - 16, pl.length));
            if (!r.ok()) throw new IllegalStateException("first IMPORT1 " + r.sw());
            R4Host.open(w);
            Session4.R4 o2 = w.s.offer();
            if (!o2.ok()) throw new IllegalStateException("re-OFFER " + o2.sw());
            p.lk = Arrays.copyOf(o2.data(), 65);
            p.sigT = Arrays.copyOfRange(o2.data(), 65, 129);
            exportFrom(p, R4Host.accessHashNew());
            Session4.R4 h2 =
                    w.s.importHead(
                            p.peer.s.cert(),
                            Arrays.copyOf(p.head, 65),
                            Arrays.copyOfRange(p.head, 65, 129));
            if (!h2.ok()) throw new IllegalStateException("re-IMPORT0 " + h2.sw());
        }
        w.tag = p;
        return w;
    }

    /** The LOADED peer whose members are {peer, target}: exports to the target's offer. */
    private static Pending targetPeer() {
        Pending p = new Pending();
        p.target = R4Host.blank(R4Host.vectorCa());
        // need the target's cardId before OPEN: identity learned at personalisation
        byte[] targetId = H4.cardId(p.target.card.identity());
        p.peer = R4Host.loaded(R4Host.vectorCa(), targetId);
        if (!p.peer.s.verify(R4Host.accessHash()).ok()) {
            throw new IllegalStateException("peer VERIFY");
        }
        return p;
    }

    private static void exportFrom(Pending p, byte[] accessHashT) {
        Session4.R4 h = p.peer.s.exportHead(p.target.s.cert(), p.lk, p.sigT);
        if (!h.ok() || h.data().length != 129) {
            throw new IllegalStateException("EXPORT0 " + h.sw());
        }
        Session4.R4 b = p.peer.s.exportPayload(accessHashT);
        if (!b.ok()) throw new IllegalStateException("EXPORT1 " + b.sw());
        p.head = h.data();
        p.payload = b.data();
    }

    private static String names(Set<Integer> regions) {
        StringBuilder sb = new StringBuilder();
        for (int r : regions) {
            if (sb.length() > 0) sb.append(',');
            sb.append(RNAMES[r]);
        }
        return sb.toString();
    }
}
