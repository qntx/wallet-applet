// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review6;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Bip32;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.host.Transfer;
import org.qntx.card.review5.Poc5;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Fault;
import org.qntx.card.sim.Rng;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * Review6 regression: single-bit and extremal faults of every API offset/length argument on the
 * {@code origin ‖ members} read paths must never put an 8-byte window of the seed or seal outside
 * the card. The child JVM runs the agent's {@code ext} argument weave in both key semantics.
 */
final class WalletInfoFingerprintTest {
    private static final int INS_CREATE = 0x21;
    private static final int INS_VERIFY = 0x22;
    private static final int INS_OFFER = 0x40;
    private static final int INS_EXPORT = 0x41;
    private static final int INS_IMPORT = 0x42;
    private static final byte[] SEED_LABEL = ascii("qntx-card/v1/seed");
    private static final byte[] FIXED_T = sha256(ascii("review6 regression t"));
    private static final byte[] OTHER1 = otherIdEndingThree();
    private static final byte[] OTHER2 = Arrays.copyOf(sha256(ascii("review6 other2")), 16);

    @Test
    void argumentFaultsReleaseNoSeedOrSealWindow() throws Exception {
        List<String> outputs = new ArrayList<>();
        List<Integer> exits = new ArrayList<>();
        List<Map<String, String>> runs = new ArrayList<>();
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r = Poc5.child(WalletInfoFingerprintTest.class, ";ext", semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            outputs.add(r.out());
            exits.add(r.exit());
            runs.add(r.values());
        }
        for (int i = 0; i < runs.size(); i++) {
            assertEquals(0, exits.get(i), outputs.get(i));
        }
        for (int i = 0; i < runs.size(); i++) {
            assertEquals("true", runs.get(i).get("CONTROL_EQ_EXPECTED"), outputs.get(i));
            assertEquals("0", runs.get(i).get("LEAKS"), outputs.get(i));
        }
    }

    private enum Scenario {
        CREATE_IMPORTED,
        CREATE_GENERATED,
        VERIFY,
        OFFER,
        EXPORT0,
        EXPORT1,
        IMPORT0,
        IMPORT1,
        RESEAL_IMPORT1
    }

    private record Arm(Poc5.Site site, int mode, short value, int nth) {}

    private record Result(
            byte[] raw,
            byte[] plaintext,
            String error,
            Map<String, Integer> sites,
            List<Secret> secrets) {}

    private record Secret(String name, byte[] bytes) {}

    private record Hit(
            Scenario scenario,
            Poc5.Site site,
            String value,
            int nth,
            String secret,
            int secretOffset,
            String surface,
            int offset) {
        String line() {
            return scenario
                    + " site="
                    + site.key()
                    + " target="
                    + site.target()
                    + " value="
                    + value
                    + " nth="
                    + nth
                    + " secret="
                    + secret
                    + "+"
                    + secretOffset
                    + " surface="
                    + surface
                    + "+"
                    + offset;
        }
    }

    private static final class Side {
        final Card card;
        final byte[] a;
        final byte[] cert;
        final byte[] id;
        Session session;

        Side() throws Exception {
            card = Vecs.factory();
            a = Vecs.cardA(card);
            cert = Vecs.certFor(a);
            id = Ids.cardId(a);
            Vecs.blankFor(card, a);
            session = Vecs.open(card);
        }
    }

    public static void main(String[] args) {
        try {
            run();
        } catch (Throwable t) {
            System.out.println("FATAL=" + t);
            t.printStackTrace(System.out);
            System.exit(1);
        }
    }

    private static void run() throws Exception {
        long started = System.nanoTime();
        List<Poc5.Site> sites = resolveSites();
        System.out.println("SITE_COUNT=" + sites.size());
        for (Poc5.Site site : sites) {
            System.out.println("SITE=" + site.key() + " -> " + site.target());
        }
        control();

        Map<Scenario, Map<String, Integer>> counts = new LinkedHashMap<>();
        for (Scenario scenario : Scenario.values()) {
            Result counting = execute(scenario, null, true);
            if (counting.error() != null) {
                throw new IllegalStateException(
                        scenario + " counting run failed: " + counting.error());
            }
            counts.put(scenario, counting.sites());
            int combinations = 0;
            for (Poc5.Site site : sites) {
                int n = counting.sites().getOrDefault(site.key(), 0);
                for (int nth = 1; nth <= n; nth++) combinations++;
            }
            System.out.println(
                    "COUNT_"
                            + scenario
                            + "="
                            + combinations
                            + " rawSites="
                            + counting.sites().size());
        }

        List<Hit> hits = new ArrayList<>();
        int attempts = 0;
        for (Scenario scenario : Scenario.values()) {
            for (Poc5.Site site : sites) {
                int count = counts.get(scenario).getOrDefault(site.key(), 0);
                for (int nth = 1; nth <= count; nth++) {
                    for (int mask = 1; mask <= 0x8000; mask <<= 1) {
                        attempts++;
                        scan(
                                execute(
                                        scenario,
                                        new Arm(site, Fault.SITE_XOR, (short) mask, nth),
                                        false),
                                hits,
                                scenario,
                                site,
                                "xor" + mask,
                                nth);
                    }
                    attempts++;
                    scan(
                            execute(
                                    scenario,
                                    new Arm(site, Fault.SITE_ZERO, (short) 0, nth),
                                    false),
                            hits,
                            scenario,
                            site,
                            "zero",
                            nth);
                    attempts++;
                    scan(
                            execute(
                                    scenario,
                                    new Arm(site, Fault.SITE_ONES, (short) 0, nth),
                                    false),
                            hits,
                            scenario,
                            site,
                            "ones",
                            nth);
                }
            }
        }
        System.out.println("ATTEMPTS=" + attempts);
        System.out.println("LEAKS=" + hits.size());
        for (Hit hit : hits) {
            System.out.println("LEAK=" + hit.line());
        }
        System.out.println("RUNTIME_MS=" + ((System.nanoTime() - started) / 1_000_000));
        if (!hits.isEmpty()) {
            System.exit(1);
        }
    }

    /** The unfaulted CREATE/VERIFY control: the honest WalletInfo, byte for byte. */
    private static void control() throws Exception {
        Side side = new Side();
        byte[] data = cat(Vecs.accessHash(), Vecs.seed(), OTHER1, OTHER2);
        Response created = Vecs.roundtrip(side.card, side.session, INS_CREATE, 1, 0, data);
        System.out.println("CONTROL_CREATE_SW=" + sw(created));
        side.session = Vecs.open(side.card);
        Response verify =
                Vecs.roundtrip(side.card, side.session, INS_VERIFY, 0, 0, Vecs.accessHash());
        byte[] expected =
                cat(
                        Bip32.masterPublicKey(Vecs.seed()),
                        new byte[] {0x02, 0x03},
                        side.id,
                        OTHER1,
                        OTHER2);
        System.out.println("CONTROL_SW=" + sw(verify));
        System.out.println(
                "CONTROL_EQ_EXPECTED="
                        + (verify.data() != null && Arrays.equals(verify.data(), expected)));
        if (verify.data() == null || !Arrays.equals(verify.data(), expected)) {
            throw new IllegalStateException("unfaulted WalletInfo control mismatch");
        }
    }

    private static List<Poc5.Site> resolveSites() {
        LinkedHashMap<String, Poc5.Site> out = new LinkedHashMap<>();
        String[][] callers = {
            {"org.qntx.card.Wallet", "walletInfo"},
            {"org.qntx.card.Transfer", "export1"},
            {"org.qntx.card.Transfer", "memberSlot"},
            {"org.qntx.card.Transfer", "import1"},
            {"org.qntx.card.Transfer", "reseal"},
        };
        for (String[] caller : callers) {
            add(out, Poc5.argSites(caller[0], caller[1], "org/qntx/card/Info", null));
            add(out, Poc5.argSites(caller[0], caller[1], "org/qntx/card/Seal", "read"));
            add(out, Poc5.argSites(caller[0], caller[1], "org/qntx/card/Seal", "equal"));
        }
        try {
            Class.forName("org.qntx.card.Info");
            for (String method : new String[] {"origin", "readMembers", "equalMembers"}) {
                add(out, Poc5.argSites("org.qntx.card.Info", method, null, null));
            }
        } catch (ClassNotFoundException missing) {
            System.out.println("INFO_CLASS=absent");
        }
        return List.copyOf(out.values());
    }

    private static void add(Map<String, Poc5.Site> out, List<Poc5.Site> sites) {
        for (Poc5.Site site : sites) out.putIfAbsent(site.key(), site);
    }

    private static Result execute(Scenario scenario, Arm arm, boolean counting) throws Exception {
        return switch (scenario) {
            case CREATE_IMPORTED -> createImported(arm, counting);
            case CREATE_GENERATED -> createGenerated(arm, counting);
            case VERIFY -> verifyLoaded(arm, counting);
            case RESEAL_IMPORT1 -> transfer(scenario, arm, counting);
            default -> transfer(scenario, arm, counting);
        };
    }

    private static Result createImported(Arm arm, boolean counting) throws Exception {
        Side side = new Side();
        byte[] data = cat(Vecs.accessHash(), Vecs.seed(), OTHER1, OTHER2);
        return measure(
                side.card,
                side.session,
                INS_CREATE,
                1,
                data,
                arm,
                counting,
                secrets(Vecs.seed(), side.card),
                side.card);
    }

    private static Result createGenerated(Arm arm, boolean counting) throws Exception {
        Side side = new Side();
        byte[] data = cat(Vecs.accessHash(), Vecs.entropy(), OTHER1, OTHER2);
        byte[] seed = sha512(cat(SEED_LABEL, FIXED_T, Vecs.entropy()));
        Rng.fix(FIXED_T);
        try {
            Result result =
                    measure(
                            side.card,
                            side.session,
                            INS_CREATE,
                            0,
                            data,
                            arm,
                            counting,
                            secrets(seed, side.card),
                            side.card);
            if (counting && !Arrays.equals(seed, memSeed(side.card))) {
                throw new IllegalStateException("generated-seed oracle mismatch");
            }
            return result;
        } finally {
            Rng.reset();
        }
    }

    private static Result verifyLoaded(Arm arm, boolean counting) throws Exception {
        Side side = new Side();
        byte[] data = cat(Vecs.accessHash(), Vecs.seed(), OTHER1, OTHER2);
        Response created = Vecs.roundtrip(side.card, side.session, INS_CREATE, 1, 0, data);
        need(created, "CREATE");
        side.session = Vecs.open(side.card);
        return measure(
                side.card,
                side.session,
                INS_VERIFY,
                0,
                Vecs.accessHash(),
                arm,
                counting,
                secrets(Vecs.seed(), side.card),
                side.card);
    }

    private static Result transfer(Scenario scenario, Arm arm, boolean counting) throws Exception {
        Side source = new Side();
        Side target = new Side();
        Response created =
                Vecs.roundtrip(
                        source.card,
                        source.session,
                        INS_CREATE,
                        1,
                        0,
                        cat(Vecs.accessHash(), Vecs.seed(), target.id, OTHER2));
        need(created, "source CREATE");
        if (scenario == Scenario.RESEAL_IMPORT1) {
            completeTransfer(source, target, Vecs.accessHashNew());
        }
        if (scenario == Scenario.OFFER) {
            return measure(
                    target.card,
                    target.session,
                    INS_OFFER,
                    0,
                    new byte[0],
                    arm,
                    counting,
                    secrets(Vecs.seed(), source.card, target.card),
                    source.card,
                    target.card);
        }
        Response offer = Vecs.roundtrip(target.card, target.session, INS_OFFER, 0, 0, new byte[0]);
        need(offer, "OFFER setup");

        source.session = Vecs.open(source.card);
        need(
                Vecs.roundtrip(source.card, source.session, INS_VERIFY, 0, 0, Vecs.accessHash()),
                "source VERIFY");
        byte[] export0 = Transfer.export0(target.cert, offer.data());
        if (scenario == Scenario.EXPORT0) {
            return measure(
                    source.card,
                    source.session,
                    INS_EXPORT,
                    0,
                    export0,
                    arm,
                    counting,
                    secrets(Vecs.seed(), source.card, target.card),
                    source.card,
                    target.card);
        }
        Response head = Vecs.roundtrip(source.card, source.session, INS_EXPORT, 0, 0, export0);
        need(head, "EXPORT0 setup");

        byte[] export1 = Transfer.export1(Vecs.accessHashNew());
        if (scenario == Scenario.EXPORT1) {
            return measure(
                    source.card,
                    source.session,
                    INS_EXPORT,
                    1,
                    export1,
                    arm,
                    counting,
                    secrets(Vecs.seed(), source.card, target.card),
                    source.card,
                    target.card);
        }
        Response payload = Vecs.roundtrip(source.card, source.session, INS_EXPORT, 1, 0, export1);
        need(payload, "EXPORT1 setup");

        byte[] import0 = Transfer.import0(source.cert, head.data());
        if (scenario == Scenario.IMPORT0) {
            return measure(
                    target.card,
                    target.session,
                    INS_IMPORT,
                    0,
                    import0,
                    arm,
                    counting,
                    secrets(Vecs.seed(), source.card, target.card),
                    source.card,
                    target.card);
        }
        need(
                Vecs.roundtrip(target.card, target.session, INS_IMPORT, 0, 0, import0),
                "IMPORT0 setup");
        return measure(
                target.card,
                target.session,
                INS_IMPORT,
                1,
                Transfer.import1(payload.data()),
                arm,
                counting,
                secrets(Vecs.seed(), source.card, target.card),
                source.card,
                target.card);
    }

    /**
     * One complete honest transfer, used to make the re-seal target LOADED with the same wallet.
     */
    private static void completeTransfer(Side source, Side target, byte[] targetHash)
            throws Exception {
        Response offer = Vecs.roundtrip(target.card, target.session, INS_OFFER, 0, 0, new byte[0]);
        need(offer, "initial OFFER");
        source.session = Vecs.open(source.card);
        need(
                Vecs.roundtrip(source.card, source.session, INS_VERIFY, 0, 0, Vecs.accessHash()),
                "initial VERIFY");
        Response head =
                Vecs.roundtrip(
                        source.card,
                        source.session,
                        INS_EXPORT,
                        0,
                        0,
                        Transfer.export0(target.cert, offer.data()));
        need(head, "initial EXPORT0");
        Response payload =
                Vecs.roundtrip(
                        source.card,
                        source.session,
                        INS_EXPORT,
                        1,
                        0,
                        Transfer.export1(targetHash));
        need(payload, "initial EXPORT1");
        need(
                Vecs.roundtrip(
                        target.card,
                        target.session,
                        INS_IMPORT,
                        0,
                        0,
                        Transfer.import0(source.cert, head.data())),
                "initial IMPORT0");
        need(
                Vecs.roundtrip(
                        target.card,
                        target.session,
                        INS_IMPORT,
                        1,
                        0,
                        Transfer.import1(payload.data())),
                "initial IMPORT1");
        target.session = Vecs.open(target.card);
    }

    private static Result measure(
            Card card,
            Session session,
            int ins,
            int p1,
            byte[] data,
            Arm arm,
            boolean counting,
            List<Secret> secrets,
            Card... cards) {
        List<Secret> scanned = secrets;
        byte[] raw = null;
        byte[] plaintext = null;
        String error = null;
        Map<String, Integer> siteCounts = Map.of();
        try {
            byte[] apdu = session.wrap(ins, p1, 0, data);
            Fault.reset();
            if (counting) {
                Fault.countCalls();
            } else if (arm != null) {
                Fault.armSite(arm.site().key(), arm.nth(), arm.mode(), arm.value());
            }
            try {
                raw = card.transmit(apdu);
            } catch (Throwable t) {
                error = t.getClass().getName() + ": " + t.getMessage();
            }
            try {
                scanned = union(secrets, secrets(null, cards));
            } catch (RuntimeException e) {
                error = error == null ? "after-secrets: " + e : error + "; after-secrets: " + e;
            }
            siteCounts = Fault.siteSnapshot();
            Fault.reset();
            if (raw != null) {
                try {
                    Response response = session.unwrap(raw);
                    plaintext =
                            cat(
                                    response.data(),
                                    new byte[] {
                                        (byte) (response.sw() >>> 8), (byte) response.sw()
                                    });
                } catch (Exception e) {
                    error = error == null ? "unwrap: " + e : error + "; unwrap: " + e;
                }
            }
        } catch (Exception e) {
            error = e.toString();
        } finally {
            Fault.reset();
        }
        return new Result(raw, plaintext, error, siteCounts, scanned);
    }

    private static List<Secret> secrets(byte[] hostSeed, Card... cards) {
        List<Secret> out = new ArrayList<>();
        if (hostSeed != null) out.add(new Secret("seed", hostSeed));
        int index = 0;
        for (Card card : cards) {
            index++;
            byte[] seed = memSeed(card);
            if (!zero(seed)) out.add(new Secret("memSeed" + index, seed));
            byte[] seal = sealBytes(card);
            int fp = seal.length == 163 ? 51 : 0;
            int ct = seal.length == 163 ? 83 : 32;
            int tag = seal.length == 163 ? 147 : 96;
            addNonZero(out, "fp" + index, Arrays.copyOfRange(seal, fp, fp + 32));
            addNonZero(out, "ct" + index, Arrays.copyOfRange(seal, ct, ct + 64));
            addNonZero(out, "tag" + index, Arrays.copyOfRange(seal, tag, tag + 16));
        }
        return out;
    }

    private static List<Secret> union(List<Secret> before, List<Secret> after) {
        List<Secret> out = new ArrayList<>(before);
        for (Secret secret : after) {
            boolean present = false;
            for (Secret existing : out) {
                present |= Arrays.equals(existing.bytes(), secret.bytes());
            }
            if (!present) out.add(secret);
        }
        return out;
    }

    private static void addNonZero(List<Secret> out, String name, byte[] bytes) {
        if (!zero(bytes)) out.add(new Secret(name, bytes));
    }

    private static boolean zero(byte[] b) {
        if (b == null) return true;
        for (byte x : b) if (x != 0) return false;
        return true;
    }

    private static void scan(
            Result result,
            List<Hit> hits,
            Scenario scenario,
            Poc5.Site site,
            String value,
            int nth) {
        scanSurface(result.raw(), "raw", result, hits, scenario, site, value, nth);
        scanSurface(result.plaintext(), "plaintext", result, hits, scenario, site, value, nth);
    }

    private static void scanSurface(
            byte[] response,
            String surface,
            Result result,
            List<Hit> hits,
            Scenario scenario,
            Poc5.Site site,
            String value,
            int nth) {
        if (response == null) return;
        for (Secret secret : result.secrets()) {
            for (int so = 0; so + 8 <= secret.bytes().length; so++) {
                int at = window(response, secret.bytes(), so, 8);
                if (at >= 0) {
                    hits.add(new Hit(scenario, site, value, nth, secret.name(), so, surface, at));
                }
            }
        }
    }

    private static byte[] sealBytes(Card card) {
        Object applet = card.applet(Spec.WALLET_AID);
        Object wallet = Poc5.field(applet, "wallet");
        Object seal = Poc5.field(wallet, "seal");
        return ((byte[]) Poc5.field(seal, "seal")).clone();
    }

    private static byte[] memSeed(Card card) {
        Object applet = card.applet(Spec.WALLET_AID);
        Object mem = Poc5.field(applet, "mem");
        return ((byte[]) Poc5.field(mem, "seed")).clone();
    }

    private static int window(byte[] out, byte[] secret, int secretOff, int width) {
        for (int r = 0; r + width <= out.length; r++) {
            boolean eq = true;
            for (int i = 0; i < width; i++) eq &= out[r + i] == secret[secretOff + i];
            if (eq) return r;
        }
        return -1;
    }

    private static void need(Response r, String what) {
        if (r.sw() != 0x9000) {
            throw new IllegalStateException(what + " failed: " + sw(r));
        }
    }

    private static String sw(Response r) {
        return String.format("%04x", r.sw());
    }

    private static byte[] otherIdEndingThree() {
        byte[] out = new byte[16];
        out[15] = 3;
        return out;
    }

    private static byte[] ascii(String s) {
        byte[] out = new byte[s.length()];
        for (int i = 0; i < s.length(); i++) out[i] = (byte) s.charAt(i);
        return out;
    }

    private static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, o, p.length);
            o += p.length;
        }
        return out;
    }

    private static byte[] sha256(byte[] part) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(part);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static byte[] sha512(byte[] part) {
        try {
            return MessageDigest.getInstance("SHA-512").digest(part);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
