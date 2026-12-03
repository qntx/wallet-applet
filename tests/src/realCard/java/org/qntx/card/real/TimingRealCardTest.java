// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.real;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.bouncycastle.math.ec.ECPoint;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Open;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.host.Transfer;
import org.qntx.card.host.WalletInfo;
import org.qntx.card.tests.EmuMember;
import org.qntx.card.tests.Vecs;

/**
 * The §16.6 timing suite on card A: 20 runs per command (n = 1 for GET_IDENTITY and PERSONALIZE,
 * which only exist in FACTORY), host-measured nanoseconds around the transmit call only. Asserts
 * every single command ≤ 1,500 ms, every §4.3 initialisation step ≤ 500 ms (§16.6) and the WAIT
 * median within the §3 item 9 bound of 900–1,100 ms; writes {@code timing.json} and {@code
 * timing.md}.
 *
 * <p>Wear budget: the CREATE/ERASE phase costs 20 CREATE + 20 ERASE persistent cycles per variant
 * as listed — inside the agreed allowance; the VERIFY rounds contribute the expected 40
 * verifications (20 right + 20 wrong-then-right pairs) plus ~200 untimed right VERIFYs that wipe
 * the derivation caches before each cold row. The transfer rows cost 10 T-OFFER + 10 T-INSTALL + 10
 * T-ERASE cycles (EXPORT writes nothing persistent); the member the transfer is timed against is
 * host-emulated ({@link EmuMember}) — the peer's crypto runs on the host, off the card's clock.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
final class TimingRealCardTest {
    private static final long LIMIT_NS = 1_500_000_000L;
    private static final long INIT_STEP_LIMIT_NS = 500_000_000L;
    private static final int RUNS = 20;
    private static final int TRANSFER_RUNS = 10;

    private record ParityInput(byte[] wire, byte[] tweak, String path) {}

    private record Row(String name, List<Long> nanos) {
        double median() {
            long[] s = sorted();
            return s.length % 2 == 1
                    ? s[s.length / 2] / 1e6
                    : (s[s.length / 2 - 1] + s[s.length / 2]) / 2e6;
        }

        double p95() {
            long[] s = sorted();
            return s[(int) Math.ceil(0.95 * s.length) - 1] / 1e6;
        }

        double min() {
            return sorted()[0] / 1e6;
        }

        double max() {
            return sorted()[sorted().length - 1] / 1e6;
        }

        private long[] sorted() {
            long[] s = nanos.stream().mapToLong(Long::longValue).toArray();
            Arrays.sort(s);
            return s;
        }
    }

    private static final List<Row> ROWS = new ArrayList<>();

    private static void sample(String name, long nanos) {
        for (Row r : ROWS) {
            if (r.name().equals(name)) {
                r.nanos().add(nanos);
                return;
            }
        }
        ROWS.add(new Row(name, new ArrayList<>(List.of(nanos))));
    }

    private static RealCard.Timed timedFull(byte[] apdu) {
        return Fixture.card().timed(apdu);
    }

    /** Depth-3/depth-5 paths of each family. */
    private static final byte[] SECP_D3 = Vecs.unhex("03800000548000000080000000"); // m/84'/0'/0'

    private static final byte[] SECP_D5 = Vecs.pathSecpEvm(); // m/44'/60'/0'/0/0
    private static final byte[] ED_D3 = Vecs.unhex("038000002c800001f580000000"); // m/44'/501'/0'
    private static final byte[] ED_D5 = Vecs.unhex("058000000080000001800000028000000380000004");
    private static final byte[] SECP_MAX = depthPath(org.qntx.card.host.Paths.MAX_DEPTH, false);
    private static final byte[] ED_MAX = depthPath(org.qntx.card.host.Paths.MAX_DEPTH, true);

    /**
     * Depth-u32 indices 0..depth−1 in the worst allowed §9.2 shape: for secp256k1 every index
     * before the last two is hardened; ed25519 is always all-hardened.
     */
    private static byte[] depthPath(int depth, boolean ed25519) {
        return depthPath(depth, ed25519, depth - 1);
    }

    /** {@link #depthPath(int, boolean)} with a selectable last index for the parity search. */
    private static byte[] depthPath(int depth, boolean ed25519, int last) {
        byte[] out = new byte[1 + 4 * depth];
        out[0] = (byte) depth;
        for (int i = 0; i < depth; i++) {
            boolean hard = ed25519 || i < depth - 2;
            long v = (hard ? 0x80000000L : 0) + (i == depth - 1 ? last : i);
            out[1 + 4 * i] = (byte) (v >>> 24);
            out[2 + 4 * i] = (byte) (v >>> 16);
            out[3 + 4 * i] = (byte) (v >>> 8);
            out[4 + 4 * i] = (byte) v;
        }
        return out;
    }

    /**
     * Searches the non-hardened last index and a small positive tweak host-side for y(P) odd and
     * y(Q) odd — the parity pair with the most conditional work in the BIP-340 row.
     */
    private static ParityInput oddOddInput(int depth) {
        for (int last = 0; last < 1024; last++) {
            byte[] wire = depthPath(depth, false, last);
            String path = org.qntx.card.host.Paths.format(wire);
            byte[] pub =
                    org.qntx.card.host.Crypto.decompress(
                            org.qntx.card.host.Bip32.derive(Vecs.seed(), path).publicKey());
            if ((pub[64] & 1) == 0) {
                continue;
            }
            ECPoint point =
                    org.qntx.card.host.Crypto.DOMAIN.getCurve().decodePoint(pub).normalize();
            if (point.getAffineYCoord().toBigInteger().testBit(0)) {
                point = point.negate();
            }
            for (int t = 1; t < 1024; t++) {
                ECPoint q =
                        point.add(org.qntx.card.host.Crypto.G.multiply(BigInteger.valueOf(t)))
                                .normalize();
                if (q.getAffineYCoord().toBigInteger().testBit(0)) {
                    byte[] tweak = new byte[32];
                    tweak[28] = (byte) (t >>> 24);
                    tweak[29] = (byte) (t >>> 16);
                    tweak[30] = (byte) (t >>> 8);
                    tweak[31] = (byte) t;
                    return new ParityInput(wire, tweak, path);
                }
            }
        }
        throw new IllegalStateException("no odd/odd parity input found for depth " + depth);
    }

    @Test
    @Order(1)
    void initIdentityAndPersonaliseOnce() throws Exception {
        Fixture.require();
        // GET_IDENTITY/PERSONALIZE exist only in FACTORY — a fresh install, n = 1
        Fixture.connect();
        Fixture.card()
                .reinstall(
                        Fixture.capPath(Fixture.CapKind.PROD),
                        RealCard.PACKAGE_AID,
                        RealCard.PACKAGE_AID,
                        RealCard.APPLET_AID,
                        RealCard.NDEF_INSTANCE_AID);
        Fixture.markInstalled(Fixture.CapKind.PROD);
        Fixture.select();
        RealCard.Timed t = timedFull(Vecs.unhex("80E0000000"));
        // the §4.3 drive: one step per GET_IDENTITY, each bounded by §16.6's 500 ms
        while (RealCard.sw(t.rapdu()) == 0x6283) {
            sample("INIT_STEP", t.nanos());
            t = timedFull(Vecs.unhex("80E0000000"));
        }
        assertEquals(0x9000, RealCard.sw(t.rapdu()), "GET_IDENTITY after init");
        sample("INIT_STEP", t.nanos());
        sample("GET_IDENTITY", t.nanos());
        assertTrue(t.nanos() <= LIMIT_NS, "GET_IDENTITY " + t.nanos());
        t = timedFull(Fixture.personalizeApdu());
        assertEquals(0x9000, RealCard.sw(t.rapdu()), "PERSONALIZE");
        sample("PERSONALIZE", t.nanos());
        assertTrue(t.nanos() <= LIMIT_NS, "PERSONALIZE " + t.nanos());
        Fixture.ensureFactoryField(Fixture.Life.BLANK);
    }

    @Test
    @Order(2)
    void commandTimings() throws Exception {
        Fixture.require();
        Fixture.ensureLoaded();
        byte[] rnd = new byte[32];
        Vecs.RND.nextBytes(rnd);
        byte[] rndTweak = new byte[32];
        byte[] tb = new java.math.BigInteger(1, rnd).mod(org.qntx.card.host.Crypto.N).toByteArray();
        System.arraycopy(
                tb,
                Math.max(0, tb.length - 32),
                rndTweak,
                Math.max(0, 32 - tb.length),
                Math.min(32, tb.length));
        byte[] bip86wire = Vecs.hex(Vecs.secpTemplate("btc-bip86"), "wire");
        // encode(A) for the ed25519 stream from the host derivation (§12.3) — never a card
        // PUBLIC_KEY, which would warm the derivation cache before the cold begin
        byte[] edLeaf =
                org.qntx.card.host.Slip10.derive(Vecs.seed(), "m/44'/501'/0'/0'").privateKey();
        assertArrayEquals(
                Vecs.pkEdSolana(), org.qntx.card.host.Slip10.wei(edLeaf), "host W(A) == vector");
        byte[] encodedA =
                org.qntx.card.host.Wei25519Map.encode(org.qntx.card.host.Slip10.wei(edLeaf));
        // every cold row is preceded by an untimed right VERIFY — §9.5 step 1 re-decrypts
        // the session seed and empties the derivation caches, i.e. the cold state
        for (int i = 0; i < RUNS; i++) {
            Open.Request req = Open.request(Vecs.RND);
            RealCard.Timed t = timedFull(req.apdu());
            sample("OPEN", t.nanos());
            Session s =
                    Open.response(req.secret(), req.apdu(), t.rapdu(), List.of(Vecs.caPublic()));
            // wrong-then-right VERIFY pair, each timed separately
            sample("VERIFY wrong", timedInner(s, 0x22, Vecs.accessHashWrong()));
            sample("VERIFY right", timedInner(s, 0x22, Vecs.accessHash()));
            sample("STATUS", timedInner(s, 0x20, new byte[0]));
            sample("CHANGE", timedInner(s, 0x23, Vecs.accessHashNew()));
            assertEquals(
                    0x9000,
                    s.unwrap(Fixture.card().transmit(s.wrap(0x23, 0, 0, Vecs.accessHash()))).sw(),
                    "CHANGE back");
            cold(s);
            publicKey(s, "secp depth3", SECP_D3, 0);
            cold(s);
            publicKey(s, "secp depth5", SECP_D5, 0);
            cold(s);
            publicKey(s, "ed25519 depth3", ED_D3, 1);
            cold(s);
            publicKey(s, "ed25519 depth5", ED_D5, 1);
            cold(s);
            signEcdsa(s, "depth5", SECP_D5);
            cold(s);
            signBip340(s, "untweaked", new byte[32], bip86wire);
            cold(s);
            signBip340(s, "tweak", rndTweak, bip86wire);
            if (i < 10) {
                cold(s);
                publicKey(s, "secp max-depth worst", SECP_MAX, 0);
                cold(s);
                publicKey(s, "ed25519 max-depth worst", ED_MAX, 1);
                cold(s);
                signEcdsa(s, "max-depth worst", SECP_MAX);
                cold(s);
                signBip340(s, "max-depth t0", new byte[32], SECP_MAX);
                cold(s);
                signBip340(s, "max-depth tweak", rndTweak, SECP_MAX);
                cold(s);
                signEd(s, 64, "max-depth cold", encodedA, ED_MAX);
            }
            for (int size : new int[] {64, 1232, 4032}) {
                cold(s);
                signEd(s, size, "cold", encodedA);
                signEd(s, size, "warm", encodedA);
            }
            sample("WAIT", timedInner(s, 0x25, new byte[0]));
            s.close();
        }
    }

    /**
     * An untimed right VERIFY: step 1 of §9.5 re-decrypts the session seed and empties the
     * derivation caches — the cold state every "cold" row must start from.
     */
    private static void cold(Session s) throws Exception {
        byte[] apdu = s.wrap(0x22, 0, 0, Vecs.accessHash());
        assertEquals(0x9000, s.unwrap(Fixture.card().transmit(apdu)).sw(), "cold VERIFY");
    }

    private static long timedInner(Session s, int ins, byte[] data) throws Exception {
        byte[] apdu = s.wrap(ins, 0, 0, data);
        RealCard.Timed t = timedFull(apdu);
        s.unwrap(t.rapdu());
        return t.nanos();
    }

    private static void publicKey(Session s, String name, byte[] wire, int p1) throws Exception {
        byte[] apdu = s.wrap(0x30, p1, 0, wire);
        RealCard.Timed t = timedFull(apdu);
        s.unwrap(t.rapdu());
        sample("PUBLIC_KEY " + name + " cold", t.nanos());
        apdu = s.wrap(0x30, p1, 0, wire);
        t = timedFull(apdu);
        s.unwrap(t.rapdu());
        sample("PUBLIC_KEY " + name + " warm", t.nanos());
        assertTrue(t.nanos() <= LIMIT_NS, "PUBLIC_KEY warm " + t.nanos());
    }

    private static void signEcdsa(Session s, String name, byte[] wire) throws Exception {
        byte[] data = new byte[32 + wire.length];
        System.arraycopy(Vecs.digest(), 0, data, 0, 32);
        System.arraycopy(wire, 0, data, 32, wire.length);
        byte[] apdu = s.wrap(0x31, 0, 0, data);
        RealCard.Timed t = timedFull(apdu);
        s.unwrap(t.rapdu());
        sample("SIGN_ECDSA " + name + " cold", t.nanos());
        apdu = s.wrap(0x31, 0, 0, data);
        t = timedFull(apdu);
        s.unwrap(t.rapdu());
        sample("SIGN_ECDSA " + name + " warm", t.nanos());
    }

    private static void signBip340(Session s, String name, byte[] tweak, byte[] wire)
            throws Exception {
        byte[] data = new byte[64 + wire.length];
        System.arraycopy(Vecs.message(), 0, data, 0, 32);
        System.arraycopy(tweak, 0, data, 32, 32);
        System.arraycopy(wire, 0, data, 64, wire.length);
        byte[] apdu = s.wrap(0x32, 0, 0, data);
        RealCard.Timed t = timedFull(apdu);
        s.unwrap(t.rapdu());
        sample("SIGN_BIP340 " + name + " cold", t.nanos());
        apdu = s.wrap(0x32, 0, 0, data);
        t = timedFull(apdu);
        s.unwrap(t.rapdu());
        sample("SIGN_BIP340 " + name + " warm", t.nanos());
    }

    private static void signEd(Session s, int size, String phase, byte[] encodedA)
            throws Exception {
        signEd(s, size, phase, encodedA, Vecs.pathEdSolana());
    }

    private static void signEd(Session s, int size, String phase, byte[] encodedA, byte[] path)
            throws Exception {
        byte[] message = new byte[size];
        Vecs.RND.nextBytes(message);
        long total = 0;
        RealCard.Timed t;
        byte[] apdu = s.wrap(0x33, 0, 0, path);
        t = timedFull(apdu);
        total += t.nanos();
        Response begin = s.unwrap(t.rapdu());
        assertEquals(0x9000, begin.sw(), "ed begin");
        sample("SIGN_ED25519 begin " + phase, t.nanos());
        byte[] encodedR = org.qntx.card.host.Wei25519Map.encode(begin.data());
        byte[] stream = org.qntx.card.host.Ed25519.stream(encodedR, encodedA, message);
        int off = 0;
        while (stream.length - off > 172) {
            int len = Math.min(236, stream.length - off - 172);
            apdu = s.wrap(0x33, 1, 0, Arrays.copyOfRange(stream, off, off + len));
            t = timedFull(apdu);
            total += t.nanos();
            s.unwrap(t.rapdu());
            sample("SIGN_ED25519 update", t.nanos());
            off += len;
        }
        apdu =
                s.wrap(
                        0x33,
                        2,
                        0,
                        org.qntx.card.host.Ed25519.finishData(
                                Arrays.copyOfRange(stream, 0, off),
                                Arrays.copyOfRange(stream, off, stream.length)));
        t = timedFull(apdu);
        total += t.nanos();
        Response fin = s.unwrap(t.rapdu());
        assertEquals(0x9000, fin.sw(), "ed finish");
        sample("SIGN_ED25519 finish " + phase, t.nanos());
        sample("SIGN_ED25519 " + size + "B total " + phase, total);
    }

    /**
     * Optional cold depth sweep for the §7 maximum-depth decision, enabled by {@code
     * -PrealCardDepthSweep}: depths 1..MAX_DEPTH, n = 10, maxima reported with every other row.
     */
    @Test
    @Order(3)
    void depthSweep() throws Exception {
        Fixture.require();
        org.junit.jupiter.api.Assumptions.assumeTrue(
                Boolean.parseBoolean(System.getProperty("qntx.realcard.depthSweep", "false")),
                "not run: no -PrealCardDepthSweep");
        Fixture.ensureLoaded();
        byte[] encodedA =
                org.qntx.card.host.Wei25519Map.encode(
                        org.qntx.card.host.Slip10.wei(
                                org.qntx.card.host.Slip10.derive(Vecs.seed(), "m/44'/501'/0'/0'")
                                        .privateKey()));
        byte[] tweak = new byte[32];
        tweak[31] = 1;
        Session s = Fixture.verified();
        for (int depth = 1; depth <= org.qntx.card.host.Paths.MAX_DEPTH; depth++) {
            byte[] secp = depthPath(depth, false);
            byte[] ed = depthPath(depth, true);
            ParityInput oddOdd = oddOddInput(depth);
            for (int i = 0; i < 10; i++) {
                cold(s);
                publicKey(s, "sweep secp d" + depth, secp, 0);
                cold(s);
                publicKey(s, "sweep ed d" + depth, ed, 1);
                cold(s);
                signEcdsa(s, "sweep d" + depth, secp);
                cold(s);
                signBip340(s, "sweep oddodd d" + depth, oddOdd.tweak(), oddOdd.wire());
                cold(s);
                signBip340(s, "sweep t0 d" + depth, new byte[32], secp);
                cold(s);
                signEd(s, 64, "sweep d" + depth + " cold", encodedA, ed);
            }
        }
        byte[] depth6 = depthPath(6, false);
        byte[] nonconforming = Vecs.unhex("058000000000000001800000020000000300000004");
        assertEquals(0x6A80, Fixture.cmd(s, 0x30, 0, 0, depth6).sw(), "depth 6 is refused");
        assertEquals(0x6A80, Fixture.cmd(s, 0x30, 0, 0, nonconforming).sw(), "shape is enforced");
        s.close();
    }

    @Test
    @Order(4)
    void createEraseTimings() throws Exception {
        Fixture.require();
        for (int i = 0; i < RUNS; i++) {
            Fixture.ensureBlank();
            Session s = Fixture.open();
            byte[] gen = new byte[64];
            System.arraycopy(Vecs.accessHash(), 0, gen, 0, 32);
            System.arraycopy(Vecs.entropy(), 0, gen, 32, 32);
            byte[] apdu = s.wrap(0x21, 0, 0, gen);
            RealCard.Timed t = timedFull(apdu);
            assertEquals(0x9000, s.unwrap(t.rapdu()).sw(), "CREATE P1=0");
            sample("CREATE P1=0", t.nanos());
            apdu = s.wrap(0x24, 0, 0, new byte[0]);
            t = timedFull(apdu);
            assertEquals(0x9000, s.unwrap(t.rapdu()).sw(), "ERASE");
            sample("ERASE", t.nanos());
            Fixture.ensureFactoryField(Fixture.Life.BLANK);
            byte[] imp = new byte[96];
            System.arraycopy(Vecs.accessHash(), 0, imp, 0, 32);
            System.arraycopy(Vecs.seed(), 0, imp, 32, 64);
            apdu = s.wrap(0x21, 1, 0, imp);
            t = timedFull(apdu);
            assertEquals(0x9000, s.unwrap(t.rapdu()).sw(), "CREATE P1=1");
            sample("CREATE P1=1", t.nanos());
            apdu = s.wrap(0x24, 0, 0, new byte[0]);
            t = timedFull(apdu);
            assertEquals(0x9000, s.unwrap(t.rapdu()).sw(), "ERASE");
            sample("ERASE", t.nanos());
            Fixture.ensureFactoryField(Fixture.Life.BLANK);
            s.close();
        }
        // leave the card LOADED with the test seed for the differential suite
        Fixture.ensureLoaded();
    }

    @Test
    @Order(5)
    void offerTimings() throws Exception {
        Fixture.require();
        // a fresh imported wallet guarantees offer = NONE for the T-OFFER row
        Fixture.ensureBlank();
        Session s0 = Fixture.open();
        byte[] data = new byte[96];
        System.arraycopy(Vecs.accessHash(), 0, data, 0, 32);
        System.arraycopy(Vecs.seed(), 0, data, 32, 64);
        assertEquals(0x9000, Fixture.cmd(s0, 0x21, 1, 0, data).sw(), "CREATE imported");
        Fixture.ensureFactoryField(Fixture.Life.LOADED);
        s0.close();
        Session s = Fixture.verified();
        // offer = NONE: T-OFFER commits a fresh link pair before the output — n = 1
        RealCard.Timed t = timedFull(s.wrap(0x40, 0, 0, new byte[0]));
        assertEquals(0x9000, s.unwrap(t.rapdu()).sw(), "OFFER offer=NONE");
        sample("OFFER offer=NONE", t.nanos());
        for (int i = 0; i < RUNS; i++) {
            t = timedFull(s.wrap(0x40, 0, 0, new byte[0]));
            assertEquals(0x9000, s.unwrap(t.rapdu()).sw(), "OFFER offer=VALID");
            sample("OFFER offer=VALID", t.nanos());
        }
        s.close();
    }

    /**
     * EXPORT/IMPORT timed against a host-emulated member ({@link EmuMember}, ca1 cert): the flow of
     * {@code EmuMemberFlowTest} run on card A, n = 10. Each EXPORT sample makes the member a fresh
     * offer and decrypts the released record (correctness, not only timing); each IMPORT sample
     * re-offers the card, ships a sealed payload and restores BLANK.
     */
    @Test
    @Order(6)
    void transferTimings() throws Exception {
        Fixture.require();
        // EXPORT: card A LOADED with members {A, M}; CREATE leaves this session verified (§9.4)
        EmuMember m = new EmuMember();
        Fixture.ensureBlank();
        Session s = Fixture.open();
        byte[] create = new byte[96 + 16];
        System.arraycopy(Vecs.accessHash(), 0, create, 0, 32);
        System.arraycopy(Vecs.seed(), 0, create, 32, 64);
        System.arraycopy(m.cardId, 0, create, 96, 16);
        assertEquals(0x9000, Fixture.cmd(s, 0x21, 1, 0, create).sw(), "CREATE with member M");
        Fixture.ensureFactoryField(Fixture.Life.LOADED);
        byte[] cardA = Fixture.cardA();
        byte[] cardCert = Fixture.identity();
        for (int i = 0; i < TRANSFER_RUNS; i++) {
            byte[] offer = m.newOffer(); // a fresh LK_T ‖ sig_T per sample
            RealCard.Timed t = timedFull(s.wrap(0x41, 0, 0, Transfer.export0(m.cert, offer)));
            sample("EXPORT P1=0", t.nanos());
            Response e0 = s.unwrap(t.rapdu());
            assertEquals(0x9000, e0.sw(), "EXPORT P1=0");
            Transfer.ExportHead head =
                    Transfer.decodeExportHead(e0.data(), cardCert, m.cert, m.lk());
            t = timedFull(s.wrap(0x41, 1, 0, Transfer.export1(Vecs.accessHashNew())));
            sample("EXPORT P1=1", t.nanos());
            Response e1 = s.unwrap(t.rapdu());
            assertEquals(0x9000, e1.sw(), "EXPORT P1=1");
            // the host as M opens the record: it must carry the seed card A was created with
            byte[] transcript = EmuMember.transcript(cardA, m.a, m.lk(), head.e());
            byte[] payload = EmuMember.unsealRecord(m.z(head.e()), transcript, e1.data());
            assertNotNull(payload, "emulated member cannot open the export record");
            assertArrayEquals(Vecs.seed(), Arrays.copyOfRange(payload, 1, 65), "exported seed");
            assertArrayEquals(
                    Vecs.accessHashNew(),
                    Arrays.copyOfRange(payload, 65, 97),
                    "accessHash_T in the payload");
        }
        s.close();

        // IMPORT: card A BLANK; the host plays the source S of a set {S, A} (§11.3)
        EmuMember src = new EmuMember();
        for (int i = 0; i < TRANSFER_RUNS; i++) {
            Fixture.ensureBlank();
            s = Fixture.open();
            Response offer = Fixture.cmd(s, 0x40, 0, 0, new byte[0]);
            assertEquals(0x9000, offer.sw(), "OFFER");
            byte[] lk = Arrays.copyOf(offer.data(), 65);
            byte[][] headE = src.importHead(cardA, lk); // {cert_S ‖ E ‖ sig_S, e}
            RealCard.Timed t = timedFull(s.wrap(0x42, 0, 0, headE[0]));
            sample("IMPORT P1=0", t.nanos());
            assertEquals(0x9000, s.unwrap(t.rapdu()).sw(), "IMPORT P1=0");
            byte[] z = EmuMember.ecdhX(new BigInteger(1, headE[1]), lk);
            byte[] m0 =
                    EmuMember.transcript(src.a, cardA, lk, Arrays.copyOfRange(headE[0], 97, 162));
            byte[] payload =
                    EmuMember.payload(
                            0x02, Vecs.seed(), Vecs.accessHashNew(), src.cardId, Ids.cardId(cardA));
            byte[] record = EmuMember.sealRecord(z, m0, payload);
            t = timedFull(s.wrap(0x42, 1, 0, Transfer.import1(record)));
            sample("IMPORT P1=1", t.nanos());
            Response i1 = s.unwrap(t.rapdu());
            assertEquals(0x9000, i1.sw(), "IMPORT P1=1");
            WalletInfo w = WalletInfo.parse(i1.data());
            assertArrayEquals(
                    Vecs.seedMasterPublicKey(), w.masterPublicKey(), "imported master key");
            // untimed: VERIFY with the transferred hash proves the install, ERASE restores
            // BLANK for the next sample
            assertEquals(
                    0x9000,
                    Fixture.cmd(s, 0x22, 0, 0, Vecs.accessHashNew()).sw(),
                    "VERIFY with accessHash_T");
            Fixture.erase(s);
            s.close();
        }
    }

    @Test
    @Order(7)
    void selectTimings() throws Exception {
        Fixture.require();
        Fixture.ensureSelected();
        RealCard card = Fixture.card();
        // warm row: SELECT of the already-selected wallet (re-SELECT, same channel)
        for (int i = 0; i < RUNS; i++) {
            RealCard.Timed t = timedFull(org.qntx.card.tests.Spec.SELECT);
            assertEquals(0x9000, RealCard.sw(t.rapdu()), "SELECT re-select");
            sample("SELECT", t.nanos());
        }
        // cold row: the first wallet SELECT after a field reset
        for (int i = 0; i < RUNS; i++) {
            card.reset();
            RealCard.Timed t = timedFull(org.qntx.card.tests.Spec.SELECT);
            assertEquals(0x9000, RealCard.sw(t.rapdu()), "SELECT after reset");
            sample("SELECT after reset", t.nanos());
        }
        // the §15 NDEF applet shares the wallet's context: selecting it deselects the wallet
        for (int i = 0; i < RUNS; i++) {
            RealCard.Timed t = timedFull(RealCard.SELECT_NDEF);
            assertEquals(0x9000, RealCard.sw(t.rapdu()), "NDEF SELECT");
            sample("NDEF SELECT", t.nanos());
        }
        for (String[] row :
                new String[][] {
                    {"NDEF READ CC", "00A4000C02E103"}, {"NDEF READ FILE", "00A4000C02E104"}
                }) {
            for (int i = 0; i < RUNS; i++) {
                RealCard.Timed sel = timedFull(Vecs.unhex(row[1]));
                assertEquals(0x9000, RealCard.sw(sel.rapdu()), row[0] + " select file");
                RealCard.Timed t = timedFull(Vecs.unhex("00B0000000"));
                assertEquals(0x9000, RealCard.sw(t.rapdu()), row[0]);
                sample(row[0], t.nanos());
            }
        }
        // leave the wallet selected for the suites that follow
        RealCard.Timed back = timedFull(org.qntx.card.tests.Spec.SELECT);
        assertEquals(0x9000, RealCard.sw(back.rapdu()), "wallet re-selected after the NDEF rows");
    }

    @Test
    @Order(8)
    void writeReportAndAssertBounds() throws Exception {
        Fixture.require();
        StringBuilder md =
                new StringBuilder(
                        "| command | n | min | median | p95 | max | bound ms | ≤bound |\n");
        md.append("| --- | --- | --- | --- | --- | --- | --- | --- |\n");
        Map<String, Object> json = new LinkedHashMap<>();
        boolean waitChecked = false;
        for (Row r : ROWS) {
            // report-only rows: a streamed total is the host-side sum of several commands —
            // §16.6's bound is per command: 500 ms for a §4.3 step, 1,500 ms otherwise
            boolean bound = !r.name().contains(" total ");
            int boundMs = r.name().equals("INIT_STEP") ? 500 : 1500;
            md.append(
                    String.format(
                            "| %s | %d | %.1f | %.1f | %.1f | %.1f | %s | %s |\n",
                            r.name(),
                            r.nanos().size(),
                            r.min(),
                            r.median(),
                            r.p95(),
                            r.max(),
                            bound ? String.valueOf(boundMs) : "—",
                            bound ? (r.max() <= boundMs ? "yes" : "NO") : "—"));
            Map<String, Object> j = new LinkedHashMap<>();
            j.put("n", r.nanos().size());
            j.put("minMs", r.min());
            j.put("medianMs", r.median());
            j.put("p95Ms", r.p95());
            j.put("maxMs", r.max());
            json.put(r.name(), j);
        }
        Files.writeString(
                Fixture.out().resolve("timing.json"),
                com.fasterxml.jackson.jr.ob.JSON.std.asString(json));
        Files.writeString(Fixture.out().resolve("timing.md"), md.toString());
        for (Row r : ROWS) {
            if (r.name().contains(" total ")) {
                continue;
            }
            if (r.name().equals("INIT_STEP")) {
                // §16.6: each §4.3 step MUST complete within 500 ms
                assertTrue(r.max() <= 500, "INIT_STEP max " + r.max() + " ms > 500");
                continue;
            }
            assertTrue(r.max() <= 1500, r.name() + " max " + r.max() + " ms > 1500");
            if (r.name().equals("WAIT")) {
                waitChecked = true;
                assertTrue(
                        r.median() >= 900 && r.median() <= 1100,
                        "WAIT median " + r.median() + " outside 900–1100 (§3 item 9)");
            }
        }
        assertTrue(waitChecked, "WAIT was not measured");
    }

    @AfterAll
    static void cleanUpCard() throws Exception {
        if (Fixture.available()) {
            Fixture.cleanupCard();
        }
    }
}
