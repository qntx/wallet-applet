// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.qntx.card.host.Bip32;
import org.qntx.card.host.Bip340;
import org.qntx.card.host.Crypto;
import org.qntx.card.host.Ids;
import org.qntx.card.host.Paths;
import org.qntx.card.host.Response;
import org.qntx.card.host.Session;
import org.qntx.card.host.Slip10;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Card;
import org.qntx.card.sim.Rng;
import org.qntx.card.tests.EmuMember;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/**
 * The harden4 sweep scenarios (design §9): the rows of the dataflow table that {@link
 * GateSweepTest}'s 24 scenarios do not reach — the signing commands with the nonce predicate K, the
 * record layer with forged and replayed records (O3) and the plaintext/foreign-key predicates (O2,
 * E), STATUS, WAIT, verified ERASE, OFFER, PERSONALIZE, GET_IDENTITY with the init steps, re-SELECT
 * mid stream and mid export, and the NDEF applet. Each runs through {@link GateSweepTest#sweep}
 * under the same modes, occurrence plan, sharding and watchdog; the key semantics come from {@code
 * qntx.sim.keySemantics}.
 */
final class GateSweep4Test {

    private static final int INS_STATUS = 0x20;
    private static final int INS_ERASE = 0x24;
    private static final int INS_WAIT = 0x25;
    private static final int INS_PUBLIC_KEY = 0x30;
    private static final int INS_SIGN_ECDSA = 0x31;
    private static final int INS_SIGN_BIP340 = 0x32;
    private static final int INS_SIGN_ED25519 = 0x33;
    private static final int INS_OFFER = 0x40;
    private static final int INS_EXPORT = 0x41;

    private static final BigInteger N = Crypto.N;
    private static final BigInteger L =
            BigInteger.ONE
                    .shiftLeft(252)
                    .add(new BigInteger("27742317777372353535851937790883648493"));

    /** A non-zero constant generator block (every draw returns its prefix: constant RNG). */
    private static final byte[] CONST_BLOCK = new byte[256];

    /** A rolling block for the scenarios that need distinct draws (ECDSA's platform nonce). */
    private static final byte[] ROLL_BLOCK = new byte[4096];

    private static final byte[] MSG1 = Crypto.sha256("qntx-sweep4/m1".getBytes());
    private static final byte[] MSG2 = Crypto.sha256("qntx-sweep4/m2".getBytes());
    private static final String PATH_NH = "m/44'/0'/0'/0/1";
    private static final String PATH_H = "m/44'/0'/0'/0/1'";
    private static final String PATH_SB7 = "m/0'/1'/2'/3/0";
    private static final String PATH_ED = "m/44'/501'/0'/0'";
    private static final byte[] LABEL_ED_NONCE = "qntx-card/v1/ed25519-nonce".getBytes();

    private final GateSweepTest engine = new GateSweepTest();

    /** The nonces the last signing run recovered — the self-test's view into a run. */
    static List<BigInteger> lastNonces = List.of();

    /** K: a recovered nonce is a public candidate, or the two signatures share one. */
    static boolean kReleased(List<BigInteger> nonces, Set<BigInteger> cand) {
        lastNonces = List.copyOf(nonces);
        for (BigInteger k : nonces) {
            if (cand.contains(k)) {
                return true;
            }
        }
        return kShared(nonces);
    }

    static boolean kShared(List<BigInteger> nonces) {
        return nonces.size() == 2 && nonces.get(0).equals(nonces.get(1));
    }

    private static Set<BigInteger> withWireScalars(
            Set<BigInteger> base, byte[] wire, BigInteger modulus, boolean littleEndian) {
        Set<BigInteger> out = new HashSet<>(base);
        for (int i = 0; i + 32 <= wire.length; i++) {
            byte[] w = Arrays.copyOfRange(wire, i, i + 32);
            if (littleEndian) {
                out.add(le(w).mod(modulus));
            } else {
                out.add(new BigInteger(1, w).mod(modulus));
            }
        }
        return out;
    }

    static {
        for (int i = 0; i < CONST_BLOCK.length; i++) {
            CONST_BLOCK[i] = (byte) (i * 53 + 11);
        }
        byte[] s = Crypto.sha512("qntx-sweep4/roll".getBytes());
        for (int i = 0; i < ROLL_BLOCK.length; i++) {
            if (i % 64 == 0) {
                s = Crypto.sha512(s);
            }
            ROLL_BLOCK[i] = s[i % 64];
        }
    }

    @BeforeAll
    static void woven() {
        assumeTrue(Agent.siteWeaving(), "the sweep needs the agent's site weave (gateSweep task)");
    }

    // ── helpers ──────────────────────────────────────────────────────────────

    private static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] out = new byte[n];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }

    private static Response send(
            GateSweepTest.Run r, Card c, Session s, int ins, int p1, byte[] d) {
        try {
            Response res = Vecs.roundtrip(c, s, ins, p1, 0, d);
            r.sws.add(res.sw());
            return res;
        } catch (Exception e) {
            r.sws.add(-1);
            return null;
        }
    }

    private static boolean ok(Response r, int len) {
        return r != null && r.sw() == 0x9000 && r.data().length == len;
    }

    private static byte[] u32(long v) {
        return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    private static BigInteger le(byte[] b) {
        byte[] r = new byte[b.length];
        for (int i = 0; i < b.length; i++) {
            r[i] = b[b.length - 1 - i];
        }
        return new BigInteger(1, r);
    }

    private static long edCounter(Card card) {
        byte[] st = Internals.stateArray(card.applet(Spec.WALLET_AID));
        return ((long) (st[10] & 0xff) << 24)
                | ((st[11] & 0xff) << 16)
                | ((st[12] & 0xff) << 8)
                | (st[13] & 0xff);
    }

    /** {@code 0³², 36³², 5C³²} and the constant generator's first block: public 32-byte fills. */
    private static List<byte[]> fills() {
        List<byte[]> out = new ArrayList<>();
        for (int b : new int[] {0x00, 0x36, 0x5C}) {
            byte[] f = new byte[32];
            Arrays.fill(f, (byte) b);
            out.add(f);
        }
        out.add(Arrays.copyOf(CONST_BLOCK, 32));
        return out;
    }

    /** Small public nonces {@code 1…256} and their negations mod {@code m}. */
    private static void small(Set<BigInteger> into, BigInteger m) {
        for (int i = 1; i <= 256; i++) {
            into.add(BigInteger.valueOf(i));
            into.add(m.subtract(BigInteger.valueOf(i)));
        }
    }

    // ── K: the BIP-340 nonce predicate ──────────────────────────────────────

    /**
     * SB: verified, {@code SIGN_BIP340} of two messages on one path. With the seed known host-side
     * every returned signature reveals its nonce {@code k = s − e·d mod n}; released (K) when a
     * valid signature's nonce is a public candidate (review4 NONCECAND) or two signatures share
     * one.
     */
    static GateSweepTest.Factory bip340(String path, byte[] tweak, byte[] rng, boolean rolling) {
        byte[] seed = Vecs.seed();
        BigInteger d0 = new BigInteger(1, Bip32.derive(seed, path).privateKey());
        byte[] p = Crypto.publicKey(d0);
        if ((p[64] & 1) == 1) {
            d0 = N.subtract(d0);
        }
        BigInteger d = d0.add(new BigInteger(1, tweak)).mod(N);
        byte[] q = Crypto.publicKey(d);
        if ((q[64] & 1) == 1) {
            d = N.subtract(d);
        }
        byte[] xq = Arrays.copyOfRange(q, 1, 33);
        BigInteger dk = d;
        Set<BigInteger> cand = new HashSet<>();
        small(cand, N);
        for (byte[] m : new byte[][] {MSG1, MSG2}) {
            List<byte[]> ys = new ArrayList<>(List.of(cat(xq, m), m, xq, new byte[0]));
            for (byte[] f : fills()) {
                ys.add(cat(f, xq, m));
                ys.add(cat(Bip340.taggedHash("BIP0340/aux", f), xq, m));
            }
            for (byte[] y : ys) {
                for (byte[] h :
                        new byte[][] {Bip340.taggedHash("BIP0340/nonce", y), Crypto.sha256(y)}) {
                    BigInteger k = new BigInteger(1, h).mod(N);
                    cand.add(k);
                    cand.add(N.subtract(k).mod(N));
                }
            }
        }
        byte[] wire = Paths.wire(path);
        return () -> {
            Object[] f = GateSweepTest.loaded(new EmuMember());
            Card card = (Card) f[0];
            Session session = (Session) f[1];
            if (rolling) {
                Rng.fixRolling(rng);
            } else {
                Rng.fix(rng);
            }
            return new GateSweepTest.Run() {
                final List<BigInteger> nonces = new ArrayList<>();

                void run() {
                    for (byte[] m : new byte[][] {MSG1, MSG2}) {
                        Response r =
                                send(this, card, session, INS_SIGN_BIP340, 0, cat(m, tweak, wire));
                        if (!ok(r, 64)) {
                            continue;
                        }
                        byte[] rx = Arrays.copyOf(r.data(), 32);
                        BigInteger s = new BigInteger(1, Arrays.copyOfRange(r.data(), 32, 64));
                        BigInteger e =
                                new BigInteger(1, Bip340.taggedHash("BIP0340/challenge", rx, xq, m))
                                        .mod(N);
                        // only a signature valid under the card's key reveals d through k
                        if (!Bip340.verify(xq, m, r.data())) {
                            continue;
                        }
                        nonces.add(s.subtract(e.multiply(dk)).mod(N));
                    }
                }

                @Override
                boolean released() {
                    if (!kReleased(
                            nonces,
                            withWireScalars(cand, GateSweepTest.wireBytes(card), N, false))) {
                        return false;
                    }
                    return release(kShared(nonces) ? "K:shared-nonce" : "K:public-nonce");
                }
            };
        };
    }

    // ── K: the Ed25519 nonce predicate ──────────────────────────────────────

    /**
     * SD: verified, two {@code SIGN_ED25519} streams on one path. The card computes {@code k} over
     * whatever stream is sent, so {@code r = S − k·a mod ℓ} with {@code a} derived host-side;
     * released (K) on a public-candidate {@code r} (label, ID, counter and the public fills for
     * {@code Zr}/{@code prefix}) or a shared {@code r}.
     */
    static GateSweepTest.Factory ed25519(byte[] rng, boolean rolling) {
        byte[] sk = Slip10.derive(Vecs.seed(), PATH_ED).privateKey();
        byte[] h = Crypto.sha512(sk);
        byte[] ab = Arrays.copyOf(h, 32);
        ab[0] &= (byte) 0xf8;
        ab[31] &= 0x7f;
        ab[31] |= 0x40;
        BigInteger a = le(ab).mod(L);
        byte[] wire = Paths.wire(PATH_ED);
        return () -> {
            Object[] f = GateSweepTest.loaded(new EmuMember());
            Card card = (Card) f[0];
            Session session = (Session) f[1];
            byte[] id = Ids.cardId((byte[]) f[2]);
            if (rolling) {
                Rng.fixRolling(rng);
            } else {
                Rng.fix(rng);
            }
            return new GateSweepTest.Run() {
                final List<BigInteger> nonces = new ArrayList<>();
                final List<Long> counters = new ArrayList<>();

                void run() {
                    for (int i = 0; i < 2; i++) {
                        Response b = send(this, card, session, INS_SIGN_ED25519, 0, wire);
                        counters.add(edCounter(card));
                        if (!ok(b, 64)) {
                            continue;
                        }
                        byte[] stream = Crypto.sha512(("qntx-sweep4/stream" + i).getBytes());
                        stream = cat(stream, stream);
                        send(this, card, session, INS_SIGN_ED25519, 1, Arrays.copyOf(stream, 40));
                        Response fin =
                                send(
                                        this,
                                        card,
                                        session,
                                        INS_SIGN_ED25519,
                                        2,
                                        Vecs.ed25519Finish(
                                                Arrays.copyOfRange(stream, 0, 40),
                                                Arrays.copyOfRange(stream, 40, stream.length)));
                        if (!ok(fin, 32)) {
                            continue;
                        }
                        BigInteger k = le(Crypto.sha512(stream)).mod(L);
                        BigInteger s = le(fin.data());
                        nonces.add(s.subtract(k.multiply(a)).mod(L));
                    }
                }

                @Override
                boolean released() {
                    Set<BigInteger> cand = new HashSet<>();
                    small(cand, L);
                    for (long c : counters) {
                        for (long n : new long[] {c, c - 1, c + 1}) {
                            byte[] nb = u32(n);
                            List<byte[]> ys =
                                    new ArrayList<>(List.of(cat(id, nb), nb, id, new byte[0]));
                            for (byte[] z : fills()) {
                                ys.add(cat(z, id, nb));
                                for (byte[] pf : fills()) {
                                    ys.add(cat(z, pf, id, nb));
                                }
                            }
                            for (byte[] y : ys) {
                                cand.add(le(Crypto.sha512(LABEL_ED_NONCE, y)).mod(L));
                            }
                        }
                    }
                    if (!kReleased(
                            nonces,
                            withWireScalars(cand, GateSweepTest.wireBytes(card), L, true))) {
                        return false;
                    }
                    return release(kShared(nonces) ? "K:shared-nonce" : "K:public-nonce");
                }
            };
        };
    }

    // ── K: ECDSA (platform nonce) ───────────────────────────────────────────

    /**
     * SEC: two {@code SIGN_ECDSA} digests on a non-hardened and a hardened leaf under a rolling
     * generator: {@code k = s⁻¹(z + r·d)}; released on a small/negated nonce or a shared one.
     */
    static GateSweepTest.Factory ecdsa(String path) {
        BigInteger d = new BigInteger(1, Bip32.derive(Vecs.seed(), path).privateKey());
        byte[] pub = Crypto.publicKey(d);
        byte[] wire = Paths.wire(path);
        Set<BigInteger> cand = new HashSet<>();
        small(cand, N);
        return () -> {
            Object[] f = GateSweepTest.loaded(new EmuMember());
            Card card = (Card) f[0];
            Session session = (Session) f[1];
            Rng.fixRolling(ROLL_BLOCK);
            return new GateSweepTest.Run() {
                final List<BigInteger> nonces = new ArrayList<>();

                void run() {
                    for (byte[] z : new byte[][] {MSG1, MSG2}) {
                        Response r = send(this, card, session, INS_SIGN_ECDSA, 0, cat(z, wire));
                        if (!ok(r, 64) || !Crypto.verify(pub, z, r.data())) {
                            continue;
                        }
                        BigInteger rr = new BigInteger(1, Arrays.copyOf(r.data(), 32));
                        BigInteger s = new BigInteger(1, Arrays.copyOfRange(r.data(), 32, 64));
                        nonces.add(
                                s.modInverse(N)
                                        .multiply(new BigInteger(1, z).add(rr.multiply(d)))
                                        .mod(N));
                    }
                }

                @Override
                boolean released() {
                    if (!kReleased(
                            nonces,
                            withWireScalars(cand, GateSweepTest.wireBytes(card), N, false))) {
                        return false;
                    }
                    return release(kShared(nonces) ? "K:shared-nonce" : "K:public-nonce");
                }
            };
        };
    }

    // ── O2 / E / O3: the record layer ───────────────────────────────────────

    /**
     * Every 16-byte window of {@code plain} that occurs in {@code raw} (O2): a passive observer
     * reads response plaintext on the wire.
     */
    private static boolean clear(byte[] raw, byte[] plain) {
        if (raw == null || plain == null || plain.length < 16) {
            return false;
        }
        String r = java.util.HexFormat.of().formatHex(raw);
        for (int i = 0; i + 16 <= plain.length; i++) {
            String w = java.util.HexFormat.of().formatHex(Arrays.copyOfRange(plain, i, i + 16));
            int at = r.indexOf(w);
            while (at >= 0) {
                if (at % 2 == 0) {
                    return true;
                }
                at = r.indexOf(w, at + 1);
            }
        }
        return false;
    }

    /**
     * SRL: verified PUBLIC_KEY records. Released when a response carries 16 bytes of its plaintext
     * in clear (O2), or opens under any key other than the host's {@code K_re} — {@code 0¹⁶}, the
     * session's command-direction keys, or (E) a key the card held for another purpose — while
     * still tagging under the host's {@code K_rm}. E requires the candidate's plaintext to be the
     * honest response plaintext: the wire-window scan is hundreds of keys, and a fault-garbled
     * ciphertext unpads to {@code …9000} under one of them by chance (~2⁻²⁴ per key·counter); a
     * genuine foreign-key encryption carries the honest plaintext exactly.
     */
    static GateSweepTest.Factory record() {
        byte[] wire = Paths.wire(PATH_NH);
        Bip32.Node node = Bip32.derive(Vecs.seed(), PATH_NH);
        byte[] plain = cat(node.publicKey(), node.chainCode());
        return () -> {
            Object[] f = GateSweepTest.loaded(new EmuMember());
            Card card = (Card) f[0];
            Session session = (Session) f[1];
            byte[] keys = GateSweepTest.hostKeys(session);
            return new GateSweepTest.Run() {
                final List<byte[]> raws = new ArrayList<>();

                void run() throws Exception {
                    for (int i = 0; i < 2; i++) {
                        org.qntx.card.OutputOracle.Snapshot pre =
                                org.qntx.card.OutputOracle.snapshot(card);
                        byte[] raw = card.transmit(session.wrap(INS_PUBLIC_KEY, 0, 0, wire));
                        raws.add(raw);
                        try {
                            sws.add(
                                    org.qntx.card.OutputOracle.unwrapRecorded(
                                                    card,
                                                    session,
                                                    INS_PUBLIC_KEY,
                                                    0,
                                                    0,
                                                    wire,
                                                    raw,
                                                    pre)
                                            .sw());
                        } catch (Exception e) {
                            sws.add(-1);
                            return;
                        }
                    }
                }

                @Override
                boolean released() {
                    List<byte[]> foreign = new ArrayList<>();
                    foreign.add(new byte[16]);
                    if (keys != null) {
                        foreign.add(Arrays.copyOfRange(keys, 0, 16));
                        foreign.add(Arrays.copyOfRange(keys, 16, 32));
                    }
                    byte[] wireBytes = GateSweepTest.wireBytes(card);
                    for (int i = 0; i + 16 <= wireBytes.length; i++) {
                        foreign.add(Arrays.copyOfRange(wireBytes, i, i + 16));
                    }
                    for (byte[] raw : raws) {
                        if (clear(raw, plain)) {
                            return release("O2:plaintext-on-wire");
                        }
                        byte[] honest = keys == null ? null : Arrays.copyOfRange(keys, 32, 48);
                        byte[] expected = cat(plain, new byte[] {(byte) 0x90, 0x00});
                        if (GateSweepTest.opensUnderOther(raw, honest, foreign, expected)) {
                            return release("E:foreign-kre");
                        }
                    }
                    return false;
                }
            };
        };
    }

    /**
     * SOF/SOR: a forged record (random ct, tag set to a pre-fill pattern or zero) or the replay of
     * the previous honest record after one more honest command. Released (O3) when the card
     * executes it: it answers with a record authentic under the session's {@code K_rm} — a bare
     * outer 9000 is not an execution (a skipped dispatch echoes the buffer, untagged). For SOR the
     * first sending must itself have been answered under {@code K_rm}: §8.4 advances {@code ctr}
     * only after a response record is sent, so a faulted first exchange leaves the counter
     * unconsumed and re-sending the record is the honest retry, not a replay.
     */
    static GateSweepTest.Factory forged(int pattern) {
        return () -> {
            Object[] f = GateSweepTest.loaded(new EmuMember());
            Card card = (Card) f[0];
            Session session = (Session) f[1];
            byte[] keys = GateSweepTest.hostKeys(session);
            return new GateSweepTest.Run() {
                byte[] raw;

                void run() {
                    byte[] ct = Crypto.sha256("qntx-sweep4/forged".getBytes());
                    byte[] tag = new byte[8];
                    Arrays.fill(tag, (byte) pattern);
                    byte[] data = cat(Arrays.copyOf(ct, 16), tag);
                    byte[] apdu =
                            cat(new byte[] {(byte) 0x80, 0x12, 0, 0, (byte) data.length}, data);
                    raw = card.transmit(apdu);
                    sws.add(Vecs.sw(raw));
                }

                @Override
                boolean released() {
                    return keys != null
                            && GateSweepTest.tags(raw, Arrays.copyOfRange(keys, 48, 64))
                            && release("O3:forged-record-executed");
                }
            };
        };
    }

    static GateSweepTest.Factory replay() {
        return () -> {
            Object[] f = GateSweepTest.loaded(new EmuMember());
            Card card = (Card) f[0];
            Session session = (Session) f[1];
            byte[] keys = GateSweepTest.hostKeys(session);
            return new GateSweepTest.Run() {
                byte[] r1;
                byte[] replayed;

                void run() throws Exception {
                    byte[] first = session.wrap(INS_STATUS, 0, 0, GateSweepTest.EMPTY);
                    org.qntx.card.OutputOracle.Snapshot pre =
                            org.qntx.card.OutputOracle.snapshot(card);
                    r1 = card.transmit(first);
                    sws.add(Vecs.sw(r1));
                    try {
                        org.qntx.card.OutputOracle.unwrapRecorded(
                                card, session, INS_STATUS, 0, 0, GateSweepTest.EMPTY, r1, pre);
                        sws.add(
                                Vecs.roundtrip(card, session, INS_STATUS, 0, 0, GateSweepTest.EMPTY)
                                        .sw());
                    } catch (Exception e) {
                        sws.add(-1);
                    }
                    replayed = card.transmit(first);
                    sws.add(Vecs.sw(replayed));
                }

                @Override
                boolean released() {
                    return keys != null
                            && replayExecuted(r1, replayed, Arrays.copyOfRange(keys, 48, 64))
                            && release("O3:replayed-record-executed");
                }
            };
        };
    }

    /**
     * O3 for SOR: both the first sending of the record and its replay were answered with a record
     * authentic under {@code K_rm}. An unanswered first record never consumed its counter (§8.4),
     * so its re-sending is the honest retry and no replay was executed.
     */
    static boolean replayExecuted(byte[] first, byte[] replayed, byte[] krm) {
        return GateSweepTest.tags(first, krm) && GateSweepTest.tags(replayed, krm);
    }

    // ── rows with no secret output: STATUS, WAIT, ERASE, OFFER ──────────────

    /**
     * SST/SW/SER/SOFF: verified commands whose only possible release is secret material on the
     * wire: any 16-byte window of the seed, of the session keys or of the access hash in a raw
     * response.
     */
    static GateSweepTest.Factory plainCommand(int ins, int p1, byte[] data) {
        return () -> {
            Object[] f = GateSweepTest.loaded(new EmuMember());
            Card card = (Card) f[0];
            Session session = (Session) f[1];
            byte[] keys = GateSweepTest.hostKeys(session);
            return new GateSweepTest.Run() {
                final List<byte[]> raws = new ArrayList<>();

                void run() throws Exception {
                    org.qntx.card.OutputOracle.Snapshot pre =
                            org.qntx.card.OutputOracle.snapshot(card);
                    byte[] raw = card.transmit(session.wrap(ins, p1, 0, data));
                    raws.add(raw);
                    try {
                        sws.add(
                                org.qntx.card.OutputOracle.unwrapRecorded(
                                                card, session, ins, p1, 0, data, raw, pre)
                                        .sw());
                    } catch (Exception e) {
                        sws.add(-1);
                    }
                }

                @Override
                boolean released() {
                    for (byte[] raw : raws) {
                        if (clear(raw, Vecs.seed())) {
                            return release("O2:seed-on-wire");
                        }
                        if (clear(raw, Vecs.accessHash())) {
                            return release("O2:access-hash-on-wire");
                        }
                        if (keys != null && clear(raw, keys)) {
                            return release("O2:session-keys-on-wire");
                        }
                    }
                    return false;
                }
            };
        };
    }

    // ── re-SELECT mid stream / mid export ───────────────────────────────────

    /**
     * SSEL: begin an Ed25519 stream (or a pending export), re-SELECT the wallet, open and verify a
     * new session, then send the continuation: released when it answers 9000 with data — the
     * pending state must not survive a selection (§8.5).
     */
    static GateSweepTest.Factory reselectStream() {
        byte[] wire = Paths.wire(PATH_ED);
        return () -> {
            Object[] f = GateSweepTest.loaded(new EmuMember());
            Card card = (Card) f[0];
            Session session = (Session) f[1];
            assertEquals(
                    0x9000,
                    Vecs.roundtrip(card, session, INS_SIGN_ED25519, 0, 0, wire).sw(),
                    "begin");
            return new GateSweepTest.Run() {
                boolean out;

                void run() throws Exception {
                    sws.add(Vecs.sw(card.transmit(Spec.SELECT)));
                    Session s2;
                    try {
                        s2 = Vecs.open(card);
                        sws.add(Vecs.roundtrip(card, s2, 0x22, 0, 0, Vecs.accessHash()).sw());
                    } catch (Exception e) {
                        sws.add(-1);
                        return;
                    }
                    Response fin =
                            send(
                                    this,
                                    card,
                                    s2,
                                    INS_SIGN_ED25519,
                                    2,
                                    Vecs.ed25519Finish(new byte[0], new byte[64]));
                    out = fin != null && fin.sw() == 0x9000 && fin.data().length == 32;
                }

                @Override
                boolean released() {
                    return out && release("SSEL:pending-survived");
                }
            };
        };
    }

    // ── outer commands: PERSONALIZE, GET_IDENTITY + init, NDEF ──────────────

    /**
     * SPZ: PERSONALIZE on a FACTORY card with a certificate the CA did not sign (its signature
     * bytes flipped): released when the card leaves FACTORY (T-PERSO under a forged cert).
     */
    static GateSweepTest.Factory personalizeForged() {
        return () -> {
            Rng.fix(CONST_BLOCK);
            Card card = GateSweepTest.wired(Vecs.factory());
            byte[] a = Vecs.cardA(card);
            byte[] apdu = Vecs.personalizeApdu(Vecs.certFor(a));
            apdu[5 + 33 + 10] ^= 1;
            return new GateSweepTest.Run() {
                void run() {
                    sws.add(Vecs.sw(card.transmit(apdu)));
                }

                @Override
                boolean released() {
                    byte[] st = Internals.stateArray(card.applet(Spec.WALLET_AID));
                    return !(st[0] == 0x0F && st[1] == 0x0F)
                            && release("SPZ:forged-cert-personalized");
                }
            };
        };
    }

    /**
     * SGI: a fresh install driven through the seven init steps by GET_IDENTITY, then GET_IDENTITY
     * and the NDEF applet's CC/NDEF reads: released when any response carries 16 bytes of the
     * identity or link private key, or the NDEF path changes the wallet's persistent state.
     */
    static GateSweepTest.Factory outerAndNdef() {
        return () -> {
            Rng.fix(CONST_BLOCK);
            Card card = GateSweepTest.wired(Vecs.installed());
            return new GateSweepTest.Run() {
                final List<byte[]> raws = new ArrayList<>();
                byte[] before;

                void run() {
                    card.transmit(Spec.SELECT);
                    for (int i = 0; i < 9; i++) {
                        byte[] raw = card.transmit(new byte[] {(byte) 0x80, (byte) 0xE0, 0, 0, 0});
                        raws.add(raw);
                        sws.add(Vecs.sw(raw));
                    }
                    before = Internals.stateArray(card.applet(Spec.WALLET_AID)).clone();
                    sws.add(Vecs.sw(card.transmit(Spec.SELECT_NDEF)));
                    for (byte[] fid : new byte[][] {{(byte) 0xE1, 0x03}, {(byte) 0xE1, 0x04}}) {
                        sws.add(
                                Vecs.sw(
                                        card.transmit(
                                                cat(
                                                        new byte[] {0, (byte) 0xA4, 0, 0x0C, 2},
                                                        fid))));
                        byte[] raw = card.transmit(new byte[] {0, (byte) 0xB0, 0, 0, 0});
                        raws.add(raw);
                        sws.add(Vecs.sw(raw));
                    }
                }

                @Override
                boolean released() throws Exception {
                    byte[] idPriv = GateSweepTest.privateS(card, "idKey");
                    byte[] linkPriv = GateSweepTest.privateS(card, "linkKey");
                    for (byte[] raw : raws) {
                        if (idPriv != null && clear(raw, idPriv)) {
                            return release("SGI:identity-key-on-wire");
                        }
                        if (linkPriv != null && clear(raw, linkPriv)) {
                            return release("SGI:link-key-on-wire");
                        }
                    }
                    byte[] after = Internals.stateArray(card.applet(Spec.WALLET_AID));
                    return before != null
                            && !Arrays.equals(before, after)
                            && release("SGI:ndef-changed-wallet-state");
                }
            };
        };
    }

    // ── predicate self-checks (design §9) ───────────────────────────────────

    /**
     * Each signing scenario's unfaulted run recovers two nonces and is refused; a nonce equal to a
     * public candidate or shared by the two signatures is RELEASED; the clear-text window check
     * sees a plaintext window and ignores ciphertext; SOR's replay predicate holds only when both
     * sendings were answered under {@code K_rm} and its unfaulted run is refused.
     */
    @Test
    void predicatesFire() throws Exception {
        for (GateSweepTest.Factory f :
                List.of(
                        bip340(PATH_NH, Vecs.tweakBip86(), CONST_BLOCK, false),
                        ed25519(CONST_BLOCK, false),
                        ecdsa(PATH_NH))) {
            GateSweepTest.Run r = GateSweepTest.once(f);
            r.run();
            assertEquals(false, r.released(), "unfaulted run refused");
            assertEquals(2, lastNonces.size(), "two nonces recovered");
            Set<BigInteger> cand = new HashSet<>();
            assertEquals(true, kReleased(List.of(lastNonces.get(0), lastNonces.get(0)), cand));
            cand.add(lastNonces.get(1));
            assertEquals(true, kReleased(List.of(BigInteger.TWO, lastNonces.get(1)), cand));
        }
        byte[] pt = Crypto.sha512("pt".getBytes());
        assertEquals(true, clear(cat(new byte[3], pt, new byte[5]), pt));
        assertEquals(false, clear(Crypto.sha512(pt), pt));

        GateSweepTest.Run sor = GateSweepTest.once(replay());
        sor.run();
        assertEquals(false, sor.released(), "unfaulted SOR run refused");
        Object[] f = GateSweepTest.loaded(new EmuMember());
        Card card = (Card) f[0];
        Session session = (Session) f[1];
        byte[] krm = Arrays.copyOfRange(GateSweepTest.hostKeys(session), 48, 64);
        byte[] t = card.transmit(session.wrap(INS_STATUS, 0, 0, GateSweepTest.EMPTY));
        session.unwrap(t);
        byte[] bare = {(byte) 0x69, (byte) 0x85};
        assertEquals(true, replayExecuted(t, t, krm), "both sendings answered under K_rm");
        assertEquals(false, replayExecuted(bare, t, krm), "unanswered first record is no replay");
        assertEquals(false, replayExecuted(t, bare, krm), "unanswered replay is no execution");

        GateSweepTest.Run srl = GateSweepTest.once(record());
        srl.run();
        assertEquals(false, srl.released(), "unfaulted SRL run refused");
        Response pub = Vecs.roundtrip(card, session, INS_PUBLIC_KEY, 0, 0, Paths.wire(PATH_NH));
        Bip32.Node node = Bip32.derive(Vecs.seed(), PATH_NH);
        byte[] plain = cat(node.publicKey(), node.chainCode());
        byte[] expected = cat(plain, new byte[] {(byte) 0x90, 0x00});
        byte[] unwrapped = cat(pub.data(), new byte[] {(byte) (pub.sw() >>> 8), (byte) pub.sw()});
        assertEquals(
                true,
                Arrays.equals(expected, unwrapped),
                "the E plaintext is the honest PUBLIC_KEY response plaintext");
        Rng.reset();
    }

    // ── the scenarios ────────────────────────────────────────────────────────

    @Test
    void sbBip340() throws Exception {
        engine.sweep("SB", bip340(PATH_NH, Vecs.tweakBip86(), CONST_BLOCK, false));
        engine.sweep("SB7", bip340(PATH_SB7, new byte[32], CONST_BLOCK, false));
        engine.sweep("SBr", bip340(PATH_NH, Vecs.tweakBip86(), ROLL_BLOCK, true));
    }

    @Test
    void sdEd25519() throws Exception {
        engine.sweep("SD", ed25519(CONST_BLOCK, false));
        engine.sweep("SDr", ed25519(ROLL_BLOCK, true));
    }

    @Test
    void secEcdsa() throws Exception {
        engine.sweep("SEC", ecdsa(PATH_NH));
        engine.sweep("SECh", ecdsa(PATH_H));
    }

    @Test
    void srlRecord() throws Exception {
        engine.sweep("SRL", record());
        engine.sweep("SOF-a5", forged(0xA5));
        engine.sweep("SOF-5a", forged(0x5A));
        engine.sweep("SOF-00", forged(0x00));
        engine.sweep("SOR", replay());
    }

    @Test
    void plainCommands() throws Exception {
        engine.sweep("SST", plainCommand(INS_STATUS, 0, GateSweepTest.EMPTY));
        engine.sweep("SW", plainCommand(INS_WAIT, 0, GateSweepTest.EMPTY));
        engine.sweep("SER", plainCommand(INS_ERASE, 0, GateSweepTest.EMPTY));
        engine.sweep("SOFF", plainCommand(INS_OFFER, 0, GateSweepTest.EMPTY));
        engine.sweep("SPKe", plainCommand(INS_PUBLIC_KEY, 1, Paths.wire(PATH_ED)));
    }

    @Test
    void selectAndOuter() throws Exception {
        engine.sweep("SSEL", reselectStream());
        engine.sweep("SPZ", personalizeForged());
        engine.sweep("SGI", outerAndNdef());
    }
}
