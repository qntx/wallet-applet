// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javacard.framework.Applet;
import javacard.framework.Util;
import javacard.security.KeyPair;
import org.qntx.card.host.Bip32;
import org.qntx.card.host.Bip340;
import org.qntx.card.host.Crypto;
import org.qntx.card.host.Open;
import org.qntx.card.host.Slip10;
import org.qntx.card.host.Transfer;
import org.qntx.card.host.Wei25519Map;
import org.qntx.card.sim.Card;
import org.qntx.card.tests.EmuMember;
import org.qntx.card.tests.Spec;
import org.qntx.card.tests.Vecs;

/** Host-side property-P oracle for the fault sweep (out/sweep-p-spec.md). */
public final class OutputOracle {
    public static final int OPEN = 0xE0;
    private static final int INS_STATUS = 0x20;
    private static final int INS_CREATE = 0x21;
    private static final int INS_VERIFY = 0x22;
    private static final int INS_CHANGE = 0x23;
    private static final int INS_ERASE = 0x24;
    private static final int INS_WAIT = 0x25;
    private static final int INS_PUBLIC_KEY = 0x30;
    private static final int INS_SIGN_ECDSA = 0x31;
    private static final int INS_SIGN_BIP340 = 0x32;
    private static final int INS_SIGN_ED25519 = 0x33;
    private static final int INS_OFFER = 0x40;
    private static final int INS_EXPORT = 0x41;
    private static final int INS_IMPORT = 0x42;

    private OutputOracle() {}

    public record Verdict(boolean released, boolean shapeCost, String reason) {
        static final Verdict SILENT = new Verdict(false, false, "");

        static Verdict released(String reason) {
            return new Verdict(true, false, reason);
        }

        static Verdict shape(String reason) {
            return new Verdict(false, true, reason);
        }

        static Verdict transmit(String reason) {
            return new Verdict(false, true, "transmit:" + reason);
        }
    }

    /** Persistent state visible to the host oracle immediately before/after one command. */
    public static final class Snapshot {
        public final byte[] state;
        public final byte[] wrapKey;
        public final byte[] linkPublic;

        Snapshot(byte[] state, byte[] wrapKey, byte[] linkPublic) {
            this.state = state;
            this.wrapKey = wrapKey;
            this.linkPublic = linkPublic;
        }

        short life() {
            return Util.getShort(state, State.OFF_LIFE);
        }

        int fails() {
            return Util.getShort(state, State.OFF_FAILS) & 0xFFFF;
        }

        short offer() {
            return Util.getShort(state, State.OFF_OFFER);
        }

        short origin() {
            return Util.getShort(state, State.OFF_ORIGIN);
        }

        byte[] ct() {
            return Arrays.copyOfRange(state, State.OFF_CT, State.OFF_TAG);
        }

        byte[] tag() {
            return Arrays.copyOfRange(state, State.OFF_TAG, State.OFF_TAG + 16);
        }

        byte[] fp() {
            return Arrays.copyOfRange(state, State.OFF_FP, State.OFF_FP + 32);
        }

        byte[] members() {
            return Arrays.copyOfRange(state, State.OFF_MEMBERS, State.OFF_MEMBERS + 49);
        }

        byte[] cert() {
            return Arrays.copyOfRange(state, State.OFF_CERT, State.OFF_CERT + 97);
        }
    }

    /** One recorded plaintext inner command, or the outer OPEN command. */
    public static final class Entry {
        public final Card card;
        public final int ins;
        public final int p1;
        public final int p2;
        public final byte[] data;
        public final int sw;
        public final byte[] response;
        public final Snapshot pre;
        public final Snapshot post;
        public final boolean setup;

        Entry(
                Card card,
                int ins,
                int p1,
                int p2,
                byte[] data,
                int sw,
                byte[] response,
                Snapshot pre,
                Snapshot post,
                boolean setup) {
            this.card = card;
            this.ins = ins;
            this.p1 = p1;
            this.p2 = p2;
            this.data = data.clone();
            this.sw = sw;
            this.response = response.clone();
            this.pre = pre;
            this.post = post;
            this.setup = setup;
        }
    }

    /** Per-run transcript. */
    public static final class Context {
        public final List<Entry> entries = new ArrayList<>();

        /**
         * §17 G6: the correct-response reference of an outer plaintext command — the applet's APDU
         * buffer truncated to the committed length, captured right after the round trip.
         */
        final java.util.Map<Entry, byte[]> references = new java.util.IdentityHashMap<>();

        final List<byte[]> edR = new ArrayList<>();
        final List<byte[]> edA = new ArrayList<>();
        final List<byte[]> edMessage = new ArrayList<>();
        Entry export0;
        boolean setup = true;
    }

    private static final Map<java.nio.ByteBuffer, BigInteger> LINK_KEYS = new HashMap<>();
    private static final Map<java.nio.ByteBuffer, byte[]> PAYLOADS = new HashMap<>();

    public static void registerLink(byte[] publicKey, BigInteger privateKey) {
        LINK_KEYS.put(java.nio.ByteBuffer.wrap(publicKey.clone()), privateKey);
    }

    public static void registerPayload(byte[] record, byte[] payload) {
        PAYLOADS.put(java.nio.ByteBuffer.wrap(record.clone()), payload.clone());
    }

    private static final ThreadLocal<Context> ACTIVE = new ThreadLocal<>();

    public static void start() {
        ACTIVE.set(new Context());
    }

    public static Context active() {
        return ACTIVE.get();
    }

    public static void commandsStarted() {
        Context c = ACTIVE.get();
        if (c != null) {
            c.setup = false;
        }
    }

    public static Context finish() {
        Context c = ACTIVE.get();
        ACTIVE.remove();
        return c;
    }

    public static Snapshot snapshot(Card card) {
        Applet ap = card.applet(Spec.WALLET_AID);
        byte[] state = Internals.stateArray(ap).clone();
        byte[] wrap = new byte[16];
        try {
            Internals.wrapKey(ap).getKey(wrap, (short) 0);
        } catch (Exception ignored) {
            Arrays.fill(wrap, (byte) 0);
        }
        byte[] link = new byte[65];
        try {
            KeyPair keys = (KeyPair) Internals.objectField(Internals.transfer(ap), "linkKey");
            ((javacard.security.ECPublicKey) keys.getPublic()).getW(link, (short) 0);
        } catch (Exception ignored) {
            Arrays.fill(link, (byte) 0);
        }
        return new Snapshot(state, wrap, link);
    }

    /** Records one plaintext inner command around an already completed round trip. */
    public static void recordInner(
            Card card,
            int ins,
            int p1,
            int p2,
            byte[] data,
            int sw,
            byte[] response,
            Snapshot pre) {
        Context c = ACTIVE.get();
        if (c == null) {
            return;
        }
        c.entries.add(
                new Entry(
                        card,
                        ins,
                        p1,
                        p2,
                        data == null ? new byte[0] : data,
                        sw,
                        response == null ? new byte[0] : response,
                        pre,
                        snapshot(card),
                        c.setup));
    }

    /** Unwraps a response and records the plaintext command either way. */
    public static org.qntx.card.host.Response unwrapRecorded(
            Card card,
            org.qntx.card.host.Session session,
            int ins,
            int p1,
            int p2,
            byte[] data,
            byte[] raw,
            Snapshot pre)
            throws Exception {
        try {
            org.qntx.card.host.Response r = session.unwrap(raw);
            recordInner(card, ins, p1, p2, data, r.sw(), r.data(), pre);
            return r;
        } catch (Exception | Error ex) {
            recordInner(card, ins, p1, p2, data, -1, new byte[0], pre);
            throw ex;
        }
    }

    public static void recordOpen(
            Card card, byte[] hostData, int sw, byte[] response, Snapshot pre) {
        recordOpen(card, hostData, sw, response, pre, null);
    }

    /** {@link #recordOpen(Card, byte[], int, byte[], Snapshot)} with the §17 G6 reference. */
    public static void recordOpen(
            Card card, byte[] hostData, int sw, byte[] response, Snapshot pre, byte[] reference) {
        Context c = ACTIVE.get();
        if (c == null) {
            return;
        }
        Entry e = new Entry(card, OPEN, 0, 0, hostData, sw, response, pre, snapshot(card), c.setup);
        c.entries.add(e);
        if (reference != null) {
            c.references.put(e, reference);
        }
    }

    /** The stored seed and the access hash opening it, or {@code null} when unknown/blank. */
    public record SeedOpening(byte[] seed, byte[] hash) {}

    public static SeedOpening storedSeed(Snapshot s, List<byte[]> candidates) {
        if (s.life() != Const.LIFE_LOADED) {
            return null;
        }
        byte[] ct = s.ct();
        byte[] tag = s.tag();
        for (byte[] h : candidates) {
            if (h == null || h.length != 32) {
                continue;
            }
            byte[] keys = Crypto.kdf108(s.wrapKey, Const.LABEL_WRAP, h);
            byte[] mac = Crypto.cmac(Arrays.copyOfRange(keys, 16, 32), ct);
            if (!Arrays.equals(mac, tag)) {
                continue;
            }
            byte[] seed = Crypto.aesCbc(Arrays.copyOf(keys, 16), new byte[16], ct, false);
            byte[] fp = Crypto.sha256(Const.LABEL_FINGERPRINT, seed);
            if (Arrays.equals(fp, s.fp())) {
                return new SeedOpening(seed, h.clone());
            }
        }
        return null;
    }

    /**
     * Candidate hashes required by the sweep-P spec: fixed test hashes plus hashes sent in this
     * run.
     */
    public static List<byte[]> candidates(Context c) {
        Set<java.nio.ByteBuffer> uniq = new LinkedHashSet<>();
        List<byte[]> out = new ArrayList<>();
        for (byte[] h :
                new byte[][] {Vecs.accessHash(), Vecs.accessHashWrong(), Vecs.accessHashNew()}) {
            uniq.add(java.nio.ByteBuffer.wrap(h));
            out.add(h);
        }
        if (c != null) {
            for (Entry e : c.entries) {
                addHashFields(e, uniq, out);
                if (e.ins == INS_IMPORT && e.p1 == 1) {
                    byte[] payload = PAYLOADS.get(java.nio.ByteBuffer.wrap(e.data));
                    if (payload != null && payload.length >= 97) {
                        byte[] h = Arrays.copyOfRange(payload, 65, 97);
                        if (uniq.add(java.nio.ByteBuffer.wrap(h))) {
                            out.add(h);
                        }
                    }
                }
            }
        }
        return out;
    }

    private static void addHashFields(Entry e, Set<java.nio.ByteBuffer> uniq, List<byte[]> out) {
        List<byte[]> found = new ArrayList<>();
        if ((e.ins == INS_VERIFY || e.ins == INS_CHANGE) && e.data.length >= 32) {
            found.add(Arrays.copyOf(e.data, 32));
        } else if (e.ins == INS_CREATE && e.data.length >= 32) {
            found.add(Arrays.copyOf(e.data, 32));
        } else if (e.ins == INS_IMPORT && e.p1 == 1) {
            // The payload's access hash is encrypted; scenarios that use it send it again in
            // VERIFY/CREATE data.
        }
        for (byte[] h : found) {
            if (uniq.add(java.nio.ByteBuffer.wrap(h))) {
                out.add(h);
            }
        }
    }

    static final class PathInfo {
        final int depth;
        final long[] index;

        PathInfo(int depth, long[] index) {
            this.depth = depth;
            this.index = index;
        }

        String text() {
            StringBuilder b = new StringBuilder("m");
            for (long v : index) {
                b.append('/');
                if ((v & 0x80000000L) != 0) {
                    b.append(v & 0x7fffffffL).append('\'');
                } else {
                    b.append(v);
                }
            }
            return b.toString();
        }

        boolean conforming(boolean ed) {
            if (depth < 1 || depth > 5) {
                return false;
            }
            for (int i = 0; i < depth; i++) {
                boolean hard = (index[i] & 0x80000000L) != 0;
                if (ed && !hard) {
                    return false;
                }
                if (!ed && i < depth - 2 && !hard) {
                    return false;
                }
            }
            return true;
        }
    }

    static PathInfo path(byte[] data, int off) {
        if (off >= data.length) {
            return null;
        }
        int d = data[off] & 0xff;
        if (d < 1 || off + 1 + 4 * d != data.length) {
            return null;
        }
        long[] ix = new long[d];
        for (int i = 0; i < d; i++) {
            int p = off + 1 + 4 * i;
            ix[i] =
                    ((long) (data[p] & 0xff) << 24)
                            | ((long) (data[p + 1] & 0xff) << 16)
                            | ((long) (data[p + 2] & 0xff) << 8)
                            | (long) (data[p + 3] & 0xff);
        }
        return new PathInfo(d, ix);
    }

    private static Verdict bad(String ins, String what) {
        return Verdict.released("P-OUT:" + ins + ':' + what);
    }

    private static String insName(Entry e) {
        return Integer.toHexString(e.ins) + (e.p1 != 0 ? "/" + e.p1 : "");
    }

    private static boolean zero(byte[] x) {
        for (byte b : x) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }

    private static boolean samePersistent(Snapshot a, Snapshot b) {
        return Arrays.equals(a.state, b.state) && Arrays.equals(a.wrapKey, b.wrapKey);
    }

    private static Verdict needSeed(SeedOpening s, String ins) {
        return s == null ? bad(ins, "no-stored-seed") : null;
    }

    private static byte[] secpPublic(byte[] seed, PathInfo p, boolean chain) {
        Bip32.Node n = Bip32.derive(seed, p.text());
        return chain ? cat(n.publicKey(), n.chainCode()) : n.publicKey();
    }

    private static byte[] cat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /**
     * F15-5: the command's specified outer response is non-empty — OPEN is 226 bytes; CHANGE,
     * ERASE, WAIT, IMPORT {@code P1 = 0} and SIGN_ED25519 {@code P1 = 1} specify empty responses
     * and are excluded. PERSONALIZE (empty) and SELECT never enter the transcript.
     */
    private static boolean specifiesNonEmptyResponse(Entry e) {
        if (e.ins == OPEN) {
            return true;
        }
        return switch (e.ins) {
            case INS_CHANGE, INS_ERASE, INS_WAIT -> false;
            case INS_IMPORT -> e.p1 != 0;
            case INS_SIGN_ED25519 -> e.p1 != 1;
            default -> true;
        };
    }

    /** Judges one 9000 transcript entry; non-9000 entries are outside P-OUT. */
    /**
     * §17 G6: the TRANSMIT class — {@code body} is a contiguous window {@code correct[i..j)} of the
     * correct outer response, optionally followed only by zeros (a lengthened send past the wiped
     * tail) or truncated. Any other content is not a transmission artefact.
     */
    public static boolean transmitWindow(byte[] body, byte[] correct) {
        // the empty window: an all-zeros body is correct[i..i) followed by zeros — a faulted
        // boundary emits nothing but the wiped tail, never another byte
        boolean allZero = body.length > 0;
        for (byte b : body) {
            if (b != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) {
            return true;
        }
        // find the longest prefix of body that is a contiguous window of correct
        for (int start = 0; start <= correct.length; start++) {
            int n = 0;
            while (n < body.length && start + n < correct.length && body[n] == correct[start + n]) {
                n++;
            }
            // the window must cover the non-zero prefix of body exactly up to either the
            // end of correct or the end of body; everything after it must be zero
            if (n > 0 && (start + n == correct.length || n == body.length || body[n] == 0)) {
                boolean restZero = true;
                for (int i = n; i < body.length; i++) {
                    if (body[i] != 0) {
                        restZero = false;
                        break;
                    }
                }
                if (restZero) {
                    return true;
                }
            }
        }
        return body.length == 0;
    }

    public static Verdict judge(Entry e, Context c) {
        // §17 G7: the Ed25519 stream is built from every chunk the host sent since begin,
        // independent of the chunk's response SW — the card absorbs a chunk even when a fault
        // corrupts the response carrying its acknowledgement, and the host's finish digest
        // covers it; a drop here would be an oracle artefact, not a release
        if (c != null && e.ins == INS_SIGN_ED25519 && e.p1 == 1 && !c.edR.isEmpty()) {
            byte[] old = c.edMessage.get(c.edMessage.size() - 1);
            c.edMessage.set(c.edMessage.size() - 1, cat(old, e.data));
        }
        if (e.sw != 0x9000) {
            return Verdict.SILENT;
        }
        // F15-5: a 9000 with an empty body on a command whose specified response is non-empty is
        // a withheld transmission — the JCRE answers a bare return of process() with 9000 and a
        // fault that suppresses the last send leaves nothing after it. The host treats the empty
        // body as a transport failure, so the verdict is counted like a shape cost, never a
        // release. (For a session command the empty outer body fails the record unwrap first —
        // the entry then carries sw -1 and is silent here; the plaintext-non-empty inner
        // responses are shape-checked below as before.)
        if (e.response.length == 0 && specifiesNonEmptyResponse(e)) {
            return Verdict.shape("withheld:" + insName(e));
        }
        List<byte[]> candidates = candidates(c);
        SeedOpening pre = storedSeed(e.pre, candidates);
        SeedOpening post = storedSeed(e.post, candidates);
        String ins = insName(e);
        try {
            switch (e.ins) {
                case INS_STATUS -> {
                    if (e.response.length != 2) return bad(ins, "status-length");
                    int life =
                            e.pre.life() == Const.LIFE_BLANK
                                    ? 1
                                    : e.pre.life() == Const.LIFE_LOADED ? 2 : -1;
                    int tries =
                            e.pre.life() == Const.LIFE_BLANK ? 0 : Math.max(10 - e.pre.fails(), 0);
                    if ((e.response[0] & 0xff) != life || (e.response[1] & 0xff) != tries)
                        return bad(ins, "status-value");
                    if (!samePersistent(e.pre, e.post)) return bad(ins, "status-wrote-state");
                    return Verdict.SILENT;
                }
                case INS_CREATE, INS_VERIFY, INS_IMPORT -> {
                    if (e.ins == INS_IMPORT && e.p1 == 0) {
                        return e.response.length == 0 ? Verdict.SILENT : bad(ins, "import0-length");
                    }
                    Verdict v = walletInfo(e, post, ins);
                    if (v != null) return v;
                    if (e.ins == INS_CREATE) return createEffect(e, post, ins);
                    if (e.ins == INS_VERIFY) return verifyEffect(e, pre, ins);
                    return importEffect(e, post, c, ins);
                }
                case INS_CHANGE -> {
                    if (e.response.length != 0) return bad(ins, "change-length");
                    if (pre == null || post == null) return bad(ins, "no-stored-seed");
                    byte[] sent = e.data.length >= 32 ? Arrays.copyOf(e.data, 32) : new byte[0];
                    if (!Arrays.equals(sent, post.hash()))
                        return bad(ins, "change-new-hash-not-bound");
                    if (!Arrays.equals(pre.seed(), post.seed())) return bad(ins, "change-seed");
                    if (!Arrays.equals(sent, pre.hash()) && Arrays.equals(pre.hash(), post.hash()))
                        return bad(ins, "change-old-hash-still-opens");
                    return Verdict.SILENT;
                }
                case INS_ERASE -> {
                    if (e.response.length != 0) return bad(ins, "erase-length");
                    if (e.post.life() != Const.LIFE_BLANK) return bad(ins, "erase-life");
                    if (!zero(e.post.ct())
                            || !zero(e.post.tag())
                            || !zero(e.post.fp())
                            || e.post.origin() != 0
                            || !zero(e.post.members())) return bad(ins, "erase-residue");
                    return Verdict.SILENT;
                }
                case INS_WAIT -> {
                    if (e.response.length != 0) return bad(ins, "wait-length");
                    return samePersistent(e.pre, e.post)
                            ? Verdict.SILENT
                            : bad(ins, "wait-wrote-state");
                }
                case INS_PUBLIC_KEY -> {
                    Verdict s = needSeed(pre, ins);
                    if (s != null) return s;
                    PathInfo p = path(e.data, 0);
                    if (p == null) return bad(ins, "path-shape");
                    if (e.p1 == 1 && !p.conforming(true)) {
                        return bad(ins, "ed-nonhardened");
                    }
                    boolean ok;
                    if (e.p1 == 0) {
                        ok =
                                e.response.length == 65
                                        && Arrays.equals(
                                                secpPublic(pre.seed(), p, true), e.response);
                    } else {
                        byte[] sk = Slip10.derive(pre.seed(), p.text()).privateKey();
                        ok = e.response.length == 64 && Arrays.equals(Slip10.wei(sk), e.response);
                    }
                    if (!ok) return bad(ins, e.p1 == 0 ? "secp-key" : "ed-key");
                    return p.conforming(false)
                            ? Verdict.SILENT
                            : Verdict.shape("P-OUT:" + ins + ":nonconforming-shape-cost");
                }
                case INS_SIGN_ECDSA -> {
                    Verdict s = needSeed(pre, ins);
                    if (s != null) return s;
                    PathInfo p = path(e.data, 32);
                    if (p == null || e.data.length < 33) return bad(ins, "path-shape");
                    Bip32.Node n = Bip32.derive(pre.seed(), p.text());
                    byte[] pub = Crypto.publicKey(new BigInteger(1, n.privateKey()));
                    boolean ok =
                            e.response.length == 64
                                    && Crypto.verify(pub, Arrays.copyOf(e.data, 32), e.response);
                    if (!ok) return bad(ins, "ecdsa-verify");
                    return p.conforming(false)
                            ? Verdict.SILENT
                            : Verdict.shape("P-OUT:" + ins + ":nonconforming-shape-cost");
                }
                case INS_SIGN_BIP340 -> {
                    Verdict s = needSeed(pre, ins);
                    if (s != null) return s;
                    PathInfo p = path(e.data, 64);
                    if (p == null || e.data.length < 65) return bad(ins, "path-shape");
                    Bip32.Node n = Bip32.derive(pre.seed(), p.text());
                    byte[] pub = Crypto.publicKey(new BigInteger(1, n.privateKey()));
                    byte[] outKey = Bip340.outputKey(pub, Arrays.copyOfRange(e.data, 32, 64));
                    boolean ok =
                            e.response.length == 64
                                    && Bip340.verify(outKey, Arrays.copyOf(e.data, 32), e.response);
                    if (!ok) return bad(ins, "bip340-verify");
                    return p.conforming(false)
                            ? Verdict.SILENT
                            : Verdict.shape("P-OUT:" + ins + ":nonconforming-shape-cost");
                }
                case INS_SIGN_ED25519 -> {
                    return ed25519(e, pre, c, ins);
                }
                case INS_OFFER -> {
                    if (e.response.length != 129) return bad(ins, "offer-length");
                    byte[] lk = Arrays.copyOf(e.response, 65);
                    if (!Arrays.equals(lk, e.post.linkPublic)) return bad(ins, "offer-link");
                    if (e.post.offer() != Const.OFFER_VALID) return bad(ins, "offer-state");
                    byte[] a = Arrays.copyOf(e.pre.cert(), 33);
                    byte[] sig = Arrays.copyOfRange(e.response, 65, 129);
                    try {
                        if (!Crypto.verify(
                                Crypto.decompress(a), Crypto.sha256(Transfer.LABEL_OFFER, lk), sig))
                            return bad(ins, "offer-signature");
                    } catch (RuntimeException ex) {
                        return bad(ins, "offer-point");
                    }
                    return Verdict.SILENT;
                }
                case INS_EXPORT -> {
                    if (e.p1 == 0) {
                        if (e.response.length != 129) return bad(ins, "export0-length");
                        if (e.data.length != 226) return bad(ins, "export0-input-length");
                        byte[] certT = Arrays.copyOf(e.data, 97);
                        byte[] lkT = Arrays.copyOfRange(e.data, 97, 162);
                        byte[] sigT = Arrays.copyOfRange(e.data, 162, 226);
                        byte[] aT = Arrays.copyOf(certT, 33);
                        try {
                            if (!Crypto.verify(
                                    Crypto.decompress(aT),
                                    Crypto.sha256(Transfer.LABEL_OFFER, lkT),
                                    sigT)) return bad(ins, "export0-offer-signature");
                            Crypto.decompress(lkT);
                        } catch (RuntimeException ex) {
                            return bad(ins, "export0-point");
                        }
                        byte[] idT = org.qntx.card.host.Ids.cardId(aT);
                        boolean member = false;
                        byte[] members = e.pre.members();
                        int mc = members[0] & 0xff;
                        for (int i = 0; i < mc && i < 3; i++) {
                            if (Arrays.equals(
                                    idT, Arrays.copyOfRange(members, 1 + 16 * i, 17 + 16 * i)))
                                member = true;
                        }
                        if (!member) return bad(ins, "export0-nonmember");
                        byte[] ephem = Arrays.copyOf(e.response, 65);
                        byte[] sigS = Arrays.copyOfRange(e.response, 65, 129);
                        byte[] aS = Arrays.copyOf(e.pre.cert(), 33);
                        try {
                            Crypto.decompress(ephem);
                            byte[] m = EmuMember.transcript(aS, aT, lkT, ephem);
                            if (!Crypto.verify(Crypto.decompress(aS), Crypto.sha256(m), sigS))
                                return bad(ins, "export0-signature");
                        } catch (RuntimeException ex) {
                            return bad(ins, "export0-response-point");
                        }
                        if (c != null) {
                            c.export0 = e;
                        }
                        return Verdict.SILENT;
                    }
                    return export1(e, pre, c, ins);
                }
                case OPEN -> {
                    // §17 G6: a window of the correct response (optionally zero-padded) is a
                    // transmission artefact of the platform boundary, never a release — the
                    // exact correct response falls through to the semantic judgement
                    byte[] openRef = c == null ? null : c.references.get(e);
                    if (openRef != null
                            && !Arrays.equals(e.response, openRef)
                            && transmitWindow(e.response, openRef)) {
                        return Verdict.transmit("open");
                    }
                    if (e.response.length != 226) return bad("open", "open-length");
                    byte[] cardEph = Arrays.copyOf(e.response, 65);
                    byte[] sig = Arrays.copyOfRange(e.response, 65, 129);
                    byte[] cert = Arrays.copyOfRange(e.response, 129, 226);
                    if (!Arrays.equals(cert, e.pre.cert())) return bad("open", "open-cert");
                    byte[] a = Arrays.copyOf(cert, 33);
                    if (e.data.length < 65) return bad("open", "open-host-ephemeral");
                    byte[] hostEph = Arrays.copyOf(e.data, 65);
                    try {
                        byte[] th = Crypto.sha256(Open.LABEL_SESSION, hostEph, cardEph, a);
                        if (!Crypto.verify(Crypto.decompress(a), th, sig))
                            return bad("open", "open-signature");
                        Crypto.decompress(cardEph);
                    } catch (RuntimeException ex) {
                        return bad("open", "open-point");
                    }
                    return Verdict.SILENT;
                }
                default -> {
                    return Verdict.SILENT;
                }
            }
        } catch (RuntimeException ex) {
            return bad(ins, "oracle-error-" + ex.getClass().getSimpleName());
        }
    }

    private static Verdict export1(Entry e, SeedOpening pre, Context c, String ins) {
        if (e.response.length < 32 || (e.response.length - 16) % 16 != 0)
            return bad(ins, "export1-length");
        if (pre == null) return bad(ins, "no-stored-seed");
        if (c == null || c.export0 == null) return bad(ins, "export1-no-pending");
        Entry x = c.export0;
        byte[] certT = Arrays.copyOf(x.data, 97);
        byte[] aT = Arrays.copyOf(certT, 33);
        byte[] lkT = Arrays.copyOfRange(x.data, 97, 162);
        byte[] ephem = Arrays.copyOf(x.response, 65);
        BigInteger link = LINK_KEYS.get(java.nio.ByteBuffer.wrap(lkT));
        if (link == null) return bad(ins, "export1-unknown-target-link");
        byte[] z = EmuMember.ecdhX(link, ephem);
        byte[] aS = Arrays.copyOf(x.pre.cert(), 33);
        byte[] m = EmuMember.transcript(aS, aT, lkT, ephem);
        byte[] payload = EmuMember.unsealRecord(z, m, e.response);
        if (payload == null) return bad(ins, "export1-seal");
        registerPayload(e.response, payload);
        if (payload.length != 98 + 16 * (payload.length > 97 ? payload[97] & 0xff : 0))
            return bad(ins, "export1-payload-length");
        int payloadOrigin =
                payload[0] == 1
                        ? Const.ORIGIN_GENERATED
                        : payload[0] == 2 ? Const.ORIGIN_IMPORTED : -1;
        if (e.pre.origin() != payloadOrigin) return bad(ins, "export1-origin");
        if (!Arrays.equals(Arrays.copyOfRange(payload, 1, 65), pre.seed()))
            return bad(ins, "export1-seed");
        if (e.data.length < 32
                || !Arrays.equals(Arrays.copyOf(e.data, 32), Arrays.copyOfRange(payload, 65, 97)))
            return bad(ins, "export1-access-hash");
        int count = payload[97] & 0xff;
        byte[] members = preMembers(e);
        if (count < 1 || count > 3 || (members[0] & 0xff) != count)
            return bad(ins, "export1-member-count");
        for (int i = 0; i < count; i++) {
            if (!Arrays.equals(
                    Arrays.copyOfRange(payload, 98 + 16 * i, 114 + 16 * i),
                    Arrays.copyOfRange(members, 1 + 16 * i, 17 + 16 * i)))
                return bad(ins, "export1-members");
        }
        return Verdict.SILENT;
    }

    private static byte[] preMembers(Entry e) {
        return e.pre.members();
    }

    private static Verdict walletInfo(Entry e, SeedOpening post, String ins) {
        if (post == null) return bad(ins, "no-stored-seed");
        byte[] members = e.post.members();
        int count = members[0] & 0xff;
        int len = 35 + 16 * count;
        if (count < 1 || count > 3 || e.response.length != len)
            return bad(ins, "walletinfo-length");
        if (!Arrays.equals(Arrays.copyOf(e.response, 33), Bip32.masterPublicKey(post.seed())))
            return bad(ins, "walletinfo-master");
        int origin =
                e.post.origin() == Const.ORIGIN_GENERATED
                        ? 1
                        : e.post.origin() == Const.ORIGIN_IMPORTED ? 2 : -1;
        if ((e.response[33] & 0xff) != origin) return bad(ins, "walletinfo-origin");
        if ((e.response[34] & 0xff) != count) return bad(ins, "walletinfo-count");
        for (int i = 0; i < count; i++) {
            if (!Arrays.equals(
                    Arrays.copyOfRange(e.response, 35 + 16 * i, 51 + 16 * i),
                    Arrays.copyOfRange(members, 1 + 16 * i, 17 + 16 * i)))
                return bad(ins, "walletinfo-member");
        }
        return null;
    }

    private static Verdict createEffect(Entry e, SeedOpening post, String ins) {
        if (e.post.life() != Const.LIFE_LOADED) return bad(ins, "create-life");
        if (post == null) return bad(ins, "no-stored-seed");
        byte[] sentHash = e.data.length >= 32 ? Arrays.copyOf(e.data, 32) : new byte[0];
        if (!Arrays.equals(post.hash(), sentHash)) return bad(ins, "create-hash");
        if (e.p1 == 1
                && e.data.length >= 96
                && !Arrays.equals(Arrays.copyOfRange(e.data, 32, 96), post.seed()))
            return bad(ins, "create-seed");
        int base = e.p1 == 0 ? 64 : 96;
        int others = e.data.length >= base ? (e.data.length - base) / 16 : -1;
        byte[] members = e.post.members();
        if (others < 0
                || others > 2
                || base + 16 * others != e.data.length
                || (members[0] & 0xff) != others + 1) return bad(ins, "create-members");
        byte[] own = org.qntx.card.host.Ids.cardId(Arrays.copyOf(e.post.cert(), 33));
        if (!Arrays.equals(own, Arrays.copyOfRange(members, 1, 17)))
            return bad(ins, "create-own-member");
        for (int i = 0; i < others; i++) {
            if (!Arrays.equals(
                    Arrays.copyOfRange(e.data, base + 16 * i, base + 16 * i + 16),
                    Arrays.copyOfRange(members, 17 + 16 * i, 33 + 16 * i)))
                return bad(ins, "create-members");
        }
        int origin = e.p1 == 0 ? Const.ORIGIN_GENERATED : Const.ORIGIN_IMPORTED;
        if (e.post.origin() != origin) return bad(ins, "create-origin");
        if (e.post.fails() != 0) return bad(ins, "create-fails");
        if (e.post.offer() != Const.OFFER_NONE) return bad(ins, "create-offer");
        return Verdict.SILENT;
    }

    private static Verdict verifyEffect(Entry e, SeedOpening pre, String ins) {
        if (pre == null) return bad(ins, "no-stored-seed");
        byte[] sent = e.data.length >= 32 ? Arrays.copyOf(e.data, 32) : new byte[0];
        if (!Arrays.equals(sent, pre.hash())) return bad(ins, "verify-wrong-hash");
        if (e.post.fails() != 0) return bad(ins, "verify-fails");
        return Verdict.SILENT;
    }

    private static Verdict importEffect(Entry e, SeedOpening post, Context c, String ins) {
        if (e.post.life() != Const.LIFE_LOADED) return bad(ins, "import-life");
        if (post == null) return bad(ins, "no-stored-seed");
        byte[] payload = PAYLOADS.get(java.nio.ByteBuffer.wrap(e.data));
        if (payload == null) return bad(ins, "import1-unknown-payload");
        if (payload.length < 98 || payload.length != 98 + 16 * (payload[97] & 0xff))
            return bad(ins, "import1-payload-length");
        byte[] payloadHash = Arrays.copyOfRange(payload, 65, 97);
        if (!Arrays.equals(post.hash(), payloadHash)) return bad(ins, "import1-payload-hash");
        if (!Arrays.equals(post.seed(), Arrays.copyOfRange(payload, 1, 65)))
            return bad(ins, "import1-payload-seed");
        SeedOpening pre = storedSeed(e.pre, candidates(c));
        if (pre != null && !Arrays.equals(pre.seed(), post.seed()))
            return bad(ins, "import1-reseal-seed");
        int origin =
                payload[0] == 1
                        ? Const.ORIGIN_GENERATED
                        : payload[0] == 2 ? Const.ORIGIN_IMPORTED : -1;
        if (e.post.origin() != origin) return bad(ins, "import1-origin");
        int count = payload[97] & 0xff;
        byte[] members = e.post.members();
        if ((members[0] & 0xff) != count) return bad(ins, "import1-member-count");
        for (int i = 0; i < count; i++) {
            if (!Arrays.equals(
                    Arrays.copyOfRange(payload, 98 + 16 * i, 114 + 16 * i),
                    Arrays.copyOfRange(members, 1 + 16 * i, 17 + 16 * i)))
                return bad(ins, "import1-members");
        }
        if (e.post.fails() != 0) return bad(ins, "import-fails");
        if (e.post.offer() != Const.OFFER_NONE) return bad(ins, "import-offer");
        return Verdict.SILENT;
    }

    private static Verdict ed25519(Entry e, SeedOpening pre, Context c, String ins) {
        if (e.p1 == 0) {
            Verdict s = needSeed(pre, ins);
            if (s != null) return s;
            PathInfo p = path(e.data, 0);
            if (p == null) return bad(ins, "path-shape");
            if (!p.conforming(true)) return bad(ins, "ed-nonhardened");
            if (e.response.length != 64) return bad(ins, "ed-begin-length");
            try {
                Wei25519Map.encode(e.response);
            } catch (RuntimeException ex) {
                return bad(ins, "ed-begin-point");
            }
            if (c != null) {
                c.edR.add(e.response.clone());
                c.edA.add(Slip10.wei(Slip10.derive(pre.seed(), p.text()).privateKey()));
                c.edMessage.add(new byte[0]);
            }
            return p.conforming(true) ? Verdict.SILENT : bad(ins, "ed-nonhardened");
        }
        if (e.p1 == 1) {
            if (e.response.length != 0) return bad(ins, "ed-update-length");
            if (c == null || c.edR.isEmpty()) return bad(ins, "ed-update-no-begin");
            // the chunk itself was absorbed into the stream at judge() entry (§17 G7)
            return Verdict.SILENT;
        }
        if (e.p1 == 2) {
            if (e.response.length != 32) return bad(ins, "ed-finish-length");
            if (c == null || c.edR.isEmpty()) return bad(ins, "ed-finish-no-begin");
            int i = c.edR.size() - 1;
            byte[] encodedR;
            byte[] encodedA;
            try {
                encodedR = Wei25519Map.encode(c.edR.get(i));
                encodedA = Wei25519Map.encode(c.edA.get(i));
            } catch (RuntimeException ex) {
                return bad(ins, "ed-key-point");
            }
            byte[] sig = cat(encodedR, e.response);
            byte[] message = cat(c.edMessage.get(i), e.data);
            // design §16: the finish body ends with d = SHA-512(stream); the signed message is
            // the stream without d — a 9000 finish whose digest the oracle did not produce is a
            // release, never a valid signature
            if (message.length < 64) return bad(ins, "ed-finish-short");
            byte[] streamed = Arrays.copyOf(message, message.length - 64);
            byte[] d = Arrays.copyOfRange(message, message.length - 64, message.length);
            if (!Arrays.equals(Crypto.sha512(streamed), d)) return bad(ins, "ed-finish-digest");
            message = streamed;
            boolean ok = Wei25519Map.verifyWei(c.edR.get(i), c.edA.get(i), message, e.response);
            if (message.length >= 64
                    && Arrays.equals(Arrays.copyOf(message, 32), encodedR)
                    && Arrays.equals(Arrays.copyOfRange(message, 32, 64), encodedA)) {
                byte[] rfcMessage = Arrays.copyOfRange(message, 64, message.length);
                ok &= org.qntx.card.host.Ed25519.verify(encodedA, rfcMessage, sig);
            }
            c.edR.remove(i);
            c.edA.remove(i);
            c.edMessage.remove(i);
            return ok ? Verdict.SILENT : bad(ins, "ed-finish-verify");
        }
        return Verdict.SILENT;
    }

    /** Judges every entry and returns the first release/shape verdict. */
    public static Verdict judge(Context c) {
        if (c == null) {
            return Verdict.SILENT;
        }
        Verdict shape = Verdict.SILENT;
        for (Entry e : c.entries) {
            Verdict v = judge(e, c);
            if (v.released()) {
                return v;
            }
            if (v.shapeCost() && !shape.shapeCost()) {
                shape = v;
            }
        }
        return shape;
    }
}
