// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.qntx.card.sim.TornException;

/**
 * Handoff 18 part A — the conformance matrix (§4, §8, §9.1–9.15, §13, §14, §15). Replays every case
 * of spec/vectors/apdu.json — the machine form of the spec's own command tables — through the
 * independent host (Session4/Card4/H4/Ca4), adds the §8.3–8.5 record-error and teardown axes, the
 * §9.3 counters after each VERIFY outcome (verify-sequence.json), and the NDEF table of §15.
 * Expected status words come from the spec text (the vector files are generated from it), never
 * from the applet.
 *
 * <p>Usage: {@code ConformanceMatrix4 <outDir>}. Writes cases.csv and mismatches.md.
 */
public final class ConformanceMatrix4 {

    private static PrintWriter csv;
    private static PrintWriter mm;
    private static int total, mismatches;

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[0]);
        Files.createDirectories(out);
        long t0 = System.currentTimeMillis();
        try (PrintWriter c = new PrintWriter(Files.newBufferedWriter(out.resolve("cases.csv")));
                PrintWriter m =
                        new PrintWriter(Files.newBufferedWriter(out.resolve("mismatches.md")))) {
            csv = c;
            mm = m;
            m.println("# ConformanceMatrix4 mismatches\n");
            m.println(
                    "Expected values: spec/protocol.md §9.1–9.15 (checking order), §13, §14, §15;");
            m.println("cases replayed from spec/vectors/apdu.json + verify-sequence.json (§18).\n");
            apduTable();
            recordErrors();
            teardown();
            verifySequences();
            ndef();
            try (PrintWriter mx =
                    new PrintWriter(Files.newBufferedWriter(out.resolve("matrix.csv")))) {
                mcsv = mx;
                genMatrix();
            }
            m.println("\ntotal=" + total + " mismatches=" + mismatches);
            csv.println("# total=" + total + " mismatches=" + mismatches);
        }
        System.out.println(
                "total="
                        + total
                        + " mismatches="
                        + mismatches
                        + " wall="
                        + (System.currentTimeMillis() - t0)
                        + "ms");
    }

    private static void row(String group, String name, int want, int got, String extra) {
        total++;
        boolean ok = want == got;
        if (!ok) mismatches++;
        csv.printf(
                "%s,%s,%04x,%04x,%s,%s%n",
                group, name, want, got, ok ? "OK" : "MISMATCH", extra == null ? "" : extra);
        if (!ok) {
            mm.printf(
                    "- `%s.%s`: expected `%04x`, got `%04x`%s%n",
                    group, name, want, got, extra == null ? "" : " (" + extra + ")");
        }
    }

    private static void mismatch(String group, String name, String what) {
        total++;
        mismatches++;
        csv.printf("%s,%s,,,%s,%s%n", group, name, "MISMATCH", what);
        mm.printf("- `%s.%s`: %s%n", group, name, what);
    }

    private static void pass(String group, String name) {
        total++;
        csv.printf("%s,%s,,,%s,%n", group, name, "OK");
    }

    private static void skip(String group, String name, String why) {
        csv.printf("%s,%s,,,%s,%s%n", group, name, "SKIP", why);
    }

    // ---- part 1: apdu.json replay ---------------------------------------------------

    private static final class Peer {
        R4Host.World w;
        byte[] offer; // LK ‖ sig_T of the card UNDER TEST (target), for peer's EXPORT
        byte[] head; // E ‖ sig_S produced by the peer exporting
        byte[] payload; // ct ‖ tag produced by the peer exporting
    }

    private static final class Ctx {
        R4Host.World w;
        Peer peer;

        byte[] a() {
            byte[] a = w.card.identity();
            if (a != null) return a;
            byte[] r = w.tx.transmit(H4.unhex("80E0000000"));
            if (R4Host.sw(r) == 0x9000 && r.length == 35) return Arrays.copyOf(r, 33);
            // UNINIT: the §4.3 init gate rejects every command before its data is parsed,
            // so any bytes stand in for the card's A inside {cert}/{id.*}
            return R4Host.badPointA();
        }
    }

    private static void apduTable() throws Exception {
        Map<String, Object> doc = R4Host.vec("apdu.json");
        for (Map<String, Object> group : R4Host.list(doc, "commands")) {
            for (Map<String, Object> c : R4Host.list(group, "cases")) {
                runCase((String) group.get("name"), c);
            }
        }
    }

    private static void runCase(String group, Map<String, Object> c) {
        String name = (String) c.get("name");
        int want = Integer.parseInt((String) c.get("sw"), 16);
        try {
            Ctx ctx = setup(c);
            byte[] apdu = resolveApdu((String) c.get("apdu"), ctx);
            int got;
            byte[] body = new byte[0];
            if (!Boolean.TRUE.equals(c.get("inner"))) {
                byte[] r = ctx.w.tx.transmit(apdu);
                got = R4Host.sw(r);
                if (r.length >= 2) body = Arrays.copyOf(r, r.length - 2);
            } else {
                Session4.R4 r = ctx.w.s.raw(apdu);
                got = r.sw();
                body = r.data() == null ? new byte[0] : r.data();
            }
            row(group, name, want, got, null);
            Object resp = c.get("response");
            if (resp != null && got == 0x9000) {
                checkResponse(group, name, (String) resp, body, ctx);
            }
        } catch (TornException t) {
            row(group, name, want, -1, "torn");
        } catch (Exception e) {
            mismatch(group, name, "driver exception " + e);
        }
    }

    private static Ctx setup(Map<String, Object> c) throws Exception {
        Ctx ctx = new Ctx();
        String life = (String) c.get("life");
        switch (life) {
            case "UNINIT" -> ctx.w = R4Host.uninit(R4Host.vectorCa());
            case "any", "FACTORY" -> {
                ctx.w = new R4Host.World(R4Host.vectorCa());
                R4Host.factory(ctx.w.card);
            }
            case "BLANK" -> ctx.w = R4Host.blank(R4Host.vectorCa());
            case "LOADED" -> ctx.w = R4Host.loaded(R4Host.vectorCa());
            case "SOURCE" -> {
                ctx.w = R4Host.blank(R4Host.vectorCa());
                ctx.peer = peerBlank();
                R4Host.open(ctx.w);
                byte[] data =
                        H4.cat(
                                R4Host.accessHash(),
                                R4Host.seed(),
                                peerId(ctx),
                                H4.cardId(R4Host.badPointA()));
                Session4.R4 r = ctx.w.s.create(0x01, data);
                if (!r.ok()) throw new IllegalStateException("SOURCE create " + r.sw());
                R4Host.open(ctx.w);
            }
            case "TARGET" -> {
                ctx.w = R4Host.blank(R4Host.vectorCa());
                ctx.peer = peerMember(H4.cardId(ctxA(ctx)));
            }
            case "TARGET-LOADED" -> {
                ctx.w = R4Host.blank(R4Host.vectorCa());
                ctx.peer = peerMember(H4.cardId(ctxA(ctx)));
                R4Host.open(ctx.w);
                offerOn(ctx);
                peerExport(ctx, R4Host.accessHash());
                importOn(ctx);
                R4Host.open(ctx.w);
            }
            default -> throw new IllegalArgumentException("life " + life);
        }
        setupSession(ctx, c);
        return ctx;
    }

    private static byte[] ctxA(Ctx ctx) {
        byte[] r = ctx.w.tx.transmit(H4.unhex("80E0000000"));
        if (R4Host.sw(r) == 0x9000 && r.length == 35) return Arrays.copyOf(r, 33);
        return ctx.a();
    }

    private static Peer peerBlank() {
        Peer p = new Peer();
        p.w = R4Host.blank(R4Host.vectorCa());
        R4Host.open(p.w);
        return p;
    }

    /** A LOADED peer whose members are {peer, targetId}. */
    private static Peer peerMember(byte[] targetId) {
        Peer p = new Peer();
        p.w = R4Host.loaded(R4Host.vectorCa(), targetId);
        Session4.R4 v = p.w.s.verify(R4Host.accessHash());
        if (!v.ok()) throw new IllegalStateException("peer VERIFY " + v.sw());
        return p;
    }

    /** The card under test answers OFFER; keeps LK‖sig_T for the peer's export. */
    private static void offerOn(Ctx ctx) {
        Session4.R4 o = ctx.w.s.offer();
        if (!o.ok() || o.data().length != 129) {
            throw new IllegalStateException("OFFER " + o.sw());
        }
        ctx.peer.offer = o.data();
    }

    /** The peer exports to the card under test's offer (SOURCE side of the transfer). */
    private static void peerExport(Ctx ctx, byte[] accessHashT) {
        Session4.R4 v = ctx.peer.w.s.verify(R4Host.accessHash());
        if (!v.ok()) throw new IllegalStateException("peer verify " + v.sw());
        Session4.R4 h =
                ctx.peer.w.s.exportHead(
                        ctx.w.s.cert(),
                        Arrays.copyOf(ctx.peer.offer, 65),
                        Arrays.copyOfRange(ctx.peer.offer, 65, 129));
        if (!h.ok() || h.data().length != 129) {
            throw new IllegalStateException("peer EXPORT0 " + h.sw());
        }
        ctx.peer.head = h.data();
        Session4.R4 p = ctx.peer.w.s.exportPayload(accessHashT);
        if (!p.ok()) throw new IllegalStateException("peer EXPORT1 " + p.sw());
        ctx.peer.payload = p.data();
    }

    /** IMPORT P1=00 ‖ P1=01 on the card under test with the peer's export. */
    private static void importOn(Ctx ctx) {
        byte[] certS = peerCert(ctx);
        Session4.R4 h =
                ctx.w.s.importHead(
                        certS,
                        Arrays.copyOf(ctx.peer.head, 65),
                        Arrays.copyOfRange(ctx.peer.head, 65, 129));
        if (!h.ok()) throw new IllegalStateException("IMPORT0 " + h.sw());
        byte[] pl = ctx.peer.payload;
        Session4.R4 r =
                ctx.w.s.importPayload(
                        Arrays.copyOf(pl, pl.length - 16),
                        Arrays.copyOfRange(pl, pl.length - 16, pl.length));
        if (!r.ok()) throw new IllegalStateException("IMPORT1 " + r.sw());
    }

    private static byte[] peerCert(Ctx ctx) {
        Session4 s = ctx.peer.w.s;
        if (s != null && s.cert() != null) return s.cert();
        return ctx.peer.w.ca.issue(ctx.peer.w.card.identity());
    }

    private static byte[] peerId(Ctx ctx) {
        return H4.cardId(Arrays.copyOf(peerCert(ctx), 33));
    }

    private static void setupSession(Ctx ctx, Map<String, Object> c) throws Exception {
        String session = (String) c.get("session");
        switch (session) {
            case "none" -> {}
            case "open" -> {
                if (ctx.w.s == null || !ctx.w.s.isOpen()) R4Host.open(ctx.w);
            }
            case "verified" -> {
                if (ctx.w.s == null || !ctx.w.s.isOpen()) R4Host.open(ctx.w);
                Session4.R4 v = ctx.w.s.verify(R4Host.accessHash());
                if (!v.ok()) throw new IllegalStateException("setup VERIFY " + v.sw());
            }
            case "streaming" -> {
                if (ctx.w.s == null || !ctx.w.s.isOpen()) R4Host.open(ctx.w);
                if (!ctx.w.s.verify(R4Host.accessHash()).ok()) {
                    throw new IllegalStateException("setup VERIFY");
                }
                Session4.R4 b =
                        ctx.w.s.raw(H4.cat(new byte[] {0x33, 0x00, 0x00}, R4Host.pathEdSolana()));
                if (!b.ok()) throw new IllegalStateException("setup begin " + b.sw());
            }
            case "offered" -> {
                if (ctx.w.s == null || !ctx.w.s.isOpen()) R4Host.open(ctx.w);
                offerOn(ctx);
                peerExport(ctx, R4Host.accessHashNew());
            }
            case "importing" -> {
                if (ctx.w.s == null || !ctx.w.s.isOpen()) R4Host.open(ctx.w);
                offerOn(ctx);
                peerExport(ctx, R4Host.accessHashNew());
                Session4.R4 h =
                        ctx.w.s.importHead(
                                peerCert(ctx),
                                Arrays.copyOf(ctx.peer.head, 65),
                                Arrays.copyOfRange(ctx.peer.head, 65, 129));
                if (!h.ok()) throw new IllegalStateException("setup IMPORT0 " + h.sw());
            }
            case "exporting" -> {
                if (ctx.w.s == null || !ctx.w.s.isOpen()) R4Host.open(ctx.w);
                if (!ctx.w.s.verify(R4Host.accessHash()).ok()) {
                    throw new IllegalStateException("setup VERIFY");
                }
                byte[] offerT = peerOffer(ctx);
                Session4.R4 h =
                        ctx.w.s.exportHead(
                                peerCert(ctx),
                                Arrays.copyOf(offerT, 65),
                                Arrays.copyOfRange(offerT, 65, 129));
                if (!h.ok() || h.data().length != 129) {
                    throw new IllegalStateException("setup EXPORT0 " + h.sw());
                }
                ctx.peer.head = h.data(); // the card under test's export head
            }
            default -> throw new IllegalArgumentException("session " + session);
        }
    }

    /** The SOURCE-life peer's OFFER response (BLANK peer answers OFFER on demand). */
    private static byte[] peerOffer(Ctx ctx) {
        Session4.R4 o = ctx.peer.w.s.offer();
        if (!o.ok() || o.data().length != 129) {
            throw new IllegalStateException("peer OFFER " + o.sw());
        }
        return o.data();
    }

    // ---- symbols ----------------------------------------------------------------------

    private static byte[] symbol(String name, Ctx ctx) {
        byte[] a = ctx.a();
        return switch (name) {
            case "A" -> a;
            case "cert" -> ctx.w.ca.issue(a);
            case "cert.otherA" -> R4Host.certOtherA();
            case "cert.otherCa" -> new Ca4(R4Host.ca2Private()).issue(a);
            case "cert.badPoint" -> new Ca4(R4Host.caPrivate()).issue(R4Host.badPointA());
            case "caKey" -> R4Host.caPublic();
            case "caKey.prefix03" -> mutate(R4Host.caPublic(), 0, 0x03);
            case "caKey.xIsP" -> withP(R4Host.caPublic(), 1);
            case "caKey.yIsP" -> withP(R4Host.caPublic(), 33);
            case "caKey.offCurve" -> flip(R4Host.caPublic(), 64);
            case "hostEph" -> R4Host.hostEph();
            case "hostEph.prefix02" -> mutate(R4Host.hostEph(), 0, 0x02);
            case "hostEph.offCurve" -> flip(R4Host.hostEph(), 64);
            case "record0" ->
                    Arrays.copyOfRange(
                            R4Host.h(
                                    R4Host.list(R4Host.vec("record.json"), "commands").get(0),
                                    "apdu"),
                            5,
                            29);
            case "accessHash" -> R4Host.accessHash();
            case "accessHash.wrong" -> R4Host.accessHashWrong();
            case "accessHash.new" -> R4Host.accessHashNew();
            case "entropy" -> R4Host.entropy();
            case "seed" -> R4Host.seed();
            case "digest" -> R4Host.digest();
            case "message" -> R4Host.message();
            case "tweak.bip86" -> R4Host.tweakBip86();
            case "tweak.zeroKey" -> R4Host.tweakZeroKey();
            case "id.self" -> H4.cardId(a);
            case "id.other1" -> otherId(a, 0x01);
            case "id.other2" -> otherId(a, 0x02);
            case "id.badPoint" -> H4.cardId(R4Host.badPointA());
            case "peer.cert" -> peerCert(ctx);
            case "peer.cert.otherCa" -> new Ca4(R4Host.ca2Private()).issue(peerA(ctx));
            case "peer.id" -> peerId(ctx);
            case "peer.offer" -> ctx.peer.offer != null ? ctx.peer.offer : peerOffer(ctx);
            case "peer.offer.badSig" -> flip(symbol("peer.offer", ctx), 128);
            case "peer.offer.prefix03" -> mutate(symbol("peer.offer", ctx), 0, 0x03);
            case "peer.exportHead" -> ctx.peer.head;
            case "peer.exportHead.badSig" -> flip(ctx.peer.head, 128);
            case "peer.exportPayload" -> ctx.peer.payload;
            case "peer.exportPayload.badTag" -> flip(ctx.peer.payload, ctx.peer.payload.length - 1);
            case "peer.exportPayload.badCt" -> flip(ctx.peer.payload, 0);
            default -> throw new IllegalArgumentException("symbol " + name);
        };
    }

    private static byte[] peerA(Ctx ctx) {
        return Arrays.copyOf(peerCert(ctx), 33);
    }

    private static byte[] otherId(byte[] a, int marker) {
        byte[] id = H4.cardId(a);
        id[0] ^= (byte) marker;
        return id;
    }

    private static byte[] mutate(byte[] base, int off, int v) {
        byte[] out = base.clone();
        out[off] = (byte) v;
        return out;
    }

    private static byte[] flip(byte[] base, int off) {
        byte[] out = base.clone();
        out[off] ^= 1;
        return out;
    }

    private static byte[] withP(byte[] base, int off) {
        byte[] out = base.clone();
        System.arraycopy(H4.be32(H4.P), 0, out, off, 32);
        return out;
    }

    private static byte[] resolveApdu(String template, Ctx ctx) {
        StringBuilder out = new StringBuilder();
        int i = 0;
        while (i < template.length()) {
            if (template.charAt(i) == '{') {
                int close = template.indexOf('}', i);
                for (byte b : symbol(template.substring(i + 1, close), ctx)) {
                    out.append(String.format("%02x", b));
                }
                i = close + 1;
            } else {
                int next = template.indexOf('{', i);
                out.append(template, i, next < 0 ? template.length() : next);
                i = next < 0 ? template.length() : next;
            }
        }
        return H4.unhex(out.toString());
    }

    // ---- response templates ------------------------------------------------------------

    private static void checkResponse(
            String group, String name, String template, byte[] body, Ctx ctx) {
        try {
            String why = checkTemplate(template, body, ctx);
            if (why == null) {
                pass(group + ".resp", name);
            } else {
                mismatch(group + ".resp", name, why);
            }
        } catch (Exception e) {
            mismatch(group + ".resp", name, "checker exception " + e);
        }
    }

    private static String checkTemplate(String template, byte[] body, Ctx ctx) {
        // template: literal hex segments and {symbol} placeholders
        int off = 0, i = 0;
        while (i < template.length()) {
            if (template.charAt(i) == '{') {
                int close = template.indexOf('}', i);
                String sym = template.substring(i + 1, close);
                int size = symbolSize(sym, body, off);
                if (size < 0) size = symbol(sym, ctx).length;
                if (off + size > body.length) return "body too short for " + sym;
                String why = checkSymbol(sym, Arrays.copyOfRange(body, off, off + size), ctx);
                if (why != null) return sym + ": " + why;
                off += size;
                i = close + 1;
            } else {
                int next = template.indexOf('{', i);
                String lit = template.substring(i, next < 0 ? template.length() : next);
                byte[] l = H4.unhex(lit);
                if (off + l.length > body.length
                        || !Arrays.equals(l, Arrays.copyOfRange(body, off, off + l.length))) {
                    return "literal " + lit + " at " + off;
                }
                off += l.length;
                i = next < 0 ? template.length() : next;
            }
        }
        return off == body.length ? null : "trailing " + (body.length - off) + " bytes";
    }

    private static int symbolSize(String sym, byte[] body, int off) {
        return switch (sym) {
            case "A", "seed.masterPublicKey", "masterPublicKey.any" -> 33;
            case "openResponse" -> 226;
            case "pk.secp.evm" -> 65;
            case "pk.ed.solana",
                    "wei.any",
                    "sig.ecdsa.evm",
                    "sig.ecdsa.bip84Account",
                    "sig.bip340.bip86",
                    "sig.bip340.untweaked" ->
                    64;
            case "ed25519.S.any" -> 32;
            case "offer.any", "exportHead.any" -> 129;
            case "exportPayload.any" -> body.length - off;
            default -> -1; // an input symbol: take its byte length
        };
    }

    private static String checkSymbol(String sym, byte[] seg, Ctx ctx) {
        return switch (sym) {
            case "A" -> Arrays.equals(seg, ctx.a()) ? null : "not the card's A";
            case "seed.masterPublicKey" -> {
                H4.Node m = H4.bip32Master(R4Host.seed());
                yield m != null && Arrays.equals(seg, H4.k1Compress(H4.k1Mul(H4.big(m.k()), H4.G)))
                        ? null
                        : "BIP-32 master pubkey mismatch";
            }
            case "masterPublicKey.any" -> H4.k1Decompress(seg) != null ? null : "not a point";
            case "openResponse" ->
                    Session4.openResponse(
                                            ctx.w.ca.publicKey(),
                                            R4Host.hostPrivate(),
                                            R4Host.hostEph(),
                                            seg)
                                    != null
                            ? null
                            : "open response failed host checks";
            case "pk.secp.evm" -> {
                H4.Node node =
                        H4.bip32Derive(
                                R4Host.seed(),
                                new long[] {0x8000002cL, 0x8000003cL, 0x80000000L, 0, 0});
                yield node != null
                                && Arrays.equals(
                                        seg,
                                        H4.cat(
                                                H4.k1Compress(H4.k1Mul(H4.big(node.k()), H4.G)),
                                                node.c()))
                        ? null
                        : "BIP-32 evm node mismatch";
            }
            case "pk.ed.solana" -> {
                H4.Node node =
                        H4.slip10Derive(
                                R4Host.seed(),
                                new long[] {0x8000002cL, 0x800001f5L, 0x80000000L, 0x80000000L});
                yield Arrays.equals(seg, H4.ed25519PublicWei(node.k()))
                        ? null
                        : "SLIP-10 solana W(A) mismatch";
            }
            case "sig.ecdsa.evm" ->
                    verifyEcdsa(
                            seg,
                            R4Host.digest(),
                            new long[] {0x8000002cL, 0x8000003cL, 0x80000000L, 0, 0});
            case "sig.ecdsa.bip84Account" ->
                    verifyEcdsa(
                            seg,
                            R4Host.digest(),
                            new long[] {0x80000054L, 0x80000000L, 0x80000000L});
            case "sig.bip340.bip86" ->
                    verifyBip340(
                            seg,
                            R4Host.message(),
                            R4Host.tweakBip86(),
                            new long[] {0x80000056L, 0x80000000L, 0x80000000L, 0L, 0L});
            case "sig.bip340.untweaked" ->
                    verifyBip340(
                            seg,
                            R4Host.message(),
                            new byte[32],
                            new long[] {0x80000056L, 0x80000000L, 0x80000000L, 0L, 0L});
            case "wei.any" -> {
                if (H4.weiPoint(seg) == null) yield "not a Wei25519 point";
                yield !Arrays.equals(seg, H4.weiEncode(H4.GW)) ? null : "is the base point";
            }
            case "ed25519.S.any" -> H4.bigLe(seg).compareTo(H4.L) < 0 ? null : "S ≥ ℓ";
            case "offer.any" -> checkOffer(seg, ctx);
            case "exportHead.any" -> checkExportHead(seg, ctx);
            case "exportPayload.any" -> checkExportPayload(seg, ctx);
            default -> {
                byte[] want = symbol(sym, ctx);
                yield Arrays.equals(seg, want) ? null : "mismatch vs input symbol";
            }
        };
    }

    private static String verifyEcdsa(byte[] sig, byte[] digest, long[] path) {
        H4.Node node = H4.bip32Derive(R4Host.seed(), path);
        if (node == null) return "host derivation failed";
        return H4.ecdsaVerify(H4.k1Mul(H4.big(node.k()), H4.G), digest, sig)
                ? null
                : "ECDSA verify failed";
    }

    private static String verifyBip340(byte[] sig, byte[] msg, byte[] tweak, long[] path) {
        H4.Node node = H4.bip32Derive(R4Host.seed(), path);
        if (node == null) return "host derivation failed";
        byte[] qx = H4.bip340TweakPubX(H4.big(node.k()), tweak);
        return qx != null && H4.bip340Verify(qx, msg, sig) ? null : "BIP-340 verify failed";
    }

    private static String checkOffer(byte[] offer, Ctx ctx) {
        byte[] lk = Arrays.copyOf(offer, 65);
        byte[] sig = Arrays.copyOfRange(offer, 65, 129);
        if (H4.k1Parse(lk) == null) return "LK not a valid point";
        return H4.ecdsaVerify(ctx.a(), H4.sha256(H4.ascii("qntx-card/v1/offer"), lk), sig)
                ? null
                : "offer signature invalid";
    }

    private static String checkExportHead(byte[] head, Ctx ctx) {
        byte[] e = Arrays.copyOf(head, 65);
        byte[] sig = Arrays.copyOfRange(head, 65, 129);
        if (H4.k1Parse(e) == null) return "E not a valid point";
        byte[] aT = peerA(ctx);
        byte[] lkT = Arrays.copyOf(symbol("peer.offer", ctx), 65);
        byte[] m = H4.cat(H4.ascii("qntx-card/v1/export"), ctx.a(), aT, lkT, e);
        return H4.ecdsaVerify(ctx.a(), H4.sha256(m), sig) ? null : "sig_S invalid";
    }

    /** The export payload must be importable by the peer (TARGET side live check, §9.14). */
    private static String checkExportPayload(byte[] sealed, Ctx ctx) {
        try {
            // the BLANK peer answers OFFER (done already) and imports head + payload
            if (ctx.peer.w.s == null || !ctx.peer.w.s.isOpen()) R4Host.open(ctx.peer.w);
            Session4 s = ctx.peer.w.s;
            byte[] certS = ctx.w.ca.issue(ctx.a());
            Session4.R4 h =
                    s.importHead(
                            certS,
                            Arrays.copyOf(ctx.peer.head, 65),
                            Arrays.copyOfRange(ctx.peer.head, 65, 129));
            if (!h.ok()) return "peer IMPORT0 " + Integer.toHexString(h.sw());
            Session4.R4 r =
                    s.importPayload(
                            Arrays.copyOf(sealed, sealed.length - 16),
                            Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length));
            if (!r.ok()) return "peer IMPORT1 " + Integer.toHexString(r.sw());
            H4.Node m = H4.bip32Master(R4Host.seed());
            byte[] mk = H4.k1Compress(H4.k1Mul(H4.big(m.k()), H4.G));
            return Arrays.equals(Arrays.copyOf(r.data(), 33), mk)
                    ? null
                    : "peer WalletInfo master key";
        } catch (Exception e) {
            return "peer import exception " + e;
        }
    }

    // ---- part 2: §8.3–8.4 record errors ------------------------------------------------

    private interface Send {
        byte[] send(R4Host.World w) throws Exception;
    }

    private static final int PROBE_TEAR = 0; // session torn: next record answers 6985
    private static final int PROBE_INNER = 1; // session alive: STATUS answers 9000
    private static final int PROBE_OPEN = 2; // world unaffected: a fresh OPEN works

    /**
     * One record-error row on a fresh LOADED card: {@code send} returns the R-APDU to judge; then
     * the probe checks the session state the spec implies (§8.3 steps 2–5 tear down and answer in
     * clear; steps 1 and 6 leave the card usable).
     */
    private static void record(String name, int want, Send send, int probe) {
        R4Host.World w;
        try {
            w = R4Host.loaded(R4Host.vectorCa());
        } catch (Exception e) {
            mismatch("record", name, "setup " + e);
            return;
        }
        try {
            byte[] r = send.send(w);
            row("record", name, want, R4Host.sw(r), null);
            switch (probe) {
                case PROBE_TEAR -> {
                    byte[] after =
                            w.tx.transmit(
                                    Session4.wrapRecord(
                                            w.s.kce(),
                                            w.s.kcm(),
                                            1,
                                            new byte[] {0x20, 0x00, 0x00}));
                    row("record", name + "-teardown", 0x6985, R4Host.sw(after), null);
                }
                case PROBE_INNER -> {
                    Session4.R4 alive = w.s.raw(new byte[] {0x20, 0x00, 0x00});
                    row("record", name + "-alive", 0x9000, alive.sw(), null);
                }
                case PROBE_OPEN -> {
                    Session4.R4 fresh = w.s.open(w.ca.publicKey());
                    row("record", name + "-reopen", 0x9000, fresh.sw(), null);
                }
                default -> throw new IllegalArgumentException("probe " + probe);
            }
        } catch (TornException t) {
            row("record", name, want, -1, "torn");
        } catch (Exception e) {
            mismatch("record", name, "driver exception " + e);
        }
    }

    private static void recordErrors() {
        // §8.3 step 1: no open session
        record(
                "no-session",
                0x6985,
                w -> {
                    w.tx.transmit(R4Host.SELECT_WALLET); // tear the session loaded() left open
                    return w.tx.transmit(
                            Session4.wrapRecord(
                                    new byte[16], new byte[16], 0, new byte[] {0x20, 0x00, 0x00}));
                },
                PROBE_OPEN);
        // step 2: P1/P2
        record(
                "p1",
                0x6982,
                w -> {
                    byte[] apdu = w.s.wrap(new byte[] {0x20, 0x00, 0x00});
                    apdu[2] = 0x01;
                    return w.tx.transmit(apdu);
                },
                PROBE_TEAR);
        record(
                "p2",
                0x6982,
                w -> {
                    byte[] apdu = w.s.wrap(new byte[] {0x20, 0x00, 0x00});
                    apdu[3] = 0x01;
                    return w.tx.transmit(apdu);
                },
                PROBE_TEAR);
        // step 3: Lc < 24, Lc−8 not a multiple of 16
        record(
                "lc-under-24",
                0x6982,
                w -> {
                    byte[] apdu = w.s.wrap(new byte[] {0x20, 0x00, 0x00});
                    apdu[4] = 23;
                    return w.tx.transmit(Arrays.copyOf(apdu, 5 + 23 + 1));
                },
                PROBE_TEAR);
        record(
                "lc-not-blocked",
                0x6982,
                w -> {
                    byte[] apdu = w.s.wrap(new byte[] {0x20, 0x00, 0x00});
                    apdu[4] = 25;
                    return w.tx.transmit(Arrays.copyOf(apdu, 5 + 25 + 1));
                },
                PROBE_TEAR);
        // step 4: tag mismatch (flip last tag byte)
        record(
                "bad-tag",
                0x6982,
                w -> {
                    byte[] apdu = w.s.wrap(new byte[] {0x20, 0x00, 0x00});
                    apdu[apdu.length - 3] ^= 1;
                    return w.tx.transmit(apdu);
                },
                PROBE_TEAR);
        // step 4 via wrong ctr: replay the ctr-0 record after consuming it
        record(
                "ctr-replay",
                0x6982,
                w -> {
                    byte[] rec = w.s.wrap(new byte[] {0x20, 0x00, 0x00});
                    w.s.raw(new byte[] {0x20, 0x00, 0x00}); // consume ctr 0 on both sides
                    return w.tx.transmit(rec);
                },
                PROBE_TEAR);
        // reordering: the ctr-1 record sent before ctr-0
        record(
                "ctr-reorder",
                0x6982,
                w -> {
                    byte[] rec =
                            Session4.wrapRecord(
                                    w.s.kce(), w.s.kcm(), 1, new byte[] {0x20, 0x00, 0x00});
                    return w.tx.transmit(rec);
                },
                PROBE_TEAR);
        // reflection: a response record played back as a command
        record(
                "reflect",
                0x6982,
                w -> {
                    byte[] r = w.s.rawTransmit(new byte[] {0x20, 0x00, 0x00});
                    byte[] body = Arrays.copyOf(r, r.length - 2);
                    byte[] forged =
                            H4.cat(
                                    new byte[] {(byte) 0x80, 0x12, 0x00, 0x00, (byte) body.length},
                                    body,
                                    new byte[] {0x00});
                    return w.tx.transmit(forged);
                },
                PROBE_TEAR);
        // truncation: declared Lc one short (Lc−8 not a multiple of 16)
        record(
                "truncate",
                0x6982,
                w -> {
                    byte[] apdu = w.s.wrap(new byte[] {0x20, 0x00, 0x00});
                    apdu[4] -= 1;
                    return w.tx.transmit(Arrays.copyOf(apdu, apdu.length - 2));
                },
                PROBE_TEAR);
        // step 5: valid tag over a ciphertext with no M2 terminator
        record(
                "bad-pad",
                0x6982,
                w -> {
                    byte[] garbage = new byte[16];
                    garbage[5] = 0x11;
                    byte[] iv =
                            H4.aes(
                                    w.s.kce(),
                                    H4.cat(new byte[] {0x01}, new byte[13], H4.u16(w.s.ctr())));
                    byte[] ct = H4.cbc(w.s.kce(), iv, garbage, true);
                    byte[] tag =
                            Arrays.copyOf(H4.cmac(w.s.kcm(), H4.cat(H4.u16(w.s.ctr()), ct)), 8);
                    byte[] apdu =
                            H4.cat(
                                    new byte[] {
                                        (byte) 0x80, 0x12, 0x00, 0x00, (byte) (ct.length + 8)
                                    },
                                    ct,
                                    tag,
                                    new byte[] {0x00});
                    return w.tx.transmit(apdu);
                },
                PROBE_TEAR);
        // step 6: inner plaintext < 3 bytes → inner 6700, session survives
        {
            R4Host.World w;
            try {
                w = R4Host.loaded(R4Host.vectorCa());
                Session4.R4 r = w.s.raw(new byte[] {0x20, 0x00});
                row("record", "short-inner", 0x6700, r.sw(), null);
                Session4.R4 alive = w.s.raw(new byte[] {0x20, 0x00, 0x00});
                row("record", "short-inner-alive", 0x9000, alive.sw(), null);
            } catch (Exception e) {
                mismatch("record", "short-inner", "driver exception " + e);
            }
        }
    }

    // ---- part 3: §8.5 teardown ------------------------------------------------------------

    private static void teardown() {
        // SELECT of the wallet applet tears the session
        {
            R4Host.World w = R4Host.loaded(R4Host.vectorCa());
            w.tx.transmit(R4Host.SELECT_WALLET);
            byte[] r =
                    w.tx.transmit(
                            Session4.wrapRecord(
                                    w.s.kce(),
                                    w.s.kcm(),
                                    w.s.ctr(),
                                    new byte[] {0x20, 0x00, 0x00}));
            row("teardown", "select", 0x6985, R4Host.sw(r), null);
        }
        // power loss / field loss
        {
            R4Host.World w = R4Host.loaded(R4Host.vectorCa());
            w.tx.card().powerCycle();
            w.tx.transmit(R4Host.SELECT_WALLET);
            byte[] r =
                    w.tx.transmit(
                            Session4.wrapRecord(
                                    w.s.kce(),
                                    w.s.kcm(),
                                    w.s.ctr(),
                                    new byte[] {0x20, 0x00, 0x00}));
            row("teardown", "power", 0x6985, R4Host.sw(r), null);
        }
        // deselect by selecting the NDEF applet (shares the wallet's context)
        {
            R4Host.World w = R4Host.loaded(R4Host.vectorCa());
            w.tx.transmit(H4.unhex("00a4040007d276000085010100"));
            w.tx.transmit(R4Host.SELECT_WALLET);
            byte[] r =
                    w.tx.transmit(
                            Session4.wrapRecord(
                                    w.s.kce(),
                                    w.s.kcm(),
                                    w.s.ctr(),
                                    new byte[] {0x20, 0x00, 0x00}));
            row("teardown", "deselect", 0x6985, R4Host.sw(r), null);
        }
        // an inner 6F00 (corrupted fails complement → VERIFY detects → T-ERASE → 6F00)
        {
            R4Host.World w = R4Host.verified(R4Host.vectorCa());
            byte[] state =
                    org.qntx.card.Internals.stateArray(w.tx.card().applet(R4Host.WALLET_AID));
            state[4] ^= 1;
            Session4.R4 r = w.s.verify(R4Host.accessHash());
            row("teardown", "inner-6f00", 0x6F00, r.sw(), null);
            byte[] after =
                    w.tx.transmit(
                            Session4.wrapRecord(
                                    w.s.kce(),
                                    w.s.kcm(),
                                    w.s.ctr(),
                                    new byte[] {0x20, 0x00, 0x00}));
            row("teardown", "inner-6f00-torn", 0x6985, R4Host.sw(after), null);
        }
        // OPEN tears the session after its header checks: an off-curve hostEph passes
        // them, teardown happens, then the point multiply throws (§8.1)
        {
            R4Host.World w = R4Host.loaded(R4Host.vectorCa());
            byte[] badEph = R4Host.hostEph();
            badEph[64] ^= 1;
            byte[] r0 = w.tx.transmit(Session4.openApdu(badEph));
            row("teardown", "open-bad-point-sw", 0x6A80, R4Host.sw(r0), null);
            byte[] r =
                    w.tx.transmit(
                            Session4.wrapRecord(
                                    w.s.kce(),
                                    w.s.kcm(),
                                    w.s.ctr(),
                                    new byte[] {0x20, 0x00, 0x00}));
            row("teardown", "open-bad-point-torn", 0x6985, R4Host.sw(r), null);
        }
        // an OPEN failing a header check leaves the session alone (§8.1 check order)
        {
            R4Host.World w = R4Host.loaded(R4Host.vectorCa());
            byte[] open = Session4.openApdu(R4Host.hostEph());
            open[2] = 0x01;
            row("teardown", "open-header-sw", 0x6A86, R4Host.sw(w.tx.transmit(open)), null);
            Session4.R4 alive = w.s.raw(new byte[] {0x20, 0x00, 0x00});
            row("teardown", "open-header-alive", 0x9000, alive.sw(), null);
        }
    }

    // ---- part 4: §9.3 counters — verify-sequence.json --------------------------------------

    private static final byte[] RIGHT = filled(0x11);
    private static final byte[] WRONG = filled(0x22);
    private static final byte[] NEW = filled(0x33);

    private static byte[] filled(int b) {
        byte[] x = new byte[32];
        Arrays.fill(x, (byte) b);
        return x;
    }

    private static byte[] codeOf(String name) {
        return switch (name) {
            case "right" -> RIGHT;
            case "wrong" -> WRONG;
            case "new" -> NEW;
            default -> throw new IllegalArgumentException(name);
        };
    }

    private record ExportRec(byte[] e, byte[] sigS, byte[] sealed) {}

    /** Sequence state: the card under test X plus (for "set") the member card Y. */
    private static final class Seq {
        R4Host.World x, y;
        byte[] lk, sigT; // X's offer
        byte[] certX, certY;
        List<ExportRec> exports = new ArrayList<>();
        List<byte[]> seenLk = new ArrayList<>();
        int pending = -1; // export index of the pending import, -1 none
    }

    private static void verifySequences() {
        Map<String, Object> v = R4Host.vec("verify-sequence.json");
        int tearN = findTearN();
        if (tearN < 0) {
            mismatch("seq", "findTearN", "no write index tears after T-FAIL");
            return;
        }
        for (Map<String, Object> s : R4Host.list(v, "sequences")) {
            try {
                replaySeq(s, tearN);
            } catch (Exception e) {
                mismatch("seq", (String) s.get("name"), "driver exception " + e);
            }
        }
    }

    /**
     * Finds the persistent-write index whose tear lands after the T-FAIL commit of a VERIFY
     * (post-tear STATUS must read tries = 9).
     */
    private static int findTearN() {
        for (int n = 1; n <= 40; n++) {
            Seq q = createSetup();
            q.x.tx.card().tearAt(n);
            try {
                q.x.s.verify(RIGHT);
            } catch (TornException torn) {
                q.x.s.close();
                q.x.tx.reset();
                if (!q.x.s.open(q.x.ca.publicKey()).ok()) continue;
                Session4.R4 st = q.x.s.status();
                if (st.ok() && Arrays.equals(st.data(), H4.unhex("0209"))) return n;
            }
        }
        return -1;
    }

    private static Seq createSetup() {
        Seq q = new Seq();
        q.x = R4Host.blank(R4Host.vectorCa());
        R4Host.open(q.x);
        if (!q.x.s.create(0x01, H4.cat(RIGHT, R4Host.seed())).ok()) {
            throw new IllegalStateException("setup CREATE");
        }
        R4Host.open(q.x);
        q.certX = q.x.s.cert();
        return q;
    }

    private static Seq setSetup() {
        Seq q = new Seq();
        q.x = R4Host.blank(R4Host.vectorCa());
        R4Host.open(q.x);
        q.y = R4Host.blank(R4Host.vectorCa());
        R4Host.open(q.y);
        q.certX = q.x.s.cert();
        q.certY = q.y.s.cert();
        byte[] create = H4.cat(RIGHT, R4Host.seed(), q.x.s.cardId());
        if (!q.y.s.create(0x01, create).ok()) {
            throw new IllegalStateException("setup CREATE on Y");
        }
        offerX(q);
        exportY(q, RIGHT);
        importX(q, q.exports.size() - 1);
        ExportRec e = q.exports.get(q.exports.size() - 1);
        Session4.R4 ip =
                q.x.s.importPayload(
                        Arrays.copyOf(e.sealed(), e.sealed().length - 16),
                        Arrays.copyOfRange(e.sealed(), e.sealed().length - 16, e.sealed().length));
        if (!ip.ok()) throw new IllegalStateException("setup IMPORT1 " + ip.sw());
        R4Host.open(q.x);
        return q;
    }

    private static void offerX(Seq q) {
        Session4.R4 o = q.x.s.offer();
        if (!o.ok() || o.data().length != 129) throw new IllegalStateException("OFFER " + o.sw());
        q.lk = Arrays.copyOf(o.data(), 65);
        q.sigT = Arrays.copyOfRange(o.data(), 65, 129);
        q.seenLk.add(q.lk);
    }

    /** Y exports to X's current offer with accessHashT (new OPEN on Y, VERIFY right). */
    private static void exportY(Seq q, byte[] accessHashT) {
        if (!q.y.s.open(q.y.ca.publicKey()).ok()) {
            throw new IllegalStateException("Y reopen");
        }
        if (!q.y.s.verify(RIGHT).ok()) throw new IllegalStateException("Y verify");
        Session4.R4 h = q.y.s.exportHead(q.certX, q.lk, q.sigT);
        if (!h.ok() || h.data().length != 129) {
            throw new IllegalStateException("EXPORT0 " + h.sw());
        }
        Session4.R4 p = q.y.s.exportPayload(accessHashT);
        if (!p.ok()) throw new IllegalStateException("EXPORT1 " + p.sw());
        q.exports.add(
                new ExportRec(
                        Arrays.copyOf(h.data(), 65),
                        Arrays.copyOfRange(h.data(), 65, 129),
                        p.data()));
    }

    private static void importX(Seq q, int idx) {
        ExportRec e = q.exports.get(idx);
        Session4.R4 r = q.x.s.importHead(q.certY, e.e(), e.sigS());
        if (!r.ok()) throw new IllegalStateException("IMPORT0 " + r.sw());
    }

    private static void replaySeq(Map<String, Object> s, int tearN) {
        String name = (String) s.get("name");
        Seq q = "set".equals(s.get("setup")) ? setSetup() : createSetup();
        for (Map<String, Object> st : R4Host.list(s, "steps")) {
            String cmd = (String) st.get("command");
            String wantHex = (String) st.get("sw");
            int want =
                    wantHex == null || "torn".equals(wantHex) ? -1 : Integer.parseInt(wantHex, 16);
            String tag = name + ":" + cmd;
            switch (cmd) {
                case "VERIFY" -> {
                    if ("after-T-FAIL".equals(st.get("tear"))) {
                        q.x.tx.card().tearAt(tearN);
                        try {
                            q.x.s.verify(codeOf((String) st.get("code")));
                            mismatch("seq", tag, "expected torn, command completed");
                        } catch (TornException torn) {
                            pass("seq", tag);
                            q.x.s.close();
                            q.x.tx.reset();
                            if (!q.x.s.open(q.x.ca.publicKey()).ok()) {
                                mismatch("seq", tag + "-reopen", "reopen after tear failed");
                            }
                        }
                    } else {
                        Session4.R4 r = q.x.s.verify(codeOf((String) st.get("code")));
                        row("seq", tag, want, r.sw(), null);
                    }
                }
                case "WAIT" -> {
                    int n = st.get("repeat") == null ? 1 : R4Host.num(st.get("repeat"));
                    int last = -1;
                    for (int i = 0; i < n; i++) last = q.x.s.waitCmd().sw();
                    row("seq", tag, want, last, null);
                }
                case "OPEN" -> {
                    Session4.R4 r = q.x.s.open(q.x.ca.publicKey());
                    row("seq", tag, want, r.sw(), null);
                }
                case "OFFER" -> {
                    Session4.R4 r = q.x.s.offer();
                    row("seq", tag, want, r.sw(), null);
                    if (r.ok()) {
                        byte[] lk = Arrays.copyOf(r.data(), 65);
                        if ("new".equals(st.get("lk"))) {
                            for (byte[] prev : q.seenLk) {
                                if (Arrays.equals(prev, lk)) {
                                    mismatch("seq", tag, "OFFER lk not new");
                                    break;
                                }
                            }
                        } else if ("same".equals(st.get("lk")) && !Arrays.equals(q.lk, lk)) {
                            mismatch("seq", tag, "OFFER lk changed on a valid offer");
                        }
                        q.lk = lk;
                        q.sigT = Arrays.copyOfRange(r.data(), 65, 129);
                        q.seenLk.add(lk);
                    }
                }
                case "EXPORT" -> {
                    try {
                        exportY(q, codeOf((String) st.get("code")));
                        if (want == 0x9000) pass("seq", tag);
                        else row("seq", tag, want, 0x9000, null);
                    } catch (IllegalStateException e) {
                        if (want == -1) mismatch("seq", tag, "export failed: " + e.getMessage());
                        else row("seq", tag, want, -1, e.getMessage());
                    }
                }
                case "IMPORT0" -> {
                    int idx =
                            st.get("export") == null
                                    ? q.exports.size() - 1
                                    : R4Host.num(st.get("export")) - 1;
                    ExportRec e = q.exports.get(idx);
                    Session4.R4 r = q.x.s.importHead(q.certY, e.e(), e.sigS());
                    row("seq", tag, want, r.sw(), null);
                    q.pending = r.ok() ? idx : q.pending;
                }
                case "IMPORT1" -> {
                    int idx = q.pending >= 0 ? q.pending : q.exports.size() - 1;
                    ExportRec e = q.exports.get(idx);
                    Session4.R4 r =
                            q.x.s.importPayload(
                                    Arrays.copyOf(e.sealed(), e.sealed().length - 16),
                                    Arrays.copyOfRange(
                                            e.sealed(), e.sealed().length - 16, e.sealed().length));
                    row("seq", tag, want, r.sw(), null);
                }
                case "ERASE" -> {
                    Session4.R4 r = q.x.s.erase();
                    row("seq", tag, want, r.sw(), null);
                }
                default -> skip("seq", tag, "unknown step");
            }
            // §9.2: every X-side command that does not continue the pending import ends it;
            // EXPORT runs on Y and leaves X's pending import alone
            if (!"IMPORT0".equals(cmd) && !"IMPORT1".equals(cmd) && !"EXPORT".equals(cmd)) {
                q.pending = -1;
            }
            if ("IMPORT1".equals(cmd)) q.pending = -1;
            if (st.get("status") != null) {
                checkStatus(q, name, st);
                q.pending = -1; // STATUS is an inner command and ends a pending import
            }
        }
    }

    /** The sequence file's {@code status} field: send STATUS, compare the body (§9.3). */
    private static void checkStatus(Seq q, String name, Map<String, Object> st) {
        String want = (String) st.get("status");
        if (want == null) return;
        try {
            Session4.R4 r = q.x.s.status();
            if (!r.ok() || !Arrays.equals(H4.unhex(want), r.data())) {
                mismatch(
                        "seq",
                        name + ":STATUS",
                        "STATUS "
                                + (r.ok() ? H4.hex(r.data()) : Integer.toHexString(r.sw()))
                                + " ≠ "
                                + want);
            } else {
                pass("seq", name + ":STATUS");
            }
        } catch (Exception e) {
            mismatch("seq", name + ":STATUS", "exception " + e);
        }
    }

    // ---- part 5: §15 NDEF ------------------------------------------------------------------

    private static void ndef() {
        R4Host.World w = R4Host.uninit(R4Host.vectorCa());
        byte[] sel = w.tx.transmit(H4.unhex("00a4040007d276000085010100"));
        row("ndef", "select-aid", 0x9000, R4Host.sw(sel), null);
        row(
                "ndef",
                "select-cc",
                0x9000,
                R4Host.sw(w.tx.transmit(H4.unhex("00a4000c02e103"))),
                null);
        byte[] ccRead = w.tx.transmit(H4.unhex("00b000000f"));
        row("ndef", "read-cc", 0x9000, R4Host.sw(ccRead), null);
        if (R4Host.sw(ccRead) == 0x9000) {
            // §15: 000F ‖ 20 ‖ 00FF ‖ 00FF ‖ 04 06 E104 u16(2+|msg|) 00 FF; |msg| = 13
            byte[] want = H4.unhex("000f2000ff00ff0406e104001200ff");
            if (!Arrays.equals(Arrays.copyOf(ccRead, 15), want)) {
                mismatch("ndef", "read-cc", "CC " + H4.hex(Arrays.copyOf(ccRead, 15)));
            }
        }
        row(
                "ndef",
                "select-ndef",
                0x9000,
                R4Host.sw(w.tx.transmit(H4.unhex("00a4000c02e104"))),
                null);
        byte[] nfRead = w.tx.transmit(H4.unhex("00b0000012"));
        row("ndef", "read-ndef", 0x9000, R4Host.sw(nfRead), null);
        if (R4Host.sw(nfRead) == 0x9000) {
            byte[] want = H4.cat(H4.u16(R4Host.NDEF_MSG.length), R4Host.NDEF_MSG);
            if (!Arrays.equals(Arrays.copyOf(nfRead, nfRead.length - 2), want)) {
                mismatch(
                        "ndef",
                        "read-ndef",
                        "NDEF " + H4.hex(Arrays.copyOf(nfRead, nfRead.length - 2)));
            }
        }
        // NDEF selected by AID, no file selected → 6985 (§15)
        {
            R4Host.World nw = R4Host.uninit(R4Host.vectorCa());
            nw.tx.transmit(H4.unhex("00a4040007d276000085010100"));
            row(
                    "ndef",
                    "read-no-file",
                    0x6985,
                    R4Host.sw(nw.tx.transmit(H4.unhex("00b0000000"))),
                    null);
        }
        row(
                "ndef",
                "read-bad-offset",
                0x6B00,
                R4Host.sw(w.tx.transmit(H4.unhex("00b0400000"))),
                null);
        row(
                "ndef",
                "select-bad-fid",
                0x6A82,
                R4Host.sw(w.tx.transmit(H4.unhex("00a4000c02e200"))),
                null);
        row(
                "ndef",
                "select-bad-p1p2",
                0x6A86,
                R4Host.sw(w.tx.transmit(H4.unhex("00a4010002e103"))),
                null);
        row("ndef", "update", 0x6985, R4Host.sw(w.tx.transmit(H4.unhex("00d6000000"))), null);
        row("ndef", "unknown-ins", 0x6D00, R4Host.sw(w.tx.transmit(H4.unhex("007f000000"))), null);
        row("ndef", "wrong-cla", 0x6E00, R4Host.sw(w.tx.transmit(H4.unhex("80b0000000"))), null);
    }

    // ---- part 6: generated spec-text matrix -------------------------------------------
    //
    // Axes: card state {UNINIT, FACTORY, BLANK, LOADED, ERASED-by-limit} x session {none,
    // open-unverified, verified, pending stream, pending export, pending import} x every
    // outer and inner command x {correct, wrong CLA, wrong INS 0x99, wrong P1, wrong P2}
    // x Lc in {0, min-1, min, max, max+1, 255} + the per-command data violations of
    // §9.2's last column. Expected SWs come from the spec text only — each row carries the
    // deciding quote. Writes matrix.csv; mismatches and ambiguities go to mismatches.md.

    private static PrintWriter mcsv;
    private static final List<String> ambigs = new ArrayList<>();

    private static void mrow(String name, int want, int got, String quote) {
        total++;
        boolean ok = want == got;
        if (!ok) mismatches++;
        mcsv.printf(
                "%s,%04x,%04x,%s,\"%s\"%n",
                name, want, got, ok ? "OK" : "MISMATCH", quote.replace("\"", "'"));
        if (!ok) {
            mm.printf("- `matrix.%s`: expected `%04x`, got `%04x` — %s%n", name, want, got, quote);
        }
    }

    private static void mbody(String name, String wantHex, byte[] got, String quote) {
        total++;
        boolean ok = got != null && H4.hex(got).equalsIgnoreCase(wantHex);
        if (!ok) mismatches++;
        mcsv.printf(
                "%s,%s,%s,%s,\"%s\"%n",
                name,
                wantHex,
                got == null ? "null" : H4.hex(got),
                ok ? "OK" : "MISMATCH",
                quote.replace("\"", "'"));
        if (!ok) {
            mm.printf(
                    "- `matrix.%s`: expected body `%s`, got `%s` — %s%n",
                    name, wantHex, got == null ? "null" : H4.hex(got), quote);
        }
    }

    private static void mskip(String name, String why) {
        mcsv.printf("%s,,,SKIP,\"%s\"%n", name, why);
    }

    private enum St {
        UNINIT,
        FACTORY,
        BLANK,
        LOADED,
        ERASED
    }

    private enum Se {
        NONE,
        OPEN,
        VERIFIED,
        STREAM,
        EXPORT,
        IMPORT
    }

    /** Per (state,session) world plus the peer fixtures the transfer cells need. */
    private static final class Mw {
        R4Host.World w, peer;
        byte[] peerOffer, peerHead, peerPayload, ownOffer;
    }

    /** Drive a LOADED card to the §7.3 limit (f = L -> T-ERASE), leaving it BLANK. */
    private static void driveToLimit(R4Host.World w) throws Exception {
        R4Host.open(w);
        for (int i = 0; i < 40; i++) {
            Session4.R4 r = w.s.verify(R4Host.accessHashWrong());
            if (r.sw() == 0x6983) return; // erased (T-ERASE)
            if (r.sw() == 0x6986) {
                for (int j = 0; j < 15; j++) w.s.waitCmd();
            }
        }
        throw new IllegalStateException("limit never reached");
    }

    /** Fresh world for (state,session); peer fixtures created where the spec needs them. */
    private static Mw mw(St st, Se se) throws Exception {
        Mw m = new Mw();
        switch (st) {
            case UNINIT -> m.w = R4Host.uninit(R4Host.vectorCa());
            case FACTORY -> {
                m.w = new R4Host.World(R4Host.vectorCa());
                R4Host.factory(m.w.card);
            }
            case BLANK -> m.w = R4Host.blank(R4Host.vectorCa());
            case ERASED -> {
                m.w = R4Host.loaded(R4Host.vectorCa());
                driveToLimit(m.w);
            }
            case LOADED -> {
                if (se == Se.EXPORT) {
                    // §9.13 check 3: the export target must be in members, so the
                    // peer must exist before CREATE builds the member list.
                    m.peer = R4Host.blank(R4Host.vectorCa());
                    R4Host.open(m.peer);
                    byte[] pid = H4.cardId(Arrays.copyOf(m.peer.s.cert(), 33));
                    m.w = R4Host.loaded(R4Host.vectorCa(), pid);
                } else if (se == Se.IMPORT) {
                    // §9.14 check 5 compares the payload's member list byte-for-byte
                    // with the stored one, and both lists start with the own ID
                    // (§9.4). The only way for two live cards to share a wallet is
                    // an install, so build the target by importing once first.
                    m.peer = R4Host.blank(R4Host.vectorCa());
                    R4Host.open(m.peer);
                    m.w = R4Host.blank(R4Host.vectorCa());
                    R4Host.open(m.w);
                    byte[] tid = H4.cardId(Arrays.copyOf(m.w.s.cert(), 33));
                    Session4.R4 cr =
                            m.peer.s.create(0x01, H4.cat(R4Host.accessHash(), R4Host.seed(), tid));
                    if (!cr.ok()) throw new IllegalStateException("peer create " + cr.sw());
                    peerExportTo(m);
                    R4Host.open(m.w);
                    byte[] pl = m.peerPayload;
                    Session4.R4 ih =
                            m.w.s.importHead(
                                    m.peer.s.cert(),
                                    Arrays.copyOf(m.peerHead, 65),
                                    Arrays.copyOfRange(m.peerHead, 65, 129));
                    if (!ih.ok()) throw new IllegalStateException("install import0 " + ih.sw());
                    Session4.R4 ip =
                            m.w.s.importPayload(
                                    Arrays.copyOf(pl, pl.length - 16),
                                    Arrays.copyOfRange(pl, pl.length - 16, pl.length));
                    if (!ip.ok()) throw new IllegalStateException("install import1 " + ip.sw());
                } else {
                    m.w = R4Host.loaded(R4Host.vectorCa());
                }
            }
        }
        setupSe(m, st, se);
        return m;
    }

    private static void setupSe(Mw m, St st, Se se) throws Exception {
        switch (se) {
            case NONE -> {
                if (st != St.UNINIT) m.w.tx.transmit(R4Host.SELECT_WALLET);
            }
            default -> R4Host.open(m.w);
        }
        switch (se) {
            case VERIFIED -> {
                if (!m.w.s.verify(R4Host.accessHash()).ok())
                    throw new IllegalStateException("mw verify");
            }
            case STREAM -> {
                if (!m.w.s.verify(R4Host.accessHash()).ok())
                    throw new IllegalStateException("mw verify");
                Session4.R4 b =
                        m.w.s.raw(H4.cat(new byte[] {0x33, 0x00, 0x00}, R4Host.pathEdSolana()));
                if (!b.ok()) throw new IllegalStateException("mw begin " + b.sw());
            }
            case EXPORT -> {
                if (!m.w.s.verify(R4Host.accessHash()).ok())
                    throw new IllegalStateException("mw verify");
                Session4.R4 o = m.peer.s.offer();
                if (!o.ok()) throw new IllegalStateException("peer offer " + o.sw());
                m.peerOffer = o.data();
                Session4.R4 h =
                        m.w.s.exportHead(
                                m.peer.s.cert(),
                                Arrays.copyOf(m.peerOffer, 65),
                                Arrays.copyOfRange(m.peerOffer, 65, 129));
                if (!h.ok()) throw new IllegalStateException("mw export0 " + h.sw());
            }
            case IMPORT -> {
                if (m.peer == null) {
                    // fresh wallet: peer exports, this card installs in BLANK
                    m.peer = R4Host.blank(R4Host.vectorCa());
                    R4Host.open(m.peer);
                    byte[] myId = H4.cardId(m.w.card.identity());
                    Session4.R4 cr =
                            m.peer.s.create(0x01, H4.cat(R4Host.accessHash(), R4Host.seed(), myId));
                    if (!cr.ok()) throw new IllegalStateException("peer create " + cr.sw());
                }
                peerExportTo(m); // fresh E/Z so peerPayload matches the pending import
                R4Host.open(m.w);
                Session4.R4 i =
                        m.w.s.importHead(
                                m.peer.s.cert(),
                                Arrays.copyOf(m.peerHead, 65),
                                Arrays.copyOfRange(m.peerHead, 65, 129));
                if (!i.ok()) throw new IllegalStateException("mw import0 " + i.sw());
            }
            default -> {}
        }
    }

    /** OFFER on m.w, then the peer's EXPORT head + payload towards it (§9.12/§9.13). */
    private static void peerExportTo(Mw m) throws Exception {
        if (!m.w.s.isOpen()) R4Host.open(m.w);
        Session4.R4 o = m.w.s.offer();
        if (!o.ok()) throw new IllegalStateException("mw offer " + o.sw());
        m.ownOffer = o.data();
        if (!m.peer.s.verify(R4Host.accessHash()).ok())
            throw new IllegalStateException("peer verify");
        Session4.R4 h =
                m.peer.s.exportHead(
                        m.w.s.cert(),
                        Arrays.copyOf(m.ownOffer, 65),
                        Arrays.copyOfRange(m.ownOffer, 65, 129));
        if (!h.ok()) throw new IllegalStateException("peer export0 " + h.sw());
        m.peerHead = h.data();
        Session4.R4 p = m.peer.s.exportPayload(R4Host.accessHash());
        if (!p.ok()) throw new IllegalStateException("peer export1 " + p.sw());
        m.peerPayload = p.data();
    }

    // Inner command table (§9.2): {name, ins, blankOk, p1 set, valid data lengths, needsV}
    private record Ic(
            String nm,
            int ins,
            boolean blankOk,
            int[] p1s,
            int[] lcs,
            boolean needV,
            String cond) {}

    private static final Ic[] ICS = {
        new Ic("status", 0x20, true, new int[] {0}, new int[] {0}, false, "§9.3"),
        new Ic(
                "create",
                0x21,
                true,
                new int[] {0, 1},
                new int[] {64, 80, 96, 112, 128},
                false,
                "§9.4"),
        new Ic("verify", 0x22, false, new int[] {0}, new int[] {32}, false, "§9.5"),
        new Ic("change", 0x23, false, new int[] {0}, new int[] {32}, true, "§9.6"),
        new Ic("erase", 0x24, false, new int[] {0}, new int[] {0}, true, "§9.7"),
        new Ic("wait", 0x25, false, new int[] {0}, new int[] {0}, false, "§9.15"),
        new Ic(
                "public_key",
                0x30,
                false,
                new int[] {0, 1},
                new int[] {5, 9, 13, 17, 21, 25, 29, 33, 37, 41},
                true,
                "§9.8"),
        new Ic(
                "sign_ecdsa",
                0x31,
                false,
                new int[] {0},
                new int[] {37, 41, 45, 49, 53, 57, 61, 65, 69, 73},
                true,
                "§9.9"),
        new Ic(
                "sign_bip340",
                0x32,
                false,
                new int[] {0},
                new int[] {69, 73, 77, 81, 85, 89, 93, 97, 101, 105},
                true,
                "§9.10"),
        new Ic(
                "sign_ed25519",
                0x33,
                false,
                new int[] {0, 1, 2},
                new int[] {5, 9, 13, 17, 21, 25, 29, 33, 37, 41},
                true,
                "§9.11"),
        new Ic("offer", 0x40, true, new int[] {0}, new int[] {0}, false, "§9.12"),
        new Ic("export", 0x41, false, new int[] {0, 1}, new int[] {226, 32}, true, "§9.13"),
        new Ic("import", 0x42, true, new int[] {0, 1}, new int[] {226, 160, 176}, false, "§9.14"),
    };

    private static boolean in(int v, int[] s) {
        for (int x : s) if (x == v) return true;
        return false;
    }

    /** Canonical valid data for the "correct" cell of each command (per P1). */
    private static byte[] canonData(Ic c, int p1, Mw m, Se se) throws Exception {
        return switch (c.ins) {
            case 0x21 ->
                    p1 == 0
                            ? H4.cat(R4Host.accessHash(), R4Host.entropy())
                            : H4.cat(R4Host.accessHash(), R4Host.seed());
            case 0x22 -> R4Host.accessHash();
            case 0x23 -> R4Host.accessHashNew();
            case 0x30 -> p1 == 1 ? R4Host.pathEdSolana() : R4Host.pathSecpEvm();
            case 0x31 -> H4.cat(R4Host.digest(), R4Host.pathSecpEvm());
            case 0x32 ->
                    H4.cat(
                            R4Host.message(),
                            R4Host.tweakBip86(),
                            H4.unhex("058000005680000000800000000000000000000000"));
            case 0x33 -> p1 == 0 ? R4Host.pathEdSolana() : new byte[] {0x42};
            case 0x41 -> {
                if (p1 == 1) yield R4Host.accessHashNew();
                yield se == Se.EXPORT ? exportData(m) : new byte[226];
            }
            case 0x42 -> {
                if (p1 == 0) yield se == Se.IMPORT ? importData(m) : new byte[226];
                yield se == Se.IMPORT ? m.peerPayload : new byte[160];
            }
            default -> new byte[0];
        };
    }

    /** EXPORT P1=00 data: cert_T ‖ LK_T ‖ sig_T of the member peer's OFFER. */
    private static byte[] exportData(Mw m) throws Exception {
        if (m.peerOffer == null) {
            Session4.R4 o = m.peer.s.offer();
            if (!o.ok()) throw new IllegalStateException("peer offer " + o.sw());
            m.peerOffer = o.data();
        }
        return H4.cat(m.peer.s.cert(), m.peerOffer);
    }

    /** IMPORT P1=00 data: cert_S ‖ E ‖ sig_S of the exporting peer. */
    private static byte[] importData(Mw m) {
        return H4.cat(m.peer.s.cert(), m.peerHead);
    }

    /** Forged SESSION APDU for a dead session (record step 1 -> 6985). */
    private static byte[] deadRecord(byte[] inner) {
        return Session4.wrapRecord(new byte[16], new byte[16], 0, inner);
    }

    private static int sendInner(Mw m, byte[] inner) throws Exception {
        return m.w.s.raw(inner).sw();
    }

    /**
     * Expected inner SW by the §9.2 checking order. {@code blank} = BLANK/ERASED card, {@code vs} =
     * verified-family session.
     */
    private static int expectInner(
            Ic c, boolean blank, boolean vs, Se se, int ins, int p1, int p2, int len) {
        if (ins != c.ins) return 0x6D00; // order 1: INS
        if (blank && !c.blankOk) return 0x6985; // order 2: life
        if (!blank && c.nm.equals("create")) return 0x6985; // CREATE: BLANK only
        if (!in(p1, c.p1s) || p2 != 0) return 0x6A86; // order 3
        boolean lenOk;
        if (c.ins == 0x33) {
            lenOk = p1 == 0 ? in(len, c.lcs) : len >= 1 && len <= 236;
        } else if (c.ins == 0x21) {
            lenOk = p1 == 0 ? in(len, new int[] {64, 80, 96}) : in(len, new int[] {96, 112, 128});
        } else if (c.ins == 0x41) {
            lenOk = p1 == 0 ? len == 226 : len == 32;
        } else if (c.ins == 0x42) {
            lenOk = p1 == 0 ? len == 226 : in(len, new int[] {160, 176});
        } else {
            lenOk = in(len, c.lcs);
        }
        if (!lenOk) return 0x6700; // order 4
        if (c.needV && !vs) return 0x6982; // order 5
        switch (c.ins) { // order 6 preconditions
            case 0x33:
                if (p1 == 1 || p1 == 2) return se == Se.STREAM ? 0x9000 : 0x6985;
                return 0x9000; // edCounter exhaustion unreachable
            case 0x41:
                if (p1 == 1) return se == Se.EXPORT ? 0x9000 : 0x6985;
                return 0x9000;
            case 0x42:
                return se == Se.IMPORT ? 0x9000 : 0x6985;
            default:
                return 0x9000;
        }
    }

    /**
     * Outcome of an all-zero payload once the common checks pass — the deterministic §9.2
     * last-column result for each command at a length the Lc axis includes.
     */
    private static int zeroOutcome(Ic c, int p1, int len, Se se) {
        return switch (c.ins) {
            case 0x21 -> {
                if (p1 == 1) yield 0x6A80; // zero seed -> invalid BIP-32 master
                yield len == 96 ? 0x6A80 : 0x9000; // two zero IDs not distinct
            }
            case 0x22 -> -1; // 63Cx depends on f; caller skips
            case 0x30, 0x31, 0x32 -> 0x6700; // zero depth -> required Lc = base
            case 0x33 -> p1 == 0 ? 0x6700 : 0x9000;
            case 0x41 -> p1 == 0 ? 0x6A80 : 0x9000;
            case 0x42 -> 0x6A80; // zero cert fails check 1 / zero ct fails the tag
            default -> 0x9000;
        };
    }

    private static String qOf(Ic c, int want) {
        String base = c.cond + " §9.2 order";
        return switch (want) {
            case 0x6985 -> base + " #2 life / #6 precondition -> 6985";
            case 0x6A86 -> base + " #3 P1/P2 -> 6A86";
            case 0x6700 -> base + " #4 length -> 6700";
            case 0x6982 -> base + " #5 verified required -> 6982";
            case 0x6D00 -> base + " #1 INS -> 6D00";
            case 0x6986 -> base + " #6 wait gate -> 6986";
            case 0x6A80 -> base + " #7 data -> 6A80";
            default -> base + " -> 9000";
        };
    }

    private static boolean reachable(St st, Se se) {
        return switch (st) {
            case UNINIT, FACTORY -> se == Se.NONE;
            case BLANK, ERASED -> se == Se.NONE || se == Se.OPEN || se == Se.IMPORT;
            case LOADED -> true;
        };
    }

    /**
     * Does this outcome leave the declared (state,session)? True => rebuild. Covers mutating
     * successes, transitions (63Cx/6983/6F00) and, in pending sessions, every non-continuation
     * command plus continuations ending their own state (§9.2 pending).
     */
    private static boolean needsRebuild(int got, int ins, int p1, Se se) {
        if (got == 0x6983 || got == 0x6F00 || (got & 0xFFF0) == 0x63C0) return true;
        if (se == Se.IMPORT || se == Se.EXPORT) return true;
        if (se == Se.STREAM && !(ins == 0x33 && p1 <= 1 && got == 0x9000)) return true;
        if (got != 0x9000) return false;
        return switch (ins) {
            case 0x21, 0x22, 0x23, 0x24, 0x40, 0x41, 0x42 -> true;
            case 0x33 -> p1 != 1;
            case 0x25 -> true; // WAIT consumes the session's waited counter
            default -> false;
        };
    }

    private static void genMatrix() throws Exception {
        mm.println("\n## Generated spec-text matrix\n");
        mcsv.println(
                "# inner commands carry no CLA; the wrong-CLA axis is exercised on "
                        + "outer APDUs and by the record-error section");
        for (St st : St.values()) {
            for (Se se : Se.values()) {
                if (!reachable(st, se)) continue;
                try {
                    Mw m = mw(st, se);
                    if (se == Se.NONE) {
                        outerCells(m, st);
                        for (Ic c : ICS) {
                            int got =
                                    R4Host.sw(
                                            m.w.tx.transmit(
                                                    deadRecord(new byte[] {(byte) c.ins, 0, 0})));
                            mrow(
                                    st + "/NONE/" + c.nm + "-nosession",
                                    0x6985,
                                    got,
                                    "§8.3 step 1 \"no open session: 6985\"");
                        }
                        int got =
                                R4Host.sw(
                                        m.w.tx.transmit(
                                                deadRecord(new byte[] {(byte) 0x99, 0, 0})));
                        mrow(
                                st + "/NONE/ins-99-nosession",
                                0x6985,
                                got,
                                "§8.3 step 1 before §9.2 order 1 -> 6985");
                    } else {
                        innerAxis(m, st, se);
                    }
                } catch (Exception e) {
                    mm.printf("- `matrix.%s/%s`: setup/driver exception %s%n", st, se, e);
                }
            }
        }
        mm.println("\n### Matrix ambiguities (both readings)\n");
        for (String a : ambigs) mm.println(a);
    }

    /** The outer-command axis for one card state (session none). */
    private static void outerCells(Mw m, St st) throws Exception {
        boolean uninit = st == St.UNINIT;
        boolean factory = st == St.FACTORY;
        boolean openable = st == St.BLANK || st == St.LOADED || st == St.ERASED;
        String qCla = "§9.1 order: CLA != 0x80 -> 6E00";
        String qUn = "§9.1 order: uninitialised -> 6283 (any INS but GET_IDENTITY)";
        mrow(
                st + "/NONE/select",
                0x9000,
                R4Host.sw(m.w.tx.transmit(R4Host.SELECT_WALLET)),
                "§6 SELECT -> 9000, no data");
        {
            byte[] a = Session4.openApdu(R4Host.hostEph());
            a[0] = 0x00;
            mrow(st + "/NONE/open-cla", 0x6E00, R4Host.sw(m.w.tx.transmit(a)), qCla);
        }
        mrow(
                st + "/NONE/ins-99",
                uninit ? 0x6283 : 0x6D00,
                R4Host.sw(m.w.tx.transmit(H4.unhex("8099000000"))),
                uninit ? qUn : "§9.1 order: INS not in table -> 6D00");
        { // GET_IDENTITY
            int want = uninit ? 0x6283 : factory ? 0x9000 : 0x6985;
            String q =
                    uninit
                            ? "§14.1 \"performs the next initialisation step and returns 6283\""
                            : factory
                                    ? "§14.1 checks pass in FACTORY -> A(33), 9000"
                                    : "§14.1 life = FACTORY else 6985";
            mrow(
                    st + "/NONE/get_identity",
                    want,
                    R4Host.sw(m.w.tx.transmit(H4.unhex("80E0000000"))),
                    q);
            mrow(
                    st + "/NONE/get_identity-p1",
                    uninit ? 0x6283 : factory ? 0x6A86 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(H4.unhex("80E0010000"))),
                    uninit ? qUn : "§14.1 P1=P2=0 else 6A86");
            mrow(
                    st + "/NONE/get_identity-p2",
                    uninit ? 0x6283 : factory ? 0x6A86 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(H4.unhex("80E0000100"))),
                    uninit ? qUn : "§14.1 P1=P2=0 else 6A86");
            mrow(
                    st + "/NONE/get_identity-lc1",
                    uninit ? 0x6283 : factory ? 0x6700 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(H4.unhex("80E0000001AA00"))),
                    uninit ? qUn : "§14.1 no data else 6700");
            if (uninit) {
                ambigs.add(
                        "- `matrix.UNINIT/NONE/get_identity-lc1`: while uninitialised, "
                                + "reading A: GET_IDENTITY performs the next step and returns 6283 "
                                + "whatever the frame says (§14.1 first sentence + §9.1 order); "
                                + "reading B: 'no data else 6700' applies too. Both readings kept.");
            }
            mrow(
                    st + "/NONE/get_identity-lc255",
                    uninit ? 0x6283 : factory ? 0x6700 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(H4.unhex("80E00000ff00"))),
                    uninit ? qUn : "§14.1 no data else 6700");
        }
        { // PERSONALIZE
            int want = uninit ? 0x6283 : factory ? 0x9000 : 0x6985;
            String q =
                    uninit
                            ? qUn
                            : factory
                                    ? "§14.2 checks pass in FACTORY -> T-PERSO 9000"
                                    : "§14.2 life = FACTORY else 6985";
            byte[] perso =
                    H4.cat(
                            new byte[] {(byte) 0x80, (byte) 0xE2, 0, 0, (byte) 0xA2},
                            m.w.ca.issue(identity(m)),
                            R4Host.caPublic(),
                            new byte[] {0});
            mrow(st + "/NONE/personalize", want, R4Host.sw(m.w.tx.transmit(perso)), q);
            byte[] p1 = perso.clone();
            p1[2] = 0x01;
            mrow(
                    st + "/NONE/personalize-p1",
                    uninit ? 0x6283 : factory ? 0x6A86 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(p1)),
                    uninit ? qUn : "§14.2 life first then P1=P2=0 else 6A86");
            mrow(
                    st + "/NONE/personalize-lc0",
                    uninit ? 0x6283 : factory ? 0x6700 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(H4.unhex("80E200000000"))),
                    uninit ? qUn : "§14.2 Lc=162 else 6700");
            byte[] lc161 = perso.clone();
            lc161[4] = (byte) 0xA1;
            mrow(
                    st + "/NONE/personalize-lc161",
                    uninit ? 0x6283 : factory ? 0x6700 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(Arrays.copyOf(lc161, 5 + 0xA1 + 1))),
                    uninit ? qUn : "§14.2 Lc=162 else 6700");
        }
        { // OPEN
            int wantLife = uninit ? 0x6283 : openable ? 0x9000 : 0x6985;
            String ql =
                    uninit
                            ? qUn
                            : openable
                                    ? "§8.1 checks pass -> cardEph‖sig‖cert 9000"
                                    : "§8.1 life in {BLANK,LOADED} else 6985";
            mrow(
                    st + "/NONE/open",
                    wantLife,
                    R4Host.sw(m.w.tx.transmit(Session4.openApdu(R4Host.hostEph()))),
                    ql);
            byte[] a = Session4.openApdu(R4Host.hostEph());
            a[2] = 0x01;
            mrow(
                    st + "/NONE/open-p1",
                    uninit ? 0x6283 : openable ? 0x6A86 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(a)),
                    uninit ? qUn : "§8.1 P1=P2=0 else 6A86");
            a = Session4.openApdu(R4Host.hostEph());
            a[3] = 0x01;
            mrow(
                    st + "/NONE/open-p2",
                    uninit ? 0x6283 : openable ? 0x6A86 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(a)),
                    uninit ? qUn : "§8.1 P1=P2=0 else 6A86");
            for (int lcv : new int[] {0, 64, 66, 255}) {
                byte[] o = new byte[6];
                o[0] = (byte) 0x80;
                o[1] = 0x10;
                o[4] = (byte) lcv;
                mrow(
                        st + "/NONE/open-lc" + lcv,
                        uninit ? 0x6283 : openable ? 0x6700 : 0x6985,
                        R4Host.sw(m.w.tx.transmit(o)),
                        uninit ? qUn : "§8.1 Lc=65 else 6700");
            }
            byte[] bad = R4Host.hostEph();
            bad[0] = 0x02;
            mrow(
                    st + "/NONE/open-eph-prefix",
                    uninit ? 0x6283 : openable ? 0x6A80 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(Session4.openApdu(bad))),
                    uninit ? qUn : "§8.1 hostEph[0]=0x04 else 6A80");
            bad = R4Host.hostEph();
            bad[64] ^= 1;
            mrow(
                    st + "/NONE/open-eph-offcurve",
                    uninit ? 0x6283 : openable ? 0x6A80 : 0x6985,
                    R4Host.sw(m.w.tx.transmit(Session4.openApdu(bad))),
                    uninit ? qUn : "§8.1 multiplication throws on invalid point -> 6A80");
        }
        mrow(
                st + "/NONE/session-nosess",
                uninit ? 0x6283 : 0x6985,
                R4Host.sw(m.w.tx.transmit(deadRecord(new byte[] {0x20, 0, 0}))),
                uninit ? qUn : "§8.3 step 1 no open session -> 6985");
    }

    private static byte[] identity(Mw m) {
        byte[] a = m.w.card.identity();
        return a != null ? a : R4Host.badPointA();
    }

    /** Every inner-command cell for one (state, open session) pair; rebuilds on mutation. */
    private static void innerAxis(Mw m, St st, Se se) throws Exception {
        boolean blank = st != St.LOADED;
        boolean vs = se == Se.VERIFIED || se == Se.STREAM || se == Se.EXPORT;
        String pfx = st + "/" + se + "/";
        int got = sendInner(m, new byte[] {(byte) 0x99, 0, 0});
        mrow(pfx + "ins-99", 0x6D00, got, "§9.2 order 1 INS known else 6D00");
        if (needsRebuild(got, 0x99, 0, se)) m = mw(st, se);
        for (Ic c : ICS) {
            boolean allowed = !(blank && !c.blankOk) && !(st == St.LOADED && c.nm.equals("create"));
            for (int p1 : c.p1s) {
                byte[] data = canonData(c, p1, m, se);
                int want = expectInner(c, blank, vs, se, c.ins, p1, 0, data.length);
                if (want == 0x9000 && c.ins == 0x41 && p1 == 0 && se != Se.EXPORT) {
                    want = 0x6A80; // zero cert_T fails §9.13 check 1
                }
                innerCell(m, pfx + c.nm + "-p" + p1, c.ins, p1, 0, data, want, qOf(c, want));
                if (needsRebuild(lastSw, c.ins, p1, se)) m = mw(st, se);
            }
            int wantP = allowed ? 0x6A86 : 0x6985;
            String qP =
                    allowed ? "§9.2 order 3 P1/P2 else 6A86" : "§9.2 order 2 life before 3 -> 6985";
            innerCell(m, pfx + c.nm + "-badp1", c.ins, 0x7F, 0, new byte[0], wantP, qP);
            if (needsRebuild(lastSw, c.ins, 0x7F, se)) m = mw(st, se);
            innerCell(m, pfx + c.nm + "-badp2", c.ins, c.p1s[0], 0x01, new byte[0], wantP, qP);
            if (needsRebuild(lastSw, c.ins, c.p1s[0], se)) m = mw(st, se);
            m = lcAxis(m, st, se, c, allowed, blank, vs, pfx);
        }
        pendingAxis(st, se);
        verifyAxis(st, se);
        if (blank) blankAxis(st, se);
        else loadedDataAxis(se);
    }

    private static int lastSw;

    private static void innerCell(
            Mw m, String name, int ins, int p1, int p2, byte[] data, int want, String quote)
            throws Exception {
        if (want == -1) {
            mskip(name, "63Cx depends on f; covered by the verify axis");
            lastSw = -1;
            return;
        }
        lastSw = sendInner(m, H4.cat(new byte[] {(byte) ins, (byte) p1, (byte) p2}, data));
        mrow(name, want, lastSw, quote);
    }

    /** Lc axis {0, min-1, min, max, max+1, 255} on zero-filled data. */
    private static Mw lcAxis(
            Mw m, St st, Se se, Ic c, boolean allowed, boolean blank, boolean vs, String pfx)
            throws Exception {
        int[] set;
        if (c.ins == 0x21) {
            set = new int[] {0, 63, 64, 96, 97, 255};
        } else if (c.ins == 0x33) {
            set = new int[] {0, 4, 5, 41, 42, 255};
        } else if (c.ins == 0x41) {
            set = new int[] {0, 31, 32, 225, 226, 227};
        } else if (c.ins == 0x42) {
            set = new int[] {0, 160, 176, 225, 226, 227};
        } else {
            int min = c.lcs[0], max = c.lcs[c.lcs.length - 1];
            set = new int[] {0, min - 1, min, max, max + 1, 255};
        }
        for (int l : set) {
            if (l < 0 || l > 236) continue;
            int p1 = c.p1s[0];
            int want = !allowed ? 0x6985 : expectInner(c, blank, vs, se, c.ins, p1, 0, l);
            if (want == 0x9000) want = zeroOutcome(c, p1, l, se);
            int pathBase =
                    switch (c.ins) {
                        case 0x30 -> 1;
                        case 0x31 -> 33;
                        case 0x32 -> 65;
                        case 0x33 -> p1 == 0 ? 1 : -1;
                        default -> -1;
                    };
            if (allowed && pathBase >= 0 && l != pathBase) {
                want = 0x6700; // zero data declares depth 0 -> Lc = base
            }
            String q =
                    !allowed
                            ? "§9.2 order 2 life before 4 -> 6985"
                            : want == 0x6700
                                    ? c.cond + " Lc set, §9.2 order 4 -> 6700"
                                    : qOf(c, want) + " (zero data)";
            innerCell(m, pfx + c.nm + "-lc" + l, c.ins, p1, 0, new byte[l], want, q);
            if (needsRebuild(lastSw, c.ins, p1, se)) m = mw(st, se);
        }
        if (c.ins == 0x33) { // chunk length axis for update
            for (int l : new int[] {0, 1, 236}) {
                int want = !allowed ? 0x6985 : expectInner(c, blank, vs, se, c.ins, 1, 0, l);
                innerCell(
                        m,
                        pfx + c.nm + "-p1-lc" + l,
                        c.ins,
                        1,
                        0,
                        new byte[l],
                        want,
                        qOf(c, want) + " (chunk)");
                if (needsRebuild(lastSw, c.ins, 1, se)) m = mw(st, se);
            }
        }
        return m;
    }

    /** Pending-state cells on their own fresh worlds (§9.2 pending + §9.11/13/14). */
    private static void pendingAxis(St st, Se se) throws Exception {
        String pfx = st + "/" + se + "/";
        if (se == Se.STREAM) {
            Mw m = mw(st, se);
            mrow(
                    pfx + "stream-update",
                    0x9000,
                    sendInner(m, new byte[] {0x33, 0x01, 0, 0x55}),
                    "§9.11 update continues the stream -> 9000");
            mrow(
                    pfx + "stream-finish",
                    0x9000,
                    sendInner(m, new byte[] {0x33, 0x02, 0, 0x55}),
                    "§9.11 finish -> le32(S), stream ends");
            m = mw(st, se);
            mrow(
                    pfx + "stream-begin-again",
                    0x9000,
                    sendInner(m, H4.cat(new byte[] {0x33, 0x00, 0}, R4Host.pathEdSolana())),
                    "§9.11 begin with an active stream ends it and starts a new one");
            m = mw(st, se);
            mrow(
                    pfx + "stream-ended-by-status",
                    0x9000,
                    sendInner(m, new byte[] {0x20, 0, 0}),
                    "§9.2 pending: card ends every pending state the command does "
                            + "not continue");
            mrow(
                    pfx + "stream-finish-after-status",
                    0x6985,
                    sendInner(m, new byte[] {0x33, 0x02, 0, 0x55}),
                    "§9.11 finish without active stream -> 6985");
            // ambiguity probe: does a common-check failure end the pending state?
            m = mw(st, se);
            mrow(
                    pfx + "stream-status-badp1",
                    0x6A86,
                    sendInner(m, new byte[] {0x20, 0x01, 0}),
                    "§9.2 order 3 -> 6A86");
            int g = sendInner(m, new byte[] {0x33, 0x02, 0, 0x55});
            mrow(
                    pfx + "stream-finish-after-badp1",
                    g,
                    g,
                    "recorded: 6985 => the 6A86'd command ended the stream; 9000 => not");
            ambigs.add(
                    "- `matrix."
                            + pfx
                            + "stream-finish-after-badp1` got "
                            + Integer.toHexString(g)
                            + "; reading A: 'ends every pending state "
                            + "the command does not continue' applies once dispatched, even to a "
                            + "command failing its own checks -> 6985; reading B: a command "
                            + "rejected at a common check never reaches dispatch -> 9000.");
            m = mw(st, se);
            mrow(
                    pfx + "stream-ins99",
                    0x6D00,
                    sendInner(m, new byte[] {(byte) 0x99, 0, 0}),
                    "§9.2 order 1 INS -> 6D00");
            int g3 = sendInner(m, new byte[] {0x33, 0x02, 0, 0x55});
            mrow(
                    pfx + "stream-finish-after-ins99",
                    g3,
                    g3,
                    "recorded: 6985 => the 6D00'd INS ended the stream; 9000 => not");
            ambigs.add(
                    "- `matrix."
                            + pfx
                            + "stream-finish-after-ins99` got "
                            + Integer.toHexString(g3)
                            + "; same two readings as the bad-P1 probe, "
                            + "for an unknown INS.");
        } else if (se == Se.EXPORT) {
            Mw m = mw(st, se);
            mrow(
                    pfx + "export-p1",
                    0x9000,
                    sendInner(m, H4.cat(new byte[] {0x41, 0x01, 0}, R4Host.accessHashNew())),
                    "§9.13 P1=01 with pending export -> ct‖tag 9000");
            m = mw(st, se);
            mrow(
                    pfx + "export-ended-by-status",
                    0x9000,
                    sendInner(m, new byte[] {0x20, 0, 0}),
                    "§9.2 pending: STATUS ends the pending export");
            mrow(
                    pfx + "export-p1-after-status",
                    0x6985,
                    sendInner(m, H4.cat(new byte[] {0x41, 0x01, 0}, R4Host.accessHashNew())),
                    "§9.13 P1=01 requires a pending export -> 6985");
        } else if (se == Se.IMPORT) {
            Mw m = mw(st, se);
            mrow(
                    pfx + "import-p1",
                    0x9000,
                    sendInner(m, H4.cat(new byte[] {0x42, 0x01, 0}, m.peerPayload)),
                    "§9.14 P1=01 with pending import -> WalletInfo 9000");
            m = mw(st, se);
            mrow(
                    pfx + "import-ended-by-status",
                    0x9000,
                    sendInner(m, new byte[] {0x20, 0, 0}),
                    "§9.2 pending: STATUS ends the pending import");
            mrow(
                    pfx + "import-p1-after-status",
                    0x6985,
                    sendInner(m, H4.cat(new byte[] {0x42, 0x01, 0}, m.peerPayload)),
                    "§9.14 P1=01 requires a pending import -> 6985");
            m = mw(st, se);
            mrow(
                    pfx + "import0-while-pending",
                    0x9000,
                    sendInner(m, H4.cat(new byte[] {0x42, 0x00, 0}, importData(m))),
                    "§9.2 pending: IMPORT P1=00 is not a continuation — ends the old "
                            + "pending import, then its own checks -> 9000");
        }
    }

    /** §9.5/§9.3: VERIFY outcomes, each followed by the STATUS tries counter. */
    private static void verifyAxis(St st, Se se) throws Exception {
        if (st != St.LOADED || (se != Se.VERIFIED && se != Se.OPEN)) return;
        Mw m = mw(st, se);
        String p = st + "/" + se + "/";
        int got = sendInner(m, H4.cat(new byte[] {0x22, 0, 0}, R4Host.accessHashWrong()));
        mrow(p + "verify-wrong1", 0x63C9, got, "§9.5 step 10 f1<L -> 63Cx x=L-f1");
        Session4.R4 stt = m.w.s.status();
        mrow(p + "status-after-wrong1", 0x9000, stt.sw(), "§9.3 STATUS 9000");
        mbody(p + "tries-after-wrong1", "0209", stt.data(), "§9.3 tries=max(L-f,0); f=1 -> 09");
        got = sendInner(m, H4.cat(new byte[] {0x22, 0, 0}, R4Host.accessHashWrong()));
        mrow(p + "verify-wrong2", 0x63C8, got, "§9.5 step 10 -> 63C8");
        stt = m.w.s.status();
        mbody(p + "tries-after-wrong2", "0208", stt.data(), "§9.3 f=2 -> 08");
        got = sendInner(m, H4.cat(new byte[] {0x22, 0, 0}, R4Host.accessHashWrong()));
        mrow(p + "verify-wrong3", 0x63C7, got, "§9.5 step 10 -> 63C7");
        stt = m.w.s.status();
        mbody(p + "tries-after-wrong3", "0207", stt.data(), "§9.3 f=3 -> 07");
        got = sendInner(m, H4.cat(new byte[] {0x22, 0, 0}, R4Host.accessHashWrong()));
        mrow(
                p + "verify-nowait",
                0x6986,
                got,
                "§9.5 step 3 f_a>=F and waited<W -> 6986, nothing written");
        stt = m.w.s.status();
        mbody(
                p + "tries-after-nowait",
                "0207",
                stt.data(),
                "§9.5 step 3 writes nothing; f=3 -> 07");
        for (int i = 0; i < 15; i++) m.w.s.waitCmd();
        got = sendInner(m, H4.cat(new byte[] {0x22, 0, 0}, R4Host.accessHashWrong()));
        mrow(
                p + "verify-wrong-after-wait",
                0x63C6,
                got,
                "§9.5 steps 3-10 waited=W -> T-FAIL then 63C6");
        stt = m.w.s.status();
        mbody(p + "tries-after-wait", "0206", stt.data(), "§9.3 f=4 -> 06");
        for (int i = 0; i < 15; i++) m.w.s.waitCmd();
        got = sendInner(m, H4.cat(new byte[] {0x22, 0, 0}, R4Host.accessHash()));
        mrow(p + "verify-right", 0x9000, got, "§9.5 step 8 match -> T-OK, verified, WalletInfo");
        stt = m.w.s.status();
        mbody(p + "tries-after-right", "020A", stt.data(), "§9.3 T-OK fails<-0 -> tries 0A");
    }

    /** BLANK/ERASED outcome cells: CREATE success + member-ID data violations. */
    private static void blankAxis(St st, Se se) throws Exception {
        if (se != Se.OPEN) return;
        String p = st + "/" + se + "/";
        Mw m = mw(st, se);
        int got =
                sendInner(
                        m,
                        H4.cat(
                                new byte[] {0x21, 0, 0},
                                H4.cat(R4Host.accessHash(), R4Host.entropy())));
        mrow(p + "create-p0-m0", 0x9000, got, "§9.4 checks pass -> T-CREATE 9000");
        Session4.R4 stt = m.w.s.status();
        mbody(
                p + "status-after-create",
                "020A",
                stt.data(),
                "§9.3 after T-CREATE fails=0 -> life 02 tries 0A");
        m = mw(st, se);
        byte[] a = m.w.card.identity();
        byte[] dup = H4.cat(R4Host.accessHash(), R4Host.entropy(), otherId(a, 1), otherId(a, 1));
        got = sendInner(m, H4.cat(new byte[] {0x21, 0, 0}, dup));
        mrow(p + "create-dup-ids", 0x6A80, got, "§9.4 others pairwise distinct else 6A80");
        byte[] self = H4.cat(R4Host.accessHash(), R4Host.entropy(), H4.cardId(a));
        got = sendInner(m, H4.cat(new byte[] {0x21, 0, 0}, self));
        mrow(p + "create-self-id", 0x6A80, got, "§9.4 none equals ID(A) else 6A80");
        byte[] zeroSeed = new byte[96];
        System.arraycopy(R4Host.accessHash(), 0, zeroSeed, 0, 32);
        got = sendInner(m, H4.cat(new byte[] {0x21, 1, 0}, zeroSeed));
        mrow(
                p + "create-zero-seed",
                0x9000,
                got,
                "§9.4 P1=01: every 64-byte seed maps to a BIP-32 master; "
                        + "the invalid-master 6A80 is unreachable by data choice");
        ambigs.add(
                "- `matrix."
                        + p
                        + "create-zero-seed` got 9000: the §9.4 'invalid "
                        + "BIP-32 master' data check cannot fire on chosen input — every "
                        + "64-byte seed produces a master; the check only guards the HMAC "
                        + "edge cases (IL = 0 or IL ≥ n).");
        got = sendInner(m, new byte[] {0x40, 0, 0});
        mrow(p + "offer", 0x9000, got, "§9.12 offer=NONE -> T-OFFER 9000");
        got = sendInner(m, new byte[] {0x40, 0, 0});
        mrow(p + "offer-again", 0x9000, got, "§9.12 offer=VALID returns the stored LK again, 9000");
    }

    /** LOADED data-violation cells (depth/hardened/tweak/transfer/erase/unverified). */
    private static void loadedDataAxis(Se se) throws Exception {
        if (se != Se.VERIFIED) return;
        String p = "LOADED/" + se + "/";
        Mw m = mw(St.LOADED, Se.VERIFIED);
        int got;
        got = sendInner(m, H4.cat(new byte[] {0x30, 0, 0}, new byte[] {0x00}));
        mrow(
                p + "pk-depth0",
                0x6A80,
                got,
                "§9.2 paths Lc=1+4*0 ok then depth not in [1,10] -> 6A80");
        byte[] d11 = new byte[45];
        d11[0] = 0x0B;
        got = sendInner(m, H4.cat(new byte[] {0x30, 0, 0}, d11));
        mrow(p + "pk-depth11", 0x6A80, got, "§9.2 paths depth 11 -> 6A80");
        byte[] l45d10 = new byte[45];
        l45d10[0] = 0x0A;
        got = sendInner(m, H4.cat(new byte[] {0x30, 0, 0}, l45d10));
        mrow(p + "pk-len45-d10", 0x6700, got, "§9.2 paths length = 1+4d else 6700 (45 != 41)");
        byte[] nonhard = {0x01, 0, 0, 0, 0x2C};
        got = sendInner(m, H4.cat(new byte[] {0x30, 1, 0}, nonhard));
        mrow(p + "pk-ed-nonhardened", 0x6A80, got, "§9.2 paths ed25519 indices hardened else 6A80");
        got =
                sendInner(
                        m,
                        H4.cat(
                                new byte[] {0x31, 0, 0},
                                H4.cat(R4Host.digest(), new byte[] {0x00})));
        mrow(p + "ecdsa-depth0", 0x6A80, got, "§9.9/§9.2 paths Lc=33+4*0 ok then depth 0 -> 6A80");
        got =
                sendInner(
                        m,
                        H4.cat(
                                new byte[] {0x32, 0, 0},
                                H4.cat(R4Host.message(), R4Host.tweakBip86(), new byte[] {0x00})));
        mrow(p + "b340-depth0", 0x6A80, got, "§9.10/§9.2 paths Lc=65+4*0 ok then depth 0 -> 6A80");
        got =
                sendInner(
                        m,
                        H4.cat(
                                new byte[] {0x32, 0, 0},
                                H4.cat(
                                        R4Host.message(),
                                        H4.be32(H4.N),
                                        H4.unhex("058000005680000000800000000000000000000000"))));
        mrow(p + "b340-tweak-n", 0x6A80, got, "§9.10 int(tweak) >= n -> 6A80");
        got =
                sendInner(
                        m,
                        H4.cat(
                                new byte[] {0x32, 0, 0},
                                H4.cat(
                                        R4Host.message(),
                                        filled(0xFF),
                                        H4.unhex("058000005680000000800000000000000000000000"))));
        mrow(p + "b340-tweak-ff", 0x6A80, got, "§9.10 int(tweak) >= n -> 6A80");
        got =
                sendInner(
                        m,
                        H4.cat(
                                new byte[] {0x32, 0, 0},
                                H4.cat(
                                        R4Host.message(),
                                        R4Host.tweakZeroKey(),
                                        H4.unhex("058000005680000000800000000000000000000000"))));
        mrow(p + "b340-tweak-zerokey", 0x6A80, got, "§9.10 tweaked key = 0 -> 6A80");
        got = sendInner(m, H4.cat(new byte[] {0x33, 0x00, 0}, new byte[] {0x01, 0, 0, 0, 0x2C}));
        mrow(
                p + "ed-begin-nonhardened",
                0x6A80,
                got,
                "§9.11/§9.2 paths ed25519 hardened else 6A80");
        got = sendInner(m, new byte[] {0x33, 0x01, 0, 0x55});
        mrow(p + "ed-update-nostream", 0x6985, got, "§9.11 update without active stream -> 6985");
        got = sendInner(m, new byte[] {0x33, 0x02, 0, 0x55});
        mrow(p + "ed-finish-nostream", 0x6985, got, "§9.11 finish without active stream -> 6985");
        got = sendInner(m, new byte[] {0x33, 0x03, 0});
        mrow(p + "ed-badp1", 0x6A86, got, "§9.11 P1 not in {0,1,2} -> 6A86");
        exportViolations(p);
        importViolations(p);
        eraseCells(p);
    }

    /** §9.13 EXPORT P1=00 check chain on a member-loaded verified card. */
    private static void exportViolations(String p) throws Exception {
        Mw m = new Mw();
        m.peer = R4Host.blank(R4Host.vectorCa());
        R4Host.open(m.peer);
        byte[] pid = H4.cardId(Arrays.copyOf(m.peer.s.cert(), 33));
        m.w = R4Host.loaded(R4Host.vectorCa(), pid);
        R4Host.open(m.w);
        if (!m.w.s.verify(R4Host.accessHash()).ok()) throw new IllegalStateException("verify");
        byte[] good = exportData(m);
        mrow(
                p + "export0-valid",
                0x9000,
                sendInner(m, H4.cat(new byte[] {0x41, 0, 0}, good)),
                "§9.13 P1=00 checks 1-5 -> E‖sig_S 9000");
        byte[] bad = good.clone();
        System.arraycopy(
                new Ca4(R4Host.ca2Private()).issue(Arrays.copyOf(m.peer.s.cert(), 33)),
                0,
                bad,
                0,
                97);
        mrow(
                p + "export0-cert-ca",
                0x6A80,
                sendInner(m, H4.cat(new byte[] {0x41, 0, 0}, bad)),
                "§9.13 check 1 cert_T under caKey -> 6A80");
        bad = good.clone();
        System.arraycopy(m.w.s.cert(), 0, bad, 0, 97);
        mrow(
                p + "export0-cert-self",
                0x6A80,
                sendInner(m, H4.cat(new byte[] {0x41, 0, 0}, bad)),
                "§9.13 check 2 A_T != A -> 6A80");
        bad = good.clone();
        System.arraycopy(R4Host.certOtherA(), 0, bad, 0, 97);
        mrow(
                p + "export0-nonmember",
                0x6A80,
                sendInner(m, H4.cat(new byte[] {0x41, 0, 0}, bad)),
                "§9.13 check 3 ID(A_T) in members -> 6A80");
        bad = good.clone();
        System.arraycopy(new Ca4(R4Host.caPrivate()).issue(R4Host.badPointA()), 0, bad, 0, 97);
        mrow(
                p + "export0-badpoint",
                0x6A80,
                sendInner(m, H4.cat(new byte[] {0x41, 0, 0}, bad)),
                "§9.13 check 3 or 4 members/decompress -> 6A80");
        bad = good.clone();
        bad[97] = 0x03;
        mrow(
                p + "export0-lk-prefix",
                0x6A80,
                sendInner(m, H4.cat(new byte[] {0x41, 0, 0}, bad)),
                "§9.13 check 5 LK_T[0]=0x04 -> 6A80");
        bad = good.clone();
        bad[225] ^= 1;
        mrow(
                p + "export0-badsig",
                0x6A80,
                sendInner(m, H4.cat(new byte[] {0x41, 0, 0}, bad)),
                "§9.13 check 5 Verify(A_T, offer‖LK_T, sig_T) -> 6A80");
        bad = good.clone();
        bad[97 + 64] ^= 1;
        mrow(
                p + "export0-lk-offcurve",
                0x6A80,
                sendInner(m, H4.cat(new byte[] {0x41, 0, 0}, bad)),
                "§9.13 Z = e.LK_T on an invalid point -> 6A80");
    }

    /** §9.14 IMPORT cells: offer precondition + data violations + P1=01 errors. */
    private static void importViolations(String p) throws Exception {
        Mw m = mw(St.LOADED, Se.VERIFIED);
        int got = sendInner(m, H4.cat(new byte[] {0x42, 0, 0}, new byte[226]));
        mrow(p + "import0-nooffer", 0x6985, got, "§9.14 P1=00 precondition offer=VALID -> 6985");
        for (int k = 0; k < 4; k++) {
            Mw y = mw(St.LOADED, Se.IMPORT);
            byte[] bad = importData(y).clone();
            String tag, quote;
            switch (k) {
                case 0 -> {
                    System.arraycopy(
                            new Ca4(R4Host.ca2Private()).issue(Arrays.copyOf(y.peer.s.cert(), 33)),
                            0,
                            bad,
                            0,
                            97);
                    tag = "import0-cert-ca";
                    quote = "§9.14 P1=00 check 1 cert_S under caKey -> 6A80";
                }
                case 1 -> {
                    System.arraycopy(y.w.s.cert(), 0, bad, 0, 97);
                    tag = "import0-cert-self";
                    quote = "§9.14 P1=00 check 2 A_S != A -> 6A80";
                }
                case 2 -> {
                    bad[225] ^= 1;
                    tag = "import0-badsig";
                    quote = "§9.14 P1=00 check 5 Verify(A_S,M,sig_S) -> 6A80";
                }
                default -> {
                    bad[97 + 64] ^= 1;
                    tag = "import0-e-offcurve";
                    quote = "§9.14 P1=00 check 6 E on curve -> 6A80";
                }
            }
            got = sendInner(y, H4.cat(new byte[] {0x42, 0, 0}, bad));
            mrow(p + tag, 0x6A80, got, quote);
        }
        {
            Mw y = mw(St.LOADED, Se.IMPORT);
            byte[] bad = y.peerPayload.clone();
            bad[bad.length - 1] ^= 1;
            got = sendInner(y, H4.cat(new byte[] {0x42, 1, 0}, bad));
            mrow(p + "import1-badtag", 0x6A80, got, "§9.14 P1=01 check 1 CMAC tag -> 6A80");
        }
        {
            Mw y = mw(St.LOADED, Se.IMPORT);
            byte[] bad = y.peerPayload.clone();
            bad[0] ^= 1;
            got = sendInner(y, H4.cat(new byte[] {0x42, 1, 0}, bad));
            mrow(p + "import1-badct", 0x6A80, got, "§9.14 P1=01 checks 2-3 unM2/ids -> 6A80");
        }
    }

    /** ERASE transition cells: 9000 -> life 01 tries 00; VERIFY then needs LOADED. */
    private static void eraseCells(String p) throws Exception {
        Mw m = mw(St.LOADED, Se.VERIFIED);
        int got = sendInner(m, new byte[] {0x24, 0, 0});
        mrow(p + "erase", 0x9000, got, "§9.7 -> T-ERASE 9000, session stays open");
        Session4.R4 stt = m.w.s.status();
        mbody(p + "status-after-erase", "0100", stt.data(), "§9.3 life 01 tries 00 after T-ERASE");
        got = sendInner(m, new byte[] {0x22, 0, 0});
        mrow(p + "verify-after-erase", 0x6985, got, "§9.2 life: VERIFY needs LOADED -> 6985");
    }
}
