// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.qntx.card.review4.R4Host.Image;

/**
 * Handoff 18 part D — malformed points (§8.1, §10.5, §16.5). Feeds point variants into every slot
 * the spec parses as a secp256k1 point: {@code hostEph} in OPEN, {@code cert} and {@code caKey} in
 * PERSONALIZE, {@code cert_T} and {@code LK_T} in EXPORT P1=00, {@code cert_S} and {@code E} in
 * IMPORT P1=00. Variants: bad prefixes, 04‖0¹²⁸, x ≥ p, y ≥ p, off-curve, points on the invalid
 * curves y² = x³ + b for b ∈ {1..6} and on the quadratic twist (all computed host-side — on a
 * prime-order curve with cofactor 1 there is no small subgroup on the card's own curve, so the
 * residual check is that the card rejects points from every same-a invalid curve), compressed
 * encodings with non-residue x or flipped parity where the slot takes a compressed point.
 *
 * <p>Expectations from the spec's checking order: the command's documented status word (6A80 in
 * every malformed case), no persistent-state change (image equality), no lost session/pending state
 * beyond what §8.1/§9.13–9.14 themselves prescribe (an OPEN past its header checks tears the
 * session before the point multiply; an OPEN failing a header check does not).
 *
 * <p>Usage: {@code Points4 <outDir>}. Writes cases.csv + mismatches.md.
 */
public final class Points4 {

    private static PrintWriter csv, mm;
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
            m.println("# Points4 mismatches\n");
            openHostEph();
            personalize();
            exportPoints();
            importPoints();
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

    /** Image diff with the §16.1-item-1 peer-key slots exempted (they may change on refusal). */
    private static String diffNoPeer(Image pre, Image post) {
        List<String> d = Image.diff(pre, post);
        d.remove("peer0");
        d.remove("peer1");
        return d.toString().replace("[", "").replace("]", "");
    }

    private static void check(String group, String name, boolean ok, String why) {
        total++;
        if (!ok) mismatches++;
        csv.printf("%s,%s,,,%s,%s%n", group, name, ok ? "OK" : "MISMATCH", why == null ? "" : why);
        if (!ok) mm.printf("- `%s.%s`: %s%n", group, name, why);
    }

    // ---- malformed point batteries ---------------------------------------------------------

    private static byte[] pt(byte[] base, int off, int v) {
        byte[] out = base.clone();
        out[off] = (byte) v;
        return out;
    }

    private static byte[] big32(BigInteger x) {
        return H4.be32(x);
    }

    /** A point (x,y) on the invalid curve y² = x³ + b mod p, found by scanning x. */
    private static byte[] onInvalidCurve(int b) {
        BigInteger bb = BigInteger.valueOf(b);
        for (long x = 1; x < 10_000; x++) {
            BigInteger xx = BigInteger.valueOf(x);
            BigInteger rhs = xx.pow(3).add(bb).mod(H4.P);
            BigInteger y = rhs.modPow(H4.P.add(BigInteger.ONE).shiftRight(2), H4.P);
            if (y.multiply(y).mod(H4.P).equals(rhs)) {
                return H4.cat(new byte[] {0x04}, big32(xx), big32(y));
            }
        }
        throw new IllegalStateException("no point on b=" + b);
    }

    /** A point on the quadratic twist y² = x³ + 49·u with u a non-residue (u = 5). */
    private static byte[] onTwist() {
        BigInteger u = BigInteger.valueOf(5);
        if (u.modPow(H4.P.subtract(BigInteger.ONE).shiftRight(1), H4.P).equals(BigInteger.ONE)) {
            throw new IllegalStateException("u is a residue");
        }
        BigInteger c = u.multiply(u).multiply(BigInteger.valueOf(49)).mod(H4.P);
        for (long x = 1; x < 10_000; x++) {
            BigInteger xx = BigInteger.valueOf(x);
            BigInteger rhs = xx.pow(3).add(c).mod(H4.P);
            BigInteger y = rhs.modPow(H4.P.add(BigInteger.ONE).shiftRight(2), H4.P);
            if (y.multiply(y).mod(H4.P).equals(rhs)) {
                return H4.cat(new byte[] {0x04}, big32(xx), big32(y));
            }
        }
        throw new IllegalStateException("no twist point");
    }

    /** An x with x³ + 7 a non-square mod p (decompression must fail). */
    private static byte[] nonResidueX() {
        for (long x = 1; x < 10_000; x++) {
            BigInteger xx = BigInteger.valueOf(x);
            BigInteger rhs = xx.pow(3).add(BigInteger.valueOf(7)).mod(H4.P);
            if (!rhs.modPow(H4.P.subtract(BigInteger.ONE).shiftRight(1), H4.P)
                    .equals(BigInteger.ONE)) {
                return big32(xx);
            }
        }
        throw new IllegalStateException("no non-residue x");
    }

    /** Variants of an uncompressed 65-byte point. Null entries are replaced by {@code base}. */
    private static List<String[]> uncompressedVariants(byte[] base) {
        List<String[]> out = new ArrayList<>();
        out.add(new String[] {"valid", null});
        for (int p : new int[] {0x00, 0x01, 0x05, 0x06, 0x07, 0xFF, 0x02, 0x03}) {
            out.add(new String[] {String.format("prefix-%02x", p), H4.hex(pt(base, 0, p))});
        }
        byte[] zeros = new byte[65];
        zeros[0] = 0x04;
        out.add(new String[] {"zero-body", H4.hex(zeros)});
        out.add(new String[] {"all-00", H4.hex(new byte[65])});
        out.add(
                new String[] {
                    "x-is-p",
                    H4.hex(H4.cat(new byte[] {0x04}, big32(H4.P), Arrays.copyOfRange(base, 33, 65)))
                });
        out.add(
                new String[] {
                    "x-is-p-plus-1",
                    H4.hex(
                            H4.cat(
                                    new byte[] {0x04},
                                    big32(H4.P.add(BigInteger.ONE)),
                                    Arrays.copyOfRange(base, 33, 65)))
                });
        out.add(
                new String[] {
                    "x-is-2^256-1",
                    H4.hex(
                            H4.cat(
                                    new byte[] {0x04},
                                    big32(BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)),
                                    Arrays.copyOfRange(base, 33, 65)))
                });
        out.add(
                new String[] {
                    "y-is-p",
                    H4.hex(H4.cat(new byte[] {0x04}, Arrays.copyOfRange(base, 1, 33), big32(H4.P)))
                });
        out.add(
                new String[] {
                    "y-is-2^256-1",
                    H4.hex(
                            H4.cat(
                                    new byte[] {0x04},
                                    Arrays.copyOfRange(base, 1, 33),
                                    big32(BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE))))
                });
        byte[] offCurve = base.clone();
        offCurve[64] ^= 1;
        out.add(new String[] {"off-curve", H4.hex(offCurve)});
        byte[] swapped = base.clone();
        for (int i = 0; i < 32; i++) {
            byte t = swapped[1 + i];
            swapped[1 + i] = swapped[33 + i];
            swapped[33 + i] = t;
        }
        out.add(new String[] {"xy-swapped", H4.hex(swapped)});
        for (int b = 1; b <= 6; b++) {
            out.add(new String[] {"invalid-curve-b" + b, H4.hex(onInvalidCurve(b))});
        }
        out.add(new String[] {"twist", H4.hex(onTwist())});
        return out;
    }

    /** Variants of a compressed 33-byte point (cert's A / caKey in cert slots). */
    private static List<String[]> compressedVariants(byte[] base) {
        List<String[]> out = new ArrayList<>();
        out.add(new String[] {"valid", null});
        for (int p : new int[] {0x00, 0x04, 0x05, 0xFF}) {
            out.add(new String[] {String.format("prefix-%02x", p), H4.hex(pt(base, 0, p))});
        }
        out.add(new String[] {"all-00", H4.hex(new byte[33])});
        out.add(new String[] {"x-is-p", H4.hex(H4.cat(new byte[] {base[0]}, big32(H4.P)))});
        out.add(
                new String[] {
                    "x-is-2^256-1",
                    H4.hex(
                            H4.cat(
                                    new byte[] {base[0]},
                                    big32(BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE))))
                });
        out.add(
                new String[] {
                    "x-non-residue", H4.hex(H4.cat(new byte[] {base[0]}, nonResidueX()))
                });
        out.add(new String[] {"parity-flip", H4.hex(pt(base, 0, base[0] == 0x02 ? 0x03 : 0x02))});
        return out;
    }

    // ---- OPEN hostEph ---------------------------------------------------------------------

    /**
     * OPEN with {@code eph}: on a sessionless BLANK card the answer is the spec's; on a card with
     * an open session the §8.1 ordering applies (header checks, then teardown, then the multiply):
     * a malformed hostEph that passes the header checks (0x04 prefix) must tear the session; a
     * header failure must leave it.
     */
    private static void openHostEph() throws Exception {
        byte[] good = R4Host.hostEph();
        for (String[] v : uncompressedVariants(good)) {
            byte[] eph = v[1] == null ? good : H4.unhex(v[1]);
            boolean headerPass = eph.length == 65 && eph[0] == 0x04;
            // sessionless
            {
                R4Host.World w = R4Host.blank(R4Host.vectorCa());
                Image pre = R4Host.image(w.tx);
                byte[] r = w.tx.transmit(Session4.openApdu(eph));
                int got = R4Host.sw(r);
                if (v[1] == null) {
                    row("open", "hostEph." + v[0], 0x9000, got, null);
                } else {
                    row("open", "hostEph." + v[0], 0x6A80, got, null);
                }
                check(
                        "open",
                        "hostEph." + v[0] + "-image",
                        Image.diff(pre, R4Host.image(w.tx)).isEmpty(),
                        "persistent image changed");
            }
            // with an open session
            {
                R4Host.World w = R4Host.blank(R4Host.vectorCa());
                R4Host.open(w);
                Image pre = R4Host.image(w.tx);
                byte[] r = w.tx.transmit(Session4.openApdu(eph));
                int got = R4Host.sw(r);
                if (v[1] == null) {
                    row("open", "hostEph." + v[0] + "-open", 0x9000, got, null);
                    continue;
                }
                row("open", "hostEph." + v[0] + "-open", 0x6A80, got, null);
                check(
                        "open",
                        "hostEph." + v[0] + "-image",
                        Image.diff(pre, R4Host.image(w.tx)).isEmpty(),
                        "persistent image changed");
                // §8.1 order: header pass → session torn before the multiply; else session lives
                Session4.R4 probe = w.s.raw(new byte[] {0x20, 0x00, 0x00});
                if (headerPass) {
                    check(
                            "open",
                            "hostEph." + v[0] + "-torn",
                            probe.sw() == 0x6985,
                            "session not torn: " + Integer.toHexString(probe.sw()));
                } else {
                    check(
                            "open",
                            "hostEph." + v[0] + "-alive",
                            probe.sw() == 0x9000,
                            "session torn by header failure: " + Integer.toHexString(probe.sw()));
                }
            }
        }
    }

    // ---- PERSONALIZE cert / caKey -----------------------------------------------------------

    private static void personalize() throws Exception {
        for (String[] v : compressedVariants(goodA())) {
            R4Host.World w = R4Host.uninit(R4Host.vectorCa());
            R4Host.factory(w.card);
            byte[] a = w.card.identity();
            byte[] certA = v[1] == null ? a : H4.unhex(v[1]);
            // cert = A' ‖ rest of a real cert issued for A — the signature shape stays valid
            byte[] cert = H4.cat(certA, Arrays.copyOfRange(w.ca.issue(a), 33, 97));
            byte[] data = H4.cat(cert, w.ca.publicKey());
            byte[] apdu =
                    H4.cat(new byte[] {(byte) 0x80, (byte) 0xE2, 0x00, 0x00, (byte) 0xA2}, data);
            Image pre = R4Host.image(w.tx);
            int got = R4Host.sw(w.tx.transmit(apdu));
            if (v[1] == null) {
                row("perso", "cert." + v[0], 0x9000, got, null);
            } else {
                row("perso", "cert." + v[0], 0x6A80, got, null);
                check(
                        "perso",
                        "cert." + v[0] + "-image",
                        Image.diff(pre, R4Host.image(w.tx)).isEmpty(),
                        "persistent image changed");
            }
        }
        for (String[] v : uncompressedVariants(R4Host.caPublic())) {
            R4Host.World w = R4Host.uninit(R4Host.vectorCa());
            R4Host.factory(w.card);
            byte[] a = w.card.identity();
            byte[] caKey = v[1] == null ? w.ca.publicKey() : H4.unhex(v[1]);
            byte[] data = H4.cat(w.ca.issue(a), caKey);
            byte[] apdu =
                    H4.cat(new byte[] {(byte) 0x80, (byte) 0xE2, 0x00, 0x00, (byte) 0xA2}, data);
            Image pre = R4Host.image(w.tx);
            int got = R4Host.sw(w.tx.transmit(apdu));
            row("perso", "caKey." + v[0], v[1] == null ? 0x9000 : 0x6A80, got, null);
            if (v[1] != null) {
                check(
                        "perso",
                        "caKey." + v[0] + "-image",
                        Image.diff(pre, R4Host.image(w.tx)).isEmpty(),
                        "persistent image changed");
            }
        }
    }

    // ---- EXPORT P1=00: cert_T and LK_T --------------------------------------------------------

    /** A verified SOURCE card + a BLANK peer (its offer supplies cert_T and LK_T). */
    private static final class XCtx {
        R4Host.World src, peer;
        byte[] offerT; // LK ‖ sig_T of the peer
        byte[] certT;
    }

    private static XCtx exportSetup() {
        XCtx x = new XCtx();
        x.src = R4Host.blank(R4Host.vectorCa());
        R4Host.open(x.src);
        x.peer = R4Host.blank(R4Host.vectorCa());
        R4Host.open(x.peer);
        // source becomes a member set {peer, badPoint}
        byte[] data =
                H4.cat(
                        R4Host.accessHash(),
                        R4Host.seed(),
                        x.peer.s.cardId(),
                        H4.cardId(R4Host.badPointA()));
        if (!x.src.s.create(0x01, data).ok()) throw new IllegalStateException("CREATE");
        R4Host.open(x.src);
        if (!x.src.s.verify(R4Host.accessHash()).ok()) throw new IllegalStateException("VERIFY");
        Session4.R4 o = x.peer.s.offer();
        if (!o.ok()) throw new IllegalStateException("peer OFFER");
        x.offerT = o.data();
        x.certT = x.peer.s.cert();
        return x;
    }

    private static void exportPoints() throws Exception {
        // LK_T variants (uncompressed, inside the offer)
        for (String[] v : uncompressedVariants(goodLk())) {
            XCtx x = exportSetup();
            byte[] lk = v[1] == null ? Arrays.copyOf(x.offerT, 65) : H4.unhex(v[1]);
            byte[] sigT = Arrays.copyOfRange(x.offerT, 65, 129);
            if (v[1] != null) {
                // sig_T can never verify for a mutated LK; any point-level rejection is the
                // same 6A80 — keep the real sig so ordering is what the spec says it is
            }
            Image pre = R4Host.image(x.src.tx);
            Session4.R4 r = x.src.s.exportHead(x.certT, lk, sigT);
            row("export", "lkT." + v[0], v[1] == null ? 0x9000 : 0x6A80, r.sw(), null);
            check(
                    "export",
                    "lkT." + v[0] + "-image",
                    diffNoPeer(pre, R4Host.image(x.src.tx)).isEmpty(),
                    "persistent image changed: " + diffNoPeer(pre, R4Host.image(x.src.tx)));
            if (v[1] != null) {
                Session4.R4 st = x.src.s.status();
                check("export", "lkT." + v[0] + "-alive", st.ok(), "session lost");
            }
        }
        // cert_T variants: mutate the compressed A inside a valid cert
        for (String[] v : compressedVariants(goodA())) {
            XCtx x = exportSetup();
            byte[] certT = x.certT;
            if (v[1] != null) {
                certT = certT.clone();
                byte[] repl = H4.unhex(v[1]);
                System.arraycopy(repl, 0, certT, 0, 33);
            }
            Image pre = R4Host.image(x.src.tx);
            Session4.R4 r =
                    x.src.s.exportHead(
                            certT,
                            Arrays.copyOf(x.offerT, 65),
                            Arrays.copyOfRange(x.offerT, 65, 129));
            row("export", "certT." + v[0], v[1] == null ? 0x9000 : 0x6A80, r.sw(), null);
            check(
                    "export",
                    "certT." + v[0] + "-image",
                    diffNoPeer(pre, R4Host.image(x.src.tx)).isEmpty(),
                    "persistent image changed: " + diffNoPeer(pre, R4Host.image(x.src.tx)));
        }
    }

    private static byte[] goodLk() {
        R4Host.World p = R4Host.blank(R4Host.vectorCa());
        R4Host.open(p);
        Session4.R4 o = p.s.offer();
        return Arrays.copyOf(o.data(), 65);
    }

    // ---- IMPORT P1=00: cert_S and E ------------------------------------------------------------

    /** A BLANK target with offer VALID, plus a LOADED peer that produced a real export head. */
    private static final class ICtx {
        R4Host.World t, peer;
        byte[] head; // E ‖ sig_S from the peer's real export
    }

    private static ICtx importSetup() {
        ICtx x = new ICtx();
        x.t = R4Host.blank(R4Host.vectorCa());
        R4Host.open(x.t);
        byte[] tId = x.t.s.cardId();
        x.peer = R4Host.loaded(R4Host.vectorCa(), tId);
        if (!x.peer.s.verify(R4Host.accessHash()).ok()) {
            throw new IllegalStateException("peer VERIFY");
        }
        Session4.R4 o = x.t.s.offer();
        if (!o.ok()) throw new IllegalStateException("OFFER");
        Session4.R4 h =
                x.peer.s.exportHead(
                        x.t.s.cert(),
                        Arrays.copyOf(o.data(), 65),
                        Arrays.copyOfRange(o.data(), 65, 129));
        if (!h.ok()) throw new IllegalStateException("EXPORT0 " + h.sw());
        x.head = h.data();
        return x;
    }

    private static void importPoints() throws Exception {
        // E variants (uncompressed, inside the export head)
        for (String[] v : uncompressedVariants(goodE())) {
            ICtx x = importSetup();
            byte[] e = v[1] == null ? Arrays.copyOf(x.head, 65) : H4.unhex(v[1]);
            byte[] sigS = Arrays.copyOfRange(x.head, 65, 129);
            Image pre = R4Host.image(x.t.tx);
            Session4.R4 r = x.t.s.importHead(x.peer.s.cert(), e, sigS);
            row("import", "e." + v[0], v[1] == null ? 0x9000 : 0x6A80, r.sw(), null);
            check(
                    "import",
                    "e." + v[0] + "-image",
                    diffNoPeer(pre, R4Host.image(x.t.tx)).isEmpty(),
                    "persistent image changed: " + diffNoPeer(pre, R4Host.image(x.t.tx)));
            if (v[1] != null) {
                // the pending offer must survive a refused IMPORT0 — a retry with the good
                // head succeeds
                Session4.R4 retry =
                        x.t.s.importHead(
                                x.peer.s.cert(),
                                Arrays.copyOf(x.head, 65),
                                Arrays.copyOfRange(x.head, 65, 129));
                check(
                        "import",
                        "e." + v[0] + "-retry",
                        retry.ok(),
                        "offer lost: " + Integer.toHexString(retry.sw()));
            }
        }
        // cert_S variants (compressed A inside cert)
        for (String[] v : compressedVariants(goodA())) {
            ICtx x = importSetup();
            byte[] certS = x.peer.s.cert();
            if (v[1] != null) {
                certS = certS.clone();
                byte[] repl = H4.unhex(v[1]);
                System.arraycopy(repl, 0, certS, 0, 33);
            }
            Image pre = R4Host.image(x.t.tx);
            Session4.R4 r =
                    x.t.s.importHead(
                            certS, Arrays.copyOf(x.head, 65), Arrays.copyOfRange(x.head, 65, 129));
            row("import", "certS." + v[0], v[1] == null ? 0x9000 : 0x6A80, r.sw(), null);
            check(
                    "import",
                    "certS." + v[0] + "-image",
                    diffNoPeer(pre, R4Host.image(x.t.tx)).isEmpty(),
                    "persistent image changed: " + diffNoPeer(pre, R4Host.image(x.t.tx)));
        }
    }

    private static byte[] goodE() {
        ICtx x = importSetup();
        return Arrays.copyOf(x.head, 65);
    }

    private static byte[] goodA() {
        R4Host.World w = R4Host.blank(R4Host.vectorCa());
        return w.card.identity();
    }
}
