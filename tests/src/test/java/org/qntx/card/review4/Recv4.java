// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * Handoff 18 part F — chunked host receive (§3, §16.3). The sim's {@code receiveChunk(n)} makes
 * {@code APDU.receiveBytes} deliver at most {@code n} bytes per call, the segmented-transport
 * stand-in of {@code ChunkedReceiveTest}; a full legitimate flow must assemble under chunk sizes 1,
 * 7, 16, 32, 64, 128, 247 on both cards of a transfer pair. The flow exercises the biggest receives
 * in the protocol: PERSONALIZE (Lc 162), OPEN (65), CREATE (accessHash ‖ seed ‖ 2 IDs, inner 131 →
 * wire 152), EXPORT P1=00 and IMPORT P1=00 (inner 229 → wire 248), IMPORT P1=01 (wire ~200), and a
 * SIGN_ED25519 stream whose update records take the ≤236-byte cap (inner 239 → wire 248, the
 * largest APDU the session layer carries).
 *
 * <p>Every step is asserted against the spec status word; each chunk size is one row group. Usage:
 * {@code Recv4 <outDir>}. Writes cases.csv + mismatches.md.
 */
public final class Recv4 {

    private static final int[] CHUNKS = {1, 7, 16, 32, 64, 128, 247};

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
            m.println("# Recv4 mismatches\n");
            for (int n : CHUNKS) flow(n);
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

    private static void row(int n, String step, int want, int got) {
        total++;
        boolean ok = want == got;
        if (!ok) mismatches++;
        csv.printf("chunk-%d,%s,%04x,%04x,%s%n", n, step, want, got, ok ? "OK" : "MISMATCH");
        if (!ok) {
            mm.printf("- `chunk-%d.%s`: expected `%04x`, got `%04x`%n", n, step, want, got);
        }
    }

    private static void check(int n, String step, boolean ok, String why) {
        total++;
        if (!ok) mismatches++;
        csv.printf("chunk-%d,%s,,,%s%n", n, step, ok ? "OK" : "MISMATCH");
        if (!ok) mm.printf("- `chunk-%d.%s`: %s%n", n, step, why);
    }

    private static void flow(int n) throws Exception {
        // the pair: source and target, both under the chunked receive
        R4Host.World src = R4Host.uninit(R4Host.vectorCa());
        R4Host.World tgt = R4Host.uninit(R4Host.vectorCa());
        src.tx.card().receiveChunk(n);
        tgt.tx.card().receiveChunk(n);
        try {
            // factory init (init steps of §4.3 under the chunked receive) + personalize
            row(n, "src.factory", 0x9000, factory(src.card));
            row(n, "tgt.factory", 0x9000, factory(tgt.card));
            row(n, "src.personalize", 0x9000, src.card.personalize(R4Host.vectorCa()));
            row(n, "tgt.personalize", 0x9000, tgt.card.personalize(R4Host.vectorCa()));
            // sessions (OPEN, 65-byte body, chunked)
            R4Host.open(src);
            R4Host.open(tgt);
            if (src.s == null || tgt.s == null) {
                check(n, "open", false, "OPEN failed");
                return;
            }
            // source becomes a member set {target, badPoint}
            byte[] data =
                    H4.cat(
                            R4Host.accessHash(),
                            R4Host.seed(),
                            tgt.s.cardId(),
                            H4.cardId(R4Host.badPointA()));
            row(n, "src.create", 0x9000, src.s.create(0x01, data).sw());
            R4Host.open(src);
            row(n, "src.verify", 0x9000, src.s.verify(R4Host.accessHash()).sw());
            // signing on the source: secp256k1 then a long Ed25519 stream
            row(
                    n,
                    "src.sign-ecdsa",
                    0x9000,
                    src.s.signEcdsa(H4.sha256(new byte[] {1}), new long[] {0x80000000L}).sw());
            byte[] msg = new byte[1024];
            for (int i = 0; i < msg.length; i++) msg[i] = (byte) i;
            byte[] encodeA = edEncodeA(src);
            byte[] sig =
                    encodeA == null
                            ? null
                            : src.s.signEd25519(new long[] {0x80000000L}, msg, encodeA);
            check(n, "src.sign-ed25519", sig != null && sig.length == 64, "Ed25519 stream failed");
            // target offer → the export
            row(n, "tgt.offer", 0x9000, tgt.s.offer().sw());
            Session4.R4 o = tgt.s.offer();
            byte[] lk = o.ok() ? Arrays.copyOf(o.data(), 65) : new byte[65];
            byte[] sigT = o.ok() ? Arrays.copyOfRange(o.data(), 65, 129) : new byte[64];
            // EXPORT P1=00: inner 229 → wire 248, the largest APDU
            Session4.R4 head = src.s.exportHead(tgt.s.cert(), lk, sigT);
            row(n, "src.export0", 0x9000, head.sw());
            byte[] accT = R4Host.accessHashNew();
            Session4.R4 payload = src.s.exportPayload(accT);
            row(n, "src.export1", 0x9000, payload.sw());
            // IMPORT on the target
            if (head.ok()) {
                Session4.R4 ih =
                        tgt.s.importHead(
                                src.s.cert(),
                                Arrays.copyOf(head.data(), 65),
                                Arrays.copyOfRange(head.data(), 65, 129));
                row(n, "tgt.import0", 0x9000, ih.sw());
                if (payload.ok()) {
                    byte[] body = payload.data();
                    Session4.R4 ip =
                            tgt.s.importPayload(
                                    Arrays.copyOf(body, body.length - 16),
                                    Arrays.copyOfRange(body, body.length - 16, body.length));
                    row(n, "tgt.import1", 0x9000, ip.sw());
                }
            }
            // the imported wallet must answer STATUS in the target's session
            Session4.R4 st = tgt.s.status();
            check(
                    n,
                    "tgt.status",
                    st.ok() && st.data().length > 0 && st.data()[0] == 0x02,
                    "LOADED expected, got "
                            + (st.ok() ? H4.hex(st.data()) : Integer.toHexString(st.sw())));
        } finally {
            src.tx.card().receiveChunk(0);
            tgt.tx.card().receiveChunk(0);
        }
    }

    private static int factory(Card4 card) {
        try {
            card.factoryInit();
            return 0x9000;
        } catch (RuntimeException e) {
            return 0x6F00;
        }
    }

    /** encode(A) of the Ed25519 key the card derives for {@code path} from the known seed. */
    private static byte[] edEncodeA(R4Host.World w) throws Exception {
        long[] path = {0x80000000L};
        H4.Node node = H4.slip10Derive(R4Host.seed(), path);
        return H4.weiToEd25519(H4.weiPoint(H4.ed25519PublicWei(node.k())));
    }
}
