// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * The §8 session: OPEN (§8.1) with certificate and session-signature checks, command/response
 * records per §8.3–8.4, and typed helpers for every inner command of §9.2.
 */
final class Session5 {

    /** Result of one inner command: inner status, plaintext data (null if the record failed). */
    record R5(int sw, byte[] data) {
        boolean ok() {
            return sw == 0x9000 && data != null;
        }
    }

    private final Transport5 transport;
    private byte[] kce;
    private byte[] kcm;
    private byte[] kre;
    private byte[] krm;
    private int ctr;
    private boolean open;

    private byte[] hostEph;
    private byte[] cardEph;
    private byte[] cert; // card's certificate, from the OPEN response
    private byte[] a; // compressed card identity key, from cert
    private boolean verified;

    Session5(Transport5 transport) {
        this.transport = transport;
    }

    boolean isOpen() {
        return open;
    }

    boolean isVerified() {
        return verified;
    }

    /** The current record counter (§8.2) — for crafting records the typed path cannot emit. */
    int ctr() {
        return ctr;
    }

    byte[] kce() {
        return kce.clone();
    }

    byte[] kcm() {
        return kcm.clone();
    }

    byte[] kre() {
        return kre.clone();
    }

    byte[] krm() {
        return krm.clone();
    }

    byte[] cert() {
        return cert == null ? null : cert.clone();
    }

    byte[] identity() {
        return a == null ? null : a.clone();
    }

    byte[] cardId() {
        return H5.cardId(a);
    }

    /** §8.1 OPEN with a fresh host ephemeral; verifies cert under {@code anchor}. */
    R5 open(byte[] anchor) {
        BigInteger d;
        do {
            d = new BigInteger(256, H5.RND);
        } while (d.signum() <= 0 || d.compareTo(H5.N) >= 0);
        return open(anchor, d);
    }

    /** The session material a valid §8.1 OPEN response establishes. */
    record OpenResult(
            byte[] cardEph,
            byte[] cert,
            byte[] a,
            byte[] kce,
            byte[] kcm,
            byte[] kre,
            byte[] krm) {}

    /**
     * §8.1 host checks of an OPEN response body (226 bytes): cert under {@code anchor}, session
     * signature under the certified A, then Z and the key derivation. Null on any failure — the
     * host abandons the card.
     */
    static OpenResult openResponse(
            byte[] anchor, BigInteger hostPrivate, byte[] hostEph, byte[] body) {
        if (body == null || body.length != 226) return null;
        byte[] cardEph = Arrays.copyOfRange(body, 0, 65);
        byte[] sig = Arrays.copyOfRange(body, 65, 129);
        byte[] cert = Arrays.copyOfRange(body, 129, 226);
        byte[] a = Arrays.copyOfRange(cert, 0, 33);
        byte[] th = H5.sha256(H5.ascii("qntx-card/v1/session"), hostEph, cardEph, a);
        boolean certOk =
                H5.ecdsaVerify(
                        H5.k1Parse(anchor),
                        H5.sha256(H5.ascii("qntx-card/v1/cert"), a),
                        Arrays.copyOfRange(cert, 33, 97));
        if (!certOk || !H5.ecdsaVerify(a, th, sig)) return null;
        byte[] z = H5.k1Ecdh(hostPrivate, cardEph);
        if (z == null) return null;
        byte[] keys = H5.kdf(z, H5.ascii("qntx-card/v1/kdf-session"), th, 64);
        return new OpenResult(
                cardEph,
                cert,
                a,
                Arrays.copyOfRange(keys, 0, 16),
                Arrays.copyOfRange(keys, 16, 32),
                Arrays.copyOfRange(keys, 32, 48),
                Arrays.copyOfRange(keys, 48, 64));
    }

    /** §8.1 OPEN with a fixed host ephemeral private key (vector replay). */
    R5 open(byte[] anchor, BigInteger hostPrivate) {
        close();
        hostEph = H5.k1Uncompress(H5.k1Mul(hostPrivate, H5.G));
        byte[] apdu = openApdu(hostEph);
        byte[] r = transport.transmit(apdu);
        int sw = Card5.sw(r);
        if (sw != 0x9000) return new R5(sw, null);
        OpenResult res = openResponse(anchor, hostPrivate, hostEph, Arrays.copyOf(r, r.length - 2));
        if (res == null) {
            cert = null;
            a = null;
            return new R5(sw, null);
        }
        cardEph = res.cardEph();
        cert = res.cert();
        a = res.a();
        kce = res.kce();
        kcm = res.kcm();
        kre = res.kre();
        krm = res.krm();
        ctr = 0;
        open = true;
        verified = false;
        return new R5(sw, Arrays.copyOf(r, r.length - 2));
    }

    /** §8.1 OPEN command APDU for a host ephemeral. */
    static byte[] openApdu(byte[] hostEph65) {
        return H5.cat(
                new byte[] {(byte) 0x80, 0x10, 0x00, 0x00, 0x41}, hostEph65, new byte[] {0x00});
    }

    void close() {
        open = false;
        verified = false;
        ctr = 0;
    }

    /** §8.3 command record APDU for inner {@code INS ‖ P1 ‖ P2 ‖ data} under (kce, kcm, ctr). */
    static byte[] wrapRecord(byte[] kce, byte[] kcm, int ctr, byte[] inner) {
        byte[] iv = H5.aes(kce, H5.cat(new byte[] {0x01}, new byte[13], H5.u16(ctr)));
        byte[] ct = H5.cbc(kce, iv, H5.m2(inner), true);
        byte[] tag = Arrays.copyOf(H5.cmac(kcm, H5.cat(H5.u16(ctr), ct)), 8);
        return H5.cat(
                new byte[] {(byte) 0x80, 0x12, 0x00, 0x00, (byte) (ct.length + 8)},
                ct,
                tag,
                new byte[] {0x00});
    }

    /**
     * §8.4 response record: verifies tag, decrypts, unM2s. Returns {@code data ‖ SW1 ‖ SW2} or null
     * on any failure.
     */
    static byte[] unwrapRecord(byte[] kre, byte[] krm, int ctr, byte[] rapduBody) {
        if (rapduBody == null || rapduBody.length < 24 || rapduBody.length % 16 != 8) {
            return null;
        }
        byte[] ct = Arrays.copyOf(rapduBody, rapduBody.length - 8);
        byte[] tag = Arrays.copyOfRange(rapduBody, rapduBody.length - 8, rapduBody.length);
        if (!Arrays.equals(tag, Arrays.copyOf(H5.cmac(krm, H5.cat(H5.u16(ctr), ct)), 8))) {
            return null;
        }
        byte[] iv = H5.aes(kre, H5.cat(new byte[] {0x02}, new byte[13], H5.u16(ctr)));
        return H5.unM2(H5.cbc(kre, iv, ct, false));
    }

    /**
     * §8.3 steps 2–5 as the card evaluates a SESSION APDU: P1/P2, Lc shape, tag, unM2. Returns the
     * inner plaintext or null when the card would tear the session and answer in clear.
     */
    static byte[] openCommandRecord(byte[] kce, byte[] kcm, int ctr, byte[] apdu) {
        if (apdu == null || apdu.length < 7 || apdu[0] != (byte) 0x80 || apdu[1] != 0x12) {
            return null;
        }
        if (apdu[2] != 0x00 || apdu[3] != 0x00) return null; // step 2
        int lc = apdu[4] & 0xFF;
        if (lc < 24 || (lc - 8) % 16 != 0 || apdu.length < 5 + lc) return null; // step 3
        byte[] ct = Arrays.copyOfRange(apdu, 5, 5 + lc - 8);
        byte[] tag = Arrays.copyOfRange(apdu, 5 + lc - 8, 5 + lc);
        if (!Arrays.equals(tag, Arrays.copyOf(H5.cmac(kcm, H5.cat(H5.u16(ctr), ct)), 8))) {
            return null; // step 4
        }
        byte[] iv = H5.aes(kce, H5.cat(new byte[] {0x01}, new byte[13], H5.u16(ctr)));
        return H5.unM2(H5.cbc(kce, iv, ct, false)); // step 5
    }

    /** §8.3 command record APDU under this session's keys and counter. */
    byte[] wrap(byte[] inner) {
        if (!open) throw new IllegalStateException("no open session");
        return wrapRecord(kce, kcm, ctr, inner);
    }

    /**
     * Sends an inner command like {@link #raw} but returns the raw R-APDU (data ‖ SW), keeping the
     * record counter in step with the card (§8.4) — for tests that inspect the wire bytes.
     */
    byte[] rawTransmit(byte[] inner) {
        byte[] r = transport.transmit(wrap(inner));
        if (Card5.sw(r) == 0x9000) {
            ctr = (ctr + 1) & 0xFFFF;
            if (ctr == 0) close(); // §8.4: the response carried ctr = 0xFFFF
        } else {
            close(); // §8.3 steps 1–5 answer in clear and tear the session
        }
        return r;
    }

    /**
     * Sends one inner command and returns its inner status and plaintext; {@code data} is null when
     * the card tore the session down or the response record failed its checks (§8.4).
     */
    R5 raw(byte[] inner) {
        byte[] r = transport.transmit(wrap(inner));
        int outer = Card5.sw(r);
        if (outer != 0x9000) { // §8.3 steps 1–5 answer in clear and tear the session
            close();
            return new R5(outer, null);
        }
        byte[] plain = unwrapRecord(kre, krm, ctr, Arrays.copyOf(r, r.length - 2));
        ctr = (ctr + 1) & 0xFFFF;
        if (ctr == 0) close(); // §8.4: the response carried ctr = 0xFFFF
        if (plain == null || plain.length < 2) {
            close();
            return new R5(outer, null);
        }
        int sw = ((plain[plain.length - 2] & 0xFF) << 8) | (plain[plain.length - 1] & 0xFF);
        byte[] data = Arrays.copyOf(plain, plain.length - 2);
        if (sw == 0x6F00) close(); // §8.5: any inner 6F00 tears the session down
        boolean commonCheck =
                sw == 0x6D00 || sw == 0x6985 || sw == 0x6A86 || sw == 0x6700 || sw == 0x6982;
        // §9.2: verified is set by VERIFY success and CREATE, cleared by VERIFY (once past the
        // common checks), ERASE, a successful IMPORT P1 = 01 and teardown
        if (inner[0] == 0x22 && !commonCheck) verified = false;
        if (sw == 0x9000 && (inner[0] == 0x22 || inner[0] == 0x21)) verified = true;
        if (sw == 0x9000 && inner[0] == 0x24) verified = false;
        if (sw == 0x9000 && inner[0] == 0x42 && inner[1] == 0x01) verified = false;
        return new R5(sw, data);
    }

    private R5 inner(int ins, int p1, int p2, byte[] data) {
        return raw(H5.cat(new byte[] {(byte) ins, (byte) p1, (byte) p2}, data));
    }

    // §9.2 inner commands

    R5 status() {
        return inner(0x20, 0, 0, new byte[0]);
    }

    R5 create(int p1, byte[] data) {
        return inner(0x21, p1, 0, data);
    }

    R5 verify(byte[] accessHash) {
        return inner(0x22, 0, 0, accessHash);
    }

    R5 change(byte[] newAccessHash) {
        return inner(0x23, 0, 0, newAccessHash);
    }

    R5 erase() {
        return inner(0x24, 0, 0, new byte[0]);
    }

    R5 waitCmd() {
        return inner(0x25, 0, 0, new byte[0]);
    }

    R5 publicKey(int p1, long[] path) {
        return inner(0x30, p1, 0, H5.pathWire(path));
    }

    R5 signEcdsa(byte[] digest32, long[] path) {
        return inner(0x31, 0, 0, H5.cat(digest32, H5.pathWire(path)));
    }

    R5 signBip340(byte[] message32, byte[] tweak32, long[] path) {
        return inner(0x32, 0, 0, H5.cat(message32, tweak32, H5.pathWire(path)));
    }

    /**
     * §9.11/§12.3: begin, stream {@code encode(R) ‖ encode(A) ‖ message} in ≤236-byte chunks,
     * finish. Returns {@code encode(R) ‖ le32(S)}.
     */
    byte[] signEd25519(long[] path, byte[] message, byte[] encodeA) {
        R5 begin = inner(0x33, 0x00, 0, H5.pathWire(path));
        if (!begin.ok() || begin.data().length != 64) return null;
        byte[] encodeR = H5.weiToEd25519(H5.weiPoint(begin.data()));
        byte[] stream = H5.cat(encodeR, encodeA, message);
        int off = 0;
        // §16: the finish body is chunk(1..172) ‖ d(64) inside one 236-byte record, so the
        // updates must leave a final chunk of at most 172 bytes
        while (stream.length - off > 172) {
            int len = Math.min(236, stream.length - off - 172);
            R5 u = inner(0x33, 0x01, 0, Arrays.copyOfRange(stream, off, off + len));
            if (!u.ok()) return null;
            off += len;
        }
        byte[] finData = H5.cat(Arrays.copyOfRange(stream, off, stream.length), H5.sha512(stream));
        R5 fin = inner(0x33, 0x02, 0, finData);
        if (!fin.ok() || fin.data().length != 32) return null;
        return H5.cat(encodeR, fin.data());
    }

    R5 beginEd25519(long[] path) {
        return inner(0x33, 0x00, 0, H5.pathWire(path));
    }

    R5 offer() {
        return inner(0x40, 0, 0, new byte[0]);
    }

    R5 exportHead(byte[] certT, byte[] lkT, byte[] sigT) {
        return inner(0x41, 0x00, 0, H5.cat(certT, lkT, sigT));
    }

    R5 exportPayload(byte[] accessHashT) {
        return inner(0x41, 0x01, 0, accessHashT);
    }

    R5 importHead(byte[] certS, byte[] e65, byte[] sigS) {
        return inner(0x42, 0x00, 0, H5.cat(certS, e65, sigS));
    }

    R5 importPayload(byte[] ct, byte[] tag) {
        return inner(0x42, 0x01, 0, H5.cat(ct, tag));
    }
}
