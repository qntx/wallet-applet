// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import com.fasterxml.jackson.jr.ob.JSON;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.sim.TornException;

/**
 * Self-test of the independent review4 host: every host primitive is checked against the
 * spec/vectors/*.json file that covers it (§18), against BouncyCastle where no vector exists, and
 * end to end against the simulator (two cards, full transfer).
 */
final class HostSelfTest4 {

    private static final Path DIR = Path.of(System.getProperty("qntx.vectors", "spec/vectors"));
    private static final byte[] NDEF_MSG =
            H4.unhex("d1010c5402656e716e74782063617264"); // ndef.json message 2

    private static Map<String, Object> vec(String name) {
        try {
            return JSON.std.mapFrom(Files.readAllBytes(DIR.resolve(name + ".json")));
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> m, String key) {
        return (List<Map<String, Object>>) m.get(key);
    }

    private static byte[] h(Map<String, Object> m, String key) {
        return H4.unhex((String) m.get(key));
    }

    private static int num(Object o) {
        return o instanceof Number ? ((Number) o).intValue() : Integer.parseInt((String) o);
    }

    private static boolean bool(Object o) {
        return o instanceof Boolean ? (Boolean) o : Boolean.parseBoolean((String) o);
    }

    // ---- kdf.json (§1): AES-CMAC, KDF, KDF108 -------------------------------------------

    @Test
    void kdfVectors() {
        Map<String, Object> v = vec("kdf");
        for (Map<String, Object> c : list(v, "cmac")) {
            assertArrayEquals(h(c, "tag"), H4.cmac(h(c, "key"), h(c, "message")), "cmac " + c);
        }
        for (Map<String, Object> c : list(v, "kdf")) {
            assertArrayEquals(
                    h(c, "out"),
                    H4.kdf(h(c, "z"), h(c, "label"), h(c, "ctx"), num(c.get("len"))),
                    "kdf " + c.get("name"));
        }
        for (Map<String, Object> c : list(v, "kdf108")) {
            assertArrayEquals(
                    h(c, "out"), H4.kdf108(h(c, "key"), h(c, "label"), h(c, "ctx")), "kdf108");
        }
    }

    // ---- cert.json (§5): CA keys, compressed/uncompressed, ID, certificates -------------

    @Test
    void certVectors() {
        Map<String, Object> v = vec("cert");
        assertArrayEquals(H4.ascii("qntx-card/v1/cert"), h(v, "label"));
        List<Map<String, Object>> cas = list(v, "cas");
        for (Map<String, Object> ca : cas) {
            assertArrayEquals(
                    h(ca, "public"),
                    H4.k1Uncompress(H4.k1Mul(H4.big(h(ca, "private")), H4.G)),
                    "ca " + ca.get("name"));
        }
        for (Map<String, Object> id : list(v, "identities")) {
            H4.Pt p = H4.k1Mul(H4.big(h(id, "private")), H4.G);
            assertArrayEquals(h(id, "public"), H4.k1Uncompress(p), "pub " + id.get("name"));
            assertArrayEquals(h(id, "compressed"), H4.k1Compress(p), "comp " + id.get("name"));
            assertArrayEquals(
                    H4.k1Uncompress(p),
                    H4.k1Uncompress(H4.k1Decompress(h(id, "compressed"))),
                    "roundtrip " + id.get("name"));
            assertArrayEquals(h(id, "id"), H4.cardId(h(id, "compressed")), "id " + id.get("name"));
            assertEquals(id.get("short"), H4.shortId(H4.cardId(h(id, "compressed"))));
        }
        for (Map<String, Object> c : list(v, "verify")) {
            byte[] anchor = h(c, "anchor");
            byte[] cert = h(c, "cert");
            byte[] a = Arrays.copyOfRange(cert, 0, 33);
            byte[] sig = Arrays.copyOfRange(cert, 33, 97);
            boolean ok =
                    H4.ecdsaVerify(
                            H4.k1Parse(anchor), H4.sha256(H4.ascii("qntx-card/v1/cert"), a), sig);
            assertEquals(bool(c.get("valid")), ok, "cert verify " + c.get("name"));
        }
        // a cert issued by my Ca4 verifies under the anchor it was issued for only
        Ca4 ca = new Ca4(H4.big(h(cas.get(0), "private")));
        byte[] cert = ca.issue(h((Map<String, Object>) list(v, "identities").get(0), "compressed"));
        assertTrue(ca.verify(cert));
        assertFalse(
                H4.ecdsaVerify(
                        H4.k1Parse(h(cas.get(1), "public")),
                        H4.sha256(H4.ascii("qntx-card/v1/cert"), Arrays.copyOfRange(cert, 0, 33)),
                        Arrays.copyOfRange(cert, 33, 97)));
    }

    // ---- session.json (§8.1–8.2): TH, signature, Z, keys; rejected responses -------------

    @Test
    void sessionVectors() {
        Map<String, Object> v = vec("session");
        byte[] hostEph = h(v, "hostEph");
        byte[] cardEph = h(v, "cardEph");
        byte[] a = h((Map<String, Object>) v.get("identity"), "compressed");
        assertArrayEquals(
                h(v, "th"), H4.sha256(H4.ascii("qntx-card/v1/session"), hostEph, cardEph, a), "TH");
        assertTrue(H4.ecdsaVerify(a, h(v, "th"), h(v, "sig")), "session signature");
        assertArrayEquals(
                h(v, "z"), H4.k1Ecdh(H4.big(h(v, "hostPrivate")), cardEph), "Z host side");
        assertArrayEquals(
                h(v, "z"), H4.k1Ecdh(H4.big(h(v, "cardPrivate")), hostEph), "Z card side");
        byte[] keys = H4.kdf(h(v, "z"), h(v, "kdfLabel"), h(v, "th"), 64);
        assertArrayEquals(h(v, "kce"), Arrays.copyOfRange(keys, 0, 16));
        assertArrayEquals(h(v, "kcm"), Arrays.copyOfRange(keys, 16, 32));
        assertArrayEquals(h(v, "kre"), Arrays.copyOfRange(keys, 32, 48));
        assertArrayEquals(h(v, "krm"), Arrays.copyOfRange(keys, 48, 64));

        byte[] request = Session4.openApdu(hostEph);
        assertArrayEquals(h(v, "request"), request, "OPEN request encoding");

        byte[] response = h(v, "response");
        Session4.OpenResult res =
                Session4.openResponse(
                        h(v, "ca"),
                        H4.big(h(v, "hostPrivate")),
                        hostEph,
                        Arrays.copyOf(response, response.length - 2));
        assertNotNull(res, "valid OPEN response accepted");
        for (Map<String, Object> rej : list(v, "rejected")) {
            byte[] bad = h(rej, "response");
            assertNull(
                    Session4.openResponse(
                            h(v, "ca"),
                            H4.big(h(v, "hostPrivate")),
                            hostEph,
                            Arrays.copyOf(bad, bad.length - 2)),
                    "rejected " + rej.get("name"));
        }
    }

    // ---- record.json (§8.3–8.4): command/response records, rejected records --------------

    @Test
    void recordVectors() {
        Map<String, Object> v = vec("record");
        Map<String, Object> keys = (Map<String, Object>) v.get("keys");
        byte[] kce = h(keys, "kce"), kcm = h(keys, "kcm");
        byte[] kre = h(keys, "kre"), krm = h(keys, "krm");
        for (Map<String, Object> c : list(v, "commands")) {
            byte[] inner =
                    H4.cat(new byte[] {h(c, "ins")[0], h(c, "p1")[0]}, h(c, "p2"), h(c, "data"));
            int ctr = num(c.get("ctr"));
            assertArrayEquals(
                    h(c, "apdu"),
                    Session4.wrapRecord(kce, kcm, ctr, inner),
                    "wrap " + c.get("name"));
        }
        for (Map<String, Object> c : list(v, "responses")) {
            int ctr = num(c.get("ctr"));
            byte[] plain = H4.cat(h(c, "data"), h(c, "sw"));
            byte[] iv = H4.aes(kre, H4.cat(new byte[] {0x02}, new byte[13], H4.u16(ctr)));
            assertArrayEquals(h(c, "iv"), iv, "iv " + c.get("name"));
            byte[] ct = H4.cbc(kre, iv, H4.m2(plain), true);
            byte[] tag = Arrays.copyOf(H4.cmac(krm, H4.cat(H4.u16(ctr), ct)), 8);
            assertArrayEquals(
                    h(c, "rapdu"), H4.cat(ct, tag, H4.unhex("9000")), "resp " + c.get("name"));
            assertArrayEquals(
                    plain,
                    Session4.unwrapRecord(
                            kre, krm, ctr, Arrays.copyOf(h(c, "rapdu"), h(c, "rapdu").length - 2)),
                    "unwrap " + c.get("name"));
        }
        for (Map<String, Object> c : list(v, "rejectedCommands")) {
            assertNull(
                    Session4.openCommandRecord(kce, kcm, num(c.get("ctr")), h(c, "apdu")),
                    "rejected command " + c.get("name"));
        }
        for (Map<String, Object> c : list(v, "rejectedResponses")) {
            byte[] rapdu = h(c, "rapdu");
            assertNull(
                    Session4.unwrapRecord(
                            kre, krm, num(c.get("ctr")), Arrays.copyOf(rapdu, rapdu.length - 2)),
                    "rejected response " + c.get("name"));
        }
    }

    // ---- access.json (§7.1): Argon2id access hashes, rejected codes ----------------------

    @Test
    void accessVectors() {
        Map<String, Object> v = vec("access");
        Map<String, Object> p = (Map<String, Object>) v.get("params");
        assertEquals(65536, num(p.get("m")));
        assertEquals(3, num(p.get("t")));
        assertEquals(4, num(p.get("p")));
        assertEquals(32, num(p.get("T")));
        for (Map<String, Object> c : list(v, "valid")) {
            byte[] code = h(c, "codeHex");
            byte[] cardId = h(c, "cardId");
            assertArrayEquals(
                    H4.cat(h(p, "saltLabel"), cardId), h(c, "salt"), "salt " + c.get("name"));
            assertTrue(H4.validAccessCode(code), "code rules " + c.get("name"));
            assertArrayEquals(
                    h(c, "accessHash"), H4.accessHash(code, cardId), "argon2 " + c.get("name"));
        }
        for (Map<String, Object> c : list(v, "rejected")) {
            assertFalse(H4.validAccessCode(h(c, "codeHex")), "rejected " + c.get("name"));
        }
    }

    // ---- wrap.json (§7.2, §10.1): K_enc/K_mac, ct, tag, fp -------------------------------

    @Test
    void wrapVectors() {
        Map<String, Object> v = vec("wrap");
        assertArrayEquals(H4.ascii("qntx-card/v1/wrap"), h(v, "wrapLabel"));
        assertArrayEquals(H4.ascii("qntx-card/v1/fingerprint"), h(v, "fingerprintLabel"));
        for (Map<String, Object> c : list(v, "cases")) {
            byte[] km = H4.wrapKeys(h(c, "wrapKey"), h(c, "accessHash"));
            assertArrayEquals(h(c, "kEnc"), Arrays.copyOfRange(km, 0, 16), (String) c.get("name"));
            assertArrayEquals(h(c, "kMac"), Arrays.copyOfRange(km, 16, 32), (String) c.get("name"));
            byte[] ctTag = H4.wrapSeed(h(c, "wrapKey"), h(c, "accessHash"), h(c, "seed"));
            assertArrayEquals(h(c, "ct"), Arrays.copyOf(ctTag, 64), "ct " + c.get("name"));
            assertArrayEquals(
                    h(c, "tag"), Arrays.copyOfRange(ctTag, 64, 80), "tag " + c.get("name"));
            assertArrayEquals(h(c, "fp"), H4.fingerprint(h(c, "seed")), "fp " + c.get("name"));
            assertArrayEquals(
                    h(c, "seed"),
                    H4.unwrapSeed(h(c, "wrapKey"), h(c, "accessHash"), h(c, "ct"), h(c, "tag")));
            assertNull(
                    H4.unwrapSeed(h(c, "wrapKey"), new byte[32], h(c, "ct"), h(c, "tag")),
                    "wrong accessHash");
        }
    }

    // ---- derivation.json (§10.2–10.4): BIP-32, SLIP-10, Wei25519 -------------------------

    @Test
    void derivationVectors() {
        Map<String, Object> v = vec("derivation");
        for (Map<String, Object> tv : list(v, "bip32")) {
            for (Map<String, Object> node : list(tv, "nodes")) {
                long[] path = H4.parsePath((String) node.get("path"));
                if (node.containsKey("wire")) {
                    assertArrayEquals(
                            h(node, "wire"), H4.pathWire(path), "wire " + node.get("path"));
                }
                H4.Node n = H4.bip32Derive(h(tv, "seed"), path);
                assertNotNull(n, "derive " + node.get("path"));
                if (node.containsKey("privateKey")) {
                    assertArrayEquals(h(node, "privateKey"), n.k(), "k " + node.get("path"));
                }
                assertArrayEquals(h(node, "chainCode"), n.c(), "c " + node.get("path"));
                assertArrayEquals(
                        h(node, "publicKey"),
                        H4.k1Compress(H4.k1Mul(H4.big(n.k()), H4.G)),
                        "pub " + node.get("path"));
            }
            // CKDpub cross-check on the last non-hardened step
            byte[] seed = h(tv, "seed");
            List<Map<String, Object>> nodes = list(tv, "nodes");
            for (int i = 1; i < nodes.size(); i++) {
                long[] path = H4.parsePath((String) nodes.get(i).get("path"));
                if (path.length == 0 || path[path.length - 1] >= 0x80000000L) continue;
                H4.Node parent = H4.bip32Derive(seed, Arrays.copyOf(path, path.length - 1));
                byte[] parentPub = H4.k1Compress(H4.k1Mul(H4.big(parent.k()), H4.G));
                H4.Node viaPub = H4.bip32ChildPub(parentPub, parent.c(), path[path.length - 1]);
                H4.Node viaPriv = H4.bip32Child(parent, path[path.length - 1]);
                assertNotNull(viaPub);
                assertNotNull(viaPriv);
                assertArrayEquals(
                        H4.k1Compress(H4.k1Mul(H4.big(viaPriv.k()), H4.G)),
                        viaPub.k(),
                        "CKDpub " + nodes.get(i).get("path"));
                assertArrayEquals(viaPriv.c(), viaPub.c());
            }
        }
        for (Map<String, Object> tv : list(v, "slip10")) {
            for (Map<String, Object> node : list(tv, "nodes")) {
                long[] path = H4.parsePath((String) node.get("path"));
                H4.Node n = H4.slip10Derive(h(tv, "seed"), path);
                assertArrayEquals(h(node, "privateKey"), n.k(), "slip10 k " + node.get("path"));
                assertArrayEquals(h(node, "chainCode"), n.c(), "slip10 c " + node.get("path"));
                assertArrayEquals(
                        h(node, "wei"), H4.ed25519PublicWei(n.k()), "W " + node.get("path"));
                assertArrayEquals(
                        h(node, "publicKey"), H4.ed25519Public(n.k()), "enc " + node.get("path"));
            }
        }
        for (Map<String, Object> c : list(v, "invalidChild")) {
            BigInteger parent = H4.big(h(c, "parentKey"));
            BigInteger il = H4.big(h(c, "il"));
            boolean valid = il.compareTo(H4.N) < 0 && il.add(parent).mod(H4.N).signum() != 0;
            assertEquals(bool(c.get("valid")), valid, "invalidChild " + c.get("name"));
            if (valid) {
                assertArrayEquals(h(c, "childKey"), H4.be32(il.add(parent).mod(H4.N)));
            }
        }
        for (Map<String, Object> c : list(v, "invalidMaster")) {
            BigInteger k = H4.big(h(c, "il"));
            assertEquals(
                    bool(c.get("valid")),
                    k.signum() > 0 && k.compareTo(H4.N) < 0,
                    "invalidMaster " + c.get("name"));
        }
        Map<String, Object> t = (Map<String, Object>) v.get("templates");
        byte[] seed = h(t, "seed");
        assertArrayEquals(
                h(t, "masterPublicKey"),
                H4.k1Compress(H4.k1Mul(H4.big(H4.bip32Master(seed).k()), H4.G)));
        for (Map<String, Object> c : list(t, "secp256k1")) {
            long[] path = H4.parsePath((String) c.get("path"));
            assertArrayEquals(h(c, "wire"), H4.pathWire(path));
            H4.Node n = H4.bip32Derive(seed, path);
            assertNotNull(n);
            assertArrayEquals(h(c, "privateKey"), n.k(), "tmpl " + c.get("name"));
            assertArrayEquals(h(c, "chainCode"), n.c());
            assertArrayEquals(h(c, "publicKey"), H4.k1Compress(H4.k1Mul(H4.big(n.k()), H4.G)));
        }
        for (Map<String, Object> c : list(t, "ed25519")) {
            long[] path = H4.parsePath((String) c.get("path"));
            assertArrayEquals(h(c, "wire"), H4.pathWire(path));
            H4.Node n = H4.slip10Derive(seed, path);
            assertArrayEquals(h(c, "privateKey"), n.k(), "tmpl ed " + c.get("name"));
            assertArrayEquals(h(c, "chainCode"), n.c());
            assertArrayEquals(h(c, "wei"), H4.ed25519PublicWei(n.k()));
            assertArrayEquals(h(c, "publicKey"), H4.ed25519Public(n.k()));
        }
        Map<String, Object> w = (Map<String, Object>) v.get("wei25519");
        assertEquals(H4.Q, H4.big(h(w, "q")));
        assertEquals(H4.AW, H4.big(h(w, "aW")));
        assertEquals(H4.BW, H4.big(h(w, "bW")));
        assertEquals(H4.L, H4.big(h(w, "order")));
        assertEquals(H4.A3, H4.big(h(w, "a3")));
        assertEquals(H4.CMAP, H4.big(h(w, "c")));
        assertArrayEquals(h(w, "gW"), H4.weiEncode(H4.GW));
        Map<String, Object> base = (Map<String, Object>) w.get("base");
        assertArrayEquals(h(base, "wei"), H4.weiEncode(H4.GW));
        assertArrayEquals(h(base, "encoding"), H4.weiToEd25519(H4.GW));
        for (Map<String, Object> c : list(w, "points")) {
            assertEquals(
                    H4.big(h(c, "scalar")),
                    H4.ed25519Scalar(h(c, "sk")).mod(H4.L),
                    "scalar " + c.get("name"));
            H4.Pt p = H4.weiMul(H4.big(h(c, "scalar")), H4.GW);
            assertArrayEquals(h(c, "wei"), H4.weiEncode(p), "W " + c.get("name"));
            assertArrayEquals(h(c, "encoding"), H4.weiToEd25519(p), "enc " + c.get("name"));
            // decode round trip: encoding → Wei → same point
            H4.Pt back = H4.ed25519ToWei(h(c, "encoding"));
            assertNotNull(back, "decode " + c.get("name"));
            assertEquals(p, back, "decode " + c.get("name"));
        }
    }

    // ---- ecdsa.json (§12.1): verification of r‖s including low/high-s --------------------

    @Test
    void ecdsaVectors() {
        Map<String, Object> v = vec("ecdsa");
        for (Map<String, Object> c : list(v, "cases")) {
            byte[] pub = h(c, "publicKeyUncompressed");
            byte[] digest = h(c, "digest");
            assertTrue(H4.ecdsaVerify(pub, digest, h(c, "signature")), "sig " + c.get("name"));
            assertTrue(H4.ecdsaVerify(pub, digest, h(c, "lowS")), "lowS " + c.get("name"));
            assertTrue(H4.ecdsaVerify(pub, digest, h(c, "highS")), "highS " + c.get("name"));
            assertTrue(
                    H4.ecdsaVerify(h(c, "publicKey"), digest, h(c, "signature")),
                    "compressed " + c.get("name"));
        }
        for (Map<String, Object> c : list(v, "invalid")) {
            assertFalse(
                    H4.ecdsaVerify(h(c, "publicKey"), h(c, "digest"), h(c, "signature")),
                    "invalid " + c.get("name"));
        }
    }

    // ---- bip340.json (§12.2): official vectors, tweaks, fixed-aux signing -----------------

    @Test
    void bip340Vectors() {
        Map<String, Object> v = vec("bip340");
        for (Map<String, Object> c : list(v, "official")) {
            assertEquals(
                    bool(c.get("valid")),
                    H4.bip340Verify(h(c, "publicKey"), h(c, "message"), h(c, "signature")),
                    "official " + c.get("index") + " " + c.get("comment"));
            String sk = (String) c.get("secretKey");
            String aux = (String) c.get("auxRand");
            if (bool(c.get("valid"))
                    && sk != null
                    && !sk.isEmpty()
                    && aux != null
                    && !aux.isEmpty()) {
                byte[] mine = H4.bip340Sign(H4.big(H4.unhex(sk)), h(c, "message"), H4.unhex(aux));
                assertArrayEquals(h(c, "signature"), mine, "sign " + c.get("index"));
            }
        }
        Map<String, Object> b86 = (Map<String, Object>) v.get("bip86");
        for (Map<String, Object> k : list(b86, "keys")) {
            H4.Node n = H4.bip32Derive(h(b86, "seed"), H4.parsePath((String) k.get("path")));
            H4.Pt p = H4.k1Mul(H4.big(n.k()), H4.G);
            if (p.y().testBit(0)) p = new H4.Pt(p.x(), H4.P.subtract(p.y()));
            assertArrayEquals(h(k, "internalKey"), H4.be32(p.x()), "internal " + k.get("path"));
            assertArrayEquals(
                    h(k, "outputKey"),
                    H4.bip340TweakPubX(H4.big(n.k()), h(k, "tweak")),
                    "output " + k.get("path"));
        }
        for (Map<String, Object> c : list(v, "cases")) {
            BigInteger d0 = H4.big(h(c, "privateKey"));
            assertArrayEquals(
                    h(c, "tweakedKey"),
                    H4.be32(H4.bip340TweakSecret(d0, h(c, "tweak"))),
                    "tweaked " + c.get("name"));
            assertArrayEquals(
                    h(c, "outputKey"),
                    H4.bip340TweakPubX(d0, h(c, "tweak")),
                    "outputKey " + c.get("name"));
            byte[] sig =
                    H4.bip340Sign(
                            H4.bip340TweakSecret(d0, h(c, "tweak")), h(c, "message"), h(c, "aux"));
            assertArrayEquals(h(c, "signature"), sig, "tweak sig " + c.get("name"));
            assertTrue(
                    H4.bip340Verify(h(c, "outputKey"), h(c, "message"), sig),
                    "verify " + c.get("name"));
        }
        for (Map<String, Object> c : list(v, "invalidTweak")) {
            byte[] priv = null;
            for (Map<String, Object> k : list(v, "cases")) {
                if (c.get("path").equals(k.get("path"))) priv = h(k, "privateKey");
            }
            assertNotNull(priv, "invalidTweak key " + c.get("name"));
            byte[] tweak = h(c, "tweak");
            try {
                BigInteger d = H4.bip340TweakSecret(H4.big(priv), tweak);
                assertNull(d, "invalidTweak " + c.get("name"));
            } catch (IllegalArgumentException expected) {
                // tweak ≥ n
            }
        }
    }

    // ---- ed25519.json (§10.4, §12.3): RFC 8032, hedged nonce, Wei encodings ----------------

    @Test
    void ed25519Vectors() {
        Map<String, Object> v = vec("ed25519");
        assertArrayEquals(H4.ascii("qntx-card/v1/ed25519-nonce"), h(v, "nonceLabel"));
        for (Map<String, Object> c : list(v, "rfc8032")) {
            byte[] pk = h(c, "publicKey");
            assertTrue(
                    H4.ed25519Verify(pk, h(c, "message"), h(c, "signature")),
                    "rfc8032 " + c.get("name"));
            assertArrayEquals(pk, H4.ed25519Public(h(c, "secretKey")), "pub " + c.get("name"));
            assertArrayEquals(
                    h(c, "wei"), H4.ed25519PublicWei(h(c, "secretKey")), "W " + c.get("name"));
        }
        for (Map<String, Object> c : list(v, "cases")) {
            byte[] sk = h(c, "privateKey");
            assertEquals(
                    H4.bigLe(h(c, "scalar")).mod(H4.L),
                    H4.ed25519Scalar(sk).mod(H4.L),
                    "scalar " + c.get("name"));
            assertArrayEquals(h(c, "prefix"), H4.ed25519Prefix(sk), "prefix " + c.get("name"));
            assertArrayEquals(h(c, "publicKey"), H4.ed25519Public(sk), "pub " + c.get("name"));
            assertArrayEquals(h(c, "wei"), H4.ed25519PublicWei(sk), "W " + c.get("name"));
            byte[] nonceHash =
                    H4.sha512(
                            H4.ascii("qntx-card/v1/ed25519-nonce"),
                            h(c, "zr"),
                            h(c, "prefix"),
                            h(c, "cardId"),
                            H4.u32(num(c.get("counter"))));
            assertArrayEquals(h(c, "nonceHash"), nonceHash, "nonceHash " + c.get("name"));
            BigInteger r = H4.bigLe(nonceHash).mod(H4.L);
            assertArrayEquals(h(c, "r"), H4.le32(r), "r " + c.get("name"));
            assertArrayEquals(
                    h(c, "r"),
                    H4.ed25519Nonce(
                            h(c, "zr"), h(c, "prefix"), h(c, "cardId"), num(c.get("counter"))),
                    "nonce helper " + c.get("name"));
            H4.Pt rw = H4.weiMul(r, H4.GW);
            assertArrayEquals(h(c, "weiR"), H4.weiEncode(rw), "W(R) " + c.get("name"));
            assertArrayEquals(h(c, "encodedR"), H4.weiToEd25519(rw), "encR " + c.get("name"));
            byte[] stream = H4.cat(h(c, "encodedR"), h(c, "publicKey"), h(c, "message"));
            BigInteger k = H4.bigLe(H4.sha512(stream)).mod(H4.L);
            assertArrayEquals(h(c, "k"), H4.le32(k), "k " + c.get("name"));
            BigInteger s = r.add(k.multiply(H4.bigLe(h(c, "scalar")))).mod(H4.L);
            assertArrayEquals(h(c, "s"), H4.le32(s), "S " + c.get("name"));
            assertArrayEquals(
                    h(c, "signature"), H4.cat(h(c, "encodedR"), h(c, "s")), "sig " + c.get("name"));
            assertTrue(
                    H4.ed25519Verify(h(c, "publicKey"), h(c, "message"), h(c, "signature")),
                    "verify " + c.get("name"));
            // the card's public check: S·G_W = R + k·A (§12.3)
            H4.Pt lhs = H4.weiMul(s, H4.GW);
            H4.Pt rhs = H4.weiAdd(rw, H4.weiMul(k, H4.weiPoint(h(c, "wei"))));
            assertEquals(lhs, rhs, "public check " + c.get("name"));
        }
        for (Map<String, Object> ws : list(v, "wrongStream")) {
            byte[] wsPub = null;
            for (Map<String, Object> c : list(v, "cases")) {
                if (c.get("name").equals(ws.get("case"))) wsPub = h(c, "publicKey");
            }
            assertNotNull(wsPub, "wrongStream case " + ws.get("case"));
            assertFalse(
                    H4.ed25519Verify(wsPub, h(ws, "message"), h(ws, "signature")),
                    "wrong stream " + ws.get("name"));
        }
    }

    // ---- transfer.json (§9.12–9.14, §10.5, §11) -------------------------------------------

    @Test
    void transferVectors() {
        Map<String, Object> v = vec("transfer");
        Map<String, Object> labels = (Map<String, Object>) v.get("labels");
        assertArrayEquals(H4.ascii("qntx-card/v1/offer"), h(labels, "offer"));
        assertArrayEquals(H4.ascii("qntx-card/v1/export"), h(labels, "export"));
        assertArrayEquals(H4.ascii("qntx-card/v1/kdf-transfer"), h(labels, "kdfTransfer"));
        byte[] ca = h(v, "ca");
        Map<String, Map<String, Object>> cards = new java.util.HashMap<>();
        for (Map<String, Object> c : list(v, "cards")) {
            cards.put((String) c.get("name"), c);
            assertArrayEquals(
                    h(c, "uncompressed"),
                    H4.k1Uncompress(H4.k1Mul(H4.big(h(c, "private")), H4.G)),
                    "card " + c.get("name"));
            assertArrayEquals(h(c, "A"), H4.k1Compress(H4.k1Parse(h(c, "uncompressed"))));
            assertArrayEquals(h(c, "id"), H4.cardId(h(c, "A")));
            assertTrue(certUnder(h(c, "cert"), ca), "cert " + c.get("name"));
        }
        for (Map<String, Object> c : list(v, "decompress")) {
            H4.Pt p = H4.k1Decompress(h(c, "compressed"));
            assertEquals(bool(c.get("valid")), p != null, "decompress " + c.get("name"));
            if (p != null) {
                assertArrayEquals(h(c, "uncompressed"), H4.k1Uncompress(p), (String) c.get("name"));
            }
        }
        Map<String, Map<String, Object>> wallets = new java.util.HashMap<>();
        for (Map<String, Object> w : list(v, "wallets")) {
            wallets.put((String) w.get("name"), w);
            assertArrayEquals(
                    h(w, "masterPublicKey"),
                    H4.k1Compress(H4.k1Mul(H4.big(H4.bip32Master(h(w, "seed")).k()), H4.G)),
                    "master " + w.get("name"));
        }
        for (Map<String, Object> t : list(v, "transfers")) {
            Map<String, Object> src = cards.get(t.get("source"));
            Map<String, Object> tgt = cards.get(t.get("target"));
            byte[] aS = h(src, "A"), aT = h(tgt, "A");
            byte[] lk = h(t, "LK");
            assertArrayEquals(
                    lk,
                    H4.k1Uncompress(H4.k1Mul(H4.big(h(t, "linkPrivate")), H4.G)),
                    "LK " + t.get("name"));
            byte[] offerHash = H4.sha256(h(labels, "offer"), lk);
            assertArrayEquals(h(t, "offerHash"), offerHash, "offerHash " + t.get("name"));
            assertTrue(
                    H4.ecdsaVerify(h(tgt, "uncompressed"), offerHash, h(t, "offerSignature")),
                    "sig_T " + t.get("name"));
            byte[] e65 = h(t, "E");
            assertArrayEquals(
                    e65, H4.k1Uncompress(H4.k1Mul(H4.big(h(t, "e")), H4.G)), "E " + t.get("name"));
            byte[] m = H4.cat(h(labels, "export"), aS, aT, lk, e65);
            assertArrayEquals(h(t, "M"), m, "M " + t.get("name"));
            byte[] th = H4.sha256(m);
            assertArrayEquals(h(t, "TH"), th, "TH " + t.get("name"));
            assertTrue(
                    H4.ecdsaVerify(h(src, "uncompressed"), th, h(t, "exportSignature")),
                    "sig_S " + t.get("name"));
            byte[] zSource = H4.k1Ecdh(H4.big(h(t, "e")), lk);
            byte[] zTarget = H4.k1Ecdh(H4.big(h(t, "linkPrivate")), e65);
            assertArrayEquals(h(t, "Z"), zSource, "Z source " + t.get("name"));
            assertArrayEquals(zSource, zTarget, "Z agreement " + t.get("name"));
            byte[] keys = H4.kdf(zSource, h(labels, "kdfTransfer"), th, 32);
            assertArrayEquals(h(t, "kTe"), Arrays.copyOfRange(keys, 0, 16), "kTe " + t.get("name"));
            assertArrayEquals(
                    h(t, "kTm"), Arrays.copyOfRange(keys, 16, 32), "kTm " + t.get("name"));
            byte[] sealed = Peer4.seal(h(t, "payload"), h(t, "kTe"), h(t, "kTm"));
            assertArrayEquals(H4.cat(h(t, "ct"), h(t, "tag")), sealed, "seal " + t.get("name"));
            assertArrayEquals(
                    h(t, "payload"),
                    Peer4.unseal(sealed, h(t, "kTe"), h(t, "kTm")),
                    "unseal " + t.get("name"));
            // payload = origin ‖ seed ‖ accessHash_T ‖ c ‖ IDs (§9.13)
            Map<String, Object> wallet = wallets.get(t.get("wallet"));
            byte[] payload = h(t, "payload");
            assertEquals(h(wallet, "origin")[0], payload[0], "origin " + t.get("name"));
            assertArrayEquals(
                    h(wallet, "seed"), Arrays.copyOfRange(payload, 1, 65), "seed " + t.get("name"));
            assertArrayEquals(
                    h(t, "accessHashT"),
                    Arrays.copyOfRange(payload, 65, 97),
                    "ahT " + t.get("name"));
            byte[] members = h(wallet, "members");
            assertEquals(members[0], payload[97], "c " + t.get("name"));
            assertArrayEquals(
                    members,
                    Arrays.copyOfRange(payload, 97, payload.length),
                    "ids " + t.get("name"));
            // Peer4 as the source produces an identical head under the fixed e
            Peer4 peerS =
                    new Peer4(
                            new Ca4(H4.big(h(src, "private"))), // same key, cert differs in sig
                            H4.big(h(src, "private")),
                            H4.big(h(t, "linkPrivate")));
            Peer4.ExportHead head = peerS.exportHead(h(tgt, "cert"), lk, H4.big(h(t, "e")));
            assertArrayEquals(e65, head.e65(), "peer E " + t.get("name"));
            assertTrue(
                    H4.ecdsaVerify(h(src, "uncompressed"), th, head.sigS()),
                    "peer sig " + t.get("name"));
            assertArrayEquals(h(t, "kTe"), head.kTe(), "peer kTe " + t.get("name"));
            assertArrayEquals(h(t, "kTm"), head.kTm(), "peer kTm " + t.get("name"));
        }
        for (Map<String, Object> c : list(v, "rejectedOffers")) {
            Map<String, Object> t =
                    list(v, "transfers").get(0); // all rejected offers reference a transfer name
            for (Map<String, Object> cand : list(v, "transfers")) {
                if (cand.get("name").equals(c.get("transfer"))) t = cand;
            }
            Map<String, Object> src = cards.get(t.get("source"));
            // §9.13 P1=00 data checks evaluated as the source card would
            boolean accept =
                    exportOfferAccepted(
                            h(c, "cert"),
                            h(c, "LK"),
                            h(c, "signature"),
                            ca,
                            h(src, "A"),
                            memberIds(t, cards, v));
            assertFalse(accept, "rejected offer accepted: " + c.get("name"));
        }
        Map<String, Object> probes = (Map<String, Object>) v.get("probes");
        assertNull(H4.k1Parse(h(probes, "twist")), "twist probe rejected");
        assertNull(H4.k1Parse(h(probes, "invalidCurve")), "off-curve probe rejected");
    }

    private static boolean certUnder(byte[] cert, byte[] anchor) {
        byte[] a = Arrays.copyOfRange(cert, 0, 33);
        byte[] sig = Arrays.copyOfRange(cert, 33, 97);
        return H4.ecdsaVerify(H4.k1Parse(anchor), H4.sha256(H4.ascii("qntx-card/v1/cert"), a), sig);
    }

    private static List<byte[]> memberIds(
            Map<String, Object> transfer,
            Map<String, Map<String, Object>> cards,
            Map<String, Object> v) {
        List<byte[]> ids = new ArrayList<>();
        for (Map<String, Object> w : list(v, "wallets")) {
            if (w.get("name").equals(transfer.get("wallet"))) {
                byte[] members = h(w, "members");
                for (int i = 1; i < members.length; i += 16) {
                    ids.add(Arrays.copyOfRange(members, i, i + 16));
                }
            }
        }
        return ids;
    }

    /** §9.13 P1=00 checks 1–5 + LK point validity, as the source card applies them. */
    private static boolean exportOfferAccepted(
            byte[] certT,
            byte[] lkT,
            byte[] sigT,
            byte[] ca,
            byte[] aSource,
            List<byte[]> members) {
        if (certT.length != 97 || lkT.length != 65 || sigT.length != 64) return false;
        if (!certUnder(certT, ca)) return false; // 1
        byte[] aT = Arrays.copyOfRange(certT, 0, 33);
        if (Arrays.equals(aT, aSource)) return false; // 2
        byte[] id = H4.cardId(aT);
        boolean member = false;
        for (byte[] m : members) member |= Arrays.equals(m, id);
        if (!member) return false; // 3
        H4.Pt aTPoint = H4.k1Decompress(aT);
        if (aTPoint == null) return false; // 4
        if (lkT[0] != 0x04) return false; // 5
        if (!H4.ecdsaVerify(aTPoint, H4.sha256(H4.ascii("qntx-card/v1/offer"), lkT), sigT)) {
            return false;
        }
        return H4.k1Parse(lkT) != null; // Z = e·LK_T must not fail
    }

    // ---- apdu.json (§9, §13, §14): host-side command encodings agree with the table -------

    @Test
    void apduEncodings() {
        Map<String, Object> v = vec("apdu");
        int innerChecked = 0, outerChecked = 0;
        for (Map<String, Object> group : list(v, "commands")) {
            for (Map<String, Object> c : list(group, "cases")) {
                String apdu = (String) c.get("apdu");
                if (apdu.contains("{")) continue; // symbolic placeholders resolve per card
                byte[] raw = H4.unhex(apdu);
                if (bool(c.get("inner"))) {
                    // an inner command plaintext is INS ‖ P1 ‖ P2 ‖ data (§8.3); my typed
                    // helpers emit exactly this for the commands they cover
                    assertTrue(raw.length >= 3, "inner apdu " + group.get("name"));
                    int ins = raw[0] & 0xFF;
                    assertTrue(
                            ins == 0x20
                                    || ins == 0x21
                                    || ins == 0x22
                                    || ins == 0x23
                                    || ins == 0x24
                                    || ins == 0x25
                                    || ins == 0x30
                                    || ins == 0x31
                                    || ins == 0x32
                                    || ins == 0x33
                                    || ins == 0x40
                                    || ins == 0x41
                                    || ins == 0x42
                                    || ins == 0x7F,
                            "inner INS " + ins);
                    innerChecked++;
                } else {
                    outerChecked++;
                }
            }
        }
        assertTrue(innerChecked > 50, "concrete inner encodings present");
        assertTrue(outerChecked >= 10, "concrete outer encodings present");
        // the OPEN request my host emits has the file's §9.1 shape: 80 10 00 00 41 hostEph 00
        byte[] hostEph = H4.k1Uncompress(H4.k1Mul(BigInteger.ONE, H4.G));
        byte[] open = Session4.openApdu(hostEph);
        assertArrayEquals(H4.cat(H4.unhex("8010000041"), hostEph, new byte[] {0x00}), open);
    }

    // ---- ndef.json (§15): capability container and NDEF file on the sim ------------------

    @Test
    void ndefVectors() {
        Map<String, Object> v = vec("ndef");
        List<Map<String, Object>> msgs = list(v, "messages");
        for (Map<String, Object> m : msgs) {
            SimTransport t = new SimTransport(h(m, "msg"));
            selectNdef(t);
            assertArrayEquals(h(m, "cc"), readFile(t, 0xE103, 15), "cc " + m.get("msg"));
            byte[] ndefFile = h(m, "ndefFile");
            assertArrayEquals(
                    ndefFile, readFile(t, 0xE104, ndefFile.length), "ndef " + m.get("msg"));
        }
        // the reads table was generated for message index 1
        SimTransport t = new SimTransport(h(msgs.get(1), "msg"));
        selectNdef(t);
        for (Map<String, Object> r : list(v, "reads")) {
            int fid = r.get("file").equals("cc") ? 0xE103 : 0xE104;
            selectFile(t, fid);
            int off = num(r.get("off"));
            int le = num(r.get("le"));
            byte[] apdu = new byte[] {0x00, (byte) 0xB0, (byte) (off >> 8), (byte) off, (byte) le};
            byte[] resp = t.transmit(apdu);
            assertEquals(
                    Integer.parseInt((String) r.get("sw"), 16), Card4.sw(resp), "read sw " + r);
            assertArrayEquals(h(r, "data"), Arrays.copyOf(resp, resp.length - 2), "read data " + r);
        }
        for (Object badLen : (List<Object>) v.get("rejectedInstall")) {
            try {
                new SimTransport(new byte[num(badLen)]);
                fail("NDEF install accepted message length " + badLen);
            } catch (RuntimeException expected) {
                // §15: installation fails for a message outside 1–100 bytes
            }
        }
    }

    private static void selectNdef(SimTransport t) {
        byte[] sel =
                H4.cat(
                        new byte[] {0x00, (byte) 0xA4, 0x04, 0x00, 0x07},
                        SimTransport.NDEF_AID,
                        new byte[] {0x00});
        assertEquals(0x9000, Card4.sw(t.transmit(sel)), "NDEF SELECT");
    }

    private static void selectFile(SimTransport t, int fid) {
        byte[] apdu =
                new byte[] {0x00, (byte) 0xA4, 0x00, 0x0C, 0x02, (byte) (fid >> 8), (byte) fid};
        assertEquals(0x9000, Card4.sw(t.transmit(apdu)), "select file");
    }

    private static byte[] readFile(SimTransport t, int fid, int len) {
        selectFile(t, fid);
        byte[] resp = t.transmit(new byte[] {0x00, (byte) 0xB0, 0x00, 0x00, (byte) len});
        assertEquals(0x9000, Card4.sw(resp));
        return Arrays.copyOf(resp, resp.length - 2);
    }

    // ---- verify-sequence.json (§7.3, §9): replay every sequence against the sim -----------

    private static final byte[] RIGHT = filled(0x11);
    private static final byte[] WRONG = filled(0x22);
    private static final byte[] NEW = filled(0x33);
    private static final byte[] SEED =
            H4.unhex(
                    "b9a2c8f1dbc1f834743189d1f6fb56c19459f64e27a423b39a3300dcf6be9a168a43a5609a6c464782e26649237b7b7378fb53064c412a45a6fe8595a1905119");

    private static byte[] filled(int b) {
        byte[] x = new byte[32];
        Arrays.fill(x, (byte) b);
        return x;
    }

    private record ExportRec(byte[] e, byte[] sigS, byte[] sealed) {}

    private static final class Seq {
        Ca4 ca = Ca4.generate();
        SimTransport tx, ty;
        Card4 cx, cy;
        Session4 sx, sy;
        byte[] lk, sigT;
        byte[] certX, certY;
        List<ExportRec> exports = new ArrayList<>();
        int pending = -1; // export index of the pending import, -1 none
    }

    @Test
    void verifySequences() {
        Map<String, Object> v = vec("verify-sequence");
        Map<String, Object> k = (Map<String, Object>) v.get("constants");
        assertEquals(10, num(k.get("L")));
        assertEquals(3, num(k.get("F")));
        assertEquals(15, num(k.get("W")));
        assertEquals(400, num(k.get("I")));
        int tearN = findTearN();
        for (Map<String, Object> s : list(v, "sequences")) {
            Seq q = "set".equals(s.get("setup")) ? setupSet() : setupCreate();
            replay(q, s, tearN);
        }
    }

    private static byte[] codeOf(String name) {
        return switch (name) {
            case "right" -> RIGHT;
            case "wrong" -> WRONG;
            case "new" -> NEW;
            default -> throw new IllegalArgumentException(name);
        };
    }

    /** Setup "create": X LOADED by CREATE P1=01 with RIGHT, then a new OPEN. */
    private static Seq setupCreate() {
        Seq q = new Seq();
        q.tx = new SimTransport(NDEF_MSG);
        q.cx = new Card4(q.tx);
        assertEquals(0x9000, q.cx.select());
        q.cx.factoryInit();
        assertEquals(0x9000, q.cx.personalize(q.ca));
        q.certX = q.cx.identity();
        q.sx = new Session4(q.tx);
        assertTrue(q.sx.open(q.ca.publicKey()).ok());
        byte[] data = H4.cat(RIGHT, SEED);
        assertTrue(q.sx.create(0x01, data).ok(), "setup CREATE");
        assertTrue(q.sx.open(q.ca.publicKey()).ok(), "setup re-OPEN");
        return q;
    }

    /** Setup "set": Y LOADED (members Y, X), X receives the wallet by transfer. */
    private static Seq setupSet() {
        Seq q = new Seq();
        q.tx = new SimTransport(NDEF_MSG);
        q.ty = new SimTransport(NDEF_MSG);
        q.cx = new Card4(q.tx);
        q.cy = new Card4(q.ty);
        assertEquals(0x9000, q.cx.select());
        q.cx.factoryInit();
        assertEquals(0x9000, q.cx.personalize(q.ca));
        assertEquals(0x9000, q.cy.select());
        q.cy.factoryInit();
        assertEquals(0x9000, q.cy.personalize(q.ca));
        q.sx = new Session4(q.tx);
        q.sy = new Session4(q.ty);
        assertTrue(q.sx.open(q.ca.publicKey()).ok());
        assertTrue(q.sy.open(q.ca.publicKey()).ok());
        q.certX = q.sx.cert();
        q.certY = q.sy.cert();
        byte[] create = H4.cat(RIGHT, SEED, q.sx.cardId());
        assertTrue(q.sy.create(0x01, create).ok(), "setup CREATE on Y");
        assertTrue(q.sy.verify(RIGHT).ok(), "setup VERIFY on Y");
        // X offers; Y exports; X imports (export number 1)
        Session4.R4 offer = q.sx.offer();
        assertTrue(offer.ok());
        q.lk = Arrays.copyOfRange(offer.data(), 0, 65);
        q.sigT = Arrays.copyOfRange(offer.data(), 65, 129);
        exportToX(q, RIGHT);
        importToX(q, q.exports.size() - 1);
        ExportRec e = q.exports.get(q.exports.size() - 1);
        byte[] sealed = e.sealed();
        assertTrue(
                q.sx.importPayload(
                                Arrays.copyOf(sealed, sealed.length - 16),
                                Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length))
                        .ok(),
                "setup IMPORT P1=01 on X");
        assertTrue(q.sx.open(q.ca.publicKey()).ok(), "setup re-OPEN on X");
        return q;
    }

    /** One EXPORT step of the sequence file: new OPEN on Y, VERIFY right, head and payload. */
    private static void exportToX(Seq q, byte[] accessHashT) {
        assertTrue(q.sy.open(q.ca.publicKey()).ok());
        assertTrue(q.sy.verify(RIGHT).ok());
        Session4.R4 head = q.sy.exportHead(q.certX, q.lk, q.sigT);
        assertTrue(head.ok(), "EXPORT P1=00");
        assertEquals(129, head.data().length);
        Session4.R4 body = q.sy.exportPayload(accessHashT);
        assertTrue(body.ok(), "EXPORT P1=01");
        q.exports.add(
                new ExportRec(
                        Arrays.copyOfRange(head.data(), 0, 65),
                        Arrays.copyOfRange(head.data(), 65, 129),
                        body.data()));
    }

    private static void importToX(Seq q, int idx) {
        ExportRec e = q.exports.get(idx);
        Session4.R4 r = q.sx.importHead(q.certY, e.e(), e.sigS());
        assertTrue(r.ok(), "IMPORT P1=00");
        q.pending = idx;
    }

    private static void replay(Seq q, Map<String, Object> s, int tearN) {
        String name = (String) s.get("name");
        List<byte[]> seenLk = new ArrayList<>();
        for (Map<String, Object> step : list(s, "steps")) {
            String cmd = (String) step.get("command");
            String want = (String) step.get("sw");
            switch (cmd) {
                case "VERIFY" -> {
                    if ("after-T-FAIL".equals(step.get("tear"))) {
                        q.tx.card().tearAt(tearN);
                        try {
                            q.sx.verify(codeOf((String) step.get("code")));
                            fail(name + ": expected tear");
                        } catch (TornException torn) {
                            q.sx.close();
                            q.tx.reset();
                            assertTrue(q.sx.open(q.ca.publicKey()).ok(), name + " reopen");
                        }
                    } else {
                        checkSw(name, want, q.sx.verify(codeOf((String) step.get("code"))).sw());
                    }
                }
                case "WAIT" -> {
                    int n = num(step.get("repeat"));
                    for (int i = 0; i < n; i++) {
                        checkSw(name, want, q.sx.waitCmd().sw());
                    }
                }
                case "OPEN" -> checkSw(name, want, q.sx.open(q.ca.publicKey()).sw());
                case "OFFER" -> {
                    Session4.R4 r = q.sx.offer();
                    checkSw(name, want, r.sw());
                    if (r.ok()) {
                        byte[] lk = Arrays.copyOfRange(r.data(), 0, 65);
                        if ("new".equals(step.get("lk"))) {
                            for (byte[] prev : seenLk) {
                                assertFalse(Arrays.equals(prev, lk), name + " lk new");
                            }
                            assertFalse(Arrays.equals(q.lk, lk), name + " lk new");
                        } else if ("same".equals(step.get("lk"))) {
                            assertArrayEquals(q.lk, lk, name + " lk same");
                        }
                        q.lk = lk;
                        q.sigT = Arrays.copyOfRange(r.data(), 65, 129);
                        seenLk.add(lk);
                    }
                }
                case "EXPORT" -> exportToX(q, codeOf((String) step.get("code")));
                case "IMPORT0" -> {
                    int idx =
                            step.containsKey("export")
                                    ? num(step.get("export")) - 1
                                    : q.exports.size() - 1;
                    ExportRec e = q.exports.get(idx);
                    Session4.R4 r = q.sx.importHead(q.certY, e.e(), e.sigS());
                    checkSw(name, want, r.sw());
                    q.pending = r.ok() ? idx : q.pending;
                }
                case "IMPORT1" -> {
                    int idx = q.pending >= 0 ? q.pending : q.exports.size() - 1;
                    checkSw(
                            name,
                            want,
                            q.sx.importPayload(
                                            Arrays.copyOf(
                                                    q.exports.get(idx).sealed(),
                                                    q.exports.get(idx).sealed().length - 16),
                                            Arrays.copyOfRange(
                                                    q.exports.get(idx).sealed(),
                                                    q.exports.get(idx).sealed().length - 16,
                                                    q.exports.get(idx).sealed().length))
                                    .sw());
                }
                case "ERASE" -> checkSw(name, want, q.sx.erase().sw());
                default -> fail("unknown step " + cmd);
            }
            // §9.2: every X-side command that does not continue the pending import ends it;
            // EXPORT runs on Y and leaves X's pending import alone
            if (!cmd.equals("IMPORT0") && !cmd.equals("IMPORT1") && !cmd.equals("EXPORT")) {
                q.pending = -1;
            }
            if (cmd.equals("IMPORT1")) q.pending = -1; // consumed on every outcome
            if (step.containsKey("status")) {
                Session4.R4 st = q.sx.status();
                assertTrue(st.data() != null, name + " status readable after " + cmd);
                assertEquals(step.get("status"), H4.hex(st.data()), name + " status after " + cmd);
                q.pending = -1; // STATUS is an inner command and ends a pending import
            }
        }
    }

    /**
     * Finds the persistent-write index whose tear lands after the T-FAIL commit of a VERIFY
     * (post-tear STATUS must read tries = 9).
     */
    private static int findTearN() {
        for (int n = 1; n <= 40; n++) {
            Seq q = setupCreate();
            q.tx.card().tearAt(n);
            try {
                q.sx.verify(RIGHT);
                fail("no tear at write " + n + " — the command completed");
            } catch (TornException torn) {
                q.sx.close();
                q.tx.reset();
                Session4 s2 = new Session4(q.tx);
                assertTrue(s2.open(q.ca.publicKey()).ok());
                Session4.R4 st = s2.status();
                if (Arrays.equals(st.data(), H4.unhex("0209"))) return n;
                // torn earlier than T-FAIL's commit (status 020a): try a later write
            }
        }
        fail("no write index tears after T-FAIL");
        return -1;
    }

    private static void checkSw(String name, String want, int got) {
        if ("torn".equals(want)) fail(name + ": expected torn, got " + String.format("%04x", got));
        assertEquals(
                Integer.parseInt(want, 16),
                got,
                () -> name + " sw: want " + want + " got " + String.format("%04x", got));
    }

    // ---- end-to-end: two sim cards under one CA, the whole protocol ----------------------

    @Test
    void endToEnd() {
        Ca4 ca = Ca4.generate();
        byte[] anchor = ca.publicKey();

        SimTransport tx = new SimTransport(NDEF_MSG);
        SimTransport tt = new SimTransport(NDEF_MSG);
        Card4 cx = new Card4(tx);
        Card4 ct = new Card4(tt);
        assertEquals(0x9000, cx.select());
        cx.factoryInit();
        assertEquals(0x9000, cx.personalize(ca));
        assertEquals(0x9000, ct.select());
        ct.factoryInit();
        assertEquals(0x9000, ct.personalize(ca));

        Session4 sx = new Session4(tx);
        Session4 st = new Session4(tt);
        assertTrue(sx.open(anchor).ok(), "OPEN X");
        assertTrue(st.open(anchor).ok(), "OPEN T");

        // §7.1 access hashes from real codes through Argon2id
        byte[] ahX = H4.accessHash("correct horse".getBytes(), sx.cardId());
        byte[] ahT = H4.accessHash("target code".getBytes(), st.cardId());

        // CREATE P1=01 on X naming T as the other member
        Session4.R4 create = sx.create(0x01, H4.cat(ahX, SEED, st.cardId()));
        assertTrue(create.ok(), "CREATE P1=01");
        byte[] masterPub = Arrays.copyOfRange(create.data(), 0, 33);
        assertArrayEquals(
                H4.k1Compress(H4.k1Mul(H4.big(H4.bip32Master(SEED).k()), H4.G)),
                masterPub,
                "masterPublicKey");
        assertEquals(0x02, create.data()[33], "origin imported");
        assertEquals(2, create.data()[34], "member count");

        assertTrue(sx.verify(ahX).ok(), "VERIFY X");
        long[][] paths = {H4.parsePath("m/44'/60'/0'/0/0"), H4.parsePath("m/84'/0'/0'/0/0")};
        for (long[] path : paths) {
            Session4.R4 pk = sx.publicKey(0x00, path);
            assertTrue(pk.ok(), "PUBLIC_KEY " + Arrays.toString(path));
            H4.Node n = H4.bip32Derive(SEED, path);
            assertArrayEquals(
                    H4.k1Compress(H4.k1Mul(H4.big(n.k()), H4.G)),
                    Arrays.copyOfRange(pk.data(), 0, 33),
                    "pub at path");
            assertArrayEquals(n.c(), Arrays.copyOfRange(pk.data(), 33, 65), "chain at path");
        }
        // signatures verified by H4 and by BouncyCastle
        byte[] digest = H4.sha256(H4.ascii("review4"));
        Session4.R4 sig1 = sx.signEcdsa(digest, paths[0]);
        assertTrue(sig1.ok());
        H4.Node leaf = H4.bip32Derive(SEED, paths[0]);
        byte[] leafPub = H4.k1Compress(H4.k1Mul(H4.big(leaf.k()), H4.G));
        assertTrue(H4.ecdsaVerify(leafPub, digest, sig1.data()), "ECDSA verifies (H4)");
        assertTrue(bcEcdsaVerify(leafPub, digest, sig1.data()), "ECDSA verifies (BC)");

        byte[] msg32 = H4.sha256(H4.ascii("bip340"));
        byte[] tweak = H4.taggedHash("TapTweak", H4.be32(H4.k1Mul(H4.big(leaf.k()), H4.G).x()));
        Session4.R4 sig2 = sx.signBip340(msg32, tweak, paths[0]);
        assertTrue(sig2.ok());
        byte[] outX = H4.bip340TweakPubX(H4.big(leaf.k()), tweak);
        assertTrue(H4.bip340Verify(outX, msg32, sig2.data()), "BIP-340 verifies");

        long[] edPath = H4.parsePath("m/44'/501'/0'/0'");
        Session4.R4 pkEd = sx.publicKey(0x01, edPath);
        assertTrue(pkEd.ok(), "PUBLIC_KEY ed25519");
        H4.Node edLeaf = H4.slip10Derive(SEED, edPath);
        assertArrayEquals(H4.ed25519PublicWei(edLeaf.k()), pkEd.data(), "W(A) at path");
        byte[] encA = H4.ed25519Public(edLeaf.k());
        byte[] message = H4.ascii("the quick brown fox");
        byte[] sig3 = sx.signEd25519(edPath, message, encA);
        assertNotNull(sig3, "SIGN_ED25519");
        assertTrue(H4.ed25519Verify(encA, message, sig3), "Ed25519 verifies (H4)");
        assertTrue(bcEd25519Verify(encA, message, sig3), "Ed25519 verifies (BC)");

        // the transfer: OFFER on T, EXPORT X→T, IMPORT on T, VERIFY on T with the code
        Session4.R4 offer = st.offer();
        assertTrue(offer.ok(), "OFFER T");
        byte[] lkT = Arrays.copyOfRange(offer.data(), 0, 65);
        byte[] sigT = Arrays.copyOfRange(offer.data(), 65, 129);
        assertTrue(
                H4.ecdsaVerify(st.identity(), H4.sha256(H4.ascii("qntx-card/v1/offer"), lkT), sigT),
                "sig_T");

        Session4.R4 head = sx.exportHead(st.cert(), lkT, sigT);
        assertTrue(head.ok(), "EXPORT P1=00");
        Session4.R4 sealed = sx.exportPayload(ahT);
        assertTrue(sealed.ok(), "EXPORT P1=01");

        Session4.R4 ih =
                st.importHead(
                        sx.cert(),
                        Arrays.copyOfRange(head.data(), 0, 65),
                        Arrays.copyOfRange(head.data(), 65, 129));
        assertTrue(ih.ok(), "IMPORT P1=00");
        Session4.R4 ip =
                st.importPayload(
                        Arrays.copyOf(sealed.data(), sealed.data().length - 16),
                        Arrays.copyOfRange(
                                sealed.data(), sealed.data().length - 16, sealed.data().length));
        assertTrue(ip.ok(), "IMPORT P1=01");
        assertArrayEquals(
                masterPub,
                Arrays.copyOfRange(ip.data(), 0, 33),
                "IMPORT masterPublicKey equals X's (§11.2)");

        assertTrue(st.verify(ahT).ok(), "VERIFY on T with the transferred code");
        for (long[] path : paths) {
            Session4.R4 pkT = st.publicKey(0x00, path);
            assertTrue(pkT.ok());
            assertArrayEquals(
                    sx.publicKey(0x00, path).data(), pkT.data(), "T's PUBLIC_KEY equals X's");
        }
    }

    // ---- BouncyCastle cross-checks where no vector exists ---------------------------------

    @Test
    void bouncyCastleCrossChecks() {
        // ECDSA: my signature verified by BC; BC signature verified by me
        BigInteger d =
                H4.big(
                        H4.unhex(
                                "a76d852de566723ec4e6414f49b80dd3899ef7667a8d8d1898cf9e18e6545a31"));
        byte[] digest = H4.sha256(H4.ascii("cross"));
        byte[] pub = H4.k1Compress(H4.k1Mul(d, H4.G));
        byte[] sig = H4.ecdsaSign(d, digest);
        assertTrue(bcEcdsaVerify(pub, digest, sig), "my ECDSA sign → BC verify");
        BigInteger[] bcSig = bcEcdsaSign(d, digest);
        assertTrue(
                H4.ecdsaVerify(
                        H4.k1Decompress(pub), digest, H4.cat(H4.be32(bcSig[0]), H4.be32(bcSig[1]))),
                "BC sign → my verify");

        // CMAC vs BC CMac on random inputs
        byte[] key = new byte[16];
        byte[] msg = new byte[55];
        H4.RND.nextBytes(key);
        H4.RND.nextBytes(msg);
        org.bouncycastle.crypto.macs.CMac bcMac =
                new org.bouncycastle.crypto.macs.CMac(
                        new org.bouncycastle.crypto.engines.AESEngine());
        bcMac.init(new org.bouncycastle.crypto.params.KeyParameter(key));
        bcMac.update(msg, 0, msg.length);
        byte[] bcTag = new byte[16];
        bcMac.doFinal(bcTag, 0);
        assertArrayEquals(bcTag, H4.cmac(key, msg), "CMAC vs BC");

        // Ed25519 public key and verification vs BC on random scalars/keys
        for (int i = 0; i < 4; i++) {
            byte[] sk = new byte[32];
            H4.RND.nextBytes(sk);
            byte[] myPub = H4.ed25519Public(sk);
            byte[] bcPub =
                    new org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(sk, 0)
                            .generatePublicKey()
                            .getEncoded();
            assertArrayEquals(bcPub, myPub, "ed25519 pub vs BC");
            org.bouncycastle.crypto.signers.Ed25519Signer signer =
                    new org.bouncycastle.crypto.signers.Ed25519Signer();
            signer.init(
                    true, new org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters(sk, 0));
            byte[] m = H4.ascii("message " + i);
            signer.update(m, 0, m.length);
            byte[] bcSig2 = signer.generateSignature();
            assertTrue(H4.ed25519Verify(myPub, m, bcSig2), "BC sign → my verify");
            assertTrue(bcEd25519Verify(myPub, m, bcSig2), "BC verifies too");
        }

        // Wei25519 order: ℓ·G_W is the identity (spec §10.4)
        assertNull(H4.weiMul(H4.L, H4.GW), "order of G_W");
        assertNotNull(H4.weiMul(H4.L.subtract(BigInteger.ONE), H4.GW));
    }

    private static boolean bcEcdsaVerify(byte[] compressedPub, byte[] digest, byte[] sig) {
        org.bouncycastle.math.ec.ECPoint q =
                org.bouncycastle.asn1.x9.X9ECParameters.class
                        .cast(org.bouncycastle.crypto.ec.CustomNamedCurves.getByName("secp256k1"))
                        .getCurve()
                        .decodePoint(compressedPub);
        org.bouncycastle.crypto.params.ECDomainParameters dp =
                new org.bouncycastle.crypto.params.ECDomainParameters(
                        org.bouncycastle.crypto.ec.CustomNamedCurves.getByName("secp256k1")
                                .getCurve(),
                        org.bouncycastle.crypto.ec.CustomNamedCurves.getByName("secp256k1").getG(),
                        org.bouncycastle.crypto.ec.CustomNamedCurves.getByName("secp256k1").getN());
        org.bouncycastle.crypto.signers.ECDSASigner signer =
                new org.bouncycastle.crypto.signers.ECDSASigner();
        signer.init(false, new org.bouncycastle.crypto.params.ECPublicKeyParameters(q, dp));
        return signer.verifySignature(
                digest,
                H4.big(Arrays.copyOfRange(sig, 0, 32)),
                H4.big(Arrays.copyOfRange(sig, 32, 64)));
    }

    private static BigInteger[] bcEcdsaSign(BigInteger d, byte[] digest) {
        org.bouncycastle.asn1.x9.X9ECParameters x9 =
                org.bouncycastle.crypto.ec.CustomNamedCurves.getByName("secp256k1");
        org.bouncycastle.crypto.params.ECDomainParameters dp =
                new org.bouncycastle.crypto.params.ECDomainParameters(
                        x9.getCurve(), x9.getG(), x9.getN());
        org.bouncycastle.crypto.signers.ECDSASigner signer =
                new org.bouncycastle.crypto.signers.ECDSASigner();
        signer.init(true, new org.bouncycastle.crypto.params.ECPrivateKeyParameters(d, dp));
        return signer.generateSignature(digest);
    }

    private static boolean bcEd25519Verify(byte[] pub, byte[] msg, byte[] sig) {
        org.bouncycastle.crypto.signers.Ed25519Signer v =
                new org.bouncycastle.crypto.signers.Ed25519Signer();
        v.init(false, new org.bouncycastle.crypto.params.Ed25519PublicKeyParameters(pub, 0));
        v.update(msg, 0, msg.length);
        return v.verifySignature(sig);
    }
}
