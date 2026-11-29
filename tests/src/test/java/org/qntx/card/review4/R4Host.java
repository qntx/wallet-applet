// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import com.fasterxml.jackson.jr.ob.JSON;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import javacard.framework.Applet;
import org.qntx.card.Internals;
import org.qntx.card.sim.TornException;

/**
 * Shared plumbing for the review4 host-regression drivers (handoff 18 A–F): the fixed vector
 * material, card/session setups on the own host (H4/Ca4/Card4/Session4/SimTransport) and the
 * persistent-image oracle used for tearing judgements. Every expected value comes from
 * spec/vectors, which §18 generates from the spec tables.
 */
final class R4Host {

    static final Path VECS = Path.of(System.getProperty("qntx.vectors", "spec/vectors"));
    static final byte[] NDEF_MSG = H4.unhex("d1010c5402656e716e74782063617264");
    static final byte[] WALLET_AID = SimTransport.WALLET_AID;
    static final byte[] SELECT_WALLET = SimTransport.SELECT_WALLET;

    static final BigInteger SECP_N = H4.N;
    static final BigInteger ED_L = H4.L;

    private R4Host() {}

    // ---- vectors -------------------------------------------------------------

    static Map<String, Object> vec(String name) {
        try {
            return JSON.std.mapFrom(Files.readAllBytes(VECS.resolve(name)));
        } catch (IOException e) {
            throw new IllegalStateException("cannot read " + name + " from " + VECS, e);
        }
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> list(Map<String, Object> m, String key) {
        return (List<Map<String, Object>>) m.get(key);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> obj(Map<String, Object> m, String key) {
        return (Map<String, Object>) m.get(key);
    }

    static byte[] h(Map<String, Object> m, String key) {
        return H4.unhex((String) m.get(key));
    }

    static int num(Object o) {
        return o instanceof Number n ? n.intValue() : Integer.parseInt(String.valueOf(o));
    }

    // ---- fixed material (spec vector values; "any fixed value" where the file says so) ---

    static byte[] accessHash() {
        return h(list(vec("access.json"), "valid").get(0), "accessHash");
    }

    static byte[] accessHashWrong() {
        return h(list(vec("access.json"), "valid").get(1), "accessHash");
    }

    static byte[] accessHashNew() {
        return h(list(vec("access.json"), "valid").get(2), "accessHash");
    }

    static byte[] entropy() {
        return H4.unhex("b1b2b3b4b5b6b7b8b9babbbcbdbebfb0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0");
    }

    static byte[] digest() {
        return H4.unhex("827134c09e1f154d7d0239e5b8f74ebb638b420eabea552628efc21198f6ca64");
    }

    static byte[] message() {
        return H4.unhex("f95466d086770e689964664219266fe5ed215c92ae20bab5c9d79addddedf8c0");
    }

    /** derivation.json templates.seed — its BIP-32 master is valid. */
    static byte[] seed() {
        return h(obj(vec("derivation.json"), "templates"), "seed");
    }

    static byte[] seedMasterPublicKey() {
        return h(obj(vec("derivation.json"), "templates"), "masterPublicKey");
    }

    static byte[] hostEph() {
        return h(vec("session.json"), "hostEph");
    }

    static BigInteger hostPrivate() {
        return new BigInteger(1, h(vec("session.json"), "hostPrivate"));
    }

    static BigInteger caPrivate() {
        return new BigInteger(1, h(list(vec("cert.json"), "cas").get(0), "private"));
    }

    static BigInteger ca2Private() {
        return new BigInteger(1, h(list(vec("cert.json"), "cas").get(1), "private"));
    }

    static byte[] caPublic() {
        return h(list(vec("cert.json"), "cas").get(0), "public");
    }

    /** cert.json's card2 certificate: valid under ca1 for a different identity. */
    static byte[] certOtherA() {
        for (Map<String, Object> v : list(vec("cert.json"), "verify")) {
            if ("card2-under-ca1".equals(v.get("name"))) {
                return h(v, "cert");
            }
        }
        throw new IllegalStateException("cert.json lacks card2-under-ca1");
    }

    /** Wire path m/44'/60'/0'/0/0 (the secp256k1 evm template). */
    static byte[] pathSecpEvm() {
        return H4.unhex("058000002c8000003c800000000000000000000000");
    }

    /** Wire path m/84'/0'/0' (hardened-leaf ECDSA case). */
    static byte[] pathSecpBip84() {
        return H4.unhex("03800000548000000080000000");
    }

    /** Wire path m/44'/501'/0'/0' (the ed25519 solana template). */
    static byte[] pathEdSolana() {
        return H4.unhex("048000002c800001f58000000080000000");
    }

    /** Wire path m/86'/0'/0'/0/0 (the bip86 template). */
    static byte[] pathSecpBip86() {
        return H4.unhex("0580000056800000008000000000000000");
    }

    static long[] parsePath(byte[] wire) {
        int d = wire[0] & 0xFF;
        long[] out = new long[d];
        for (int i = 0; i < d; i++) {
            out[i] =
                    ((long) (wire[1 + 4 * i] & 0xFF) << 24)
                            | ((long) (wire[2 + 4 * i] & 0xFF) << 16)
                            | ((long) (wire[3 + 4 * i] & 0xFF) << 8)
                            | (wire[4 + 4 * i] & 0xFF);
        }
        return out;
    }

    /** Compressed point 02 ‖ u256(5): a valid public key nobody knows a scalar for. */
    static byte[] badPointA() {
        byte[] a = new byte[33];
        a[0] = 2;
        a[32] = 5;
        return a;
    }

    /** apdu.json {tweak.bip86}: TaggedHash("TapTweak", x(P)) of the btc-bip86 template key. */
    static byte[] tweakBip86() {
        byte[] d = h(secpTemplate("btc-bip86"), "privateKey");
        byte[] p = H4.k1Compress(H4.k1Mul(H4.big(d), H4.G));
        return H4.taggedHash("TapTweak", Arrays.copyOfRange(p, 1, 33));
    }

    /** apdu.json {tweak.zeroKey}: n − d0' of the btc-bip86 template key (d0' + t ≡ 0 mod n). */
    static byte[] tweakZeroKey() {
        BigInteger d0 = H4.big(h(secpTemplate("btc-bip86"), "privateKey"));
        H4.Pt p = H4.k1Mul(d0, H4.G);
        BigInteger d = p.y().testBit(0) ? H4.N.subtract(d0) : d0;
        return H4.be32(H4.N.subtract(d).mod(H4.N));
    }

    private static Map<String, Object> secpTemplate(String name) {
        for (Map<String, Object> t : list(obj(vec("derivation.json"), "templates"), "secp256k1")) {
            if (name.equals(t.get("name"))) {
                return t;
            }
        }
        throw new IllegalStateException("derivation.json lacks secp256k1 " + name);
    }

    /** publicKey ‖ chainCode of the derivation.json evm template (m/44'/60'/0'/0/0). */
    static byte[] pkSecpEvm() {
        Map<String, Object> t = secpTemplate("evm");
        return H4.cat(h(t, "publicKey"), h(t, "chainCode"));
    }

    /** W(A) of the derivation.json solana template (m/44'/501'/0'/0'). */
    static byte[] pkEdSolana() {
        for (Map<String, Object> t : list(obj(vec("derivation.json"), "templates"), "ed25519")) {
            if ("solana".equals(t.get("name"))) {
                return h(t, "wei");
            }
        }
        throw new IllegalStateException("derivation.json lacks ed25519 solana");
    }

    // ---- card/session setups -----------------------------------------------------

    /** A card set under one CA: transport, card handle and (when opened) session. */
    static final class World {
        final Ca4 ca;
        final SimTransport tx = new SimTransport(NDEF_MSG);
        final Card4 card = new Card4(tx);
        Session4 s;
        Object tag; // scratch context for drivers (e.g. Tear4 pending imports)

        World() {
            this(Ca4.generate());
        }

        World(Ca4 ca) {
            this.ca = ca;
        }
    }

    private static Ca4 vectorCa;

    /** The spec-vector CA (cert.json) — the anchor every ConformanceMatrix4 card shares. */
    static Ca4 vectorCa() {
        if (vectorCa == null) vectorCa = new Ca4(caPrivate());
        return vectorCa;
    }

    /** SELECT + the §14.3 initialisation drive; leaves the card FACTORY. */
    static Card4 factory(Card4 card) {
        int sw = card.select();
        if (sw != 0x9000) {
            throw new IllegalStateException("SELECT: " + Integer.toHexString(sw));
        }
        card.factoryInit();
        return card;
    }

    /** A BLANK world: fresh card, personalised under the world CA. */
    static World blank() {
        return blank(Ca4.generate());
    }

    static World blank(Ca4 ca) {
        World w = new World(ca);
        factory(w.card);
        if (w.card.personalize(w.ca) != 0x9000) {
            throw new IllegalStateException("PERSONALIZE failed");
        }
        return w;
    }

    /** OPEN with a fresh host ephemeral; asserts the response verifies. */
    static Session4 open(World w) {
        w.s = new Session4(w.tx);
        Session4.R4 r = w.s.open(w.ca.publicKey());
        if (!r.ok()) {
            throw new IllegalStateException("OPEN: " + Integer.toHexString(r.sw()));
        }
        return w.s;
    }

    /** LOADED by CREATE P1 = 01 (accessHash ‖ seed ‖ others), then a fresh OPEN. */
    static World loaded(byte[]... others) {
        return loaded(Ca4.generate(), others);
    }

    static World loaded(Ca4 ca, byte[]... others) {
        World w = blank(ca);
        open(w);
        byte[] data = H4.cat(accessHash(), seed());
        for (byte[] o : others) data = H4.cat(data, o);
        Session4.R4 r = w.s.create(0x01, data);
        if (!r.ok()) {
            throw new IllegalStateException("CREATE: " + Integer.toHexString(r.sw()));
        }
        open(w);
        return w;
    }

    /** LOADED and verified in the current session. */
    static World verified(byte[]... others) {
        return verified(Ca4.generate(), others);
    }

    static World verified(Ca4 ca, byte[]... others) {
        World w = loaded(ca, others);
        Session4.R4 r = w.s.verify(accessHash());
        if (!r.ok()) {
            throw new IllegalStateException("VERIFY: " + Integer.toHexString(r.sw()));
        }
        return w;
    }

    /** The installed-but-uninitialised state: a transport before any GET_IDENTITY. */
    static World uninit() {
        return uninit(Ca4.generate());
    }

    static World uninit(Ca4 ca) {
        World w = new World(ca);
        int sw = w.card.select();
        if (sw != 0x9000) {
            throw new IllegalStateException("SELECT: " + Integer.toHexString(sw));
        }
        return w;
    }

    static int sw(byte[] rapdu) {
        return Card4.sw(rapdu);
    }

    // ---- persistent-image oracle (reflection only; §16.1) ------------------------

    /** A field-level snapshot of every persistent field of §4.2 plus the key objects. */
    static final class Image {
        byte[] state; // State.state[274]
        byte[] wrapKey; // Wallet.wrapKey getKey
        byte[] linkPrivate; // Transfer.linkPrivate getS
        byte[] linkPublic; // Transfer.linkPublic getW
        byte[] idPrivate; // Identity.idKey private getS
        byte[] idPublic; // Identity.idPublic getW
        byte[] caKey; // Identity.caKey getW
        byte[] peer0; // Transfer.peer[0] getW
        byte[] peer1; // Transfer.peer[1] getW
        byte[][] verifyKeys = new byte[4][]; // Ecdsa.verifyKeys getW

        /** Field names in §4.2 order; a changed-field diff reports these names. */
        static List<String> diff(Image a, Image b) {
            List<String> out = new java.util.ArrayList<>();
            if (!Arrays.equals(a.state, b.state)) out.add("state");
            if (!Arrays.equals(a.wrapKey, b.wrapKey)) out.add("wrapKey");
            if (!Arrays.equals(a.linkPrivate, b.linkPrivate)) out.add("linkPrivate");
            if (!Arrays.equals(a.linkPublic, b.linkPublic)) out.add("linkPublic");
            if (!Arrays.equals(a.idPrivate, b.idPrivate)) out.add("idPrivate");
            if (!Arrays.equals(a.idPublic, b.idPublic)) out.add("idPublic");
            if (!Arrays.equals(a.caKey, b.caKey)) out.add("caKey");
            if (!Arrays.equals(a.peer0, b.peer0)) out.add("peer0");
            if (!Arrays.equals(a.peer1, b.peer1)) out.add("peer1");
            for (int i = 0; i < 4; i++) {
                if (!Arrays.equals(a.verifyKeys[i], b.verifyKeys[i])) out.add("verifyKey" + i);
            }
            return out;
        }

        /** Which regions of the 274-byte state array changed, named per State offsets. */
        static List<String> stateDiff(byte[] a, byte[] b) {
            int[][] fields = {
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
            String[] names = {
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
            List<String> out = new java.util.ArrayList<>();
            for (int i = 0; i < names.length; i++) {
                if (!Arrays.equals(
                        Arrays.copyOfRange(a, fields[i][0], fields[i][1]),
                        Arrays.copyOfRange(b, fields[i][0], fields[i][1]))) {
                    out.add(names[i]);
                }
            }
            return out;
        }
    }

    /** Reads every persistent field of the wallet applet on {@code tx} into an {@link Image}. */
    static Image image(SimTransport tx) {
        Applet applet = tx.card().applet(WALLET_AID);
        Image im = new Image();
        im.state = Internals.stateArray(applet).clone();
        im.wrapKey = keyBytes(Internals.wrapKey(applet));
        Object transfer = get(applet, "transfer");
        im.linkPrivate = sBytes(key(transfer, "linkPrivate"));
        im.linkPublic = wBytes(key(transfer, "linkPublic"));
        javacard.security.ECPublicKey[] peer =
                (javacard.security.ECPublicKey[]) get(transfer, "peer");
        im.peer0 = wBytes(peer[0]);
        im.peer1 = wBytes(peer[1]);
        Object identity = Internals.identity(applet);
        javacard.security.KeyPair idKey = (javacard.security.KeyPair) get(identity, "idKey");
        im.idPrivate = sBytes(idKey.getPrivate());
        im.idPublic = wBytes(key(identity, "idPublic"));
        im.caKey = wBytes(key(identity, "caKey"));
        Object ecdsa = get(applet, "ecdsa");
        javacard.security.ECPublicKey[] vk =
                (javacard.security.ECPublicKey[]) get(ecdsa, "verifyKeys");
        for (int i = 0; i < 4; i++) {
            im.verifyKeys[i] = wBytes(vk[i]);
        }
        return im;
    }

    private static javacard.security.Key key(Object owner, String field) {
        return (javacard.security.Key) get(owner, field);
    }

    private static Object get(Object o, String field) {
        try {
            java.lang.reflect.Field f = o.getClass().getDeclaredField(field);
            f.setAccessible(true);
            return f.get(o);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(field, e);
        }
    }

    private static byte[] keyBytes(javacard.security.AESKey k) {
        try {
            byte[] out = new byte[16];
            k.getKey(out, (short) 0);
            return out;
        } catch (Exception e) {
            return null; // key not yet initialised (mid-init images)
        }
    }

    private static byte[] wBytes(javacard.security.Key k) {
        try {
            byte[] out = new byte[65];
            int n = ((javacard.security.ECPublicKey) k).getW(out, (short) 0);
            return Arrays.copyOf(out, n);
        } catch (Exception e) {
            return null;
        }
    }

    private static byte[] sBytes(javacard.security.Key k) {
        try {
            byte[] out = new byte[32];
            int n = ((javacard.security.ECPrivateKey) k).getS(out, (short) 0);
            return Arrays.copyOf(out, n);
        } catch (Exception e) {
            return null;
        }
    }

    /** Power up after a tear: {@code powerCycle}, SELECT, fresh OPEN. */
    static Session4 powerUp(World w, byte[] anchor) {
        w.tx.card().powerCycle();
        w.tx.transmit(SELECT_WALLET);
        w.s = new Session4(w.tx);
        Session4.R4 r = w.s.open(anchor);
        if (!r.ok()) {
            throw new IllegalStateException("powerUp OPEN: " + Integer.toHexString(r.sw()));
        }
        return w.s;
    }

    /** True when {@code code} throws {@link TornException}. */
    static boolean torn(Runnable r) {
        try {
            r.run();
            return false;
        } catch (TornException t) {
            return true;
        }
    }
}
