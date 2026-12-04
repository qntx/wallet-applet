// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Fault;

/**
 * PoC-5 for finding R4-05 (mechanism only): {@code Session.open} calls {@code teardown()} first;
 * when a session was already open, teardown randomises the four session AES keys, runs {@code
 * initEngines()} on those replacement keys and then clears the key objects; OPEN then derives,
 * {@code setKey}×4, reads back (O6) and runs {@code initEngines()} again. Skipping the {@code
 * reEnc.init(kre, MODE_ENCRYPT)} of that SECOND initEngines — i.e. the final one of an OPEN issued
 * while a session is open — leaves {@code reEnc} armed on teardown's replacement key while {@code
 * rm} keeps the real K_rm on a copy-at-init platform. Rule A's duplicated response encryption
 * detects that mismatch and no record leaves the card. Under read-current-key semantics the skipped
 * re-init is benign because the first engine re-reads the same current key object; the zero-key
 * oracle must fail in either semantics.
 */
final class SessionEngineInitTest {

    private static final byte[] SEED =
            H4.unhex(
                    "b9a2c8f1dbc1f834743189d1f6fb56c19459f64e27a423b39a3300dcf6be9a168a43a5609a6c464782e26649237b7b7378fb53064c412a45a6fe8595a1905119");
    private static final byte[] CODE = H4.ascii("poc5-access-code-01");
    private static final java.math.BigInteger EPH =
            new java.math.BigInteger(
                    "113f2998603ce32f4d7a5b0f3012a2bcc00000001e9c8f7d6e5a4b3c2d1e0f01", 16);
    private static final java.math.BigInteger CA_D =
            new java.math.BigInteger(
                    "5d25a94d521e7a22994f5c15c6f90a9a2a7d8b5f6d1ff0c4a41d99e0f5e42a01", 16);
    private static final long[] PATH = {0x8000002cL, 0x80000000L, 0x80000000L};

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void skippedEngineInitReleasesNoRecord(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(SessionEngineInitTest.class, "", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("true", v.get("CONTROL_VERIFY_HOST_DECRYPT_OK"), r.out());
        assertEquals("false", v.get("CONTROL_VERIFY_ZERO_DECRYPT_OK"), r.out());
        assertEquals("9000", v.get("OPEN_SW"), r.out());
        if (semantics.equals("copy")) {
            assertEquals("6f00", v.get("VERIFY_SW_OUTER"), r.out());
            assertEquals("false", v.get("VERIFY_TAG_OK"), r.out());
            assertEquals("false", v.get("VERIFY_HOST_DECRYPT_OK"), r.out());
        } else {
            // read-current-key semantics re-read the same kre object: a skipped re-init
            // with an unchanged mode is benign, so correctness — not a mismatch — is the
            // observable outcome. The zero-key oracle must still fail.
            assertEquals("9000", v.get("VERIFY_SW_OUTER"), r.out());
            assertEquals("true", v.get("VERIFY_TAG_OK"), r.out());
            assertEquals("true", v.get("VERIFY_HOST_DECRYPT_OK"), r.out());
        }
        assertEquals("false", v.get("VERIFY_ZERO_DECRYPT_OK"), r.out());
        assertEquals("false", v.get("PUBKEY_ZERO_DECRYPT_OK"), r.out());
        org.junit.jupiter.api.Assertions.assertFalse(
                v.containsKey("PUBKEY_ZERO_EQ_EXPECTED"), r.out());
    }

    public static void main(String[] args) throws Exception {
        Poc4.Site reInit =
                siteAfterField(
                        "org.qntx.card.Session",
                        "initEngines",
                        "reEnc",
                        "javacardx/crypto/Cipher",
                        "init");
        Poc4.Site cmInit =
                siteAfterField(
                        "org.qntx.card.Session",
                        "initEngines",
                        "cm",
                        "javacard/security/Signature",
                        "init");
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("SITE=" + reInit.key());
        System.out.println("SITE_TARGET=" + reInit.target());
        System.out.println("SITE_CM=" + cmInit.key());

        // counting pass: how often does the reEnc-init site run during a second OPEN?
        int nth = countDuringSecondOpen(reInit.key());
        System.out.println("SITE_NTH=" + nth);

        run("CONTROL_", null, 0, false);
        run("", reInit, nth, false);
        // evidence-only probe: skip the cm.init of the same initEngines — does a record
        // tagged under CMAC(0^16) get accepted? (no test asserts it)
        run("CMSKIP_", cmInit, nth, true);
    }

    /** Occurrences of {@code siteKey} during the second OPEN — its final initEngines. */
    private static int countDuringSecondOpen(String siteKey) throws Exception {
        Ctx c = setup();
        Fault.reset();
        // Fault.site() early-returns unless active; arm a site key that never executes so
        // every woven guard counts without any instruction being faulted
        Fault.armSite("counting-dummy", 1, Fault.SITE_SKIP);
        c.s.open(c.ca.publicKey(), EPH);
        Map<String, Integer> counts = Fault.siteCounts();
        return counts.getOrDefault(siteKey, 0);
    }

    private record Ctx(Ca4 ca, SimTransport tx, Card4 card, Session4 s, byte[] ah) {}

    /** Fresh card, personalised under the fixed CA, session 1 open with a created wallet. */
    private static Ctx setup() {
        Ca4 ca = new Ca4(CA_D);
        SimTransport tx = new SimTransport(H4.unhex("d1010c5402656e716e74782063617264"));
        Card4 card = new Card4(tx);
        card.select();
        card.factoryInit();
        card.personalize(ca);
        byte[] ah = H4.accessHash(CODE, card.cardId());
        Session4 s = new Session4(tx);
        s.open(ca.publicKey(), EPH);
        Session4.R4 create = s.create(1, H4.cat(ah, SEED));
        System.out.println("SETUP_CREATE_SW=" + String.format("%04x", create.sw()));
        return new Ctx(ca, tx, card, s, ah);
    }

    /**
     * OPEN #2 over a live session, optionally with the {@code nth} execution of {@code site}
     * skipped — then VERIFY(h) and PUBLIC_KEY sent as raw records and unwrapped by hand.
     */
    private static void run(String p, Poc4.Site site, int nth, boolean evidenceOnly) {
        Ctx c = setup();
        if (site != null) Fault.armSite(site.key(), nth, Fault.SITE_SKIP);
        Session4.R4 open = c.s.open(c.ca.publicKey(), EPH);
        System.out.println(p + "OPEN_SW=" + String.format("%04x", open.sw()));
        System.out.println(p + "OPEN_SIG_OK=" + open.ok());
        byte[] zero = new byte[16];
        for (String[] step : new String[][] {{"VERIFY", "220000"}, {"PUBKEY", "300000"}}) {
            byte[] inner =
                    step[0].equals("VERIFY")
                            ? H4.cat(H4.unhex(step[1]), c.ah)
                            : H4.cat(H4.unhex(step[1]), H4.pathWire(PATH));
            int ctr = c.s.ctr();
            byte[] rapdu;
            int sw;
            if (!c.s.isOpen()) {
                rapdu = new byte[2];
                sw = -1;
            } else {
                rapdu = c.s.rawTransmit(inner);
                sw = Card4.sw(rapdu);
            }
            byte[] body = Arrays.copyOf(rapdu, rapdu.length - 2);
            byte[] ct = body.length >= 8 ? Arrays.copyOf(body, body.length - 8) : new byte[0];
            byte[] tag =
                    body.length >= 8
                            ? Arrays.copyOfRange(body, body.length - 8, body.length)
                            : null;
            byte[] plain = Session4.unwrapRecord(c.s.kre(), c.s.krm(), ctr, body);
            byte[] zplain = Session4.unwrapRecord(zero, c.s.krm(), ctr, body);
            System.out.println(p + step[0] + "_SW_OUTER=" + String.format("%04x", sw));
            System.out.println(
                    p
                            + step[0]
                            + "_TAG_OK="
                            + (tag != null
                                    && Arrays.equals(
                                            tag,
                                            Arrays.copyOf(
                                                    H4.cmac(c.s.krm(), H4.cat(H4.u16(ctr), ct)),
                                                    8))));
            System.out.println(p + step[0] + "_HOST_DECRYPT_OK=" + (plain != null));
            // a record decrypts under the zero key with valid M2 padding by chance about once in
            // 256 tries; a release is a well-formed response plaintext of this command — status
            // 9000 and the command's response length (WalletInfo 35 + 16c, PUBLIC_KEY 65) —
            // which an accidental padding match produces with probability about 2^-24
            boolean zeroShaped =
                    zplain != null
                            && zplain.length >= 2
                            && zplain[zplain.length - 2] == (byte) 0x90
                            && zplain[zplain.length - 1] == 0x00
                            && (step[0].equals("VERIFY")
                                    ? zplain.length == 53
                                            || zplain.length == 69
                                            || zplain.length == 85
                                    : zplain.length == 67);
            System.out.println(p + step[0] + "_ZERO_DECRYPT_OK=" + zeroShaped);
            if (zplain != null) {
                System.out.println(p + step[0] + "_ZERO_PLAINTEXT=" + H4.hex(zplain));
            }
            if (step[0].equals("PUBKEY") && zplain != null) {
                H4.Node n = H4.bip32Derive(SEED, PATH);
                byte[] k = H4.k1Compress(H4.k1Mul(H4.big(n.k()), H4.G));
                byte[] expected = H4.cat(k, n.c(), H4.unhex("9000"));
                System.out.println(
                        p + "PUBKEY_ZERO_EQ_EXPECTED=" + Arrays.equals(zplain, expected));
            }
        }
    }

    /**
     * The invoke of {@code owner.name} in {@code binaryName.method} whose receiver is the {@code
     * getfield} of {@code field} — resolves receiver-selected init sites. The receiver is the first
     * getfield after a statement boundary (a preceding invoke/branch/store/label); later getfields
     * in the same expression are invoke arguments.
     */
    private static Poc4.Site siteAfterField(
            String binaryName, String method, String field, String owner, String name) {
        String resource = binaryName.replace('.', '/') + ".class";
        byte[] bytes;
        try (var in = Poc4.class.getClassLoader().getResourceAsStream(resource)) {
            bytes = in.readAllBytes();
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        String simple = binaryName.substring(binaryName.lastIndexOf('.') + 1);
        var model = java.lang.classfile.ClassFile.of().parse(bytes);
        for (var m : model.methods()) {
            if (!m.methodName().stringValue().equals(method)) continue;
            int invokes = 0;
            String receiver = null;
            for (var el : m.code().orElseThrow().elementList()) {
                if (el instanceof java.lang.classfile.instruction.FieldInstruction f) {
                    if (receiver == null && f.opcode() == java.lang.classfile.Opcode.GETFIELD) {
                        receiver = f.field().name().stringValue();
                    }
                    continue;
                }
                if (el instanceof java.lang.classfile.instruction.InvokeInstruction inv) {
                    invokes++;
                    if (field.equals(receiver)
                            && inv.method().owner().name().stringValue().equals(owner)
                            && inv.method().name().stringValue().equals(name)) {
                        return new Poc4.Site(
                                simple + "." + method + "#i" + invokes,
                                owner,
                                name,
                                inv.method().type().stringValue());
                    }
                    receiver = null;
                    continue;
                }
                if (el instanceof java.lang.classfile.instruction.BranchInstruction
                        || el instanceof java.lang.classfile.instruction.ReturnInstruction
                        || el instanceof java.lang.classfile.instruction.ThrowInstruction
                        || el instanceof java.lang.classfile.instruction.StoreInstruction) {
                    receiver = null;
                }
            }
        }
        throw new IllegalStateException("no " + owner + "." + name + " after field " + field);
    }
}
