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
 * PoC-2 for finding R4-02: skipping the second {@code Cipher.doFinal} of {@code Session.wrap} — the
 * one encrypting the response plaintext — leaves the record's payload readable except for its first
 * block: the tag is computed over whatever bytes remain, so a passive observer sees the inner
 * plaintext (here the whole chain code of a PUBLIC_KEY response) under a valid tag.
 *
 * <p>After the rule-A fix the same fault is a {@code 6F00} with no record under both simulator key
 * semantics. Child-JVM run with the repository's {@code sites} weave; the parent asserts on the
 * child's {@code KEY=value} lines. Oracles are recomputed by the review4 host, never taken from the
 * applet's own output.
 */
final class RecordWrapPlaintextTest {

    private static final byte[] SEED =
            H4.unhex(
                    "b9a2c8f1dbc1f834743189d1f6fb56c19459f64e27a423b39a3300dcf6be9a168a43a5609a6c464782e26649237b7b7378fb53064c412a45a6fe8595a1905119");
    private static final byte[] ACCESS_HASH =
            H4.unhex("10410fb4438a9b3b7ca2e5f6a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1");
    private static final long[] PATH = {0x8000002CL, 0x80000000L, 0x80000000L}; // m/44'/0'/0'

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void skippedRecordEncryptIsRefused(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(RecordWrapPlaintextTest.class, "", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("true", v.get("CONTROL_TAG_OK"), r.out());
        assertEquals("false", v.get("CONTROL_CLEAR"), r.out());
        assertEquals("true", v.get("CONTROL_HOST_DECRYPT_OK"), r.out());
        assertEquals("6f00", v.get("SW_OUTER"), r.out());
        assertEquals("false", v.get("TAG_OK"), r.out());
        assertEquals("false", v.get("CLEAR"), r.out());
        assertEquals("false", v.get("HOST_DECRYPT_OK"), r.out());
    }

    public static void main(String[] args) {
        // the first full-message Cipher.doFinal of Session.wrap — the reEnc encryption of
        // buf[0..plen) after the two single-block IV computations (§8.4)
        Poc4.Site site =
                Poc4.site(
                        "org.qntx.card.Session",
                        "wrapBuffer",
                        "javacardx/crypto/Cipher",
                        "doFinal",
                        3);
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("SITE=" + site.key());
        System.out.println("SITE_TARGET=" + site.target());

        Ca4 ca = Ca4.generate();
        SimTransport tx = new SimTransport(H4.unhex("d1010c5402656e716e74782063617264"));
        Card4 card = new Card4(tx);
        card.select();
        card.factoryInit();
        card.personalize(ca);
        Session4 s = new Session4(tx);
        s.open(ca.publicKey());
        Session4.R4 create = s.create(0x01, H4.cat(ACCESS_HASH, SEED));
        System.out.println("SETUP_CREATE_SW=" + String.format("%04x", create.sw()));

        // the inner command and its expected plaintext response (§9.8: K(33) ‖ c(32))
        byte[] inner = H4.cat(new byte[] {0x30, 0x00, 0x00}, H4.pathWire(PATH));
        H4.Node n = H4.bip32Derive(SEED, PATH);
        byte[] plain =
                H4.cat(H4.k1Compress(H4.k1Mul(H4.big(n.k()), H4.G)), n.c(), H4.unhex("9000"));

        // control: the same PUBLIC_KEY without a fault — the record is not readable
        int cctr = s.ctr();
        byte[] control = s.rawTransmit(inner);
        byte[] cbody = Arrays.copyOf(control, control.length - 2);
        int cct = cbody.length - 8;
        System.out.println(
                "CONTROL_TAG_OK="
                        + Arrays.equals(
                                Arrays.copyOfRange(cbody, cct, cbody.length),
                                Arrays.copyOf(
                                        H4.cmac(
                                                s.krm(),
                                                H4.cat(H4.u16(cctr), Arrays.copyOf(cbody, cct))),
                                        8)));
        System.out.println(
                "CONTROL_CLEAR="
                        + Arrays.equals(
                                Arrays.copyOfRange(cbody, 16, Math.min(67, cbody.length)),
                                Arrays.copyOfRange(plain, 16, 67)));
        System.out.println(
                "CONTROL_HOST_DECRYPT_OK="
                        + (Session4.unwrapRecord(s.kre(), s.krm(), cctr, cbody) != null));

        // the fault: the response's encrypting doFinal is skipped once
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        int ctr = s.ctr();
        byte[] raw = s.rawTransmit(inner);
        int sw = Card4.sw(raw);
        byte[] body = Arrays.copyOf(raw, raw.length - 2);
        int ctLen = body.length - 8;
        System.out.println("SW_OUTER=" + String.format("%04x", sw));
        System.out.println("RECORD=" + H4.hex(raw));
        if (ctLen >= 0) {
            byte[] tag = Arrays.copyOfRange(body, ctLen, body.length);
            byte[] wantTag =
                    Arrays.copyOf(
                            H4.cmac(s.krm(), H4.cat(H4.u16(ctr), Arrays.copyOf(body, ctLen))), 8);
            System.out.println("TAG_OK=" + Arrays.equals(tag, wantTag));
            System.out.println(
                    "CLEAR="
                            + (ctLen >= 67
                                    && Arrays.equals(
                                            Arrays.copyOfRange(body, 16, 67),
                                            Arrays.copyOfRange(plain, 16, 67))));
        } else {
            System.out.println("TAG_OK=false");
            System.out.println("CLEAR=false");
        }
        System.out.println(
                "HOST_DECRYPT_OK=" + (Session4.unwrapRecord(s.kre(), s.krm(), ctr, body) != null));
    }
}
