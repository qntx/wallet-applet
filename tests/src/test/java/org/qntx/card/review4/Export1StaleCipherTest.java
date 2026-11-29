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
 * PoC-4 for finding R4-03 (mechanism only): skipping the {@code Cipher.init} of {@code
 * Transfer.export1} leaves the shared AES-CBC engine in the state the last command left it —
 * VERIFY's decrypt under {@code kEnc} of §10.1 — so the exported payload ciphertext is produced
 * under the wrong key with no detection and outer status 9000.
 *
 * <p>After the rule-A fix the same fault is refused with {@code 6F00} under both simulator key
 * semantics. The simulator captures the key material at {@code init}, so the unfixed ciphertext is
 * {@code CBC⁻¹(kEnc_v, M2(payload))}; on a platform that reads the key object's current content at
 * {@code doFinal}, the same fault instead throws {@code UNINITIALIZED_KEY} because {@code
 * wipeScratch} random-overwrites and clears {@code kEnc} after every command. Child-JVM run with
 * the repository's {@code sites} weave; the parent asserts on the child's {@code KEY=value} lines.
 * Oracles are recomputed by the review4 host ({@code wrapKey} is read out of the card object by
 * reflection for the kEnc oracle only).
 */
final class Export1StaleCipherTest {

    private static final byte[] SEED =
            H4.unhex(
                    "b9a2c8f1dbc1f834743189d1f6fb56c19459f64e27a423b39a3300dcf6be9a168a43a5609a6c464782e26649237b7b7378fb53064c412a45a6fe8595a1905119");
    private static final byte[] ACCESS_HASH =
            H4.unhex("10410fb4438a9b3b7ca2e5f6a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1");
    private static final byte[] ACCESS_HASH_T =
            H4.unhex("20f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3");

    @ParameterizedTest
    @ValueSource(strings = {"copy", "read"})
    void skippedCipherInitIsRefused(String semantics) throws Exception {
        Poc4.ChildOut r = Poc4.child(Export1StaleCipherTest.class, "", semantics);
        Poc4.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        assertEquals("true", v.get("CONTROL_CT_UNDER_KTE"), r.out());
        assertEquals("6f00", v.get("SW"), r.out());
        org.junit.jupiter.api.Assertions.assertFalse(v.containsKey("CT"), r.out());
        org.junit.jupiter.api.Assertions.assertFalse(v.containsKey("CT_UNDER_KTE"), r.out());
    }

    public static void main(String[] args) {
        // the Cipher.init of Transfer.export1 — the pending export's K_te engine setup (§9.13)
        Poc4.Site site =
                Poc4.site(
                        "org.qntx.card.Transfer", "export1", "javacardx/crypto/Cipher", "init", 1);
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("SITE=" + site.key());
        System.out.println("SITE_TARGET=" + site.target());

        // control: a legitimate export without a fault seals under K_te
        run(false, null);
        // the fault: the same export under one skipped Cipher.init
        run(true, site);
    }

    private static void run(boolean fault, Poc4.Site site) {
        String p = fault ? "" : "CONTROL_";
        Ca4 ca = Ca4.generate();
        Peer4 target = Peer4.generate(ca);
        SimTransport tx = new SimTransport(H4.unhex("d1010c5402656e716e74782063617264"));
        Card4 card = new Card4(tx);
        card.select();
        card.factoryInit();
        card.personalize(ca);
        Session4 s = new Session4(tx);
        s.open(ca.publicKey());
        // LOADED and verified, naming the peer as the second member (§11.1)
        Session4.R4 create = s.create(0x01, H4.cat(ACCESS_HASH, SEED, target.cardId()));
        Session4.R4 verify = s.verify(ACCESS_HASH);
        System.out.println(p + "SETUP_CREATE_SW=" + String.format("%04x", create.sw()));
        System.out.println(p + "SETUP_VERIFY_SW=" + String.format("%04x", verify.sw()));

        byte[] offer = target.offer();
        Session4.R4 head =
                s.exportHead(
                        target.cert(),
                        Arrays.copyOfRange(offer, 0, 65),
                        Arrays.copyOfRange(offer, 65, 129));
        System.out.println(p + "EXPORT0_SW=" + String.format("%04x", head.sw()));
        if (!head.ok()) return;

        if (fault) Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        Session4.R4 sealed = s.exportPayload(ACCESS_HASH_T);
        System.out.println(p + "SW=" + String.format("%04x", sealed.sw()));
        if (!sealed.ok()) return;
        byte[] ct = Arrays.copyOf(sealed.data(), sealed.data().length - 16);
        byte[] tag =
                Arrays.copyOfRange(sealed.data(), sealed.data().length - 16, sealed.data().length);
        System.out.println(p + "CT=" + H4.hex(ct));
        System.out.println(p + "TAG=" + H4.hex(tag));

        // the transfer keys the target derives from E and its link key (§9.14 P1 = 00)
        byte[] keys = target.importKeys(s.identity(), Arrays.copyOfRange(head.data(), 0, 65));
        byte[] kTe = Arrays.copyOfRange(keys, 0, 16);
        byte[] kTm = Arrays.copyOfRange(keys, 16, 32);
        // the payload the card claims to have sealed (§9.13 P1 = 01)
        byte[] payload =
                H4.cat(
                        new byte[] {0x02},
                        SEED,
                        ACCESS_HASH_T,
                        new byte[] {0x02},
                        s.cardId(),
                        target.cardId());
        byte[] padded = H4.m2(payload);
        System.out.println(
                p + "CT_UNDER_KTE=" + Arrays.equals(ct, H4.cbc(kTe, new byte[16], padded, true)));
        // the tag is over whatever ciphertext was emitted — it validates either way
        System.out.println(p + "TAG_OK=" + Arrays.equals(tag, H4.cmac(kTm, ct)));

        // the kEnc oracle: kEnc_v = KDF108(wrapKey, "qntx-card/v1/wrap", accessHash)[0..16)
        // with wrapKey read off the card object — oracle only (§10.1)
        byte[] wrapKey = new byte[16];
        try {
            Object applet = tx.card().applet(SimTransport.WALLET_AID);
            Object wallet = Poc4.field(applet, "wallet");
            ((javacard.security.AESKey) Poc4.field(wallet, "wrapKey")).getKey(wrapKey, (short) 0);
        } catch (RuntimeException e) {
            System.out.println(p + "WRAPKEY_ERROR=" + e);
        }
        byte[] kEnc = Arrays.copyOf(H4.wrapKeys(wrapKey, ACCESS_HASH), 16);
        System.out.println(
                p
                        + "CT_IS_DEC_KENC="
                        + Arrays.equals(ct, H4.cbc(kEnc, new byte[16], padded, false)));
        byte[] zeros = new byte[16];
        System.out.println(
                p
                        + "CT_IS_DEC_ZERO="
                        + Arrays.equals(ct, H4.cbc(zeros, new byte[16], padded, false)));
        System.out.println(
                p
                        + "CT_IS_ENC_ZERO="
                        + Arrays.equals(ct, H4.cbc(zeros, new byte[16], padded, true)));
    }
}
