// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Fault;

/**
 * PoC-1 for finding R4-01: a skipped {@code MessageDigest.update} — the one feeding {@code t_aux}
 * into the BIP-340 nonce hash — leaves the nonce of SIGN_BIP340 computable by anyone observing the
 * signature ({@code k_pub = int(TaggedHash("BIP0340/nonce", x(Q) ‖ m)) mod n}), which releases the
 * tweaked leaf key and, by public BIP-32 derivation, the parent key. The card's self-verification
 * does not notice: the signature is valid.
 *
 * <p>After rule C the same skipped update is refused: the second nonce derivation, which loads
 * {@code t_aux} itself, disagrees before any signature exists. The scenario runs in a child JVM
 * because the {@code sites} weave is not part of the normal {@code :tests:test} run. Oracles are
 * recomputed by the review4 host (H4), never taken from the applet's own output.
 */
final class Bip340PublicNonceTest {

    private static final byte[] SEED =
            H4.unhex(
                    "b9a2c8f1dbc1f834743189d1f6fb56c19459f64e27a423b39a3300dcf6be9a168a43a5609a6c464782e26649237b7b7378fb53064c412a45a6fe8595a1905119");
    private static final byte[] ACCESS_HASH =
            H4.unhex("10410fb4438a9b3b7ca2e5f6a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1");
    private static final byte[] MSG = H4.sha256(H4.ascii("review4-poc1"));
    private static final long[] PATH = {0x80000056L, 0}; // m/86'/0 — a non-hardened leaf

    @Test
    void skippedNonceInputReleasesTheKeys() throws Exception {
        Poc4.ChildOut r = Poc4.child(Bip340PublicNonceTest.class, ";dsa=Bip340");
        Poc4.saveEvidence(getClass().getSimpleName(), r.out());
        Map<String, String> v = r.values();
        assertEquals(0, r.exit(), r.out());
        // control: two unfaulted signatures, both valid, differing, not the public nonce
        assertEquals("true", v.get("CONTROL_SIG1_VALID"), r.out());
        assertEquals("true", v.get("CONTROL_SIG2_VALID"), r.out());
        assertEquals("true", v.get("CONTROL_SIGS_DIFFER"), r.out());
        assertEquals("false", v.get("CONTROL_RX_EQ_KPUB"), r.out());
        // the same fault now ends in 6F00 before a byte of signature exists
        assertEquals("6f00", v.get("SW"), r.out());
        assertEquals("<no data>", v.get("SIG"), r.out());
        assertEquals("6f00", v.get("XOR_SW"), r.out());
        assertEquals(null, v.get("SIG_VALID"), r.out());
        assertEquals(null, v.get("RX_EQ_KPUB"), r.out());
    }

    public static void main(String[] args) {
        // the MessageDigest.update feeding t_aux = h[64..96) into the nonce hash: the first
        // update after the second Bip340.tagged call (§12.2 nonce input t ‖ x(Q) ‖ m)
        Poc4.Site site =
                Poc4.siteAfter(
                        "org.qntx.card.Bip340",
                        "sign",
                        "org/qntx/card/Bip340",
                        "tagged",
                        2,
                        "javacard/security/MessageDigest",
                        "update");
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("SITE=" + site.key());
        System.out.println("SITE_TARGET=" + site.target());

        // card setup: SELECT, factory init, PERSONALIZE under Ca4, OPEN, CREATE with S
        Ca4 ca = Ca4.generate();
        SimTransport tx = new SimTransport(ndef());
        Card4 card = new Card4(tx);
        card.select();
        card.factoryInit();
        card.personalize(ca);
        Session4 s = new Session4(tx);
        Session4.R4 open = s.open(ca.publicKey());
        Session4.R4 create = s.create(0x01, H4.cat(ACCESS_HASH, SEED));
        System.out.println("SETUP_OPEN_SW=" + String.format("%04x", open.sw()));
        System.out.println("SETUP_CREATE_SW=" + String.format("%04x", create.sw()));

        // host-side BIP-86 derivation at m/86'/0 (§10.3, §12.2)
        H4.Node leaf = H4.bip32Derive(SEED, PATH);
        BigInteger d0 = H4.big(leaf.k());
        H4.Pt p = H4.k1Mul(d0, H4.G);
        if (p.y().testBit(0)) p = new H4.Pt(p.x(), H4.P.subtract(p.y()));
        byte[] tweak = H4.taggedHash("TapTweak", H4.be32(p.x()));
        byte[] xQ = H4.bip340TweakPubX(d0, tweak);
        BigInteger dT = H4.bip340TweakSecret(d0, tweak);
        H4.Pt q = H4.k1Mul(dT, H4.G);
        BigInteger d = q.y().testBit(0) ? H4.N.subtract(dT) : dT; // the scalar the card signs with

        // the public-nonce oracle of the finding (no secret input)
        BigInteger kPub = H4.big(H4.taggedHash("BIP0340/nonce", xQ, MSG)).mod(H4.N);
        H4.Pt rPub = H4.k1Mul(kPub, H4.G);
        BigInteger kPubN = rPub.y().testBit(0) ? H4.N.subtract(kPub) : kPub;

        // control: two unfaulted signatures over the same message
        Session4.R4 sig1 = s.signBip340(MSG, tweak, PATH);
        Session4.R4 sig2 = s.signBip340(MSG, tweak, PATH);
        System.out.println("CONTROL_SIG1_VALID=" + H4.bip340Verify(xQ, MSG, sig1.data()));
        System.out.println("CONTROL_SIG2_VALID=" + H4.bip340Verify(xQ, MSG, sig2.data()));
        System.out.println("CONTROL_SIGS_DIFFER=" + !Arrays.equals(sig1.data(), sig2.data()));
        System.out.println(
                "CONTROL_RX_EQ_KPUB="
                        + Arrays.equals(H4.be32(rPub.x()), Arrays.copyOfRange(sig1.data(), 0, 32)));

        // constant-RNG model, first sign: skipping one byte store of the t_aux XOR loop is
        // caught by the second derivation. The probe uses its own card because the fault tears
        // the session down; the original update-skip probe below stays the finding's exact row.
        Poc4.Site xorStore =
                Poc4.arrayStoreAfter(
                        "org.qntx.card.Bip340", "sign", java.lang.classfile.Opcode.IXOR, 1);
        SimTransport txXor = new SimTransport(ndef());
        Card4 cardXor = new Card4(txXor);
        cardXor.select();
        cardXor.factoryInit();
        cardXor.personalize(ca);
        Session4 sXor = new Session4(txXor);
        sXor.open(ca.publicKey());
        sXor.create(0x01, H4.cat(ACCESS_HASH, SEED));
        Fault.reset();
        Fault.armSite(xorStore.key(), 1, Fault.SITE_SKIP);
        Session4.R4 xorSign = sXor.signBip340(MSG, tweak, PATH);
        System.out.println("XOR_SITE=" + xorStore.key());
        System.out.println("XOR_SW=" + String.format("%04x", xorSign.sw()));
        Fault.reset();

        // the fault: the t_aux update of the nonce hash is skipped once
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        Session4.R4 sig = s.signBip340(MSG, tweak, PATH);
        System.out.println("SW=" + String.format("%04x", sig.sw()));
        if (sig.data() == null || sig.data().length != 64) {
            System.out.println("SIG=<no data>");
            return;
        }
        byte[] rx = Arrays.copyOfRange(sig.data(), 0, 32);
        BigInteger sBig = H4.big(Arrays.copyOfRange(sig.data(), 32, 64));
        System.out.println("RX=" + H4.hex(rx));
        System.out.println("S=" + H4.hex(Arrays.copyOfRange(sig.data(), 32, 64)));
        System.out.println("SIG_VALID=" + H4.bip340Verify(xQ, MSG, sig.data()));
        System.out.println("RX_EQ_KPUB=" + Arrays.equals(H4.be32(rPub.x()), rx));

        // d = (s − k_pub)·e⁻¹ mod n with e the BIP-340 challenge of the observed signature
        BigInteger e = H4.big(H4.taggedHash("BIP0340/challenge", rx, xQ, MSG)).mod(H4.N);
        BigInteger dRec = sBig.subtract(kPubN).multiply(e.modInverse(H4.N)).mod(H4.N);
        System.out.println("DREC_EQ_D=" + dRec.equals(d));

        // the climb: undo the two parity negations and the tweak, pick the d₀_leaf whose
        // public key is the card's own PUBLIC_KEY(m/86'/0), then a public CKD step
        Session4.R4 parentPk = s.publicKey(0x00, new long[] {PATH[0]});
        Session4.R4 leafPk = s.publicKey(0x00, PATH);
        byte[] kPar = Arrays.copyOfRange(parentPk.data(), 0, 33);
        byte[] cPar = Arrays.copyOfRange(parentPk.data(), 33, 65);
        byte[] kLeafCard = Arrays.copyOfRange(leafPk.data(), 0, 33);
        for (BigInteger cand : new BigInteger[] {dRec, H4.N.subtract(dRec)}) {
            BigInteger dInner = cand; // undoes the Q-parity negation (d and n−d share x(Q))
            BigInteger dPre = dInner.subtract(H4.big(tweak)).mod(H4.N);
            for (BigInteger dLeaf : new BigInteger[] {dPre, H4.N.subtract(dPre)}) {
                if (Arrays.equals(H4.k1Compress(H4.k1Mul(dLeaf, H4.G)), kLeafCard)) {
                    BigInteger il =
                            H4.big(
                                    Arrays.copyOf(
                                            H4.hmacSha512(cPar, H4.cat(kPar, H4.u32(PATH[1]))),
                                            32));
                    BigInteger dParent = dLeaf.subtract(il).mod(H4.N);
                    H4.Node want = H4.bip32Derive(SEED, new long[] {PATH[0]});
                    System.out.println("PARENT_EQ=" + dParent.equals(H4.big(want.k())));
                    System.out.println(
                            "PARENT_PUB_EQ="
                                    + Arrays.equals(H4.k1Compress(H4.k1Mul(dParent, H4.G)), kPar));
                    return;
                }
            }
        }
        System.out.println("PARENT_EQ=false");
        System.out.println("PARENT_PUB_EQ=false");
    }

    private static byte[] ndef() {
        return H4.unhex("d1010c5402656e716e74782063617264");
    }
}
