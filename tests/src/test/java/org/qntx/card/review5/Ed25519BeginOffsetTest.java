// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Fault;
import org.qntx.card.sim.Rng;

/**
 * Review5 PoC: zeroing the source offset of SIGN_ED25519 begin's response copy returns the stream
 * slot's first 64 bytes — the Ed25519 scalar a and nonce r — instead of R.
 */
final class Ed25519BeginOffsetTest {

    private static final byte[] ZR =
            H5.unhex("f229a0c816afd5e7fb5ebc22dcf53f80b0b9b55ae72a92b77a3a09b26854df92");

    @Test
    void zeroSourceOffsetReleasesTheEd25519Scalar() throws Exception {
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r = Poc5.child(Ed25519BeginOffsetTest.class, ";ext", semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            Map<String, String> v = r.values();
            assertEquals(0, r.exit(), r.out());
            assertTrue(SecretLeak5.refusedOrSecretFree(v.get("SW"), v.get("SECRET_FREE")), r.out());
            assertEquals("false", v.get("SCALAR_EQ_HOST"), r.out());
            assertEquals("false", v.get("SCALAR_PUB_MATCHES"), r.out());
            assertEquals("false", v.get("FORGE_BC_VERIFIES"), r.out());
            int occurrences =
                    Poc5.invokeCount(
                            "org.qntx.card.Ed25519",
                            "begin",
                            "javacard/framework/Util",
                            "arrayCopy");
            for (int which = 1; which <= occurrences; which++) {
                if (which == 2) {
                    continue;
                }
                assertTrue(
                        SecretLeak5.refusedOrSecretFree(
                                v.get("OCC" + which + "_SW"),
                                v.get("OCC" + which + "_SECRET_FREE")),
                        r.out());
                assertEquals("false", v.get("OCC" + which + "_SCALAR_EQ_HOST"), r.out());
            }
            for (String label : new String[] {"ZERO", "ONES", "FLIP1"}) {
                assertTrue(
                        SecretLeak5.refusedOrSecretFree(
                                v.get("MODE_" + label + "_SW"),
                                v.get("MODE_" + label + "_SECRET_FREE")),
                        r.out());
            }
        }
    }

    public static void main(String[] args) {
        Poc5.Site site =
                Poc5.argSite(
                        "org.qntx.card.Ed25519",
                        "begin",
                        "javacard/framework/Util",
                        "arrayCopy",
                        2,
                        1);
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("ARG_SITE=" + site.key());
        System.out.println("ARG_TARGET=" + site.target());
        System.out.println("FLIP80_SUPPORTED=false");

        Ca5 ca = Ca5.generate();
        Session5 card = PublicTree5.provisioned(ca, "MAIN");
        Session5.R5 honest = card.publicKey(1, SecretLeak5.ED_ACCOUNT);
        H5.Node hostLeaf = H5.slip10Derive(PublicTree5.SEED, SecretLeak5.ED_ACCOUNT);
        BigInteger hostScalar = H5.ed25519Scalar(hostLeaf.k()).mod(H5.L);
        byte[] honestEnc = SecretLeak5.edPublicEncFromWei(honest.data());
        System.out.println("CONTROL_SW=" + PublicTree5.sw(honest.sw()));
        System.out.println(
                "CONTROL_EQ_HOST="
                        + SecretLeak5.eq(honest.data(), H5.ed25519PublicWei(hostLeaf.k())));

        Fault.reset();
        Fault.armSite(site.key(), 1, Fault.SITE_ZERO);
        Rng.fix(ZR);
        Session5.R5 out = card.beginEd25519(SecretLeak5.ED_ACCOUNT);
        Rng.reset();
        Fault.reset();
        byte[] scalarBytes = SecretLeak5.slice(out.data(), 0, 32);
        BigInteger leakedScalar = scalarBytes == null ? null : H5.big(scalarBytes);
        byte[] leakedPub =
                leakedScalar == null ? null : H5.weiEncode(H5.weiMul(leakedScalar, H5.GW));
        System.out.println("SW=" + PublicTree5.sw(out.sw()));
        System.out.println("OUT_LEN=" + (out.data() == null ? -1 : out.data().length));
        System.out.println(
                "SECRET_FREE="
                        + SecretLeak5.edStreamSecretFree(
                                out.data(),
                                PublicTree5.SEED,
                                SecretLeak5.ED_ACCOUNT,
                                ZR,
                                card.cardId(),
                                1));
        System.out.println("SCALAR_EQ_HOST=" + hostScalar.equals(leakedScalar));
        System.out.println("SCALAR_PUB_MATCHES=" + SecretLeak5.eq(leakedPub, honest.data()));
        byte[] nonce = SecretLeak5.slice(out.data(), 32, 32);
        System.out.println("NONCE_PRESENT=" + (nonce != null));
        byte[] forgery =
                leakedScalar == null
                        ? null
                        : SecretLeak5.edForgeFromScalar(
                                leakedScalar, honestEnc, SecretLeak5.MESSAGE);
        boolean verifies =
                forgery != null && SecretLeak5.bcEdVerify(honestEnc, SecretLeak5.MESSAGE, forgery);
        System.out.println("FORGE_BC_VERIFIES=" + verifies);

        int occurrences =
                Poc5.invokeCount(
                        "org.qntx.card.Ed25519", "begin", "javacard/framework/Util", "arrayCopy");
        System.out.println("OCCURRENCES=" + occurrences);
        for (int which = 1; which <= occurrences; which++) {
            if (which == 2) {
                continue; // the primary fault above
            }
            Poc5.Site other =
                    Poc5.argSite(
                            "org.qntx.card.Ed25519",
                            "begin",
                            "javacard/framework/Util",
                            "arrayCopy",
                            which,
                            1);
            Session5 occurrenceCard = PublicTree5.provisioned(ca, "OCC" + which);
            Fault.reset();
            Fault.armSite(other.key(), 1, Fault.SITE_ZERO);
            Rng.fix(ZR);
            Session5.R5 begin = occurrenceCard.beginEd25519(SecretLeak5.ED_ACCOUNT);
            Rng.reset();
            Fault.reset();
            byte[] bytes = SecretLeak5.slice(begin.data(), 0, 32);
            boolean scalar = bytes != null && hostScalar.equals(H5.big(bytes));
            System.out.println("OCC" + which + "_SW=" + PublicTree5.sw(begin.sw()));
            System.out.println(
                    "OCC"
                            + which
                            + "_SECRET_FREE="
                            + SecretLeak5.edStreamSecretFree(
                                    begin.data(),
                                    PublicTree5.SEED,
                                    SecretLeak5.ED_ACCOUNT,
                                    ZR,
                                    occurrenceCard.cardId(),
                                    1));
            System.out.println("OCC" + which + "_SCALAR_EQ_HOST=" + scalar);
        }

        for (int mode : new int[] {Fault.SITE_ZERO, Fault.SITE_ONES, Fault.SITE_FLIP}) {
            String label = SecretLeak5.modeLabel(mode);
            Session5 probe = PublicTree5.provisioned(ca, label);
            Fault.reset();
            Fault.armSite(site.key(), 1, mode);
            Rng.fix(ZR);
            Session5.R5 m = probe.beginEd25519(SecretLeak5.ED_ACCOUNT);
            Rng.reset();
            Fault.reset();
            boolean leaks =
                    SecretLeak5.slice(m.data(), 0, 32) != null
                            && hostScalar.equals(H5.big(SecretLeak5.slice(m.data(), 0, 32)));
            System.out.println("MODE_" + label + "_SW=" + PublicTree5.sw(m.sw()));
            System.out.println(
                    "MODE_"
                            + label
                            + "_SECRET_FREE="
                            + SecretLeak5.edStreamSecretFree(
                                    m.data(),
                                    PublicTree5.SEED,
                                    SecretLeak5.ED_ACCOUNT,
                                    ZR,
                                    probe.cardId(),
                                    1));
            System.out.println("MODE_" + label + "_LEAKS_SCALAR=" + leaks);
        }
    }
}
