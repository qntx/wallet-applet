// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Fault;

/**
 * Review5 PoC: skipping the Wei25519 multiplication in ed25519 PUBLIC_KEY exposes all but the first
 * byte of the leaf SLIP-10 key in the public response; 256 trials recover that byte.
 */
final class PublicKeyEdMulBaseSkipTest {

    @Test
    void skippedMultiplicationReleasesTheSlip10Key() throws Exception {
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r = Poc5.child(PublicKeyEdMulBaseSkipTest.class, ";ext", semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            Map<String, String> v = r.values();
            assertEquals(0, r.exit(), r.out());
            assertTrue(SecretLeak5.refusedOrSecretFree(v.get("SW"), v.get("SECRET_FREE")), r.out());
            if ("9000".equals(v.get("SW"))) {
                assertEquals(
                        "true",
                        v.get("OUT_ALL_ZERO"),
                        "the destination wipe leaves an all-zero body when mulBase is skipped");
            }
            assertEquals("false", v.get("BYTE0_FOUND"), r.out());
            assertEquals("false", v.get("KEY_EQ_HOST"), r.out());
            assertEquals("false", v.get("FORGE_BC_VERIFIES"), r.out());
            int occurrences =
                    Poc5.invokeCount(
                            "org.qntx.card.Derivation",
                            "publicKey",
                            "org/qntx/card/Wei25519",
                            "mulBase");
            for (int which = 1; which <= occurrences; which++) {
                assertTrue(
                        SecretLeak5.refusedOrSecretFree(
                                v.get("OCC" + which + "_SW"),
                                v.get("OCC" + which + "_SECRET_FREE")),
                        r.out());
                if ("9000".equals(v.get("OCC" + which + "_SW"))) {
                    assertEquals(
                            "true",
                            v.get("OCC" + which + "_OUT_ALL_ZERO"),
                            "the destination wipe leaves an all-zero body when mulBase is skipped");
                }
                assertEquals("false", v.get("OCC" + which + "_LEAKS_KEY"), r.out());
            }
            for (String label : new String[] {"SKIP", "FORCE0", "FORCE65"}) {
                if (v.get("MODE_" + label + "_SW") != null) {
                    assertTrue(
                            SecretLeak5.refusedOrSecretFree(
                                    v.get("MODE_" + label + "_SW"),
                                    v.get("MODE_" + label + "_SECRET_FREE")),
                            r.out());
                }
            }
        }
    }

    public static void main(String[] args) {
        Poc5.Site site =
                Poc5.site(
                        "org.qntx.card.Derivation",
                        "publicKey",
                        "org/qntx/card/Wei25519",
                        "mulBase",
                        1);
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("INVOKE_SITE=" + site.key());
        System.out.println("INVOKE_TARGET=" + site.target());

        Ca5 ca = Ca5.generate();
        Session5 card = PublicTree5.provisioned(ca, "MAIN");
        Session5.R5 honest = card.publicKey(1, SecretLeak5.ED_ACCOUNT);
        H5.Node hostLeaf = H5.slip10Derive(PublicTree5.SEED, SecretLeak5.ED_ACCOUNT);
        byte[] honestEnc = SecretLeak5.edPublicEncFromWei(honest.data());
        System.out.println("CONTROL_SW=" + PublicTree5.sw(honest.sw()));
        System.out.println(
                "CONTROL_EQ_HOST="
                        + SecretLeak5.eq(honest.data(), H5.ed25519PublicWei(hostLeaf.k())));

        Fault.reset();
        Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        Session5.R5 out = card.publicKey(1, SecretLeak5.ED_ACCOUNT);
        Fault.reset();
        System.out.println("SW=" + PublicTree5.sw(out.sw()));
        System.out.println("OUT_LEN=" + (out.data() == null ? -1 : out.data().length));
        System.out.println(
                "SECRET_FREE="
                        + SecretLeak5.edSecretFree(
                                out.data(), PublicTree5.SEED, SecretLeak5.ED_ACCOUNT));
        System.out.println("OUT_ALL_ZERO=" + allZero(out.data()));
        System.out.println(
                "OUT_TAIL_EQ_HOST_KEY_SHIFTED="
                        + (out.data() != null
                                && out.data().length == 64
                                && Arrays.equals(
                                        Arrays.copyOfRange(out.data(), 0, 31),
                                        Arrays.copyOfRange(hostLeaf.k(), 1, 32))));

        byte[] recovered = null;
        int found = -1;
        if (out.data() != null && out.data().length == 64) {
            for (int b = 0; b < 256; b++) {
                byte[] candidate = new byte[32];
                candidate[0] = (byte) b;
                System.arraycopy(out.data(), 0, candidate, 1, 31);
                if (Arrays.equals(H5.ed25519PublicWei(candidate), honest.data())) {
                    recovered = candidate;
                    found = b;
                    break;
                }
            }
        }
        System.out.println("BYTE0_FOUND=" + (recovered != null));
        System.out.println("BYTE0=" + found);
        System.out.println("KEY_EQ_HOST=" + SecretLeak5.eq(recovered, hostLeaf.k()));
        byte[] forgery =
                recovered == null ? null : SecretLeak5.bcEdSign(recovered, SecretLeak5.MESSAGE);
        boolean verifies =
                forgery != null && SecretLeak5.bcEdVerify(honestEnc, SecretLeak5.MESSAGE, forgery);
        System.out.println("FORGE_BC_VERIFIES=" + verifies);

        int occurrences =
                Poc5.invokeCount(
                        "org.qntx.card.Derivation",
                        "publicKey",
                        "org/qntx/card/Wei25519",
                        "mulBase");
        System.out.println("OCCURRENCES=" + occurrences);
        for (int which = 1; which <= occurrences; which++) {
            Poc5.Site occurrenceSite =
                    Poc5.site(
                            "org.qntx.card.Derivation",
                            "publicKey",
                            "org/qntx/card/Wei25519",
                            "mulBase",
                            which);
            Session5 occurrenceCard = PublicTree5.provisioned(ca, "OCC" + which);
            Fault.reset();
            Fault.armSite(occurrenceSite.key(), 1, Fault.SITE_SKIP);
            Session5.R5 occurrence = occurrenceCard.publicKey(1, SecretLeak5.ED_ACCOUNT);
            Fault.reset();
            boolean leaks =
                    occurrence.data() != null
                            && occurrence.data().length == 64
                            && Arrays.equals(
                                    Arrays.copyOfRange(occurrence.data(), 0, 31),
                                    Arrays.copyOfRange(hostLeaf.k(), 1, 32));
            System.out.println("OCC" + which + "_SW=" + PublicTree5.sw(occurrence.sw()));
            System.out.println(
                    "OCC"
                            + which
                            + "_SECRET_FREE="
                            + SecretLeak5.edSecretFree(
                                    occurrence.data(), PublicTree5.SEED, SecretLeak5.ED_ACCOUNT));
            System.out.println("OCC" + which + "_OUT_ALL_ZERO=" + allZero(occurrence.data()));
            System.out.println("OCC" + which + "_LEAKS_KEY=" + leaks);
        }

        if (out.sw() == 0x9000) {
            probe(card, site, "SKIP", -1, hostLeaf.k());
        }
        if (out.sw() == 0x9000) {
            probe(card, site, "FORCE0", 0, hostLeaf.k());
        }
        if (out.sw() == 0x9000) {
            probe(card, site, "FORCE65", 65, hostLeaf.k());
        }
    }

    private static void probe(
            Session5 card, Poc5.Site site, String label, int forced, byte[] hostKey) {
        Fault.reset();
        if (forced < 0) {
            Fault.armSite(site.key(), 1, Fault.SITE_SKIP);
        } else {
            Fault.armSite(site.key(), 1, Fault.SITE_FORCED, (short) forced);
        }
        Session5.R5 out = card.publicKey(1, SecretLeak5.ED_ACCOUNT);
        Fault.reset();
        boolean leaks =
                out.data() != null
                        && out.data().length == 64
                        && Arrays.equals(
                                Arrays.copyOfRange(out.data(), 0, 31),
                                Arrays.copyOfRange(hostKey, 1, 32));
        System.out.println("MODE_" + label + "_SW=" + PublicTree5.sw(out.sw()));
        System.out.println(
                "MODE_"
                        + label
                        + "_SECRET_FREE="
                        + SecretLeak5.edSecretFree(
                                out.data(), PublicTree5.SEED, SecretLeak5.ED_ACCOUNT));
        System.out.println("MODE_" + label + "_OUT_ALL_ZERO=" + allZero(out.data()));
        System.out.println("MODE_" + label + "_LEAKS_KEY=" + leaks);
    }

    private static boolean allZero(byte[] a) {
        if (a == null) {
            return false;
        }
        for (byte b : a) {
            if (b != 0) {
                return false;
            }
        }
        return true;
    }
}
