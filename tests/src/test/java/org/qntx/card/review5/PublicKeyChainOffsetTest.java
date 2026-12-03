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
 * Review5 PoC: zeroing the source-offset argument of the final chain-code copy in secp256k1
 * PUBLIC_KEY copies the leaf private key into the public response's chain-code field.
 */
final class PublicKeyChainOffsetTest {

    @Test
    void zeroSourceOffsetReleasesThePrivateKey() throws Exception {
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r = Poc5.child(PublicKeyChainOffsetTest.class, ";ext", semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            Map<String, String> v = r.values();
            assertEquals(0, r.exit(), r.out());
            assertTrue(SecretLeak5.refusedOrSecretFree(v.get("SW"), v.get("SECRET_FREE")), r.out());
            assertEquals("false", v.get("CHAIN_EQ_LEAF_KEY"), r.out());
            assertEquals("false", v.get("LEAF_KEY_EQ_HOST"), r.out());
            assertEquals("false", v.get("RECOVERED_ADDRESS_MATCHES"), r.out());
            assertEquals("false", v.get("DEPTH1_KEY_EQ_HOST"), r.out());
            int occurrences =
                    Poc5.invokeCount(
                            "org.qntx.card.Derivation",
                            "publicKey",
                            "javacard/framework/Util",
                            "arrayCopy");
            for (int which = 2; which <= occurrences; which++) {
                assertTrue(
                        SecretLeak5.refusedOrSecretFree(
                                v.get("OCC" + which + "_SW"),
                                v.get("OCC" + which + "_SECRET_FREE")),
                        r.out());
                assertEquals("false", v.get("OCC" + which + "_CHAIN_EQ_LEAF_KEY"), r.out());
            }
            assertTrue(
                    SecretLeak5.refusedOrSecretFree(
                            v.get("DEPTH1_SW"), v.get("DEPTH1_SECRET_FREE")),
                    r.out());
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
                        "org.qntx.card.Derivation",
                        "publicKey",
                        "javacard/framework/Util",
                        "arrayCopy",
                        1,
                        1);
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("ARG_SITE=" + site.key());
        System.out.println("ARG_TARGET=" + site.target());
        System.out.println("FLIP80_SUPPORTED=false");

        Ca5 ca = Ca5.generate();
        Session5 card = PublicTree5.provisioned(ca, "MAIN");
        Session5.R5 honest = card.publicKey(0, PublicTree5.ACCOUNT);
        H5.Node hostAccount = PublicTree5.honestSecp(PublicTree5.ACCOUNT);
        System.out.println("CONTROL_SW=" + PublicTree5.sw(honest.sw()));
        System.out.println(
                "CONTROL_EQ_HOST="
                        + PublicTree5.eq(honest.data(), PublicTree5.secpBody(hostAccount)));

        Fault.reset();
        Fault.armSite(site.key(), 1, Fault.SITE_ZERO);
        Session5.R5 out = card.publicKey(0, PublicTree5.ACCOUNT);
        Fault.reset();
        byte[] leakedKey = SecretLeak5.slice(out.data(), 33, 32);
        byte[] honestChain = SecretLeak5.slice(honest.data(), 33, 32);
        System.out.println("SW=" + PublicTree5.sw(out.sw()));
        System.out.println("OUT_LEN=" + (out.data() == null ? -1 : out.data().length));
        System.out.println(
                "SECRET_FREE="
                        + SecretLeak5.secpSecretFree(
                                out.data(), PublicTree5.SEED, PublicTree5.ACCOUNT));
        System.out.println("CHAIN_EQ_LEAF_KEY=" + Arrays.equals(leakedKey, hostAccount.k()));
        System.out.println("LEAF_KEY_EQ_HOST=" + Arrays.equals(leakedKey, hostAccount.k()));
        System.out.println("CHAIN_EQ_HONEST_CHAIN=" + Arrays.equals(leakedKey, honestChain));

        H5.Node recoveredAddress = null;
        Session5.R5 cardAddress = null;
        boolean addressMatches = false;
        if (leakedKey != null) {
            H5.Node recoveredAccount = new H5.Node(leakedKey, honestChain);
            recoveredAddress = PublicTree5.privateAddress(recoveredAccount);
            cardAddress = card.publicKey(0, PublicTree5.ADDRESS);
            addressMatches =
                    cardAddress.data() != null
                            && Arrays.equals(
                                    PublicTree5.pubOfPrivate(recoveredAddress),
                                    Arrays.copyOfRange(cardAddress.data(), 0, 33));
        }
        System.out.println(
                "ADDRESS_SW=" + PublicTree5.sw(cardAddress == null ? 0 : cardAddress.sw()));
        System.out.println("RECOVERED_ADDRESS_MATCHES=" + addressMatches);

        int occurrences =
                Poc5.invokeCount(
                        "org.qntx.card.Derivation",
                        "publicKey",
                        "javacard/framework/Util",
                        "arrayCopy");
        System.out.println("OCCURRENCES=" + occurrences);
        for (int which = 2; which <= occurrences; which++) {
            Poc5.Site other =
                    Poc5.argSite(
                            "org.qntx.card.Derivation",
                            "publicKey",
                            "javacard/framework/Util",
                            "arrayCopy",
                            which,
                            1);
            Session5 occurrenceCard = PublicTree5.provisioned(ca, "OCC" + which);
            Fault.reset();
            Fault.armSite(other.key(), 1, Fault.SITE_ZERO);
            Session5.R5 occurrence =
                    which == 2
                            ? occurrenceCard.publicKey(1, SecretLeak5.ED_ACCOUNT)
                            : occurrenceCard.publicKey(0, PublicTree5.ACCOUNT);
            Fault.reset();
            System.out.println("OCC" + which + "_SW=" + PublicTree5.sw(occurrence.sw()));
            System.out.println(
                    "OCC"
                            + which
                            + "_SECRET_FREE="
                            + (which == 2
                                    ? SecretLeak5.edSecretFree(
                                            occurrence.data(),
                                            PublicTree5.SEED,
                                            SecretLeak5.ED_ACCOUNT)
                                    : SecretLeak5.secpSecretFree(
                                            occurrence.data(),
                                            PublicTree5.SEED,
                                            PublicTree5.ACCOUNT)));
            boolean leak;
            if (which == 2) {
                H5.Node edLeaf = H5.slip10Derive(PublicTree5.SEED, SecretLeak5.ED_ACCOUNT);
                leak =
                        occurrence.data() != null
                                && occurrence.data().length == 64
                                && Arrays.equals(
                                        Arrays.copyOfRange(occurrence.data(), 0, 31),
                                        Arrays.copyOfRange(edLeaf.k(), 1, 32));
            } else {
                leak =
                        SecretLeak5.eq(
                                SecretLeak5.slice(occurrence.data(), 33, 32), hostAccount.k());
            }
            System.out.println("OCC" + which + "_CHAIN_EQ_LEAF_KEY=" + leak);
        }

        long[] purpose = {PublicTree5.HARD + 84};
        Session5 card2 = PublicTree5.provisioned(ca, "DEPTH1");
        Fault.reset();
        Fault.armSite(site.key(), 1, Fault.SITE_ZERO);
        Session5.R5 depth1 = card2.publicKey(0, purpose);
        Fault.reset();
        H5.Node hostPurpose = PublicTree5.honestSecp(purpose);
        System.out.println("DEPTH1_SW=" + PublicTree5.sw(depth1.sw()));
        System.out.println(
                "DEPTH1_SECRET_FREE="
                        + SecretLeak5.secpSecretFree(depth1.data(), PublicTree5.SEED, purpose));
        System.out.println(
                "DEPTH1_KEY_EQ_HOST="
                        + SecretLeak5.eq(
                                SecretLeak5.slice(depth1.data(), 33, 32), hostPurpose.k()));

        for (int mode : new int[] {Fault.SITE_ZERO, Fault.SITE_ONES, Fault.SITE_FLIP}) {
            String label = SecretLeak5.modeLabel(mode);
            Session5 probe = PublicTree5.provisioned(ca, label);
            Fault.reset();
            Fault.armSite(site.key(), 1, mode);
            Session5.R5 m = probe.publicKey(0, PublicTree5.ACCOUNT);
            Fault.reset();
            boolean keyLeak = SecretLeak5.eq(SecretLeak5.slice(m.data(), 33, 32), hostAccount.k());
            System.out.println("MODE_" + label + "_SW=" + PublicTree5.sw(m.sw()));
            System.out.println(
                    "MODE_"
                            + label
                            + "_SECRET_FREE="
                            + SecretLeak5.secpSecretFree(
                                    m.data(), PublicTree5.SEED, PublicTree5.ACCOUNT));
            System.out.println("MODE_" + label + "_LEAKS_KEY=" + keyLeak);
        }
    }
}
