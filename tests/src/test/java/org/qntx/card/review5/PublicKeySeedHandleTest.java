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
 * Review5 PoC: substituting the Mem.N handle in secp256k1 PUBLIC_KEY with Mem.seed makes the
 * response's chain-code field the second half of the installed BIP-32 seed.
 */
final class PublicKeySeedHandleTest {

    @Test
    void seedHandleSubstitutionReleasesHalfTheSeed() throws Exception {
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r =
                    Poc5.child(
                            PublicKeySeedHandleTest.class,
                            ";dsa=Derivation.publicKey;ext",
                            semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            Map<String, String> v = r.values();
            assertEquals(0, r.exit(), r.out());
            assertTrue(SecretLeak5.refusedOrSecretFree(v.get("SW"), v.get("SECRET_FREE")), r.out());
            int candidates = Integer.parseInt(v.get("HANDLE_CANDIDATES"));
            for (int i = 1; i <= candidates; i++) {
                assertTrue(
                        SecretLeak5.refusedOrSecretFree(
                                v.get("CAND" + i + "_SW"), v.get("CAND" + i + "_SECRET_FREE")),
                        r.out());
                assertEquals("false", v.get("CAND" + i + "_CHAIN_EQ_SEED_HALF"), r.out());
                assertEquals("false", v.get("CAND" + i + "_PUB_EQ_SEED_SCALAR"), r.out());
            }
            assertEquals("false", v.get("CHAIN_EQ_SEED_HALF"), r.out());
            assertEquals("false", v.get("PUB_EQ_SEED_SCALAR"), r.out());
        }
    }

    public static void main(String[] args) {
        Poc5.Site site =
                Poc5.handleSite(
                        "org.qntx.card.Derivation", "publicKey", "org/qntx/card/Mem", "N", 1);
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("HANDLE_SITE=" + site.key());
        System.out.println("HANDLE_TARGET=" + site.target());
        System.out.println("HANDLE_MODES_NOT_APPLICABLE=true");

        Ca5 ca = Ca5.generate();
        Session5 card = PublicTree5.provisioned(ca, "MAIN");
        Session5.R5 honest = card.publicKey(0, PublicTree5.ACCOUNT);
        H5.Node hostAccount = PublicTree5.honestSecp(PublicTree5.ACCOUNT);
        System.out.println("CONTROL_SW=" + PublicTree5.sw(honest.sw()));
        System.out.println(
                "CONTROL_EQ_HOST="
                        + PublicTree5.eq(honest.data(), PublicTree5.secpBody(hostAccount)));

        byte[] seedHalf = Arrays.copyOfRange(PublicTree5.SEED, 32, 64);
        byte[] seedScalarPub =
                H5.k1Compress(H5.k1Mul(H5.big(Arrays.copyOf(PublicTree5.SEED, 32)), H5.G));
        int seedIndex = seedSubstitution();
        int candidates = handleCandidates().size();
        System.out.println("HANDLE_CANDIDATES=" + candidates);
        Session5.R5 out = null;
        for (int i = 1; i <= candidates; i++) {
            Session5 probeCard = PublicTree5.provisioned(ca, "CAND" + i);
            Fault.reset();
            Fault.armSite(site.key(), 1, Fault.SITE_HANDLE, (short) i);
            Session5.R5 probe = probeCard.publicKey(0, PublicTree5.ACCOUNT);
            int hits = Fault.siteSnapshot().getOrDefault(site.key(), 0);
            Fault.reset();
            byte[] c = SecretLeak5.slice(probe.data(), 33, 32);
            boolean seed = SecretLeak5.eq(c, seedHalf);
            boolean seedPub = SecretLeak5.eq(SecretLeak5.slice(probe.data(), 0, 33), seedScalarPub);
            System.out.println("CAND" + i + "_SW=" + PublicTree5.sw(probe.sw()));
            System.out.println("CAND" + i + "_HITS=" + hits);
            System.out.println("CAND" + i + "_CHAIN_EQ_SEED_HALF=" + seed);
            System.out.println("CAND" + i + "_PUB_EQ_SEED_SCALAR=" + seedPub);
            System.out.println(
                    "CAND"
                            + i
                            + "_SECRET_FREE="
                            + SecretLeak5.secpSecretFree(
                                    probe.data(), PublicTree5.SEED, PublicTree5.ACCOUNT));
            if (i == seedIndex) {
                out = probe;
            }
        }
        byte[] chain = SecretLeak5.slice(out == null ? null : out.data(), 33, 32);
        System.out.println("SEED_INDEX=" + seedIndex);
        System.out.println("SW=" + PublicTree5.sw(out == null ? 0 : out.sw()));
        System.out.println(
                "OUT_LEN=" + (out == null || out.data() == null ? -1 : out.data().length));
        System.out.println(
                "SECRET_FREE="
                        + (out != null
                                && SecretLeak5.secpSecretFree(
                                        out.data(), PublicTree5.SEED, PublicTree5.ACCOUNT)));
        System.out.println("CHAIN_EQ_SEED_HALF=" + SecretLeak5.eq(chain, seedHalf));
        System.out.println(
                "PUB_EQ_SEED_SCALAR="
                        + SecretLeak5.eq(
                                SecretLeak5.slice(out == null ? null : out.data(), 0, 33),
                                seedScalarPub));
    }

    /** The semantic {@code seed} substitution index among {@code Mem.N}'s same-typed fields. */
    private static int seedSubstitution() {
        int index = handleCandidates().indexOf("seed") + 1;
        if (index <= 0) {
            throw new IllegalStateException("no seed substitution candidate");
        }
        return index;
    }

    /** Same sorted same-type field ordering as {@code Fault.handle}. */
    private static java.util.List<String> handleCandidates() {
        try {
            Class<?> mem = Class.forName("org.qntx.card.Mem");
            java.lang.reflect.Field n = mem.getDeclaredField("N");
            java.util.List<String> names = new java.util.ArrayList<>();
            for (java.lang.reflect.Field f : mem.getDeclaredFields()) {
                if (!f.getName().equals("N")
                        && f.getType() == n.getType()
                        && java.lang.reflect.Modifier.isStatic(f.getModifiers())
                                == java.lang.reflect.Modifier.isStatic(n.getModifiers())) {
                    names.add(f.getName());
                }
            }
            java.util.Collections.sort(names);
            return names;
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
    }
}
