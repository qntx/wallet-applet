// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Fault;

/**
 * Review5 PoC (a): forcing entry into Derivation.derive's cached-parent branch on the first
 * PUBLIC_KEY after VERIFY copies the all-zero cache into the node and runs only the hardened leaf
 * CKD step. The returned account node is therefore CKDpriv(0, leafIndex), computable from public
 * data, while a later unfaulted signature still uses the user's real seed.
 */
final class PublicTreeCacheHitTest {

    @Test
    void forcedCacheHitReleasesAPublicTree() throws Exception {
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r = Poc5.child(PublicTreeCacheHitTest.class, "", semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            Map<String, String> v = r.values();
            assertEquals(0, r.exit(), r.out());
            assertEquals("true", v.get("CONTROL_EQ_HOST"), r.out());
            assertNotEquals("9000", v.get("SW"), r.out());
            assertEquals("false", v.get("OUT_EQ_HONEST"), r.out());
            assertEquals("false", v.get("OUT_EQ_PUBLIC_TREE"), r.out());
            assertEquals("false", v.get("ATTACKER_KEY_MATCHES"), r.out());
            assertEquals("false", v.get("USER_CANNOT_SPEND"), r.out());
        }
    }

    public static void main(String[] args) {
        Poc5.Site site = Poc5.branchOnLocal("org.qntx.card.Derivation", "derive", 8, 1);
        int mode = Fault.SITE_FALL; // ifeq jumps over the cached block; falling through enters it
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("CACHE_SITE=" + site.key());
        System.out.println("CACHE_BRANCH_MODE=fall");
        System.out.println("CACHE_BRANCH_TARGET=" + site.target());

        Ca5 ca = Ca5.generate();
        Session5 control = PublicTree5.provisioned(ca, "CONTROL");
        Session5.R5 controlOut = control.publicKey(0, PublicTree5.ACCOUNT);
        H5.Node honestAccount = PublicTree5.honestSecp(PublicTree5.ACCOUNT);
        byte[] honestBody = PublicTree5.secpBody(honestAccount);
        System.out.println("CONTROL_SW=" + PublicTree5.sw(controlOut.sw()));
        System.out.println("CONTROL_EQ_HOST=" + PublicTree5.eq(controlOut.data(), honestBody));

        Session5 card = PublicTree5.provisioned(ca, "FAULT");
        Fault.reset();
        Fault.armSite(site.key(), 1, mode);
        Session5.R5 out = card.publicKey(0, PublicTree5.ACCOUNT);
        Fault.reset();
        System.out.println("SW=" + PublicTree5.sw(out.sw()));
        System.out.println("OUT_LEN=" + (out.data() == null ? -1 : out.data().length));
        System.out.println("OUT_EQ_HONEST=" + PublicTree5.eq(out.data(), honestBody));

        H5.Node publicAccount = PublicTree5.zeroSecpLeaf(PublicTree5.ACCOUNT[2]);
        byte[] publicBody = PublicTree5.secpBody(publicAccount);
        System.out.println("PUBLIC_TREE_ACCOUNT=" + H5.hex(publicBody));
        System.out.println("OUT_EQ_PUBLIC_TREE=" + PublicTree5.eq(out.data(), publicBody));

        H5.Node attackerAddressPrivate = PublicTree5.privateAddress(publicAccount);
        H5.Node attackerAddressPublic = null;
        boolean attackerMatches = false;
        if (out.data() != null && out.data().length == 65) {
            // the wallet-side half uses the bytes the card returned; the private half above is
            // computed from public data only (the zero/empty tree)
            byte[] attackerAccountPub = java.util.Arrays.copyOfRange(out.data(), 0, 33);
            byte[] attackerAccountChain = java.util.Arrays.copyOfRange(out.data(), 33, 65);
            attackerAddressPublic =
                    PublicTree5.publicAddress(attackerAccountPub, attackerAccountChain);
            attackerMatches =
                    java.util.Arrays.equals(
                            PublicTree5.pubOfPrivate(attackerAddressPrivate),
                            attackerAddressPublic.k());
        }
        System.out.println("ATTACKER_KEY_MATCHES=" + attackerMatches);

        Session5.R5 sig = new Session5.R5(0, null);
        if (out.sw() == 0x9000) {
            sig = card.signEcdsa(PublicTree5.DIGEST, PublicTree5.ADDRESS);
        }
        H5.Node honestAddress = PublicTree5.honestSecp(PublicTree5.ADDRESS);
        byte[] honestAddressPub = PublicTree5.pubOfPrivate(honestAddress);
        boolean sigHonest = PublicTree5.signature(honestAddressPub, sig);
        boolean sigPoisoned =
                attackerAddressPublic != null
                        && PublicTree5.signature(attackerAddressPublic.k(), sig);
        System.out.println("SIGN_SW=" + PublicTree5.sw(sig.sw()));
        System.out.println("SIGN_VALID_HONEST=" + sigHonest);
        System.out.println("SIGN_VALID_POISONED=" + sigPoisoned);
        System.out.println("USER_CANNOT_SPEND=" + (sigHonest && !sigPoisoned));
    }
}
