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
 * Review5 PoC (c): the ed25519 analogue of the forced cache hit. VERIFY wipes edCache; forcing
 * Derivation.derive into the cached-parent block copies its all-zero key and chain into the node,
 * so the SLIP-10 leaf of m/44'/501'/0'/0' is HMAC-derived entirely from public data.
 */
final class PublicTreeEd25519CacheHitTest {

    @Test
    void forcedEdCacheHitReleasesAPublicTree() throws Exception {
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r = Poc5.child(PublicTreeEd25519CacheHitTest.class, "", semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            Map<String, String> v = r.values();
            assertEquals(0, r.exit(), r.out());
            assertEquals("true", v.get("CONTROL_EQ_HOST"), r.out());
            assertNotEquals("9000", v.get("SW"), r.out());
            assertEquals("false", v.get("OUT_EQ_HONEST"), r.out());
            assertEquals("false", v.get("OUT_EQ_PUBLIC_TREE"), r.out());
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
        Session5.R5 controlOut = control.publicKey(1, PublicTree5.ED_ACCOUNT);
        H5.Node honest = H5.slip10Derive(PublicTree5.SEED, PublicTree5.ED_ACCOUNT);
        byte[] honestBody = PublicTree5.edBody(honest);
        System.out.println("CONTROL_SW=" + PublicTree5.sw(controlOut.sw()));
        System.out.println("CONTROL_EQ_HOST=" + PublicTree5.eq(controlOut.data(), honestBody));

        Session5 card = PublicTree5.provisioned(ca, "FAULT");
        Fault.reset();
        Fault.armSite(site.key(), 1, mode);
        Session5.R5 out = card.publicKey(1, PublicTree5.ED_ACCOUNT);
        Fault.reset();
        System.out.println("SW=" + PublicTree5.sw(out.sw()));
        System.out.println("OUT_LEN=" + (out.data() == null ? -1 : out.data().length));
        System.out.println("OUT_EQ_HONEST=" + PublicTree5.eq(out.data(), honestBody));

        H5.Node zeroParent = new H5.Node(new byte[32], new byte[32]);
        H5.Node publicLeaf = H5.slip10Child(zeroParent, PublicTree5.ED_ACCOUNT[3]);
        byte[] publicBody = PublicTree5.edBody(publicLeaf);
        System.out.println("PUBLIC_TREE_W_A=" + H5.hex(publicBody));
        System.out.println("OUT_EQ_PUBLIC_TREE=" + PublicTree5.eq(out.data(), publicBody));
    }
}
