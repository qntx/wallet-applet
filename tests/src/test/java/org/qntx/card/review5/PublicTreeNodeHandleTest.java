// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Fault;

/**
 * Review5 PoC (d): substituting the Mem.N handle loaded at the start of Derivation.derive. The real
 * Mem.N remains the zero-filled post-VERIFY scratch array while master() writes into the substitute
 * array; child() then starts the whole path from the zero node. Every same-typed Mem field
 * candidate is tried and the child prints which ones yield the public tree.
 */
final class PublicTreeNodeHandleTest {

    @Test
    void nodeHandleSubstitutionReleasesAPublicTree() throws Exception {
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r =
                    Poc5.child(
                            PublicTreeNodeHandleTest.class,
                            ";dsa=Derivation.derive;ext",
                            semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            Map<String, String> v = r.values();
            assertEquals(0, r.exit(), r.out());
            assertEquals("true", v.get("CONTROL_EQ_HOST"), r.out());
            assertEquals("9", v.get("HANDLE_CANDIDATES"), r.out());
            assertTrue(Integer.parseInt(v.get("PUBLIC_MATCH_COUNT")) > 0, r.out());
        }
    }

    public static void main(String[] args) throws Exception {
        Poc5.Site site =
                Poc5.handleSite("org.qntx.card.Derivation", "derive", "org/qntx/card/Mem", "N", 1);
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("HANDLE_SITE=" + site.key());
        System.out.println("HANDLE_TARGET=" + site.target());

        Ca5 ca = Ca5.generate();
        Session5 control = PublicTree5.provisioned(ca, "CONTROL");
        Session5.R5 controlOut = control.publicKey(0, PublicTree5.ACCOUNT);
        H5.Node honestAccount = PublicTree5.honestSecp(PublicTree5.ACCOUNT);
        byte[] honestBody = PublicTree5.secpBody(honestAccount);
        System.out.println("CONTROL_SW=" + PublicTree5.sw(controlOut.sw()));
        System.out.println("CONTROL_EQ_HOST=" + PublicTree5.eq(controlOut.data(), honestBody));
        List<String> fields = new ArrayList<>();
        for (java.lang.reflect.Field f : Class.forName("org.qntx.card.Mem").getDeclaredFields()) {
            if (f.getType() == byte[].class
                    && !f.getName().equals("N")
                    && !Modifier.isStatic(f.getModifiers())) {
                fields.add(f.getName());
            }
        }
        fields.sort(null);
        int candidates = fields.size();
        System.out.println("HANDLE_CANDIDATES=" + candidates);
        System.out.println("HANDLE_FIELDS=" + String.join(",", fields));

        H5.Node publicAccount = PublicTree5.zeroSecpPath(PublicTree5.ACCOUNT);
        byte[] publicBody = PublicTree5.secpBody(publicAccount);
        System.out.println("PUBLIC_TREE_ACCOUNT=" + H5.hex(publicBody));
        int matches = 0;
        StringBuilder names = new StringBuilder();
        for (int i = 1; i <= candidates; i++) {
            Session5 card = PublicTree5.provisioned(ca, "CAND" + i);
            Fault.reset();
            Fault.armSite(site.key(), 1, Fault.SITE_HANDLE, (short) i);
            Session5.R5 out = card.publicKey(0, PublicTree5.ACCOUNT);
            Fault.reset();
            boolean publicTree = PublicTree5.eq(out.data(), publicBody);
            if (publicTree) {
                matches++;
                if (names.length() != 0) names.append(',');
                names.append(i);
            }
            System.out.println("CAND" + i + "_FIELD=" + fields.get(i - 1));
            System.out.println("CAND" + i + "_SW=" + PublicTree5.sw(out.sw()));
            System.out.println(
                    "CAND" + i + "_LEN=" + (out.data() == null ? -1 : out.data().length));
            System.out.println("CAND" + i + "_EQ_HONEST=" + PublicTree5.eq(out.data(), honestBody));
            System.out.println("CAND" + i + "_EQ_PUBLIC_TREE=" + publicTree);
        }
        System.out.println("PUBLIC_MATCH_COUNT=" + matches);
        System.out.println("PUBLIC_MATCH_INDICES=" + names);
    }
}
