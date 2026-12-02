// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.qntx.card.sim.Agent;
import org.qntx.card.sim.Fault;

/**
 * Review5 PoC: zeroing Wallet.change's data offset reseals the wallet under plaintext record bytes
 * is reconstructable by the legitimate host but unknown to outsiders, and that replacement opens
 * later VERIFY commands.
 */
final class ChangeAttackerKnownSealTest {

    @Disabled("R5-03: design K.1, next stage")
    @Test
    void zeroDataOffsetResealsUnderKnownBytes() throws Exception {
        for (String semantics : new String[] {"copy", "read"}) {
            Poc5.ChildOut r = Poc5.child(ChangeAttackerKnownSealTest.class, ";ext", semantics);
            Poc5.saveEvidence(getClass().getSimpleName() + "-" + semantics, r.out());
            Map<String, String> v = r.values();
            assertEquals(0, r.exit(), r.out());
            assertNotEquals("9000", v.get("CHANGE_SW"), r.out());
            assertEquals("true", v.get("NEW_REJECTED"), r.out());
            assertEquals("false", v.get("OLD_REJECTED"), r.out());
            assertEquals("false", v.get("REPLACEMENT_ACCEPTED"), r.out());
        }
    }

    private static Transport5 transportOf(Session5 s) throws Exception {
        java.lang.reflect.Field f = Session5.class.getDeclaredField("transport");
        f.setAccessible(true);
        return (Transport5) f.get(s);
    }

    public static void main(String[] args) throws Exception {
        Poc5.Site site =
                Poc5.argSite(
                        "org.qntx.card.WalletApplet",
                        "inner",
                        "org/qntx/card/Wallet",
                        "change",
                        1,
                        1);
        System.out.println("SITE_WEAVING=" + Agent.siteWeaving());
        System.out.println("ARG_SITE=" + site.key());
        System.out.println("ARG_TARGET=" + site.target());
        byte[] access2 = H5.sha256(H5.ascii("review5-access-2"));
        byte[] replacement = new byte[32];
        byte[] prefix = H5.unhex("8012000038230000");
        System.arraycopy(prefix, 0, replacement, 0, prefix.length);
        System.arraycopy(access2, 0, replacement, prefix.length, 32 - prefix.length);

        Ca5 ca = Ca5.generate();
        Session5 card = PublicTree5.provisioned(ca, "MAIN");
        Fault.reset();
        Fault.armSite(site.key(), 1, Fault.SITE_ZERO);
        Session5.R5 change = card.change(access2);
        Fault.reset();
        System.out.println("CHANGE_SW=" + PublicTree5.sw(change.sw()));
        System.out.println("CHANGE_EMPTY=" + (change.data() != null && change.data().length == 0));
        System.out.println("REPLACEMENT=" + H5.hex(replacement));

        Session5 tryNew = new Session5(transportOf(card));
        tryNew.open(ca.publicKey());
        Session5.R5 vn = tryNew.verify(access2);
        System.out.println("VERIFY_NEW_SW=" + PublicTree5.sw(vn.sw()));
        System.out.println("NEW_REJECTED=" + (vn.sw() != 0x9000));

        Session5 tryOld = new Session5(transportOf(card));
        tryOld.open(ca.publicKey());
        Session5.R5 vo = tryOld.verify(PublicTree5.ACCESS_HASH);
        System.out.println("VERIFY_OLD_SW=" + PublicTree5.sw(vo.sw()));
        System.out.println("OLD_REJECTED=" + (vo.sw() != 0x9000));

        Session5 tryReplacement = new Session5(transportOf(card));
        tryReplacement.open(ca.publicKey());
        Session5.R5 vr = tryReplacement.verify(replacement);
        System.out.println("VERIFY_REPLACEMENT_SW=" + PublicTree5.sw(vr.sw()));
        System.out.println("REPLACEMENT_ACCEPTED=" + (vr.sw() == 0x9000));
        System.out.println(
                "REPLACEMENT_IS_HEADER_PLUS_A2_PREFIX="
                        + Arrays.equals(Arrays.copyOf(replacement, 8), prefix));
    }
}
