// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.security.ECPublicKey;
import javacard.security.KeyBuilder;

/**
 * SIGN_ECDSA (§9.9, §12.1): ECDSA over the secp256k1 leaf key with the platform nonce,
 * self-verified before output under a persistent public-key object. The leaf is derived twice; the
 * verify key is the second chain's leaf point, and the digest is loaded once for signing and once
 * for verification.
 */
final class Ecdsa {
    private final Mem mem;
    private final Session session;
    private final Derivation derivation;
    private final Secp256k1 secp;

    /** The rotating verify keys of §16.1 item 1: persistent, public, stateless. */
    private final ECPublicKey[] verifyKeys;

    Ecdsa(Mem mem, Session session, Derivation derivation, Secp256k1 secp) {
        this.mem = mem;
        this.session = session;
        this.derivation = derivation;
        this.secp = secp;
        verifyKeys = new ECPublicKey[4];
        for (short i = 0; i < 4; i++) {
            verifyKeys[i] =
                    (ECPublicKey)
                            KeyBuilder.buildKey(
                                    KeyBuilder.TYPE_EC_FP_PUBLIC,
                                    KeyBuilder.LENGTH_EC_FP_256,
                                    false);
        }
    }

    /**
     * Initialisation step 2 (§4.3): the secp256k1 domain into the four self-verification keys.
     * Idempotent — a torn step simply reloads the parameters.
     */
    void initDomains() {
        for (short i = 0; i < 4; i++) {
            Secp256k1.setDomain(verifyKeys[i]);
        }
    }

    /**
     * Data {@code digest(32) ‖ path}, response {@code r(32) ‖ s(32)} at {@code buf[0]} (§9.9). The
     * signature is verified twice against the r ‖ s bytes in the output buffer, over the verify
     * copy of the digest and under the second derivation's key.
     */
    short sign(byte[] buf, short dataOff) {
        byte[] h = mem.H;
        byte[] n = mem.N;
        byte[] n2 = mem.N2;
        byte[] p = mem.P;
        byte[] w = mem.W;
        short base = ISO7816.OFFSET_CDATA + 3;
        derivation.derive(buf, Derivation.CURVE_SECP, (short) (dataOff + 32));
        derivation.deriveCheck(buf, Derivation.CURVE_SECP, (short) (base + 32));
        derivation.checkLeaf();
        secp.mul(n2, (short) 0, Secp256k1.G, (short) 0, p, (short) 0);
        secp.wipeScalar();
        // §5.4: one random byte picks the verify key; the setW is the only persistent
        // write of the command and runs outside any transaction (§16.1 item 1)
        mem.random.nextBytes(h, (short) 32, (short) 1);
        ECPublicKey key = verifyKeys[(short) (h[32] & 3)];
        key.setW(p, (short) 0, Const.POINT_LEN);
        Bytes.wipe(n2, (short) 0, (short) 64);
        // independent digest copies at the literal message offset: H for sign, W for verify
        Util.arrayCopy(buf, base, h, (short) 0, Const.HASH_LEN);
        Util.arrayCopy(buf, base, w, (short) 0, Const.HASH_LEN);
        secp.sign(n, (short) 0, h, (short) 0, buf, (short) 0);
        short v1 = secp.verifyHash(secp.ecdsa, key, w, (short) 0, buf, (short) 0);
        if (v1 != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        short v2 = secp.verifyHash(secp.ecdsa, key, w, (short) 0, buf, (short) 0);
        if (v2 != Const.CHECK_OK) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        // the guarded check, evaluated twice, immediately before the output (§16.2 item 4);
        // the second evaluation reads the shadow word
        if (session.verified() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        if (session.verifiedShadow() != Const.VERIFIED_YES) {
            ISOException.throwIt(Const.SW_FAULT);
        }
        session.markEffect(Const.INS_SIGN_ECDSA);
        return (short) 64;
    }
}
