// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.sim;

import javacard.security.KeyAgreement;
import javacard.security.PrivateKey;

/**
 * The {@link Fault#armAgreementSkip} delegate {@link Memory#keyAgreement} wraps around every
 * agreement engine it hands to instrumented code: unarmed it is a pure pass-through; on the armed
 * call it returns without writing the output secret or point, the fault a destination wipe must
 * make visible.
 */
final class SkippingAgreement extends KeyAgreement {
    private final KeyAgreement inner;

    SkippingAgreement(KeyAgreement inner) {
        this.inner = inner;
    }

    public void init(PrivateKey privateKey) {
        inner.init(privateKey);
    }

    public byte getAlgorithm() {
        return inner.getAlgorithm();
    }

    public short generateSecret(
            byte[] publicData,
            short publicOffset,
            short publicLength,
            byte[] secret,
            short secretOffset) {
        if (Fault.agreementSkip()) {
            return 0;
        }
        return inner.generateSecret(publicData, publicOffset, publicLength, secret, secretOffset);
    }
}
