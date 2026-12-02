// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import java.math.BigInteger;
import java.util.Arrays;

/** Shared setup and host-side public-tree oracles of the review5 derivation PoCs. */
final class PublicTree5 {

    static final long HARD = 0x80000000L;
    static final byte[] SEED =
            H5.unhex(
                    "b9a2c8f1dbc1f834743189d1f6fb56c19459f64e27a423b39a3300dcf6be9a168a43a5609a6c464782e26649237b7b7378fb53064c412a45a6fe8595a1905119");
    static final byte[] ACCESS_HASH =
            H5.unhex("10410fb4438a9b3b7ca2e5f6a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1");
    static final byte[] DIGEST = H5.sha256(H5.ascii("review5"));
    static final long[] ACCOUNT = {HARD + 84, HARD, HARD}; // m/84'/0'/0'
    static final long[] ADDRESS = {HARD + 84, HARD, HARD, 0, 0}; // m/84'/0'/0'/0/0
    static final long[] ED_ACCOUNT = {HARD + 44, HARD + 501, HARD, HARD};

    private PublicTree5() {}

    /**
     * SELECT, factory init, personalize, CREATE P1=1, then a fresh OPEN and VERIFY. VERIFY wipes
     * both derivation caches, so the next PUBLIC_KEY is the finding's first-PUBLIC_KEY case.
     */
    static Session5 provisioned(Ca5 ca, String tag) {
        SimTransport5 tx = new SimTransport5(ndef());
        Card5 card = new Card5(tx);
        int select = card.select();
        card.factoryInit();
        int personalize = card.personalize(ca);
        Session5 s = new Session5(tx);
        Session5.R5 open1 = s.open(ca.publicKey());
        Session5.R5 create = s.create(0x01, H5.cat(ACCESS_HASH, SEED));
        Session5.R5 open2 = s.open(ca.publicKey());
        Session5.R5 verify = s.verify(ACCESS_HASH);
        System.out.println(tag + "_SELECT_SW=" + sw(select));
        System.out.println(tag + "_PERSONALIZE_SW=" + sw(personalize));
        System.out.println(tag + "_OPEN1_SW=" + sw(open1.sw()));
        System.out.println(tag + "_CREATE_SW=" + sw(create.sw()));
        System.out.println(tag + "_OPEN2_SW=" + sw(open2.sw()));
        System.out.println(tag + "_VERIFY_SW=" + sw(verify.sw()));
        if (select != 0x9000
                || personalize != 0x9000
                || open1.sw() != 0x9000
                || create.sw() != 0x9000
                || open2.sw() != 0x9000
                || verify.sw() != 0x9000) {
            throw new IllegalStateException(tag + " setup failed");
        }
        return s;
    }

    static H5.Node derive(H5.Node node, long[] path) {
        H5.Node n = node;
        for (long index : path) n = H5.bip32Child(n, index);
        return n;
    }

    /** The honest node and PUBLIC_KEY response body (compressed K ‖ c) of a secp256k1 path. */
    static H5.Node honestSecp(long[] path) {
        return H5.bip32Derive(SEED, path);
    }

    static byte[] secpBody(H5.Node node) {
        return H5.cat(H5.k1Compress(H5.k1Mul(H5.big(node.k()), H5.G)), node.c());
    }

    /** CKDpriv below the all-zero node along a fully hardened prefix — public input only. */
    static H5.Node zeroSecpPath(long[] path) {
        return derive(new H5.Node(new byte[32], new byte[32]), path);
    }

    /** CKDpriv of the all-zero node at one hardened leaf index — public input only. */
    static H5.Node zeroSecpLeaf(long leafIndex) {
        return H5.bip32Child(new H5.Node(new byte[32], new byte[32]), leafIndex);
    }

    /** CKDpriv below the master of HMAC-SHA512("Bitcoin seed", empty) — public input only. */
    static H5.Node emptySeedSecp(long[] path) {
        return derive(H5.bip32Master(new byte[0]), path);
    }

    /** Public-CKD derivation of the m/…/0/0 address key from an account node. */
    static H5.Node publicAddress(byte[] accountCompressed, byte[] accountChain) {
        H5.Node change = H5.bip32ChildPub(accountCompressed, accountChain, 0);
        return H5.bip32ChildPub(change.k(), change.c(), 0);
    }

    /** Private derivation of the same address key, used to prove the poisoned key is spendable. */
    static H5.Node privateAddress(H5.Node account) {
        H5.Node change = H5.bip32Child(account, 0);
        return H5.bip32Child(change, 0);
    }

    static byte[] pubOfPrivate(H5.Node node) {
        return H5.k1Compress(H5.k1Mul(H5.big(node.k()), H5.G));
    }

    static boolean signature(byte[] pub, Session5.R5 sig) {
        return sig.data() != null && H5.ecdsaVerify(pub, DIGEST, sig.data());
    }

    static byte[] edBody(H5.Node node) {
        return H5.ed25519PublicWei(node.k());
    }

    static String sw(int sw) {
        return String.format("%04x", sw);
    }

    static byte[] ndef() {
        return H5.unhex("d1010c5402656e716e74782063617264");
    }

    static boolean eq(byte[] a, byte[] b) {
        return a != null && b != null && Arrays.equals(a, b);
    }

    static BigInteger secret(H5.Node node) {
        return H5.big(node.k());
    }
}
