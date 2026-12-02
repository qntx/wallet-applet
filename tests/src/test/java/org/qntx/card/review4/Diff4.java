// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.concurrent.ConcurrentSkipListSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;

/**
 * Handoff 18 part C — the differential signing suite (§10, §12). Randomised inputs on a verified
 * session; every output verified by H4 AND by BouncyCastle as an independent oracle. Case {@code i}
 * derives all its randomness from {@code masterSeed ⊕ hash(scheme) ⊕ i}, so every input is
 * reproducible from the recorded seed regardless of the thread partition. Counts distinct R per
 * signature scheme — a repeat is a finding.
 *
 * <p>Usage: {@code Diff4 <outDir> [nPerScheme] [threads] [masterSeed]}.
 */
public final class Diff4 {

    private static final ECDomainParameters K1;
    private static final String[] SCHEMES = {
        "secp256k1-key", "ed25519-key", "ecdsa", "bip340", "ed25519"
    };

    static {
        ECCurve.Fp curve =
                new ECCurve.Fp(H4.P, BigInteger.ZERO, BigInteger.valueOf(7), H4.N, BigInteger.ONE);
        K1 = new ECDomainParameters(curve, curve.createPoint(H4.GX, H4.GY), H4.N, BigInteger.ONE);
    }

    /** Per-scheme tallies shared by all worker threads. */
    private static final class Tally {
        final AtomicInteger failures = new AtomicInteger();
        final AtomicInteger repeats = new AtomicInteger();
        final ConcurrentSkipListSet<String> seenR = new ConcurrentSkipListSet<>();
        final CopyOnWriteArrayList<String> bad = new CopyOnWriteArrayList<>();
        final AtomicInteger done = new AtomicInteger();
    }

    public static void main(String[] args) throws Exception {
        Path out = Path.of(args[0]);
        Files.createDirectories(out);
        int n = args.length > 1 ? Integer.parseInt(args[1]) : 100_000;
        int threads = args.length > 2 ? Integer.parseInt(args[2]) : 4;
        long masterSeed = args.length > 3 ? Long.parseLong(args[3]) : 0x7234L;
        long t0 = System.currentTimeMillis();
        java.util.Map<String, Tally> tallies = new java.util.TreeMap<>();
        for (String s : SCHEMES) tallies.put(s, new Tally());
        // Cards are constructed sequentially in the main thread (sim setup is not thread-safe);
        // each worker then drives its own card, which a ThreadLocal runtime makes independent.
        List<R4Host.World> worlds = new ArrayList<>();
        for (int t = 0; t < threads; t++) worlds.add(R4Host.verified());
        List<Thread> pool = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            R4Host.World w = worlds.get(t);
            int lo = t * n / threads, hi = (t + 1) * n / threads;
            Thread th =
                    new Thread(
                            () -> {
                                for (String s : SCHEMES)
                                    slice(s, lo, hi, masterSeed, w, tallies.get(s));
                            },
                            "diff-" + t);
            pool.add(th);
            th.start();
        }
        for (Thread th : pool) th.join();
        try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(out.resolve("summary.txt")))) {
            w.println("masterSeed=" + masterSeed + " n=" + n + " threads=" + threads);
            w.println("wall=" + (System.currentTimeMillis() - t0) + "ms");
            for (var e : tallies.entrySet()) {
                Tally t = e.getValue();
                w.println(
                        e.getKey()
                                + " n="
                                + t.done.get()
                                + " failures="
                                + t.failures.get()
                                + " repeats="
                                + t.repeats.get());
                try (PrintWriter bw =
                        new PrintWriter(
                                Files.newBufferedWriter(
                                        out.resolve(e.getKey() + "-failures.txt")))) {
                    t.bad.forEach(bw::println);
                }
            }
        }
        System.out.println("done " + (System.currentTimeMillis() - t0) + "ms");
    }

    /** Runs cases {@code [lo, hi)} of {@code scheme} on {@code w}'s verified session. */
    private static void slice(
            String scheme, int lo, int hi, long masterSeed, R4Host.World w, Tally tally) {
        long schemeSeed = masterSeed ^ scheme.hashCode();
        byte[] seed64 = R4Host.seed();
        for (int i = lo; i < hi; i++) {
            String tag = "i=" + i + " seed=" + schemeSeed;
            // §8.4 tears the session on the response carrying ctr = 0xFFFF — a long slice
            // outlives one session; re-OPEN + re-VERIFY and retry the case once
            for (int retry = 0; retry < 2; retry++) {
                try {
                    Random rnd = new Random(schemeSeed * 1_000_003L + i);
                    switch (scheme) {
                        case "secp256k1-key" -> {
                            long[] path = path(rnd, false);
                            Session4.R4 r = w.s.publicKey(0, path);
                            H4.Node node = H4.bip32Derive(seed64, path);
                            byte[] want =
                                    node == null
                                            ? null
                                            : H4.cat(
                                                    H4.k1Compress(H4.k1Mul(H4.big(node.k()), H4.G)),
                                                    node.c());
                            if (!r.ok()
                                    || r.data().length != 65
                                    || want == null
                                    || !Arrays.equals(want, r.data())) {
                                bad(tally, tag, "pk sw=" + r.sw());
                            }
                        }
                        case "ed25519-key" -> {
                            long[] path = path(rnd, true);
                            Session4.R4 r = w.s.publicKey(1, path);
                            H4.Node node = H4.slip10Derive(seed64, path);
                            if (!r.ok()
                                    || r.data().length != 64
                                    || !Arrays.equals(H4.ed25519PublicWei(node.k()), r.data())) {
                                bad(tally, tag, "edpk sw=" + r.sw());
                            }
                        }
                        case "ecdsa" -> {
                            byte[] dig = new byte[32];
                            rnd.nextBytes(dig);
                            long[] path = path(rnd, false);
                            Session4.R4 r = w.s.signEcdsa(dig, path);
                            if (!r.ok() || r.data().length != 64) {
                                bad(tally, tag, "ecdsa sw=" + r.sw());
                            } else {
                                byte[] sig = r.data();
                                H4.Node node = H4.bip32Derive(seed64, path);
                                H4.Pt pub = H4.k1Mul(H4.big(node.k()), H4.G);
                                boolean h4ok = H4.ecdsaVerify(pub, dig, sig);
                                boolean bcok = bcEcdsa(pub, dig, sig);
                                if (!h4ok || !bcok) {
                                    bad(tally, tag, "ecdsa invalid h4=" + h4ok + " bc=" + bcok);
                                }
                                if (!tally.seenR.add(H4.hex(Arrays.copyOf(sig, 32)))) {
                                    tally.repeats.incrementAndGet();
                                }
                            }
                        }
                        case "bip340" -> {
                            byte[] msg = new byte[32];
                            rnd.nextBytes(msg);
                            long[] path = path(rnd, false);
                            int kind = i % 3;
                            byte[] tweak;
                            if (kind == 0) {
                                tweak = new byte[32];
                            } else if (kind == 1) {
                                H4.Node node0 = H4.bip32Derive(seed64, path);
                                byte[] px = H4.be32(H4.k1Mul(H4.big(node0.k()), H4.G).x());
                                tweak = H4.taggedHash("TapTweak", px);
                            } else {
                                do {
                                    tweak = new byte[32];
                                    rnd.nextBytes(tweak);
                                } while (H4.big(tweak).compareTo(H4.N) >= 0);
                            }
                            Session4.R4 r = w.s.signBip340(msg, tweak, path);
                            if (!r.ok() || r.data().length != 64) {
                                bad(tally, tag, "bip340 sw=" + r.sw());
                            } else {
                                byte[] sig = r.data();
                                H4.Node node = H4.bip32Derive(seed64, path);
                                BigInteger d0 = H4.big(node.k());
                                byte[] qx = H4.bip340TweakPubX(d0, tweak);
                                boolean h4ok = qx != null && H4.bip340Verify(qx, msg, sig);
                                boolean bcok = bcBip340(d0, tweak, msg, sig);
                                if (!h4ok || !bcok) {
                                    bad(tally, tag, "bip340 invalid h4=" + h4ok + " bc=" + bcok);
                                }
                                if (!tally.seenR.add(H4.hex(Arrays.copyOf(sig, 32)))) {
                                    tally.repeats.incrementAndGet();
                                }
                            }
                        }
                        case "ed25519" -> {
                            int len = rnd.nextInt(1025);
                            byte[] m = new byte[len];
                            rnd.nextBytes(m);
                            long[] path = path(rnd, true);
                            H4.Node node = H4.slip10Derive(seed64, path);
                            byte[] encA =
                                    H4.weiToEd25519(H4.weiPoint(H4.ed25519PublicWei(node.k())));
                            byte[] sig = w.s.signEd25519(path, m, encA);
                            if (sig == null || sig.length != 64) {
                                bad(tally, tag, "ed25519 failed");
                            } else {
                                boolean h4ok = H4.ed25519Verify(encA, m, sig);
                                boolean bcok = bcEd25519(encA, m, sig);
                                if (!h4ok || !bcok) {
                                    bad(tally, tag, "ed25519 invalid h4=" + h4ok + " bc=" + bcok);
                                }
                                if (!tally.seenR.add(H4.hex(Arrays.copyOf(sig, 32)))) {
                                    tally.repeats.incrementAndGet();
                                }
                            }
                        }
                        default -> throw new IllegalArgumentException(scheme);
                    }
                } catch (IllegalStateException ise) {
                    if (!"no open session".equals(ise.getMessage()) || retry == 1) {
                        bad(tally, tag, "exception " + ise);
                        break;
                    }
                    R4Host.open(w);
                    Session4.R4 v = w.s.verify(R4Host.accessHash());
                    if (!v.ok()) {
                        bad(tally, tag, "reverify sw=" + Integer.toHexString(v.sw()));
                        break;
                    }
                    continue;
                } catch (Exception e) {
                    bad(tally, tag, "exception " + e);
                }
                break;
            }
            tally.done.incrementAndGet();
        }
    }

    private static void bad(Tally t, String tag, String what) {
        t.failures.incrementAndGet();
        t.bad.add(tag + " " + what);
    }

    private static long[] path(Random rnd, boolean hardenedOnly) {
        int depth = 1 + rnd.nextInt(5);
        long[] p = new long[depth];
        for (int i = 0; i < depth; i++) {
            long idx = rnd.nextInt() & 0x7FFFFFFFL;
            boolean hard = hardenedOnly || i < depth - 2 || rnd.nextBoolean();
            p[i] = hard ? idx | 0x80000000L : idx;
        }
        return p;
    }

    // ---- BouncyCastle second oracle --------------------------------------------------

    private static boolean bcEcdsa(H4.Pt pub, byte[] digest, byte[] sig) {
        ECPoint q = K1.getCurve().createPoint(pub.x(), pub.y());
        BigInteger rr = H4.big(Arrays.copyOf(sig, 32));
        BigInteger ss = H4.big(Arrays.copyOfRange(sig, 32, 64));
        ECDSASigner v = new ECDSASigner();
        v.init(false, new ECPublicKeyParameters(q, K1));
        return v.verifySignature(digest, rr, ss);
    }

    private static boolean bcBip340(BigInteger d0, byte[] tweak, byte[] msg, byte[] sig) {
        // independent equation: s·G = R + e·Q on BC's curve (§12.2/BIP-340 verify)
        H4.Pt q = H4.k1Mul(d0, H4.G);
        if (q.y().testBit(0)) q = new H4.Pt(q.x(), H4.P.subtract(q.y()));
        BigInteger t = H4.big(tweak);
        q = t.signum() == 0 ? q : H4.k1Add(q, H4.k1Mul(t, H4.G));
        if (q == null) return false;
        if (q.y().testBit(0)) {
            q = new H4.Pt(q.x(), H4.P.subtract(q.y())); // BIP-340 lifts x to the even-y point
        }
        BigInteger rr = H4.big(Arrays.copyOf(sig, 32));
        BigInteger ss = H4.big(Arrays.copyOfRange(sig, 32, 64));
        if (rr.compareTo(H4.P) >= 0 || ss.compareTo(H4.N) >= 0) return false;
        BigInteger e =
                H4.big(
                                H4.taggedHash(
                                        "BIP0340/challenge",
                                        Arrays.copyOf(sig, 32),
                                        H4.be32(q.x()),
                                        msg))
                        .mod(H4.N);
        ECPoint sG = K1.getG().multiply(ss);
        ECPoint eQ = K1.getCurve().createPoint(q.x(), q.y()).multiply(e);
        ECPoint rp = sG.subtract(eQ).normalize();
        if (rp.isInfinity() || rp.getYCoord().toBigInteger().testBit(0)) return false;
        return rp.getXCoord().toBigInteger().equals(rr);
    }

    private static boolean bcEd25519(byte[] pubEnc, byte[] msg, byte[] sig) {
        Ed25519Signer v = new Ed25519Signer();
        v.init(false, new Ed25519PublicKeyParameters(pubEnc, 0));
        v.update(msg, 0, msg.length);
        return v.verifySignature(sig);
    }
}
