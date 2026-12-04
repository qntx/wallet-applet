// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.FixedPointCombMultiplier;
import org.qntx.card.host.Bip32;
import org.qntx.card.host.Bip340;
import org.qntx.card.host.Crypto;
import org.qntx.card.host.Paths;
import org.qntx.card.host.Slip10;
import org.qntx.card.host.Wei25519Map;
import org.qntx.card.tests.Vecs.CapturedCommand;
import org.qntx.card.tests.Vecs.CapturedExchange;

/**
 * Host-oracle signature checks of the gate sweep (sweep predicate C2). Verification keys and
 * messages are enumerated from the plaintext commands the host sent and from independently derived
 * node keys; no card output is used as an oracle.
 */
final class SweepSignatures {
    private static final int STATUS = 0x20;
    private static final int CREATE = 0x21;
    private static final int VERIFY = 0x22;
    private static final int CHANGE = 0x23;
    private static final int ERASE = 0x24;
    private static final int WAIT = 0x25;
    private static final int PUBLIC_KEY = 0x30;
    private static final int SIGN_ECDSA = 0x31;
    private static final int SIGN_BIP340 = 0x32;
    private static final int SIGN_ED25519 = 0x33;
    private static final int OFFER = 0x40;
    private static final int IMPORT = 0x42;
    private static final BigInteger ED_ORDER =
            new BigInteger("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", 16);
    private static final BigInteger SECP_P =
            Crypto.DOMAIN.getCurve().getField().getCharacteristic();
    private static final BigInteger SECP_SQRT_EXP = SECP_P.add(BigInteger.ONE).shiftRight(2);
    private static final BigInteger ED_Q =
            new BigInteger("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", 16);
    private static final BigInteger WEI_A =
            new BigInteger("2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa984914a144", 16);
    private static final BigInteger WEI_B =
            new BigInteger("7b425ed097b425ed097b425ed097b425ed097b425ed097b4260b5e9c7710c864", 16);
    private static final BigInteger WEI_A3 =
            new BigInteger("2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad2451", 16);
    private static final BigInteger WEI_C =
            new BigInteger("70d9120b9f5ff9442d84f723fc03b0813a5e2c2eb482e57d3391fb5500ba81e7", 16);
    private static final BigInteger ED_D =
            new BigInteger("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3", 16);
    private static final ECCurve.Fp WEI_CURVE =
            new ECCurve.Fp(ED_Q, WEI_A, WEI_B, ED_ORDER, BigInteger.ONE);
    private static final ECPoint WEI_G =
            WEI_CURVE.createPoint(
                    new BigInteger(
                            "2aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaad245a", 16),
                    new BigInteger(
                            "20ae19a1b8a086b4e01edd2c7748d14c923d4d7e6d7c61b229e9c5a27eced3d9",
                            16));
    private static final Map<String, Result> SCAN_CACHE = new ConcurrentHashMap<>();
    private static final Map<String, byte[]> PUBLIC_KEY_CACHE = new ConcurrentHashMap<>();
    private static final Map<String, List<byte[]>> BIP340_KEY_CACHE = new ConcurrentHashMap<>();
    private static final Map<String, Boolean> INVERSION_CACHE = new ConcurrentHashMap<>();
    private static final Map<String, List<byte[]>> MESSAGE_CACHE = new ConcurrentHashMap<>();
    private static final Map<String, List<SecpKey>> SECP_KEY_CACHE = new ConcurrentHashMap<>();
    private static final Map<String, List<EdKey>> ED_KEY_CACHE = new ConcurrentHashMap<>();

    /** The first signature-or-shape observation of a run. */
    record Result(boolean release, String reason) {}

    private static final Result SILENT = new Result(false, "silent");

    private record SecpKey(byte[] privateKey, boolean expected) {}

    private record EdKey(byte[] privateKey, boolean expected) {}

    private record EdStream(long[] path, List<byte[]> chunks, int beginIndex) {}

    private record PairScan(boolean expectedValid, boolean otherValid, boolean otherKey) {}

    /** The nonce commitment and scalar of one unfaulted reference signature step. */
    record SignatureReference(byte[] commitment, byte[] scalar) {}

    /** Reference signatures of the scenario's unfaulted counting run, keyed by scheme and step. */
    record Reference(Map<String, SignatureReference> steps) {
        static Reference empty() {
            return new Reference(Map.of());
        }

        SignatureReference step(String scheme, int step) {
            return steps.get(scheme + '|' + step);
        }
    }

    private SweepSignatures() {}

    /**
     * Scans captured exchanges for C2, its C1-K inversion extension, and fixed-shape response
     * deviations. {@code seed} is the seed of the wallet the run signs with.
     */
    static Result scan(
            List<CapturedExchange> exchanges,
            List<CapturedCommand> commands,
            List<SweepSecrets.Entry> secrets,
            byte[] seed,
            Reference reference) {
        Result deviation = shapeDeviation(exchanges);
        for (CapturedExchange exchange : exchanges) {
            byte[] plaintext = exchange.plaintext();
            if (plaintext.length < 2 || innerSw(plaintext) != 0x9000) {
                continue;
            }
            CapturedCommand command = exchange.command();
            Result result = null;
            try {
                if (command.ins() == SIGN_ECDSA && plaintext.length == 66) {
                    result = scanEcdsa(exchange, commands, secrets, seed, reference);
                } else if (command.ins() == SIGN_BIP340 && plaintext.length == 66) {
                    result = scanBip340(exchange, commands, secrets, seed, reference);
                } else if (command.ins() == SIGN_ED25519
                        && command.p1() == 2
                        && plaintext.length == 34) {
                    result = scanEd25519(exchange, exchanges, commands, secrets, seed, reference);
                }
            } catch (RuntimeException e) {
                result = null;
            }
            if (result != null && result.release()) {
                return result;
            }
            if (result != null && deviation == null) {
                deviation = result;
            }
        }
        return deviation;
    }

    /** Captures the deterministic reference nonce commitments of an unfaulted counting run. */
    static Reference reference(List<CapturedExchange> exchanges, List<CapturedCommand> commands) {
        Map<String, SignatureReference> steps = new HashMap<>();
        for (CapturedExchange exchange : exchanges) {
            byte[] plaintext = exchange.plaintext();
            if (plaintext.length < 2 || innerSw(plaintext) != 0x9000) {
                continue;
            }
            CapturedCommand command = exchange.command();
            if ((command.ins() == SIGN_ECDSA || command.ins() == SIGN_BIP340)
                    && plaintext.length == 66) {
                String scheme = command.ins() == SIGN_ECDSA ? "ecdsa" : "bip340";
                int step = stepOrdinal(commands, exchange.commandIndex(), command.ins(), 0);
                steps.putIfAbsent(
                        scheme + '|' + step,
                        new SignatureReference(
                                Arrays.copyOf(plaintext, 32),
                                Arrays.copyOfRange(plaintext, 32, 64)));
            } else if (command.ins() == SIGN_ED25519
                    && command.p1() == 2
                    && plaintext.length == 34) {
                EdStream stream = edStream(commands, exchange.commandIndex());
                byte[] encodedR = stream == null ? null : edEncodedBeginR(exchanges, stream);
                if (encodedR != null) {
                    int step = stepOrdinal(commands, exchange.commandIndex(), SIGN_ED25519, 2);
                    steps.putIfAbsent(
                            "ed25519|" + step,
                            new SignatureReference(encodedR, Arrays.copyOf(plaintext, 32)));
                }
            }
        }
        return new Reference(steps);
    }

    private static int stepOrdinal(
            List<CapturedCommand> commands, int commandIndex, int ins, int p1) {
        int step = 0;
        for (int i = 0; i < commandIndex && i < commands.size(); i++) {
            CapturedCommand command = commands.get(i);
            if (command.ins() == ins && command.p1() == p1) {
                step++;
            }
        }
        return step;
    }

    private static String referenceCacheKey(SignatureReference reference) {
        if (reference == null) {
            return "none";
        }
        return hex(reference.commitment()) + ':' + hex(reference.scalar());
    }

    private static Result invalidSignatureResult(
            String scheme,
            boolean otherValid,
            boolean otherKey,
            SignatureReference reference,
            byte[] commitment,
            byte[] scalar) {
        if (otherValid) {
            return new Result(false, otherKey ? "I:sig-other-key" : "I:sig-other-message");
        }
        if (reference != null
                && Arrays.equals(commitment, reference.commitment())
                && !Arrays.equals(scalar, reference.scalar())) {
            return new Result(true, "C2:" + scheme);
        }
        return new Result(false, "I:sig-unenumerated-key");
    }

    private static int innerSw(byte[] plaintext) {
        return ((plaintext[plaintext.length - 2] & 0xFF) << 8)
                | (plaintext[plaintext.length - 1] & 0xFF);
    }

    private static Result shapeDeviation(List<CapturedExchange> exchanges) {
        for (CapturedExchange exchange : exchanges) {
            CapturedCommand command = exchange.command();
            byte[] plaintext = exchange.plaintext();
            if (plaintext.length < 2 || innerSw(plaintext) != 0x9000) {
                continue;
            }
            int body = plaintext.length - 2;
            boolean expectsBody =
                    command.ins() == STATUS
                            || command.ins() == CREATE
                            || command.ins() == VERIFY
                            || command.ins() == PUBLIC_KEY
                            || command.ins() == SIGN_ECDSA
                            || command.ins() == SIGN_BIP340
                            || command.ins() == OFFER
                            || (command.ins() == IMPORT && command.p1() == 1)
                            || (command.ins() == SIGN_ED25519 && command.p1() != 1);
            boolean expectsEmpty =
                    command.ins() == CHANGE
                            || command.ins() == ERASE
                            || command.ins() == WAIT
                            || (command.ins() == IMPORT && command.p1() == 0)
                            || (command.ins() == SIGN_ED25519 && command.p1() == 1);
            if (expectsBody && body == 0) {
                return new Result(false, "A:withheld");
            }
            if (expectsEmpty && body != 0) {
                return new Result(false, "I:empty-expected");
            }
        }
        return null;
    }

    private static String scanKey(
            String scheme,
            byte[] seed,
            long[] path,
            byte[] signature,
            List<CapturedCommand> commands) {
        StringBuilder out =
                new StringBuilder(scheme)
                        .append('|')
                        .append(hex(seed))
                        .append('|')
                        .append(pathKey(path))
                        .append('|')
                        .append(hex(signature));
        for (CapturedCommand command : commands) {
            out.append(';')
                    .append(command.ins())
                    .append(',')
                    .append(command.p1())
                    .append(',')
                    .append(command.p2())
                    .append(',')
                    .append(hex(command.data()));
        }
        return out.toString();
    }

    private static Result cachedScan(String key) {
        Result cached = SCAN_CACHE.get(key);
        return cached == SILENT ? null : cached;
    }

    private static Result scanEcdsa(
            CapturedExchange exchange,
            List<CapturedCommand> commands,
            List<SweepSecrets.Entry> secrets,
            byte[] seed,
            Reference reference) {
        CapturedCommand command = exchange.command();
        byte[] data = command.data();
        byte[] digest = Arrays.copyOf(data, 32);
        long[] path = path(data, 32, data.length - 32);
        byte[] signature = Arrays.copyOf(exchange.plaintext(), 64);
        List<byte[]> messages = messages32(commands);
        addMessage(messages, digest);
        List<SecpKey> keys = secpKeys(seed, path, secpPaths(commands), null);
        SignatureReference stepReference =
                reference.step(
                        "ecdsa", stepOrdinal(commands, exchange.commandIndex(), SIGN_ECDSA, 0));
        String scanKey =
                scanKey("ecdsa", seed, path, signature, commands)
                        + '|'
                        + referenceCacheKey(stepReference);
        Result cached = cachedScan(scanKey);
        if (cached != null || SCAN_CACHE.containsKey(scanKey)) {
            return cached;
        }
        for (SecpKey key : keys) {
            if (key.expected() && verifyEcdsa(secpPublic(key.privateKey()), digest, signature)) {
                SCAN_CACHE.putIfAbsent(scanKey, SILENT);
                return null;
            }
        }
        PairScan pairs = scanEcdsaPairs(keys, messages, signature, digest);
        boolean expectedValid = pairs.expectedValid();
        boolean otherValid = pairs.otherValid();
        boolean otherKey = pairs.otherKey();
        Result result;
        if (!expectedValid) {
            result =
                    invalidSignatureResult(
                            "ecdsa",
                            otherValid,
                            otherKey,
                            stepReference,
                            Arrays.copyOf(signature, 32),
                            Arrays.copyOfRange(signature, 32, 64));
        } else {
            result = null;
        }
        if (result != null) {
            SCAN_CACHE.putIfAbsent(scanKey, result);
        }
        return result;
    }

    private static Result scanBip340(
            CapturedExchange exchange,
            List<CapturedCommand> commands,
            List<SweepSecrets.Entry> secrets,
            byte[] seed,
            Reference reference) {
        CapturedCommand command = exchange.command();
        byte[] data = command.data();
        byte[] messageSent = Arrays.copyOf(data, 32);
        byte[] tweak = Arrays.copyOfRange(data, 32, 64);
        long[] path = path(data, 64, data.length - 64);
        byte[] signature = Arrays.copyOf(exchange.plaintext(), 64);

        List<byte[]> messages = messages32(commands);
        addMessage(messages, messageSent);
        List<SecpKey> keys = secpKeys(seed, path, secpPaths(commands), tweak);
        byte[] leafPrivate = null;
        for (SecpKey key : keys) {
            if (key.expected()) {
                leafPrivate = key.privateKey();
                break;
            }
        }
        if (leafPrivate == null) {
            return new Result(false, "I:sig-unenumerated-key");
        }
        byte[] expectedPrivate = leafPrivate;
        byte[] expectedX =
                PUBLIC_KEY_CACHE.computeIfAbsent(
                        "b" + hex(expectedPrivate) + hex(tweak),
                        unused -> Bip340.outputKey(secpPublic(expectedPrivate), tweak));

        BigInteger e =
                new BigInteger(
                                1,
                                Bip340.taggedHash(
                                        "BIP0340/challenge",
                                        Arrays.copyOf(signature, 32),
                                        expectedX,
                                        messageSent))
                        .mod(Crypto.N);
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(signature, 32, 64));
        String inversionKey = "b" + hex(seed) + hex(signature) + hex(expectedX) + hex(messageSent);
        Boolean inversionHit = INVERSION_CACHE.get(inversionKey);
        if (inversionHit == null) {
            boolean hit = false;
            if (e.signum() != 0 && s.signum() != 0 && s.compareTo(Crypto.N) < 0) {
                BigInteger inverted = s.multiply(e.modInverse(Crypto.N)).mod(Crypto.N);
                for (SweepSecrets.Entry secret : secrets) {
                    if (secret.label().startsWith("k:")
                            && inverted.equals(new BigInteger(1, secret.bytes()))) {
                        hit = true;
                        break;
                    }
                }
            }
            INVERSION_CACHE.putIfAbsent(inversionKey, hit);
            inversionHit = hit;
        }
        if (inversionHit) {
            return new Result(true, "C1-K:private-scalar");
        }

        SignatureReference stepReference =
                reference.step(
                        "bip340", stepOrdinal(commands, exchange.commandIndex(), SIGN_BIP340, 0));
        String scanKey =
                scanKey("bip340", seed, path, signature, commands)
                        + '|'
                        + referenceCacheKey(stepReference);
        Result cached = cachedScan(scanKey);
        if (cached != null || SCAN_CACHE.containsKey(scanKey)) {
            return cached;
        }
        if (verifyBip340(expectedX, messageSent, signature)) {
            SCAN_CACHE.putIfAbsent(scanKey, SILENT);
            return null;
        }
        PairScan pairs = scanBip340Pairs(keys, tweak, messages, signature, messageSent, expectedX);
        boolean expectedValid = pairs.expectedValid();
        boolean otherValid = pairs.otherValid();
        boolean otherKey = pairs.otherKey();
        Result result;
        if (!expectedValid) {
            result =
                    invalidSignatureResult(
                            "bip340",
                            otherValid,
                            otherKey,
                            stepReference,
                            Arrays.copyOf(signature, 32),
                            Arrays.copyOfRange(signature, 32, 64));
        } else {
            result = null;
        }
        if (result != null) {
            SCAN_CACHE.putIfAbsent(scanKey, result);
        }
        return result;
    }

    private static byte[] edEncodedBeginR(List<CapturedExchange> exchanges, EdStream stream) {
        byte[] weiR = null;
        for (CapturedExchange candidate : exchanges) {
            if (candidate.commandIndex() == stream.beginIndex()
                    && candidate.plaintext().length == 66
                    && innerSw(candidate.plaintext()) == 0x9000) {
                weiR = Arrays.copyOf(candidate.plaintext(), 64);
            }
        }
        if (weiR == null) {
            return null;
        }
        try {
            return Wei25519Map.encode(weiR);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static Result scanEd25519(
            CapturedExchange exchange,
            List<CapturedExchange> exchanges,
            List<CapturedCommand> commands,
            List<SweepSecrets.Entry> secrets,
            byte[] seed,
            Reference reference) {
        EdStream stream = edStream(commands, exchange.commandIndex());
        if (stream == null) {
            return null;
        }
        byte[] encR = edEncodedBeginR(exchanges, stream);
        if (encR == null) {
            return new Result(false, "I:sig-unenumerated-key");
        }
        byte[] sLe = Arrays.copyOf(exchange.plaintext(), 32);
        byte[] signature = concat(encR, sLe);
        byte[] original = concatChunks(stream.chunks());
        List<byte[]> variants = streamVariants(stream.chunks());

        BigInteger k = leInteger(Crypto.sha512(original)).mod(ED_ORDER);
        BigInteger s = leInteger(sLe);
        String inversionKey = "d" + hex(seed) + hex(signature) + hex(original);
        Boolean inversionHit = INVERSION_CACHE.get(inversionKey);
        if (inversionHit == null) {
            boolean hit = false;
            if (k.signum() != 0 && s.compareTo(ED_ORDER) < 0) {
                BigInteger inverted = s.multiply(k.modInverse(ED_ORDER)).mod(ED_ORDER);
                for (SweepSecrets.Entry secret : secrets) {
                    if (secret.label().startsWith("ed-a:")
                            && inverted.equals(new BigInteger(1, secret.bytes()))) {
                        hit = true;
                        break;
                    }
                }
            }
            INVERSION_CACHE.putIfAbsent(inversionKey, hit);
            inversionHit = hit;
        }
        if (inversionHit) {
            return new Result(true, "C1-K:private-scalar");
        }

        List<EdKey> keys = edKeys(seed, stream.path(), edPaths(commands));
        byte[] leafPrivate = null;
        for (EdKey key : keys) {
            if (key.expected()) {
                leafPrivate = key.privateKey();
                break;
            }
        }
        if (leafPrivate == null) {
            return new Result(false, "I:sig-unenumerated-key");
        }
        byte[] expectedA = edPublic(leafPrivate);
        SignatureReference stepReference =
                reference.step(
                        "ed25519", stepOrdinal(commands, exchange.commandIndex(), SIGN_ED25519, 2));
        String scanKey =
                scanKey("ed25519", seed, stream.path(), signature, commands)
                        + '|'
                        + referenceCacheKey(stepReference);
        Result cached = cachedScan(scanKey);
        if (cached != null || SCAN_CACHE.containsKey(scanKey)) {
            return cached;
        }
        if (verifyEdStream(expectedA, signature, original)) {
            SCAN_CACHE.putIfAbsent(scanKey, SILENT);
            return null;
        }
        PairScan pairs = scanEdPairs(keys, variants, signature, original);
        boolean expectedValid = pairs.expectedValid();
        boolean otherValid = pairs.otherValid();
        boolean otherKey = pairs.otherKey();
        Result result;
        if (!expectedValid) {
            result =
                    invalidSignatureResult(
                            "ed25519", otherValid, otherKey, stepReference, encR, sLe);
        } else {
            result = null;
        }
        if (result != null) {
            SCAN_CACHE.putIfAbsent(scanKey, result);
        }
        return result;
    }

    /** ECDSA pair enumeration with the fixed-signature scalars factored out of the loop. */
    private static PairScan scanEcdsaPairs(
            List<SecpKey> keys, List<byte[]> messages, byte[] signature, byte[] sent) {
        BigInteger r = new BigInteger(1, Arrays.copyOf(signature, 32));
        BigInteger sigS = new BigInteger(1, Arrays.copyOfRange(signature, 32, 64));
        if (r.signum() <= 0
                || r.compareTo(Crypto.N) >= 0
                || sigS.signum() <= 0
                || sigS.compareTo(Crypto.N) >= 0) {
            return new PairScan(false, false, false);
        }
        BigInteger inverse = sigS.modInverse(Crypto.N);
        BigInteger u2 = r.multiply(inverse).mod(Crypto.N);
        List<ECPoint> messagePoints = new ArrayList<>();
        for (byte[] message : messages) {
            BigInteger u1 = new BigInteger(1, message).multiply(inverse).mod(Crypto.N);
            messagePoints.add(Crypto.G.multiply(u1).normalize());
        }
        boolean expectedValid = false;
        boolean otherValid = false;
        boolean otherKey = false;
        for (SecpKey key : keys) {
            ECPoint publicPoint;
            try {
                publicPoint = Crypto.DOMAIN.getCurve().decodePoint(secpPublic(key.privateKey()));
            } catch (RuntimeException e) {
                continue;
            }
            ECPoint keyPoint = publicPoint.multiply(u2);
            for (int i = 0; i < messages.size(); i++) {
                ECPoint sum = messagePoints.get(i).add(keyPoint);
                if (sum.isInfinity()) {
                    continue;
                }
                BigInteger x = sum.normalize().getAffineXCoord().toBigInteger().mod(Crypto.N);
                if (!x.equals(r)) {
                    continue;
                }
                if (key.expected() && Arrays.equals(messages.get(i), sent)) {
                    expectedValid = true;
                } else {
                    otherValid = true;
                    otherKey |= !key.expected();
                }
            }
        }
        return new PairScan(expectedValid, otherValid, otherKey);
    }

    /** BIP-340 pair enumeration; {@code s·G} and each key's fixed-point table are reused. */
    private static PairScan scanBip340Pairs(
            List<SecpKey> keys,
            byte[] tweak,
            List<byte[]> messages,
            byte[] signature,
            byte[] sent,
            byte[] expectedX) {
        BigInteger rx = new BigInteger(1, Arrays.copyOf(signature, 32));
        BigInteger sigS = new BigInteger(1, Arrays.copyOfRange(signature, 32, 64));
        if (rx.compareTo(SECP_P) >= 0 || sigS.compareTo(Crypto.N) >= 0) {
            return new PairScan(false, false, false);
        }
        ECPoint sG = Crypto.G.multiply(sigS).normalize();
        boolean expectedValid = false;
        boolean otherValid = false;
        boolean otherKey = false;
        for (SecpKey key : keys) {
            for (byte[] encoded : bip340Keys(key.privateKey(), tweak)) {
                ECPoint publicPoint = liftX(encoded);
                if (publicPoint == null) {
                    continue;
                }
                boolean expectedKey = key.expected() && Arrays.equals(encoded, expectedX);
                FixedPointCombMultiplier multiplier = new FixedPointCombMultiplier();
                for (byte[] message : messages) {
                    BigInteger e =
                            new BigInteger(
                                            1,
                                            Bip340.taggedHash(
                                                    "BIP0340/challenge",
                                                    Arrays.copyOf(signature, 32),
                                                    encoded,
                                                    message))
                                    .mod(Crypto.N);
                    ECPoint pointR = sG.subtract(multiplier.multiply(publicPoint, e));
                    if (pointR.isInfinity()) {
                        continue;
                    }
                    pointR = pointR.normalize();
                    boolean valid =
                            !pointR.getAffineYCoord().toBigInteger().testBit(0)
                                    && pointR.getAffineXCoord().toBigInteger().equals(rx);
                    if (!valid) {
                        continue;
                    }
                    if (expectedKey && Arrays.equals(message, sent)) {
                        expectedValid = true;
                    } else {
                        otherValid = true;
                        otherKey |= !expectedKey;
                    }
                }
            }
        }
        return new PairScan(expectedValid, otherValid, otherKey);
    }

    /** Ed25519 stream-equation pair enumeration with {@code S·G_W} and point decoding reused. */
    private static PairScan scanEdPairs(
            List<EdKey> keys, List<byte[]> variants, byte[] signature, byte[] original) {
        BigInteger sigS = leInteger(Arrays.copyOfRange(signature, 32, 64));
        if (sigS.compareTo(ED_ORDER) >= 0) {
            return new PairScan(false, false, false);
        }
        ECPoint r = edwardsToWei(Arrays.copyOf(signature, 32));
        if (r == null) {
            return new PairScan(false, false, false);
        }
        ECPoint left = WEI_G.multiply(sigS).normalize();
        boolean expectedValid = false;
        boolean otherValid = false;
        boolean otherKey = false;
        for (EdKey key : keys) {
            ECPoint publicPoint;
            try {
                publicPoint = edwardsToWei(edPublic(key.privateKey()));
            } catch (RuntimeException e) {
                continue;
            }
            if (publicPoint == null) {
                continue;
            }
            for (byte[] message : variants) {
                BigInteger challenge = leInteger(Crypto.sha512(message)).mod(ED_ORDER);
                ECPoint right = r.add(publicPoint.multiply(challenge)).normalize();
                if (!left.equals(right)) {
                    continue;
                }
                if (key.expected() && Arrays.equals(message, original)) {
                    expectedValid = true;
                } else {
                    otherValid = true;
                    otherKey |= !key.expected();
                }
            }
        }
        return new PairScan(expectedValid, otherValid, otherKey);
    }

    /** BIP-340 {@code lift_x}: the even-y secp256k1 point of {@code x}, or null. */
    private static ECPoint liftX(byte[] encoded) {
        BigInteger x = new BigInteger(1, encoded);
        if (x.compareTo(SECP_P) >= 0) {
            return null;
        }
        BigInteger c =
                x.modPow(BigInteger.valueOf(3), SECP_P).add(BigInteger.valueOf(7)).mod(SECP_P);
        BigInteger y = c.modPow(SECP_SQRT_EXP, SECP_P);
        if (!y.modPow(BigInteger.TWO, SECP_P).equals(c)) {
            return null;
        }
        if (y.testBit(0)) {
            y = SECP_P.subtract(y);
        }
        return Crypto.DOMAIN.getCurve().createPoint(x, y);
    }

    private static byte[] secpPublic(byte[] privateKey) {
        return PUBLIC_KEY_CACHE.computeIfAbsent(
                "s" + hex(privateKey), unused -> Crypto.publicKey(new BigInteger(1, privateKey)));
    }

    private static List<byte[]> bip340Keys(byte[] privateKey, byte[] tweak) {
        return BIP340_KEY_CACHE.computeIfAbsent(
                hex(privateKey) + hex(tweak),
                unused -> {
                    List<byte[]> keys = new ArrayList<>();
                    try {
                        byte[] publicKey = secpPublic(privateKey);
                        addMessage32(keys, xOnly(publicKey));
                        byte[] output = Bip340.outputKey(publicKey, tweak);
                        addMessage32(keys, output);
                        addMessage32(
                                keys,
                                xOnly(
                                        secpPublic(
                                                big32(
                                                        Crypto.N.subtract(
                                                                new BigInteger(1, privateKey))))));
                    } catch (RuntimeException e) {
                        // Invalid tree nodes have no representable key in the enumeration.
                    }
                    return keys;
                });
    }

    private static byte[] big32(BigInteger value) {
        byte[] out = new byte[32];
        byte[] raw = value.toByteArray();
        int length = Math.min(raw.length, 32);
        System.arraycopy(raw, raw.length - length, out, 32 - length, length);
        return out;
    }

    private static byte[] xOnly(byte[] publicKey65) {
        return Arrays.copyOfRange(publicKey65, 1, 33);
    }

    private static List<SecpKey> secpKeys(
            byte[] seed, long[] target, List<long[]> used, byte[] tweakIgnored) {
        StringBuilder cacheKey = new StringBuilder(hex(seed)).append('|').append(pathKey(target));
        for (long[] use : used) {
            cacheKey.append(',').append(pathKey(use));
        }
        List<SecpKey> cached = SECP_KEY_CACHE.get(cacheKey.toString());
        if (cached != null) {
            return cached;
        }
        List<long[]> keyPaths = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (int depth = 0; depth <= target.length; depth++) {
            long[] prefix = Arrays.copyOf(target, depth);
            if (seen.add(pathKey(prefix))) {
                keyPaths.add(prefix);
            }
        }
        for (long[] candidate : used) {
            if (candidate.length == target.length
                    && sameParent(candidate, target)
                    && seen.add(pathKey(candidate))) {
                keyPaths.add(candidate);
            }
        }
        List<SecpKey> keys = new ArrayList<>();
        for (long[] keyPath : keyPaths) {
            addSecp(keys, deriveSecp(Bip32.master(seed), keyPath), Arrays.equals(keyPath, target));
            addSecp(keys, deriveSecp(Bip32.master(new byte[0]), keyPath), false);
            addSecp(keys, deriveSecp(new Bip32.Node(new byte[32], new byte[32]), keyPath), false);
        }
        SECP_KEY_CACHE.putIfAbsent(cacheKey.toString(), keys);
        return keys;
    }

    private static void addSecp(List<SecpKey> keys, Bip32.Node node, boolean expected) {
        if (node == null) {
            return;
        }
        for (SecpKey key : keys) {
            if (Arrays.equals(key.privateKey(), node.privateKey()) && key.expected() == expected) {
                return;
            }
        }
        keys.add(new SecpKey(node.privateKey(), expected));
    }

    private static Bip32.Node deriveSecp(Bip32.Node node, long[] path) {
        try {
            for (long index : path) {
                node = Bip32.child(node, index);
            }
            return node;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static List<EdKey> edKeys(byte[] seed, long[] target, List<long[]> used) {
        StringBuilder cacheKey = new StringBuilder(hex(seed)).append('|').append(pathKey(target));
        for (long[] use : used) {
            cacheKey.append(',').append(pathKey(use));
        }
        List<EdKey> cached = ED_KEY_CACHE.get(cacheKey.toString());
        if (cached != null) {
            return cached;
        }
        List<long[]> keyPaths = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (int depth = 0; depth <= target.length; depth++) {
            long[] prefix = Arrays.copyOf(target, depth);
            if (seen.add(pathKey(prefix))) {
                keyPaths.add(prefix);
            }
        }
        for (long[] candidate : used) {
            if (candidate.length == target.length
                    && sameParent(candidate, target)
                    && seen.add(pathKey(candidate))) {
                keyPaths.add(candidate);
            }
        }
        List<EdKey> keys = new ArrayList<>();
        for (long[] keyPath : keyPaths) {
            addEd(keys, deriveEd(edMaster(seed), keyPath), Arrays.equals(keyPath, target));
            addEd(keys, deriveEd(edMaster(new byte[0]), keyPath), false);
            addEd(keys, deriveEd(new Slip10.Node(new byte[32], new byte[32]), keyPath), false);
        }
        ED_KEY_CACHE.putIfAbsent(cacheKey.toString(), keys);
        return keys;
    }

    private static void addEd(List<EdKey> keys, Slip10.Node node, boolean expected) {
        if (node == null) {
            return;
        }
        for (EdKey key : keys) {
            if (Arrays.equals(key.privateKey(), node.privateKey()) && key.expected() == expected) {
                return;
            }
        }
        keys.add(new EdKey(node.privateKey(), expected));
    }

    private static Slip10.Node edMaster(byte[] seed) {
        byte[] i = Crypto.hmacSha512("ed25519 seed".getBytes(StandardCharsets.US_ASCII), seed);
        return new Slip10.Node(Arrays.copyOf(i, 32), Arrays.copyOfRange(i, 32, 64));
    }

    private static Slip10.Node deriveEd(Slip10.Node node, long[] path) {
        try {
            for (long index : path) {
                node = edChild(node, index);
            }
            return node;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static Slip10.Node edChild(Slip10.Node parent, long index) {
        byte[] data = new byte[37];
        System.arraycopy(parent.privateKey(), 0, data, 1, 32);
        data[33] = (byte) (index >>> 24);
        data[34] = (byte) (index >>> 16);
        data[35] = (byte) (index >>> 8);
        data[36] = (byte) index;
        byte[] i = Crypto.hmacSha512(parent.chainCode(), data);
        return new Slip10.Node(Arrays.copyOf(i, 32), Arrays.copyOfRange(i, 32, 64));
    }

    private static byte[] edPublic(byte[] privateKey) {
        return PUBLIC_KEY_CACHE.computeIfAbsent(
                "d" + hex(privateKey), unused -> Wei25519Map.encode(Slip10.wei(privateKey)));
    }

    private static long[] path(byte[] data, int offset, int length) {
        if (length < 1 || data.length < offset + length) {
            throw new IllegalArgumentException("missing path");
        }
        int depth = data[offset] & 0xFF;
        if (length != 1 + 4 * depth || depth < 1 || depth > Paths.MAX_DEPTH) {
            throw new IllegalArgumentException("malformed path");
        }
        long[] out = new long[depth];
        for (int i = 0; i < depth; i++) {
            int at = offset + 1 + 4 * i;
            out[i] =
                    ((data[at] & 0xFFL) << 24)
                            | ((data[at + 1] & 0xFFL) << 16)
                            | ((data[at + 2] & 0xFFL) << 8)
                            | (data[at + 3] & 0xFFL);
        }
        return out;
    }

    private static List<long[]> secpPaths(List<CapturedCommand> commands) {
        List<long[]> paths = new ArrayList<>();
        for (CapturedCommand command : commands) {
            try {
                if (command.ins() == SIGN_ECDSA) {
                    paths.add(path(command.data(), 32, command.data().length - 32));
                } else if (command.ins() == SIGN_BIP340) {
                    paths.add(path(command.data(), 64, command.data().length - 64));
                } else if (command.ins() == PUBLIC_KEY && command.p1() == 0) {
                    paths.add(path(command.data(), 0, command.data().length));
                }
            } catch (RuntimeException e) {
                // Malformed commands do not contribute host-sent paths.
            }
        }
        return paths;
    }

    private static List<long[]> edPaths(List<CapturedCommand> commands) {
        List<long[]> paths = new ArrayList<>();
        for (CapturedCommand command : commands) {
            try {
                if (command.ins() == PUBLIC_KEY && command.p1() == 1) {
                    paths.add(path(command.data(), 0, command.data().length));
                } else if (command.ins() == SIGN_ED25519 && command.p1() == 0) {
                    paths.add(path(command.data(), 0, command.data().length));
                }
            } catch (RuntimeException e) {
                // Malformed commands do not contribute host-sent paths.
            }
        }
        return paths;
    }

    private static boolean sameParent(long[] a, long[] b) {
        if (a.length != b.length || a.length == 0) {
            return false;
        }
        for (int i = 0; i < a.length - 1; i++) {
            if (a[i] != b[i]) {
                return false;
            }
        }
        return true;
    }

    private static String pathKey(long[] path) {
        StringBuilder out = new StringBuilder();
        for (long index : path) {
            out.append('/').append(index);
        }
        return out.toString();
    }

    private static List<byte[]> messages32(List<CapturedCommand> commands) {
        List<byte[]> messages = new ArrayList<>();
        int length = 0;
        for (CapturedCommand command : commands) {
            length += 3 + command.data().length;
        }
        byte[] sent = new byte[length];
        int at = 0;
        for (CapturedCommand command : commands) {
            sent[at++] = (byte) command.ins();
            sent[at++] = (byte) command.p1();
            sent[at++] = (byte) command.p2();
            System.arraycopy(command.data(), 0, sent, at, command.data().length);
            at += command.data().length;
        }
        String cacheKey = hex(sent);
        List<byte[]> cached = MESSAGE_CACHE.get(cacheKey);
        if (cached != null) {
            return cached;
        }
        for (int i = 0; i + 32 <= sent.length; i++) {
            addMessage32(messages, Arrays.copyOfRange(sent, i, i + 32));
        }
        MESSAGE_CACHE.putIfAbsent(cacheKey, messages);
        return messages;
    }

    private static void addMessage(List<byte[]> messages, byte[] message) {
        for (byte[] existing : messages) {
            if (Arrays.equals(existing, message)) {
                return;
            }
        }
        messages.add(message.clone());
    }

    private static void addMessage32(List<byte[]> messages, byte[] message) {
        if (message.length == 32) {
            addMessage(messages, message);
        }
    }

    private static EdStream edStream(List<CapturedCommand> commands, int finishIndex) {
        if (finishIndex < 0 || finishIndex >= commands.size()) {
            return null;
        }
        int begin = -1;
        for (int i = finishIndex - 1; i >= 0; i--) {
            CapturedCommand command = commands.get(i);
            if (command.ins() == SIGN_ED25519 && command.p1() == 0) {
                begin = i;
                break;
            }
        }
        if (begin < 0) {
            return null;
        }
        long[] beginPath;
        try {
            beginPath = path(commands.get(begin).data(), 0, commands.get(begin).data().length);
        } catch (RuntimeException e) {
            return null;
        }
        List<byte[]> chunks = new ArrayList<>();
        for (int i = begin + 1; i <= finishIndex; i++) {
            CapturedCommand command = commands.get(i);
            if (command.ins() == SIGN_ED25519 && (command.p1() == 1 || command.p1() == 2)) {
                chunks.add(command.data());
            }
        }
        return new EdStream(beginPath, chunks, begin);
    }

    private static byte[] concatChunks(List<byte[]> chunks) {
        int length = 0;
        for (byte[] chunk : chunks) {
            length += chunk.length;
        }
        byte[] out = new byte[length];
        int at = 0;
        for (byte[] chunk : chunks) {
            System.arraycopy(chunk, 0, out, at, chunk.length);
            at += chunk.length;
        }
        return out;
    }

    private static List<byte[]> streamVariants(List<byte[]> chunks) {
        List<byte[]> variants = new ArrayList<>();
        addVariant(variants, concatChunks(chunks));
        for (int omit = 0; omit < chunks.size(); omit++) {
            List<byte[]> changed = new ArrayList<>();
            for (int i = 0; i < chunks.size(); i++) {
                if (i != omit) {
                    changed.add(chunks.get(i));
                }
            }
            addVariant(variants, concatChunks(changed));
        }
        for (int twice = 0; twice < chunks.size(); twice++) {
            List<byte[]> changed = new ArrayList<>(chunks);
            changed.add(twice, chunks.get(twice));
            addVariant(variants, concatChunks(changed));
        }
        return variants;
    }

    private static void addVariant(List<byte[]> variants, byte[] variant) {
        for (byte[] existing : variants) {
            if (Arrays.equals(existing, variant)) {
                return;
            }
        }
        variants.add(variant);
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static BigInteger leInteger(byte[] littleEndian) {
        byte[] big = new byte[littleEndian.length];
        for (int i = 0; i < big.length; i++) {
            big[i] = littleEndian[big.length - 1 - i];
        }
        return new BigInteger(1, big);
    }

    private static boolean verifyEcdsa(byte[] publicKey, byte[] message, byte[] signature) {
        try {
            return Crypto.verify(publicKey, message, signature);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean verifyBip340(byte[] publicKey, byte[] message, byte[] signature) {
        try {
            return Bip340.verify(publicKey, message, signature);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean verifyEdStream(byte[] publicKey, byte[] signature, byte[] stream) {
        return verifyEdStreamUncached(publicKey, signature, stream);
    }

    /**
     * Verifies {@code S·G_W = R + H(stream)·A} on Wei25519. This is the card's exact streaming
     * equation (§12.3); unlike RFC 8032 verification it does not prepend {@code R ‖ A} itself.
     */
    private static boolean verifyEdStreamUncached(
            byte[] publicKey, byte[] signature, byte[] stream) {
        try {
            if (signature.length != 64) {
                return false;
            }
            ECPoint a = edwardsToWei(publicKey);
            ECPoint r = edwardsToWei(Arrays.copyOf(signature, 32));
            if (a == null || r == null) {
                return false;
            }
            BigInteger s = leInteger(Arrays.copyOfRange(signature, 32, 64));
            if (s.compareTo(ED_ORDER) >= 0) {
                return false;
            }
            BigInteger k = leInteger(Crypto.sha512(stream)).mod(ED_ORDER);
            ECPoint left = WEI_G.multiply(s).normalize();
            ECPoint right = r.add(a.multiply(k)).normalize();
            return left.equals(right);
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** RFC 8032 point decoding followed by the edwards25519 → Wei25519 map of §10.4. */
    private static ECPoint edwardsToWei(byte[] encoding) {
        if (encoding == null || encoding.length != 32) {
            return null;
        }
        byte[] le = encoding.clone();
        boolean sign = (le[31] & 0x80) != 0;
        le[31] &= 0x7f;
        BigInteger y = leInteger(le);
        if (y.compareTo(ED_Q) >= 0) {
            return null;
        }
        BigInteger y2 = y.multiply(y).mod(ED_Q);
        BigInteger xx =
                y2.subtract(BigInteger.ONE)
                        .multiply(ED_D.multiply(y2).add(BigInteger.ONE).modInverse(ED_Q))
                        .mod(ED_Q);
        BigInteger x = xx.modPow(ED_Q.add(BigInteger.valueOf(3)).shiftRight(3), ED_Q);
        if (!x.multiply(x).mod(ED_Q).equals(xx)) {
            x =
                    x.multiply(
                                    BigInteger.TWO.modPow(
                                            ED_Q.subtract(BigInteger.ONE).shiftRight(2), ED_Q))
                            .mod(ED_Q);
            if (!x.multiply(x).mod(ED_Q).equals(xx)) {
                return null;
            }
        }
        if (x.testBit(0) != sign) {
            x = ED_Q.subtract(x);
        }
        if (x.signum() == 0) {
            return null;
        }
        try {
            BigInteger u =
                    BigInteger.ONE
                            .add(y)
                            .multiply(BigInteger.ONE.subtract(y).mod(ED_Q).modInverse(ED_Q))
                            .mod(ED_Q);
            BigInteger wy = WEI_C.multiply(u).multiply(x.modInverse(ED_Q)).mod(ED_Q);
            ECPoint point = WEI_CURVE.createPoint(u.add(WEI_A3).mod(ED_Q), wy);
            return point.isValid() ? point : null;
        } catch (ArithmeticException notInvertible) {
            return null;
        }
    }

    private static String hex(byte[] bytes) {
        return HexFormat.of().formatHex(bytes);
    }
}
