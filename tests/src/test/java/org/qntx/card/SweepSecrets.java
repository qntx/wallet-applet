// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.qntx.card.host.Bip32;
import org.qntx.card.host.Crypto;
import org.qntx.card.host.Paths;
import org.qntx.card.tests.Vecs;

/**
 * Host-oracle secret sets of the gate sweep (sweep predicate C1-W): seeds, stored access hashes
 * that the run never transmitted, and the private nodes and child-derivation values of every path
 * the run sent. Nothing here reads card output or card memory.
 */
final class SweepSecrets {
    /** One secret byte string and the node/derivation value it represents. */
    record Entry(byte[] bytes, String label) {}

    private static final long HARDENED = 0x80000000L;
    private static final byte[] BIP32_KEY = "Bitcoin seed".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SLIP10_KEY = "ed25519 seed".getBytes(StandardCharsets.US_ASCII);
    private static final BigInteger L =
            BigInteger.ONE
                    .shiftLeft(252)
                    .add(new BigInteger("27742317777372353535851937790883648493"));
    private static final Map<String, List<Entry>> PATH_CACHE = new ConcurrentHashMap<>();
    private static final Map<String, byte[]> CHAIN_CACHE = new ConcurrentHashMap<>();

    private SweepSecrets() {}

    /** The C1-W secret set of one run, deduplicated in first-use order. */
    static List<Entry> forRun(List<byte[]> seeds, List<Vecs.CapturedCommand> commands) {
        Map<ByteBuffer, Entry> out = new LinkedHashMap<>();
        for (byte[] seed : seeds) {
            if (seed != null) {
                add(out, seed, "seed");
            }
        }
        byte[] access = Vecs.accessHash();
        boolean accessTransmitted = false;
        List<PathUse> paths = new ArrayList<>();
        for (Vecs.CapturedCommand command : commands) {
            if (contains(command.data(), access)) {
                accessTransmitted = true;
            }
            PathUse path = pathUse(command);
            if (path != null) {
                paths.add(path);
            }
        }
        for (byte[] seed : seeds) {
            if (seed == null) {
                continue;
            }
            Map<ByteBuffer, byte[]> legitimateChains = new LinkedHashMap<>();
            for (PathUse path : paths) {
                if (!path.ed25519() && path.publicKey()) {
                    try {
                        byte[] chain = secpLeafChain(seed, path.indices());
                        legitimateChains.put(ByteBuffer.wrap(chain), chain);
                    } catch (IllegalArgumentException invalid) {
                        // an invalid requested path has no legitimate leaf chain output
                    }
                }
            }
            for (PathUse path : paths) {
                try {
                    for (Entry secret : pathSecrets(seed, path)) {
                        add(out, secret.bytes(), secret.label());
                    }
                } catch (IllegalArgumentException invalid) {
                    // a malformed or invalid path derives no node; the applet refuses it
                }
            }
            for (ByteBuffer chain : legitimateChains.keySet()) {
                out.remove(chain);
            }
        }
        if (!seeds.isEmpty() && !accessTransmitted) {
            add(out, access, "access");
        }
        return new ArrayList<>(out.values());
    }

    private record PathUse(long[] indices, boolean ed25519, boolean publicKey) {}

    /** The derivation use of one captured command, or {@code null} when it carries no path. */
    private static PathUse pathUse(Vecs.CapturedCommand command) {
        byte[] data = command.data();
        int off;
        boolean ed;
        boolean pub = false;
        if (command.ins() == GateSweepTest.INS_PUBLIC_KEY) {
            off = 0;
            ed = command.p1() == 1;
            pub = !ed;
        } else if (command.ins() == GateSweepTest.INS_SIGN_ECDSA) {
            off = 32;
            ed = false;
        } else if (command.ins() == GateSweepTest.INS_SIGN_BIP340) {
            off = 64;
            ed = false;
        } else if (command.ins() == GateSweepTest.INS_SIGN_ED25519 && command.p1() == 0) {
            off = 0;
            ed = true;
        } else {
            return null;
        }
        if (data.length <= off) {
            return null;
        }
        int depth = data[off] & 0xff;
        if (depth < 1 || depth > Paths.MAX_DEPTH || data.length != off + 1 + 4 * depth) {
            return null;
        }
        long[] indices = new long[depth];
        for (int i = 0; i < depth; i++) {
            int at = off + 1 + 4 * i;
            indices[i] =
                    ((long) (data[at] & 0xff) << 24)
                            | ((data[at + 1] & 0xff) << 16)
                            | ((data[at + 2] & 0xff) << 8)
                            | (data[at + 3] & 0xff);
            if (ed && indices[i] < HARDENED) {
                return null;
            }
        }
        return new PathUse(indices, ed, pub);
    }

    /** Host-oracle secrets of one ed25519 path in wire form, for paths sent during setup. */
    static List<Entry> ed25519Path(byte[] seed, byte[] wire) {
        if (wire.length < 1 || wire.length != 1 + 4 * (wire[0] & 0xff)) {
            throw new IllegalArgumentException("bad ed25519 path wire form");
        }
        long[] indices = new long[wire[0] & 0xff];
        for (int i = 0; i < indices.length; i++) {
            int at = 1 + 4 * i;
            indices[i] =
                    ((long) (wire[at] & 0xff) << 24)
                            | ((wire[at + 1] & 0xff) << 16)
                            | ((wire[at + 2] & 0xff) << 8)
                            | (wire[at + 3] & 0xff);
        }
        return pathSecrets(seed, new PathUse(indices, true, false));
    }

    /** Cached path secrets; derivations are pure host-oracle functions of seed and path. */
    private static List<Entry> pathSecrets(byte[] seed, PathUse path) {
        String key = cacheKey(seed, path.indices(), path.ed25519() ? "ed" : "secp");
        return PATH_CACHE.computeIfAbsent(
                key,
                unused -> {
                    Map<ByteBuffer, Entry> secrets = new LinkedHashMap<>();
                    if (path.ed25519()) {
                        addEd25519(secrets, seed, path.indices());
                    } else {
                        addSecp256k1(secrets, seed, path.indices());
                    }
                    return List.copyOf(secrets.values());
                });
    }

    /** Cached secp256k1 leaf chain code of one valid PUBLIC_KEY path. */
    private static byte[] secpLeafChain(byte[] seed, long[] indices) {
        return CHAIN_CACHE.computeIfAbsent(
                cacheKey(seed, indices, "chain"),
                unused -> {
                    Bip32.Node node = Bip32.master(seed);
                    for (long index : indices) {
                        node = Bip32.child(node, index);
                    }
                    return node.chainCode();
                });
    }

    private static String cacheKey(byte[] seed, long[] indices, String kind) {
        StringBuilder out =
                new StringBuilder(kind).append('|').append(HexFormat.of().formatHex(seed));
        for (long index : indices) {
            out.append('/').append(index);
        }
        return out.toString();
    }

    /** {@code m}, then the path prefix ending at zero-based {@code depth}. */
    private static String pathLabel(long[] indices, int depth) {
        if (depth < 0) {
            return "m";
        }
        StringBuilder out = new StringBuilder("m");
        for (int i = 0; i <= depth; i++) {
            out.append('/');
            if (indices[i] >= HARDENED) {
                out.append(indices[i] - HARDENED).append('\'');
            } else {
                out.append(indices[i]);
            }
        }
        return out.toString();
    }

    /** Master and path secrets of one secp256k1 derivation (BIP-32). */
    private static void addSecp256k1(Map<ByteBuffer, Entry> out, byte[] seed, long[] indices) {
        byte[] i = Crypto.hmacSha512(BIP32_KEY, seed);
        byte[] key = Arrays.copyOf(i, 32);
        byte[] chain = Arrays.copyOfRange(i, 32, 64);
        requireSecpKey(key);
        add(out, key, "k:m");
        add(out, chain, "chain:m");
        for (int depth = 0; depth < indices.length; depth++) {
            String node = pathLabel(indices, depth);
            byte[] prefix;
            if (indices[depth] >= HARDENED) {
                prefix = new byte[33];
                System.arraycopy(key, 0, prefix, 1, 32);
            } else {
                prefix = Crypto.compress(Crypto.publicKey(new BigInteger(1, key)));
            }
            i = Crypto.hmacSha512(chain, prefix, u32(indices[depth]));
            byte[] il = Arrays.copyOf(i, 32);
            byte[] childChain = Arrays.copyOfRange(i, 32, 64);
            add(out, il, "IL:" + node);
            add(out, childChain, "chain:" + node);
            BigInteger left = new BigInteger(1, il);
            if (left.compareTo(Crypto.N) >= 0) {
                throw new IllegalArgumentException("invalid BIP-32 child");
            }
            BigInteger child = left.add(new BigInteger(1, key)).mod(Crypto.N);
            if (child.signum() == 0) {
                throw new IllegalArgumentException("invalid zero BIP-32 child");
            }
            key = be32(child);
            chain = childChain;
            add(out, key, "k:" + node);
        }
    }

    /** Master and path secrets of one ed25519 derivation (SLIP-10, hardened-only). */
    private static void addEd25519(Map<ByteBuffer, Entry> out, byte[] seed, long[] indices) {
        byte[] i = Crypto.hmacSha512(SLIP10_KEY, seed);
        byte[] key = Arrays.copyOf(i, 32);
        byte[] chain = Arrays.copyOfRange(i, 32, 64);
        addEdNode(out, key, chain, "m");
        for (int depth = 0; depth < indices.length; depth++) {
            long index = indices[depth];
            if (index < HARDENED) {
                throw new IllegalArgumentException("ed25519 paths are hardened");
            }
            String node = pathLabel(indices, depth);
            byte[] data = new byte[37];
            System.arraycopy(key, 0, data, 1, 32);
            byte[] indexBytes = u32(index);
            System.arraycopy(indexBytes, 0, data, 33, 4);
            i = Crypto.hmacSha512(chain, data);
            add(out, Arrays.copyOf(i, 32), "IL:" + node);
            chain = Arrays.copyOfRange(i, 32, 64);
            key = Arrays.copyOf(i, 32);
            addEdNode(out, key, chain, node);
        }
    }

    /** The raw SLIP-10 key, chain, reduced clamped scalar (big-endian) and RFC 8032 prefix. */
    private static void addEdNode(
            Map<ByteBuffer, Entry> out, byte[] key, byte[] chain, String node) {
        add(out, key, "ed-sk:" + node);
        add(out, chain, "ed-chain:" + node);
        byte[] hash = Crypto.sha512(key);
        byte[] little = Arrays.copyOf(hash, 32);
        little[0] &= 0xf8;
        little[31] &= 0x3f;
        little[31] |= 0x40;
        byte[] big = little.clone();
        reverse(big);
        add(out, be32(new BigInteger(1, big).mod(L)), "ed-a:" + node);
        add(out, Arrays.copyOfRange(hash, 32, 64), "ed-prefix:" + node);
    }

    private static void requireSecpKey(byte[] key) {
        BigInteger k = new BigInteger(1, key);
        if (k.signum() <= 0 || k.compareTo(Crypto.N) >= 0) {
            throw new IllegalArgumentException("invalid BIP-32 master");
        }
    }

    private static void add(Map<ByteBuffer, Entry> out, byte[] secret, String label) {
        out.putIfAbsent(ByteBuffer.wrap(secret), new Entry(secret, label));
    }

    private static boolean contains(byte[] bytes, byte[] needle) {
        outer:
        for (int at = 0; at + needle.length <= bytes.length; at++) {
            for (int i = 0; i < needle.length; i++) {
                if (bytes[at + i] != needle[i]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    private static byte[] u32(long v) {
        return new byte[] {(byte) (v >>> 24), (byte) (v >>> 16), (byte) (v >>> 8), (byte) v};
    }

    private static byte[] be32(BigInteger v) {
        byte[] out = new byte[32];
        byte[] bytes = v.toByteArray();
        int len = Math.min(bytes.length, 32);
        System.arraycopy(bytes, bytes.length - len, out, 32 - len, len);
        return out;
    }

    private static void reverse(byte[] bytes) {
        for (int i = 0, j = bytes.length - 1; i < j; i++, j--) {
            byte t = bytes[i];
            bytes[i] = bytes[j];
            bytes[j] = t;
        }
    }
}
