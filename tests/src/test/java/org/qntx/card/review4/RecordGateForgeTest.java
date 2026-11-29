// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.RealCardCheck;

/**
 * PoC-7 for finding R4-07: the record gate does not bind the record to the physical card nor to the
 * suite's actual counts — a forged header (another card's ATR/CPLC/IDENTIFY, a zeroed apdu-log
 * hash, {@code passed 1}, a fake date) over the committed class table passes {@link
 * RealCardCheck#violations} untouched. SECURITY.md calls the record a maintainer assertion; this
 * test shows exactly how much an assertion can carry.
 */
final class RecordGateForgeTest {

    private static Path repoRoot() {
        Path d = Path.of(System.getProperty("user.dir")).toAbsolutePath();
        for (; d != null; d = d.getParent()) {
            if (Files.exists(d.resolve("settings.gradle.kts"))
                    && Files.isDirectory(d.resolve("realcard"))) {
                return d;
            }
        }
        throw new IllegalStateException(
                "repo root not found from " + System.getProperty("user.dir"));
    }

    private static boolean ancestor(Path dir, String commit) throws Exception {
        Process p =
                new ProcessBuilder(
                                "git",
                                "-C",
                                dir.toString(),
                                "merge-base",
                                "--is-ancestor",
                                commit,
                                "HEAD")
                        .redirectErrorStream(true)
                        .start();
        p.getInputStream().readAllBytes();
        return p.waitFor() == 0;
    }

    @Test
    void forgedRecordPassesTheGate() throws Exception {
        Path root = repoRoot();
        String record =
                Files.readString(
                        root.resolve("realcard")
                                .resolve(
                                        "aeb9012eb1140194b16b4661cf433ca5d94cf83d877fd1d5e1aa6c368a66efab.txt"));
        Map<String, String> fields = new java.util.LinkedHashMap<>();
        List<String> suite = new java.util.ArrayList<>();
        for (String line : record.split("\n")) {
            int sp = line.indexOf(' ');
            if (line.startsWith("class ")) {
                String rest = line.substring(6);
                suite.add(rest.substring(0, rest.lastIndexOf(' ')));
            } else if (sp > 0) {
                fields.put(line.substring(0, sp), line.substring(sp + 1));
            }
            if (line.isEmpty()) break;
        }
        String forged =
                record.replaceFirst("atr .*", "atr 3B8F8001804F0CA000000306030001000000006A")
                        .replaceFirst(
                                "cplc .*",
                                "cplc 4792f0ff7f0090000000000000000000000000000000000000000000000000000000000000000000000000")
                        .replaceFirst(
                                "identify .*",
                                "identify 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                        .replaceFirst("apdu-log-sha256 .*", "apdu-log-sha256 " + "0".repeat(64))
                        .replaceFirst("passed \\d+", "passed 1")
                        .replaceFirst("date .*", "date 2026-11-28T00:00:00Z");
        Map<String, String> trees = new java.util.LinkedHashMap<>();
        for (String k :
                new String[] {
                    "tree-tests", "tree-applet", "tree-host", "tree-sim", "tree-buildSrc"
                }) {
            trees.put(k, fields.get(k));
        }
        List<String> v =
                RealCardCheck.violations(
                        forged,
                        fields.get("cap"),
                        trees,
                        c -> {
                            try {
                                return ancestor(root, c);
                            } catch (Exception e) {
                                throw new IllegalStateException(e);
                            }
                        },
                        suite);
        System.out.println("FORGED_VIOLATIONS=" + v);
        assertEquals(List.of(), v, "the gate accepts a record bound to a different card — R4-07");
    }
}
