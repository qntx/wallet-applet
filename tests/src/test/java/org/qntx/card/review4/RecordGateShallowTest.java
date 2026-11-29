// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review4;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.qntx.card.RealCardCheck;

/**
 * PoC-6 for finding R4-06: {@code release.yml} checks out with no {@code fetch-depth}, so the
 * checkout is depth-1 — {@code git merge-base --is-ancestor <record-commit> HEAD} then fails on the
 * committed record's own commit and {@link RealCardCheck#violations} reports "is not an ancestor of
 * HEAD" for a record that is perfectly valid. Asserts the shallow clone rejects and the full clone
 * accepts the SAME record text.
 */
final class RecordGateShallowTest {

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

    /** {@code git merge-base --is-ancestor commit HEAD} in {@code dir} — true iff ancestor. */
    private static boolean anc(Path dir, String commit) {
        try {
            return ancestor(dir, commit);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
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
    void shallowCheckoutRejectsItsOwnRecord() throws Exception {
        Path root = repoRoot();
        Path recordFile =
                root.resolve("realcard")
                        .resolve(
                                "aeb9012eb1140194b16b4661cf433ca5d94cf83d877fd1d5e1aa6c368a66efab.txt");
        String record = Files.readString(recordFile);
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
        String commit = fields.get("commit");
        Map<String, String> trees = new java.util.LinkedHashMap<>();
        for (String k :
                new String[] {
                    "tree-tests", "tree-applet", "tree-host", "tree-sim", "tree-buildSrc"
                }) {
            trees.put(k, fields.get(k));
        }

        List<String> full =
                RealCardCheck.violations(
                        record, fields.get("cap"), trees, c -> anc(root, c), suite);
        System.out.println("FULL_VIOLATIONS=" + full);
        assertEquals(List.of(), full, "the committed record must pass in the full clone");

        Path tmp = Files.createTempDirectory("r4-shallow");
        Process p =
                new ProcessBuilder(
                                "git",
                                "clone",
                                "--depth",
                                "1",
                                "file://" + root,
                                tmp.resolve("c").toString())
                        .redirectErrorStream(true)
                        .start();
        String cloneOut = new String(p.getInputStream().readAllBytes());
        assertEquals(0, p.waitFor(), "shallow clone failed: " + cloneOut);
        Path shallow = tmp.resolve("c");
        List<String> shallowV =
                RealCardCheck.violations(
                        record, fields.get("cap"), trees, c -> anc(shallow, c), suite);
        System.out.println("SHALLOW_VIOLATIONS=" + shallowV);
        boolean ancestorProblem =
                shallowV.stream()
                        .anyMatch(
                                v ->
                                        v.contains(commit)
                                                && v.contains("is not an ancestor of HEAD"));
        assertTrue(
                ancestorProblem,
                "expected the ancestor violation on the shallow clone, got " + shallowV);
    }
}
