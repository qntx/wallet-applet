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
 * Regression for finding R4-06: {@code release.yml} must state the release checkout's {@code
 * fetch-depth}. This test clones the repository with exactly that shape (0 means full history) and
 * asserts the committed record whose commit is not HEAD passes the gate. A depth-1 clone remains a
 * documented control and must reject the same record.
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
    void releaseCheckoutShapeAcceptsItsOwnRecord() throws Exception {
        Path root = repoRoot();
        int fetchDepth = releaseFetchDepth(root.resolve(".github/workflows/release.yml"));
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

        Path tmp = Files.createTempDirectory("r4-release-shape");
        Path shaped = cloneShape(root, tmp, fetchDepth, "release-shape");
        List<String> shapedV =
                RealCardCheck.violations(
                        record, fields.get("cap"), trees, c -> anc(shaped, c), suite);
        System.out.println("FETCH_DEPTH=" + fetchDepth);
        System.out.println("SHAPED_VIOLATIONS=" + shapedV);
        assertEquals(List.of(), shapedV, "the record must pass in the release clone shape");

        Path shallow = cloneShape(root, tmp, 1, "depth-one-control");
        List<String> shallowV =
                RealCardCheck.violations(
                        record, fields.get("cap"), trees, c -> anc(shallow, c), suite);
        System.out.println("SHALLOW_VIOLATIONS=" + shallowV);
        assertTrue(
                shallowV.stream()
                        .anyMatch(
                                v ->
                                        v.contains(commit)
                                                && v.contains("is not an ancestor of HEAD")),
                "depth-1 control must keep rejecting the old record commit: " + shallowV);
    }

    /** The release job checkout's explicit fetch-depth; the test fails when it is absent. */
    private static int releaseFetchDepth(Path workflow) throws Exception {
        List<String> lines = Files.readAllLines(workflow);
        boolean release = false;
        boolean checkout = false;
        for (String line : lines) {
            if (line.equals("  release:")) {
                release = true;
            } else if (release
                    && line.matches("  [a-zA-Z0-9_-]+:.*")
                    && !line.equals("  release:")) {
                break;
            }
            if (release && line.contains("actions/checkout@")) {
                checkout = true;
            }
            if (checkout && line.trim().startsWith("fetch-depth:")) {
                return Integer.parseInt(line.trim().substring("fetch-depth:".length()).trim());
            }
        }
        throw new IllegalStateException("release checkout fetch-depth is absent");
    }

    private static Path cloneShape(Path root, Path tmp, int depth, String name) throws Exception {
        java.util.List<String> cmd = new java.util.ArrayList<>(List.of("git", "clone"));
        if (depth != 0) {
            cmd.add("--depth");
            cmd.add(Integer.toString(depth));
        }
        cmd.add("file://" + root);
        cmd.add(tmp.resolve(name).toString());
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String cloneOut = new String(p.getInputStream().readAllBytes());
        assertEquals(0, p.waitFor(), "clone failed: " + cloneOut);
        return tmp.resolve(name);
    }
}
