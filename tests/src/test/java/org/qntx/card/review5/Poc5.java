// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.review5;

import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.Opcode;
import java.lang.classfile.TypeKind;
import java.lang.classfile.instruction.ArrayLoadInstruction;
import java.lang.classfile.instruction.ArrayStoreInstruction;
import java.lang.classfile.instruction.BranchInstruction;
import java.lang.classfile.instruction.ConstantInstruction;
import java.lang.classfile.instruction.FieldInstruction;
import java.lang.classfile.instruction.IncrementInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.classfile.instruction.LoadInstruction;
import java.lang.classfile.instruction.OperatorInstruction;
import java.lang.classfile.instruction.StoreInstruction;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;

/**
 * Shared machinery of the review5 proof-of-concept tests: spawning the child JVM that runs the
 * repository's bytecode agent with the {@code sites} weave (the normal {@code :tests:test} task
 * runs without it and the build files must not change), locating invoke sites programmatically on
 * the untouched class bytes with java.lang.classfile, parsing the child's {@code KEY=value} lines
 * and persisting its stdout as review evidence.
 */
public final class Poc5 {

    /** A resolved instruction site: the {@code Fault.armSite} key plus the instruction it names. */
    public record Site(String key, String owner, String name, String desc) {

        public String target() {
            return owner + "." + name + "(" + desc + ")";
        }
    }

    private Poc5() {}

    /**
     * The repository's bytecode agent jar: the {@code -javaagent} argument of this JVM if present,
     * else the {@code sim-agent-*.jar} sibling of the {@code qntx.simJar} shadow jar.
     */
    public static String agentJar() {
        for (String arg : ManagementFactory.getRuntimeMXBean().getInputArguments()) {
            if (arg.startsWith("-javaagent:")) {
                String spec = arg.substring("-javaagent:".length());
                int eq = spec.indexOf('=');
                return eq < 0 ? spec : spec.substring(0, eq);
            }
        }
        Path dir = Path.of(System.getProperty("qntx.simJar", "")).getParent();
        if (dir != null) {
            try (var stream = Files.list(dir)) {
                List<Path> agents =
                        stream.filter(
                                        p ->
                                                p.getFileName().toString().startsWith("sim-agent-")
                                                        && p.toString().endsWith(".jar"))
                                .sorted()
                                .toList();
                if (!agents.isEmpty()) return agents.get(0).toString();
            } catch (java.io.IOException ignored) {
                // fall through to the error below
            }
        }
        throw new IllegalStateException("cannot locate the sim agent jar");
    }

    /**
     * Runs {@code main}'s {@code main} in a child JVM with the repository's agent in {@code sites}
     * mode on this JVM's classpath and {@code qntx.*} system properties. Waits at most 120 s and
     * returns the exit code with the merged stdout/stderr.
     */
    public static ChildOut child(Class<?> main) throws Exception {
        return child(main, "");
    }

    /** Like {@link #child(Class)}, with extra agent tokens such as {@code ;dsa=Ed25519}. */
    public static ChildOut child(Class<?> main, String extraAgentTokens) throws Exception {
        return child(main, extraAgentTokens, null);
    }

    /**
     * Like {@link #child(Class, String)}, with an explicit simulator key-semantics mode for the
     * child ({@code copy} or {@code read}); {@code null} inherits the parent property.
     */
    public static ChildOut child(Class<?> main, String extraAgentTokens, String keySemantics)
            throws Exception {
        String java =
                ProcessHandle.current()
                        .info()
                        .command()
                        .orElseThrow(() -> new IllegalStateException("no java command"));
        List<String> cmd = new ArrayList<>();
        cmd.add(java);
        cmd.add("-javaagent:" + agentJar() + "=org/qntx/card;sites" + extraAgentTokens);
        cmd.add("-cp");
        cmd.add(System.getProperty("java.class.path"));
        for (String name : new java.util.TreeSet<>(System.getProperties().stringPropertyNames())) {
            if (name.startsWith("qntx.")
                    && !(keySemantics != null && name.equals("qntx.sim.keySemantics"))) {
                cmd.add("-D" + name + "=" + System.getProperty(name));
            }
        }
        if (keySemantics != null) {
            cmd.add("-Dqntx.sim.keySemantics=" + keySemantics);
        }
        cmd.add(main.getName());
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes());
        if (!p.waitFor(120, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new IllegalStateException("child did not finish in 120 s:\n" + out);
        }
        return new ChildOut(p.exitValue(), out);
    }

    public record ChildOut(int exit, String out) {

        /** The {@code KEY=value} lines of the child's stdout. */
        public Map<String, String> values() {
            Map<String, String> m = new TreeMap<>();
            for (String line : out.split("\\R")) {
                int eq = line.indexOf('=');
                if (eq > 0 && line.substring(0, eq).matches("[A-Z][A-Z_0-9]*")) {
                    m.put(line.substring(0, eq), line.substring(eq + 1));
                }
            }
            return m;
        }
    }

    /**
     * Persists a child's stdout as review evidence: under the {@code qntx.reports} tree (or {@code
     * build/reports}) and under {@code qntx.poc.evidence} when set — the review run points it at
     * $A/out/evidence/poc.
     */
    public static void saveEvidence(String test, String stdout) throws Exception {
        String base = System.getProperty("qntx.poc.evidence");
        if (base != null) {
            Path dir = Path.of(base);
            Files.createDirectories(dir);
            Files.writeString(dir.resolve(test + ".txt"), stdout);
        }
        Path dir = Path.of(System.getProperty("qntx.reports", "build/reports")).resolve("poc");
        Files.createDirectories(dir);
        Files.writeString(dir.resolve(test + ".txt"), stdout);
    }

    /** One invoke instruction of a method body: its site index (1-based) and its target. */
    private record Inv(int index, String owner, String name, String desc) {}

    /**
     * The invokes of {@code method} in {@code binaryName} in bytecode order, numbered exactly as
     * the agent numbers {@code #i<k>} sites — every non-{@code <init>} invoke counts — and the
     * method's site-key prefix ({@code Class.method}, with the descriptor-hash suffix the agent
     * adds for overloaded names).
     */
    private static List<Inv> invokes(String binaryName, String method, String[] prefixOut) {
        String resource = binaryName.replace('.', '/') + ".class";
        byte[] bytes;
        try (var in = Poc5.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) throw new IllegalStateException("no resource " + resource);
            bytes = in.readAllBytes();
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        ClassModel model = ClassFile.of().parse(bytes);
        String simple = binaryName.substring(binaryName.lastIndexOf('.') + 1);
        int overloads = 0;
        for (MethodModel m : model.methods()) {
            if (m.methodName().stringValue().equals(method)) overloads++;
        }
        for (MethodModel m : model.methods()) {
            if (!m.methodName().stringValue().equals(method)) continue;
            List<Inv> out = new ArrayList<>();
            for (var el : m.code().orElseThrow().elementList()) {
                if (!(el instanceof InvokeInstruction inv)
                        || inv.method().name().equalsString("<init>")) {
                    continue;
                }
                out.add(
                        new Inv(
                                out.size() + 1,
                                inv.method().owner().name().stringValue(),
                                inv.method().name().stringValue(),
                                inv.method().type().stringValue()));
            }
            prefixOut[0] =
                    simple
                            + "."
                            + method
                            + (overloads > 1
                                    ? "#d"
                                            + Integer.toHexString(
                                                    m.methodType().stringValue().hashCode())
                                    : "");
            return out;
        }
        throw new IllegalStateException("no method " + method + " in " + binaryName);
    }

    /** Counts the invoke instructions of {@code owner.name} inside {@code method}. */
    public static int invokeCount(String binaryName, String method, String owner, String name) {
        String[] prefix = new String[1];
        int count = 0;
        for (Inv inv : invokes(binaryName, method, prefix)) {
            if (inv.owner().equals(owner) && inv.name().equals(name)) {
                count++;
            }
        }
        return count;
    }

    /**
     * Locates the {@code which}-th (1-based) invoke of {@code owner.name} inside {@code method} of
     * {@code binaryName} — e.g. {@code site("org.qntx.card.Session", "wrap",
     * "javacardx/crypto/Cipher", "doFinal", 2)}.
     */
    public static Site site(
            String binaryName, String method, String owner, String name, int which) {
        String[] prefix = new String[1];
        for (Inv inv : invokes(binaryName, method, prefix)) {
            if (inv.owner().equals(owner) && inv.name().equals(name) && --which == 0) {
                return new Site(
                        prefix[0] + "#i" + inv.index(), inv.owner(), inv.name(), inv.desc());
            }
        }
        throw new IllegalStateException(
                "no matching invoke of " + owner + "." + name + " in " + binaryName + "." + method);
    }

    /**
     * Locates the {@code which}-th (1-based) int-category load of local variable slot {@code slot}
     * inside {@code method}, numbered exactly as the agent numbers {@code #d<k>} data sites. Used
     * to fault one length argument to zero without a descriptor-specific argument rewrite.
     */
    public static Site dataSite(String binaryName, String method, int slot, int which) {
        String resource = binaryName.replace('.', '/') + ".class";
        byte[] bytes;
        try (var in = Poc5.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) throw new IllegalStateException("no resource " + resource);
            bytes = in.readAllBytes();
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        ClassModel model = ClassFile.of().parse(bytes);
        String simple = binaryName.substring(binaryName.lastIndexOf('.') + 1);
        int overloads = 0;
        for (MethodModel m : model.methods()) {
            if (m.methodName().stringValue().equals(method)) overloads++;
        }
        for (MethodModel m : model.methods()) {
            if (!m.methodName().stringValue().equals(method)) continue;
            String prefix =
                    simple
                            + "."
                            + method
                            + (overloads > 1
                                    ? "#d"
                                            + Integer.toHexString(
                                                    m.methodType().stringValue().hashCode())
                                    : "");
            int dataIndex = 0;
            for (var el : m.code().orElseThrow().elementList()) {
                boolean intValue =
                        switch (el) {
                            case LoadInstruction l -> l.typeKind().asLoadable() == TypeKind.INT;
                            case ArrayLoadInstruction a ->
                                    switch (a.opcode()) {
                                        case BALOAD, SALOAD, CALOAD, IALOAD -> true;
                                        default -> false;
                                    };
                            case ConstantInstruction c -> c.constantValue() instanceof Integer;
                            default -> false;
                        };
                if (!intValue) continue;
                dataIndex++;
                if (el instanceof LoadInstruction l
                        && l.typeKind().asLoadable() == TypeKind.INT
                        && l.slot() == slot
                        && --which == 0) {
                    return new Site(prefix + "#d" + dataIndex, "local", "load", "slot" + slot);
                }
            }
            break;
        }
        throw new IllegalStateException(
                "no data load of slot " + slot + " in " + binaryName + "." + method);
    }

    /**
     * Locates one int-category argument of the {@code which}-th invoke of {@code owner.name} inside
     * {@code method}, numbered exactly as the agent's ext weave numbers {@code #g<k>.<i>} argument
     * sites.
     */
    public static Site argSite(
            String binaryName, String method, String owner, String name, int which, int parameter) {
        String[] prefix = new String[1];
        int argIndex = 0;
        for (Inv inv : invokes(binaryName, method, prefix)) {
            boolean any = false;
            boolean wide = false;
            for (java.lang.constant.ClassDesc p :
                    java.lang.constant.MethodTypeDesc.ofDescriptor(inv.desc()).parameterList()) {
                char c = p.descriptorString().charAt(0);
                if (c == 'J' || c == 'D' || c == 'F') wide = true;
                any |= c != 'L' && c != '[';
            }
            if (wide || !any) continue;
            argIndex++;
            if (inv.owner().equals(owner) && inv.name().equals(name) && --which == 0) {
                return new Site(
                        prefix[0] + "#g" + argIndex + "." + parameter,
                        inv.owner(),
                        inv.name(),
                        inv.desc());
            }
        }
        throw new IllegalStateException(
                "no argument site of " + owner + "." + name + " in " + binaryName + "." + method);
    }

    /**
     * Every int-category argument site of the invokes of {@code owner.name} inside {@code method},
     * numbered exactly as the agent's ext weave numbers {@code #g<k>.<i>} argument sites. A null
     * {@code owner} matches every invoke; a null {@code name} every method of the owner.
     */
    public static List<Site> argSites(String binaryName, String method, String owner, String name) {
        String[] prefix = new String[1];
        List<Site> out = new ArrayList<>();
        int argIndex = 0;
        for (Inv inv : invokes(binaryName, method, prefix)) {
            boolean any = false;
            boolean wide = false;
            List<java.lang.constant.ClassDesc> params =
                    java.lang.constant.MethodTypeDesc.ofDescriptor(inv.desc()).parameterList();
            for (java.lang.constant.ClassDesc p : params) {
                char c = p.descriptorString().charAt(0);
                if (c == 'J' || c == 'D' || c == 'F') wide = true;
                any |= c != 'L' && c != '[';
            }
            if (wide || !any) continue;
            argIndex++;
            if ((owner == null || inv.owner().equals(owner))
                    && (name == null || inv.name().equals(name))) {
                for (int i = 0; i < params.size(); i++) {
                    char c = params.get(i).descriptorString().charAt(0);
                    if (c != 'L' && c != '[' && c != 'J' && c != 'D' && c != 'F') {
                        out.add(
                                new Site(
                                        prefix[0] + "#g" + argIndex + "." + i,
                                        inv.owner(),
                                        inv.name(),
                                        inv.desc()));
                    }
                }
            }
        }
        return out;
    }

    /**
     * Locates the first byte/short/char array-store site after the {@code occurrence}-th {@code
     * opcode} operator, numbered exactly as the agent numbers {@code #s<k>} store sites. Used for
     * the one-byte XOR stores of the nonce loops without hard-coding bytecode ordinals.
     */
    public static Site arrayStoreAfter(
            String binaryName, String method, Opcode opcode, int occurrence) {
        String resource = binaryName.replace('.', '/') + ".class";
        byte[] bytes;
        try (var in = Poc5.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) throw new IllegalStateException("no resource " + resource);
            bytes = in.readAllBytes();
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        ClassModel model = ClassFile.of().parse(bytes);
        String simple = binaryName.substring(binaryName.lastIndexOf('.') + 1);
        int overloads = 0;
        for (MethodModel m : model.methods()) {
            if (m.methodName().stringValue().equals(method)) overloads++;
        }
        for (MethodModel m : model.methods()) {
            if (!m.methodName().stringValue().equals(method)) continue;
            String prefix =
                    simple
                            + "."
                            + method
                            + (overloads > 1
                                    ? "#d"
                                            + Integer.toHexString(
                                                    m.methodType().stringValue().hashCode())
                                    : "");
            int storeIndex = 0;
            int operators = 0;
            for (var el : m.code().orElseThrow().elementList()) {
                boolean store =
                        switch (el) {
                            case StoreInstruction st -> st.typeKind().asLoadable() == TypeKind.INT;
                            case IncrementInstruction inc -> true;
                            case ArrayStoreInstruction ast ->
                                    ast.opcode() == Opcode.BASTORE
                                            || ast.opcode() == Opcode.SASTORE
                                            || ast.opcode() == Opcode.CASTORE;
                            default -> false;
                        };
                if (store) storeIndex++;
                if (el instanceof OperatorInstruction op && op.opcode() == opcode) {
                    operators++;
                    continue;
                }
                if (operators >= occurrence
                        && el instanceof ArrayStoreInstruction ast
                        && (ast.opcode() == Opcode.BASTORE
                                || ast.opcode() == Opcode.SASTORE
                                || ast.opcode() == Opcode.CASTORE)) {
                    return new Site(
                            prefix + "#s" + storeIndex, "array", "store", ast.opcode().name());
                }
            }
            break;
        }
        throw new IllegalStateException(
                "no array store after " + opcode + " in " + binaryName + "." + method);
    }

    /**
     * Locates the first invoke of {@code owner.name} that follows the {@code anchorOccurrence}-th
     * invoke of {@code anchorOwner.anchorName} inside {@code method} of {@code binaryName} — e.g.
     * "the {@code MessageDigest.update} that immediately follows the second {@code Bip340.tagged}".
     */
    public static Site siteAfter(
            String binaryName,
            String method,
            String anchorOwner,
            String anchorName,
            int anchorOccurrence,
            String owner,
            String name) {
        String[] prefix = new String[1];
        int anchors = 0;
        for (Inv inv : invokes(binaryName, method, prefix)) {
            if (inv.owner().equals(anchorOwner) && inv.name().equals(anchorName)) {
                anchors++;
                continue;
            }
            if (anchors >= anchorOccurrence
                    && inv.owner().equals(owner)
                    && inv.name().equals(name)) {
                return new Site(
                        prefix[0] + "#i" + inv.index(), inv.owner(), inv.name(), inv.desc());
            }
        }
        throw new IllegalStateException(
                "no invoke of "
                        + owner
                        + "."
                        + name
                        + " after "
                        + anchorOccurrence
                        + ". "
                        + anchorOwner
                        + "."
                        + anchorName
                        + " in "
                        + binaryName
                        + "."
                        + method);
    }

    private static boolean conditional(Opcode op) {
        return switch (op) {
            case IFEQ,
                    IFNE,
                    IFLT,
                    IFGE,
                    IFGT,
                    IFLE,
                    IF_ICMPEQ,
                    IF_ICMPNE,
                    IF_ICMPLT,
                    IF_ICMPGE,
                    IF_ICMPGT,
                    IF_ICMPLE,
                    IF_ACMPEQ,
                    IF_ACMPNE,
                    IFNULL,
                    IFNONNULL ->
                    true;
            default -> false;
        };
    }

    private static MethodModel methodModel(String binaryName, String method, String[] prefixOut) {
        String resource = binaryName.replace('.', '/') + ".class";
        byte[] bytes;
        try (var in = Poc5.class.getClassLoader().getResourceAsStream(resource)) {
            if (in == null) throw new IllegalStateException("no resource " + resource);
            bytes = in.readAllBytes();
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        ClassModel model = ClassFile.of().parse(bytes);
        String simple = binaryName.substring(binaryName.lastIndexOf('.') + 1);
        int overloads = 0;
        for (MethodModel m : model.methods()) {
            if (m.methodName().stringValue().equals(method)) overloads++;
        }
        for (MethodModel m : model.methods()) {
            if (!m.methodName().stringValue().equals(method)) continue;
            prefixOut[0] =
                    simple
                            + "."
                            + method
                            + (overloads > 1
                                    ? "#d"
                                            + Integer.toHexString(
                                                    m.methodType().stringValue().hashCode())
                                    : "");
            return m;
        }
        throw new IllegalStateException("no method " + method + " in " + binaryName);
    }

    /**
     * Locates the {@code which}-th conditional branch guarded directly by an int load of local
     * {@code slot}, numbered exactly as the agent numbers {@code #b<k>} branch sites.
     */
    public static Site branchOnLocal(String binaryName, String method, int slot, int which) {
        String[] prefix = new String[1];
        MethodModel m = methodModel(binaryName, method, prefix);
        int branchIndex = 0;
        java.lang.classfile.CodeElement previous = null;
        for (var el : m.code().orElseThrow().elementList()) {
            if (el instanceof BranchInstruction branch && conditional(branch.opcode())) {
                branchIndex++;
                if (previous instanceof LoadInstruction load
                        && load.typeKind().asLoadable() == TypeKind.INT
                        && load.slot() == slot
                        && --which == 0) {
                    return new Site(
                            prefix[0] + "#b" + branchIndex,
                            "branch",
                            branch.opcode().name(),
                            "slot" + slot);
                }
            }
            previous = el;
        }
        throw new IllegalStateException(
                "no conditional branch on slot " + slot + " in " + binaryName + "." + method);
    }

    /**
     * Locates the {@code which}-th reference field load of {@code owner.field}, numbered exactly as
     * the agent numbers {@code #h<k>} handle sites under its {@code ext} weave.
     */
    public static Site handleSite(
            String binaryName, String method, String owner, String field, int which) {
        String[] prefix = new String[1];
        MethodModel m = methodModel(binaryName, method, prefix);
        int handleIndex = 0;
        for (var el : m.code().orElseThrow().elementList()) {
            if (!(el instanceof FieldInstruction f)
                    || (f.opcode() != Opcode.GETFIELD && f.opcode() != Opcode.GETSTATIC)) {
                continue;
            }
            String type = f.field().type().stringValue();
            if (type.charAt(0) != 'L' && type.charAt(0) != '[') continue;
            handleIndex++;
            if (f.field().owner().name().stringValue().equals(owner)
                    && f.name().stringValue().equals(field)
                    && --which == 0) {
                return new Site(
                        prefix[0] + "#h" + handleIndex,
                        f.field().owner().name().stringValue(),
                        f.name().stringValue(),
                        type);
            }
        }
        throw new IllegalStateException(
                "no handle load of " + owner + "." + field + " in " + binaryName + "." + method);
    }

    /** Reads a private field by name — the review5 oracle for the card's stored wrap key. */
    public static Object field(Object o, String name) {
        try {
            Field f = o.getClass().getDeclaredField(name);
            f.setAccessible(true);
            return f.get(o);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("field " + name + " of " + o.getClass().getName(), e);
        }
    }
}
