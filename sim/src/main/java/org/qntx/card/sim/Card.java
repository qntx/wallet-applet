// SPDX-FileCopyrightText: 2026 QuantX
// SPDX-License-Identifier: AGPL-3.0-or-later
package org.qntx.card.sim;

import com.licel.jcardsim.base.Simulator;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javacard.framework.AID;
import javacard.framework.Applet;

/**
 * Test-facing card facade (architecture spec section 8). Every command runs under {@link
 * CardRuntime}'s bound phase so the {@link Agent}'s persistent-write hooks see the command context;
 * {@link #transmit} maps a {@link PowerLoss} to {@link TornException} after rolling the card back
 * to powered-off state.
 */
public final class Card {

    private final CardRuntime runtime;
    private final Simulator simulator;
    private static final int WIRE_FRAMES_MAX = 2048;

    private final List<byte[]> wire = new ArrayList<>();
    private boolean wireEnabled;
    private byte[] apduBufferCopy;

    public Card() {
        this(com.licel.jcardsim.crypto.KeySemantics.propertyDefault());
    }

    /**
     * A card whose crypto engines either copy key bytes at {@code init} ({@code false}, the
     * jcardsim default) or re-read the key object's current value at every use ({@code true}, card
     * A's observed semantics). The no-arg constructor takes the mode from {@code
     * qntx.sim.keySemantics} ({@code copy} unless set to {@code read}).
     */
    public Card(boolean readCurrentKeys) {
        if (!Agent.installed()) {
            throw new IllegalStateException(
                    "qntx card simulator requires the bytecode agent;"
                            + " run tests with -javaagent:<path>/sim-agent.jar");
        }
        runtime = new CardRuntime(readCurrentKeys);
        simulator = new Simulator(runtime);
        Fault.reset();
    }

    /**
     * Load and install {@code appletClass} under {@code aid} with install parameters {@code
     * params}. Field writes are allowed here; the transient-memory charge and key-write hooks still
     * apply because applet code runs with the runtime bound.
     */
    public void install(byte[] aid, Class<? extends Applet> appletClass) {
        install(aid, appletClass, new byte[0]);
    }

    public void install(byte[] aid, Class<? extends Applet> appletClass, byte[] params) {
        Fault.reset();
        byte[] data = new byte[aid.length + params.length + 3];
        data[0] = (byte) aid.length;
        System.arraycopy(aid, 0, data, 1, aid.length);
        data[aid.length + 1] = 0;
        data[aid.length + 2] = (byte) params.length;
        System.arraycopy(params, 0, data, aid.length + 3, params.length);
        AID aidObject = new AID(aid, (short) 0, (byte) aid.length);
        runtime.bind(CardRuntime.Phase.INSTALL);
        try {
            simulator.loadApplet(aidObject, appletClass);
            // installApplet on the runtime, not Simulator.createApplet, so
            // install failures surface their real reason instead of
            // Simulator's generic SW_APPLET_CREATION_FAILED
            runtime.installApplet(aidObject, data, (short) 0, (byte) data.length);
        } finally {
            runtime.unbind();
        }
    }

    /**
     * Transmit one command APDU; returns the raw response (data + SW).
     *
     * @throws TornException when the armed tear point fired: the command produced no response,
     *     persistent state reflects the torn write sequence, and the card needs SELECT to answer
     *     again
     */
    public byte[] transmit(byte[] apdu) {
        runtime.startCommand();
        try {
            byte[] copy = wireEnabled ? Arrays.copyOf(apdu, apdu.length) : null;
            byte[] response = simulator.transmitCommand(apdu);
            apduBufferCopy = captureApduBuffer();
            if (wireEnabled && wire.size() + 2 <= WIRE_FRAMES_MAX) {
                wire.add(copy);
                wire.add(Arrays.copyOf(response, response.length));
            }
            return response;
        } catch (PowerLoss lost) {
            runtime.powerLoss();
            throw new TornException();
        } finally {
            runtime.unbind();
        }
    }

    /**
     * A copy of the applet's APDU buffer as the last command left it (§17 G6): the response the
     * applet assembled and checked sits at {@code [0..len)} whatever the final send transmitted,
     * and the bytes past it are the wiped zeros — the TRANSMIT predicate's correct-response
     * reference. {@code null} when the buffer could not be read.
     */
    public byte[] apduBufferCopy() {
        return apduBufferCopy == null ? null : Arrays.copyOf(apduBufferCopy, apduBufferCopy.length);
    }

    private byte[] captureApduBuffer() {
        // the runtime's APDU instances — javacard.framework.APDU.getCurrentAPDU() is
        // caller-restricted, so the buffer is reached through the simulator internals
        try {
            java.lang.reflect.Field f =
                    com.licel.jcardsim.base.SimulatorRuntime.class.getDeclaredField("shortAPDU");
            f.setAccessible(true);
            Object apdu = f.get(runtime);
            java.lang.reflect.Field b = apdu.getClass().getDeclaredField("buffer");
            b.setAccessible(true);
            byte[] buf = (byte[]) b.get(apdu);
            return Arrays.copyOf(buf, buf.length);
        } catch (Exception | Error e) {
            return null;
        }
    }

    /**
     * Starts recording every command APDU and raw response, bounded at 2048 frames. Off by default:
     * tests opt in.
     */
    public void enableWire() {
        wireEnabled = true;
    }

    /** Clears the recorded wire transcript. */
    public void clearWire() {
        wire.clear();
    }

    /** Copies of every recorded command APDU and raw response, in order. */
    public List<byte[]> wire() {
        List<byte[]> out = new ArrayList<>(wire.size());
        for (byte[] frame : wire) {
            out.add(Arrays.copyOf(frame, frame.length));
        }
        return out;
    }

    /**
     * Deselect the currently selected applet, as a SELECT of a different application would; used by
     * {@link Isd} when the card manager takes over the logical channel.
     */
    public void deselectApplet() {
        runtime.startCommand();
        try {
            runtime.deselectCurrent();
        } finally {
            runtime.unbind();
        }
    }

    /** Arm the tear point on the n-th persistent write of a later command. */
    public void tearAt(int n) {
        runtime.armTear(n);
    }

    /**
     * Makes {@code APDU.receiveBytes} deliver at most {@code n} bytes per call from the next
     * command on, so the applet's multi-block receive loop is exercised; {@code n ≤ 0} restores
     * single delivery.
     */
    public void receiveChunk(int n) {
        runtime.receiveChunk(n);
    }

    /**
     * Sim switch: {@code APDU.receiveBytes} returns 0 from the next command on — a transport that
     * delivers nothing (§16.3); the applet's bounded receive loop must end in 6F00.
     */
    public void receiveStall(boolean stall) {
        runtime.receiveStall(stall);
    }

    /** {@code APDU.receiveBytes} calls the last command made. */
    public int receiveCalls() {
        return runtime.receiveCalls();
    }

    /** Power cycle: clears reset/deselect transient state and selection. */
    public void powerCycle() {
        runtime.reset();
    }

    /** The simulator's ATR, the answer of a vpcd-style get-ATR control (architecture §8). */
    public byte[] atr() {
        return simulator.getATR();
    }

    /** The installed applet object, for tests that inspect transient state by reflection. */
    public Applet applet(byte[] aid) {
        return runtime.applet(new AID(aid, (short) 0, (byte) aid.length));
    }

    /** Persistent writes counted during the last command. */
    public int writes() {
        return runtime.writes();
    }

    /** Commit-buffer bytes consumed by the last committed or aborted transaction. */
    public int commitBytes() {
        return runtime.lastCommitBytes();
    }

    /** Commit-buffer bytes the last {@link #install} charged against the install journal. */
    public int installBytes() {
        return runtime.installUsed();
    }

    /** Per-transaction commit-buffer consumption of the last command. */
    public List<Integer> commits() {
        return runtime.commits();
    }

    /** Bytes charged against the 3990 B transient pool. */
    public int transientUsed() {
        return runtime.transientUsed();
    }

    /** {@code doFinal} calls of {@code algorithm} engines during the last command. */
    public int digests(byte algorithm) {
        return runtime.digests(algorithm);
    }

    /** Input bytes fed to {@code algorithm} engines during the last command. */
    public int digestBytes(byte algorithm) {
        return runtime.digestBytes(algorithm);
    }

    /** {@code reset} calls on {@code algorithm} engines during the last command. */
    public int resets(byte algorithm) {
        return runtime.resets(algorithm);
    }

    /** One line per charged transient allocation plus a usage total. */
    public String memoryReport() {
        return runtime.memoryReport();
    }

    /** A copy of the APDU buffer as the last command left it. */
    public byte[] apduBuffer() {
        return runtime.apduBuffer();
    }
}
