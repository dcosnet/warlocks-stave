package org.stave;

import java.nio.ByteBuffer;
import java.util.function.Consumer;

/**
 * Java side of the stave-core JNI interface, for Java-based disassemblers
 * and emulators. Each step event's bytes go to the native engine through a
 * direct ByteBuffer; the JSON report comes back as a String and is handed
 * to the listener given at construction.
 *
 * Load path: the JVM finds libstave_core.so through java.library.path,
 * e.g. -Djava.library.path=target/release. Current JDKs also want
 * --enable-native-access=ALL-UNNAMED for System.loadLibrary.
 */
public class WarlockStaveBridge implements AutoCloseable {
    private long nativeContextHandle = 0;
    private final Consumer<String> listener;

    static {
        System.loadLibrary("stave_core");
    }

    private native long initializeWarlockStave();
    private native int startIpcListener(long contextPtr);
    private native String staveIngestFrame(long contextPtr, ByteBuffer buffer, long rip, int eflags);
    private native void destroyWarlockStave(long contextPtr);

    /** @param listener receives the JSON report of every frame */
    public WarlockStaveBridge(Consumer<String> listener) {
        this.listener = listener;
        this.nativeContextHandle = initializeWarlockStave();
    }

    /**
     * Starts the engine's IPC listener so other tools can send frames too.
     * @return 0 on success, -2 if already running, -3 if binding failed
     */
    public synchronized int startIpcListener() {
        if (nativeContextHandle == 0) return -1;
        return startIpcListener(nativeContextHandle);
    }

    /**
     * Sends one execution frame to the engine.
     * @return the JSON report, or null after close()
     */
    public synchronized String processStep(long rip, byte[] memory, int eflags) {
        if (nativeContextHandle == 0 || memory.length == 0) return null;
        ByteBuffer direct = ByteBuffer.allocateDirect(memory.length);
        direct.put(memory).flip();
        String report = staveIngestFrame(nativeContextHandle, direct, rip, eflags);
        if (listener != null && report != null) listener.accept(report);
        return report;
    }

    @Override
    public synchronized void close() {
        if (nativeContextHandle != 0) {
            destroyWarlockStave(nativeContextHandle);
            nativeContextHandle = 0;
        }
    }
}
