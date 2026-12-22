package com.fastshare.app;

/**
 * Serialized runtime-generation (epoch) gate for the debug Direct lab service.
 *
 * <p>Each service runtime gets a fresh positive generation. File-worker tasks
 * capture the generation at submission time and may mutate private state or
 * shared filesDir artifacts only while that exact generation is still active.
 * end() increments the generation and marks it inactive under the same lock,
 * so it drains any already-running gated task before its cleanup callback runs;
 * queued tasks from an older runtime then become deterministic no-ops even if
 * the same Service instance is started again quickly. All filesystem cleanup
 * that could delete a newer runtime's artifacts runs under this lock.
 */
final class WifiDirectLabRuntime {
    private final Object lock = new Object();
    private long generation;
    private boolean active;

    /**
     * Activates a fresh runtime after running the caller's fresh-runtime
     * cleanup (selection/reply invalidation) under the lock. Returns the new
     * positive generation.
     */
    long begin(Runnable freshCleanup) {
        synchronized (lock) {
            generation++;
            active = false;
            if (freshCleanup != null) {
                freshCleanup.run();
            }
            active = true;
            return generation;
        }
    }

    /**
     * Deactivates the current runtime and runs teardown cleanup under the lock.
     * Waits for any gated task already holding the lock to finish first; tasks
     * submitted with an older generation are rejected after this returns.
     */
    long end(Runnable cleanup) {
        synchronized (lock) {
            generation++;
            active = false;
            if (cleanup != null) {
                cleanup.run();
            }
            return generation;
        }
    }

    /** Current active generation, or 0 while stopped/tearing down. */
    long activeToken() {
        synchronized (lock) {
            return active ? generation : 0L;
        }
    }

    boolean isActive(long token) {
        synchronized (lock) {
            return token > 0L && active && token == generation;
        }
    }

    /**
     * Runs body only while token is the exact active generation. Rejected/stale
     * tasks return false without running body (and therefore without any
     * filesystem mutation or old failure cleanup).
     */
    boolean executeIfCurrent(long token, Runnable body) {
        if (body == null) {
            return false;
        }
        synchronized (lock) {
            if (token <= 0L || !active || token != generation) {
                return false;
            }
            body.run();
            return true;
        }
    }
}
