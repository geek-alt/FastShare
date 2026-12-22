package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Deterministic runtime-generation tests for queued debug-lab file tasks. */
public final class WifiDirectLabRuntimeTest {
    private static void await(CountDownLatch latch) {
        try {
            assertTrue(latch.await(5, TimeUnit.SECONDS));
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            throw new AssertionError("interrupted");
        }
    }

    private static void write(Path file, String text) throws Exception {
        Files.createDirectories(file.getParent());
        Files.write(file, text.getBytes(StandardCharsets.UTF_8));
    }

    @Test public void freshRuntimeCleanupInvalidatesPendingSelectionBeforeActivation()
            throws Exception {
        Path root = Files.createTempDirectory("lab-runtime-");
        Path selection = root.resolve("selection.json");
        write(selection, "pending-old");
        WifiDirectLabRuntime runtime = new WifiDirectLabRuntime();
        long token = runtime.begin(() -> {
            try {
                Files.deleteIfExists(selection);
            } catch (Exception error) {
                throw new RuntimeException(error);
            }
        });
        assertTrue(token > 0L);
        assertTrue(runtime.isActive(token));
        assertFalse("fresh runtime must not inherit pending selection",
                Files.exists(selection));
    }

    @Test public void stopDuringStagingWaitsForTaskThenCleanupRemovesStaleSelection()
            throws Exception {
        Path root = Files.createTempDirectory("lab-runtime-stop-");
        Path selection = root.resolve("selection.json");
        WifiDirectLabRuntime runtime = new WifiDirectLabRuntime();
        runtime.begin(null);
        long token = runtime.activeToken();
        List<String> order = Collections.synchronizedList(new ArrayList<String>());
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread staging = new Thread(() -> runtime.executeIfCurrent(token, () -> {
            entered.countDown();
            await(release);
            try {
                write(selection, "stale-staging");
                order.add("staging-published");
            } catch (Exception error) {
                throw new RuntimeException(error);
            }
        }));
        staging.start();
        await(entered);
        Thread stopper = new Thread(() -> runtime.end(() -> {
            try {
                Files.deleteIfExists(selection);
                order.add("stop-cleanup");
            } catch (Exception error) {
                throw new RuntimeException(error);
            }
        }));
        stopper.start();
        // The stopper must serialize behind the in-progress staging task.
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        while (stopper.getState() != Thread.State.BLOCKED
                && System.nanoTime() < deadline) {
            Thread.yield();
        }
        assertEquals(Thread.State.BLOCKED, stopper.getState());
        release.countDown();
        staging.join(5000);
        stopper.join(5000);
        assertFalse(staging.isAlive());
        assertFalse(stopper.isAlive());
        assertEquals(java.util.Arrays.asList("staging-published", "stop-cleanup"), order);
        assertFalse("stop cleanup ran after staging and removed stale selection",
                Files.exists(selection));
        assertEquals(0L, runtime.activeToken());
    }

    @Test public void quickRestartOldTaskCannotPublishOrDeleteNewSelection() throws Exception {
        Path root = Files.createTempDirectory("lab-runtime-restart-");
        Path selection = root.resolve("selection.json");
        WifiDirectLabRuntime runtime = new WifiDirectLabRuntime();
        runtime.begin(() -> {
            try {
                Files.deleteIfExists(selection);
            } catch (Exception error) {
                throw new RuntimeException(error);
            }
        });
        long oldToken = runtime.activeToken();
        runtime.end(() -> {
            try {
                Files.deleteIfExists(selection);
            } catch (Exception error) {
                throw new RuntimeException(error);
            }
        });
        long newToken = runtime.begin(() -> {
            try {
                Files.deleteIfExists(selection);
            } catch (Exception error) {
                throw new RuntimeException(error);
            }
        });
        assertTrue(newToken > oldToken);
        assertTrue(runtime.executeIfCurrent(newToken, () -> {
            try {
                write(selection, "new-runtime");
            } catch (Exception error) {
                throw new RuntimeException(error);
            }
        }));
        List<String> oldEffects = new ArrayList<String>();
        assertFalse("old staged task must no-op after restart",
                runtime.executeIfCurrent(oldToken, () -> {
                    oldEffects.add("old-publish");
                    try {
                        write(selection, "old-runtime-overwrite");
                    } catch (Exception error) {
                        throw new RuntimeException(error);
                    }
                }));
        assertFalse("old clear/failure cleanup must not delete new selection",
                runtime.executeIfCurrent(oldToken, () -> {
                    oldEffects.add("old-delete");
                    try {
                        Files.deleteIfExists(selection);
                    } catch (Exception error) {
                        throw new RuntimeException(error);
                    }
                }));
        assertTrue(oldEffects.isEmpty());
        assertEquals("new-runtime",
                new String(Files.readAllBytes(selection), StandardCharsets.UTF_8));
        assertEquals(newToken, runtime.activeToken());
    }
}
