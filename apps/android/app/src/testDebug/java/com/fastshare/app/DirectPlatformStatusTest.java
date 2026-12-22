package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Exact schema and atomic publication tests for debug platform.json.
 * version 1 includes the real visible-UI foreground telemetry boolean and the
 * separate service-active runtime evidence boolean.
 */
public final class DirectPlatformStatusTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();

    @Test public void exactPlatformJsonHasOnlyCurrentReadingKeysInOrder() {
        DirectPlatformStatus status = new DirectPlatformStatus(10123, 7, 1000L, 1137L,
                true, false, true, false, 0, false, true, 3);
        String expected = "{\"version\":1,\"uid\":10123,\"seq\":7,\"start_ms\":1000,"
                + "\"end_ms\":1137,\"nearby\":true,\"local_network\":false,"
                + "\"precise\":true,\"location\":false,\"location_mode\":0,"
                + "\"foreground\":false,\"active\":true,\"thermal\":3}";
        assertEquals(expected, status.toJson());
        String json = status.toJson();
        assertFalse(json.contains("ssid"));
        assertFalse(json.contains("bssid"));
        assertFalse(json.contains("192.168."));
        assertFalse(json.contains("session"));
        assertFalse(json.contains("monitor"));
        assertFalse(json.contains("null"));
    }

    @Test public void activeAndRealForegroundSerializeIndependently() {
        DirectPlatformStatus hiddenActive = new DirectPlatformStatus(10000, 1, 50L, 50L,
                false, true, false, true, -1, false, true, 0);
        assertEquals("{\"version\":1,\"uid\":10000,\"seq\":1,\"start_ms\":50,"
                + "\"end_ms\":50,\"nearby\":false,\"local_network\":true,"
                + "\"precise\":false,\"location\":true,\"location_mode\":-1,"
                + "\"foreground\":false,\"active\":true,\"thermal\":0}",
                hiddenActive.toJson());
        // Real visible UI can never make inactive service evidence true, and
        // hidden UI can never clear active service evidence.
        DirectPlatformStatus visibleInactive = new DirectPlatformStatus(10000, 2, 50L, 60L,
                false, true, false, true, 1, true, false, 0);
        assertTrue(visibleInactive.toJson().contains("\"foreground\":true,\"active\":false"));
        DirectPlatformStatus hiddenInactive = new DirectPlatformStatus(10000, 3, 50L, 60L,
                false, true, false, true, 1, false, false, 0);
        assertTrue(hiddenInactive.toJson().contains("\"foreground\":false,\"active\":false"));
    }

    @Test public void invalidSeqTimesUidLocationModeOrThermalAreRejected() {
        assertInvalid(10000, 0, 1L, 2L, 2);
        assertInvalid(10000, -1, 1L, 2L, 2);
        assertInvalid(-1, 1, 1L, 2L, 2);
        assertInvalid(10000, 1, -1L, 2L, 2);
        assertInvalid(10000, 1, 5L, 4L, 2);
        assertInvalid(10000, 1, 1L, 2L, -1);
        assertInvalid(10000, 1, 1L, 2L, 2, -2);
    }

    private static void assertInvalid(int uid, int seq, long start, long end, int thermal) {
        assertInvalid(uid, seq, start, end, thermal, 0);
    }

    private static void assertInvalid(int uid, int seq, long start, long end, int thermal,
            int locationMode) {
        try {
            new DirectPlatformStatus(uid, seq, start, end, true, true, true, true,
                    locationMode, true, true, thermal);
            fail("invalid platform status accepted");
        } catch (IllegalArgumentException expected) {
            // Expected validation failure.
        }
    }

    @Test public void platformFileIsAtomicallyPublishedAndInvalidated() throws Exception {
        File filesDir = temporary.newFolder();
        DirectPlatformStatus status = new DirectPlatformStatus(10123, 2, 1000L, 1010L,
                true, true, true, true, 3, true, true, 1);
        WifiDirectBridgeFiles.writePlatform(filesDir, status.toJson());
        File platform = new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.PLATFORM);
        File temp = new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.PLATFORM_TMP);
        assertTrue(platform.isFile());
        assertFalse(temp.exists());
        assertEquals(status.toJson(), new String(Files.readAllBytes(platform.toPath()),
                StandardCharsets.UTF_8));

        WifiDirectBridgeFiles.invalidatePlatform(filesDir);
        assertFalse(platform.exists());
        assertFalse(temp.exists());

        // monitor.json is a separate file with its existing schema/writer.
        WifiDirectBridgeFiles.writeMonitor(filesDir, "{\"monitor\":true}");
        WifiDirectBridgeFiles.invalidatePlatform(filesDir);
        assertTrue(new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.MONITOR).isFile());
        assertFalse(platform.exists());

        // Stopping monitoring removes monitor.json and any temp sibling.
        File monitor = new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.MONITOR);
        File monitorTemp = new File(WifiDirectBridgeFiles.dir(filesDir),
                WifiDirectBridgeFiles.MONITOR_TMP);
        Files.write(monitorTemp.toPath(), "tmp".getBytes(StandardCharsets.UTF_8));
        WifiDirectBridgeFiles.invalidateMonitor(filesDir);
        assertFalse(monitor.exists());
        assertFalse(monitorTemp.exists());
    }
}
