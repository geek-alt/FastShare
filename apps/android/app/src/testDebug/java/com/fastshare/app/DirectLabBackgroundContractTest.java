package com.fastshare.app;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Offline metadata/source contract review for the debug-only background lab.
 * Android's official foreground rules require the connectedDevice service for
 * Wi-Fi Direct and the location foreground-service type plus debug-only
 * FOREGROUND_SERVICE_LOCATION for continuous FLAG_INCLUDE_LOCATION_INFO AP
 * evidence under the existing precise while-in-use permission.
 */
public final class DirectLabBackgroundContractTest {
    private static File appDir() {
        File dir = new File(System.getProperty("user.dir", "."));
        for (int i = 0; i < 4 && dir != null; i++) {
            if (new File(dir, "src/debug/AndroidManifest.xml").isFile()) {
                return dir;
            }
            dir = dir.getParentFile();
        }
        throw new IllegalStateException("app module directory not found");
    }

    private static String read(String relativePath) throws Exception {
        return new String(Files.readAllBytes(new File(appDir(), relativePath).toPath()),
                StandardCharsets.UTF_8);
    }

    private static String withoutComments(String xml) {
        return xml.replaceAll("(?s)<!--.*?-->", "");
    }

    @Test public void debugManifestDeclaresBackgroundLabServiceAndTypes() throws Exception {
        String manifest = withoutComments(read("src/debug/AndroidManifest.xml"));
        assertTrue(manifest.contains("android:name=\"android.permission.FOREGROUND_SERVICE_LOCATION\""));
        String marker = "android:name=\".WifiDirectLabService\"";
        int nameAt = manifest.indexOf(marker);
        assertTrue("debug lab service missing", nameAt >= 0);
        int tagStart = manifest.lastIndexOf("<service", nameAt);
        int tagEnd = manifest.indexOf(">", nameAt);
        assertTrue(tagStart >= 0 && tagEnd > nameAt);
        String serviceTag = manifest.substring(tagStart, tagEnd + 1);
        assertTrue(serviceTag.contains("android:exported=\"false\""));
        assertTrue(serviceTag.contains("android:foregroundServiceType=\"connectedDevice|location\""));
        assertFalse(manifest.contains("ACCESS_BACKGROUND_LOCATION"));
        assertFalse(manifest.contains("requestPermissions"));
    }

    @Test public void productionManifestIsNotGivenDebugServiceOrLocationFgsPermission() throws Exception {
        String main = withoutComments(read("src/main/AndroidManifest.xml"));
        assertFalse(main.contains("WifiDirectLabService"));
        assertFalse(main.contains("FOREGROUND_SERVICE_LOCATION"));
        assertFalse(main.contains("ACCESS_BACKGROUND_LOCATION"));
    }

    @Test public void serviceUsesBothTypesImmutablyWithVisibleStopActionAndNoAutoGrant()
            throws Exception {
        String service = read("src/debug/java/com/fastshare/app/WifiDirectLabService.java");
        assertTrue(service.contains("ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE"));
        assertTrue(service.contains("ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION"));
        assertTrue(service.contains("startForeground(NOTIFICATION_ID, notification, types)"));
        assertTrue(service.contains("setOngoing(true)"));
        assertTrue(service.contains("Stop lab"));
        assertTrue(service.contains("addAction(0, \"Stop lab\", stopIntent)"));
        assertTrue(service.contains("PendingIntent.FLAG_IMMUTABLE"));
        assertTrue(service.contains("ACTION_STOP"));
        assertFalse(service.contains("requestPermissions"));
        assertFalse(service.contains("ACCESS_BACKGROUND_LOCATION"));
        assertFalse(service.contains("requestLocationUpdates"));
        assertFalse(service.contains("getLastKnownLocation"));
        assertTrue(service.contains("WifiDirectLabRuntime"));
        assertTrue(service.contains("runtime.begin("));
        assertTrue(service.contains("runtime.end("));
        assertTrue(service.contains("runtime.executeIfCurrent("));
        assertTrue(service.contains("getNotificationChannel(CHANNEL_ID)"));
        assertTrue(service.contains("getImportance()"));
        assertTrue(service.contains("BLOCKER_NOTIFICATION_CHANNEL_BLOCKED"));
    }

    @Test public void monitorStartupIsGatedByRealFirstWorkerHeartbeat()
            throws Exception {
        String service = read("src/debug/java/com/fastshare/app/WifiDirectLabService.java");
        assertTrue(service.contains("WifiDirectLabStartGate"));
        assertTrue(service.contains("heartbeat.arm(now);"));
        assertTrue(service.contains("startGate.arm(now);"));
        assertTrue(service.contains("startGate.onWorkerHeartbeat(now)"));
        assertTrue(service.contains("onFirstWorkerHeartbeat(runtimeToken)"));
        assertTrue(service.contains("startGate.monitorStartPermitted("));
        assertTrue(service.contains("WifiDirectBridgeFiles.invalidateMonitor(filesDir);"));
        assertTrue(service.contains("WifiDirectBridgeFiles.invalidatePlatform(filesDir);"));
        int start = service.indexOf("public int onStartCommand");
        int end = service.indexOf("public IBinder onBind", start);
        String startBlock = service.substring(start, end);
        assertFalse("monitor must not start before first verified worker beat",
                startBlock.contains("startServiceMonitoring()"));
    }

    @Test public void monitorKeepsRealForegroundTelemetryButUsesActiveServiceEvidence()
            throws Exception {
        String collector = read("src/debug/java/com/fastshare/app/WifiDirectMonitorCollector.java");
        String monitor = read("src/debug/java/com/fastshare/app/WifiDirectPreservationMonitor.java");
        assertTrue(collector.contains("FLAG_INCLUDE_LOCATION_INFO")
                || monitor.contains("FLAG_INCLUDE_LOCATION_INFO"));
        assertTrue(collector.contains("heartbeat.isActive"));
        assertTrue(collector.contains("sampleRealForeground"));
        String engine = read("src/debug/java/com/fastshare/app/WifiDirectMonitorEngine.java");
        assertTrue(engine.contains("\"active\""));
        assertFalse(engine.contains("\"foreground\""));
        assertTrue(engine.contains("active_unknown"));
        assertTrue(engine.contains("active_lost"));
        String platform = read("src/debug/java/com/fastshare/app/DirectPlatformStatus.java");
        assertNotNull(platform);
        assertTrue(platform.contains("VERSION = 1"));
        assertTrue(platform.indexOf("\"foreground\"") < platform.indexOf("\"active\""));
    }
}
