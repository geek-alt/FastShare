package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/** Offline tests for the friendly, non-personal default device name. */
public class DeviceNamesTest {
    @Test
    public void onePlus12ModelCodeBecomesFriendlyName() {
        assertEquals("OnePlus 12", DeviceNames.friendlyModelName("OnePlus", "CPH2581"));
        assertEquals("FastShare OnePlus 12", DeviceNames.defaultDeviceName("OnePlus", "CPH2581"));
        assertEquals("FastShare OnePlus 12", DeviceNames.defaultDeviceName("oneplus", "cph2581"));
        assertEquals("FastShare OnePlus 12", DeviceNames.defaultDeviceName("OnePlus", " cph2583 "));
        assertEquals("FastShare OnePlus 12", DeviceNames.defaultDeviceName("OnePlus", "CPH2573"));
        assertFalse(DeviceNames.defaultDeviceName("OnePlus", "CPH2581").contains("CPH"));
    }

    @Test
    public void genericFallbackUsesManufacturerAndModelWithoutDuplicatingBrand() {
        assertEquals("FastShare Google Pixel 8", DeviceNames.defaultDeviceName("Google", "Pixel 8"));
        assertEquals("FastShare Samsung SM-S918B", DeviceNames.defaultDeviceName("Samsung", "SM-S918B"));
        // Model already carries the brand: do not repeat it.
        assertEquals("FastShare google pixel 8 pro",
                DeviceNames.defaultDeviceName("Google", "google pixel 8 pro"));
        assertEquals("FastShare OnePlus 11", DeviceNames.defaultDeviceName("OnePlus", "OnePlus 11"));
        // Unknown or missing manufacturer falls back to the model alone.
        assertEquals("FastShare Mystery X", DeviceNames.defaultDeviceName("unknown", "Mystery X"));
        assertEquals("FastShare Mystery X", DeviceNames.defaultDeviceName("", "Mystery X"));
        assertEquals("FastShare Mystery X", DeviceNames.defaultDeviceName(null, "Mystery X"));
        assertEquals("FastShare Google", DeviceNames.defaultDeviceName("Google", ""));
        assertEquals("FastShare Android", DeviceNames.defaultDeviceName("unknown", ""));
        assertEquals("FastShare Android", DeviceNames.defaultDeviceName(null, null));
    }

    @Test
    public void cleansControlCharactersAndWhitespace() {
        assertEquals("FastShare Google Pixel 8",
                DeviceNames.defaultDeviceName("  Google  ", " Pixel\t8\n"));
        assertEquals("FastShare Mystery X",
                DeviceNames.defaultDeviceName("unknown" + (char) 7, "Mystery" + (char) 0 + " X"));
        assertFalse(DeviceNames.defaultDeviceName("Bad" + (char) 1 + "Maker", "Model")
                .contains("" + (char) 1));
    }

    @Test
    public void defaultNameIsBoundedToAdvertisableLength() {
        StringBuilder longMaker = new StringBuilder();
        StringBuilder longModel = new StringBuilder();
        for (int i = 0; i < 60; i++) {
            longMaker.append('m');
            longModel.append('x');
        }
        String name = DeviceNames.defaultDeviceName(longMaker.toString(), longModel.toString());
        assertTrue(name.startsWith("FastShare "));
        assertTrue("length was " + name.length(), name.length() <= DeviceNames.MAX_NAME_CHARS);
        assertFalse(name.endsWith(" "));
        // The ad-safe sanitizer leaves the friendly OnePlus name intact.
        assertEquals("FastShare-OnePlus-12", sanitizeLikeMain(DeviceNames.defaultDeviceName("OnePlus", "CPH2581")));
    }

    private static String sanitizeLikeMain(String name) {
        StringBuilder cleaned = new StringBuilder();
        for (char character : name.toCharArray()) {
            if (Character.isLetterOrDigit(character) || character == '-' || character == '_') {
                cleaned.append(character);
            } else if (cleaned.length() > 0 && cleaned.charAt(cleaned.length() - 1) != '-') {
                cleaned.append('-');
            }
        }
        String value = cleaned.toString();
        return value.length() > 40 ? value.substring(0, 40) : value;
    }
}
