package com.fastshare.app;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Friendly default device name derived only from the public Build fields
 * ({@code Build.MANUFACTURER} and {@code Build.MODEL}). It never reads a
 * user-set device name, account name, {@code Settings.Secure} value or any
 * other personal identifier.
 *
 * <p>A few well-known model codes are mapped to their marketing names (for
 * example CPH2581 on a OnePlus 12); everything else falls back to a generic
 * "{manufacturer} {model}" form without repeating the brand. The result is
 * cleaned, bounded and used as the prefilled "Device name" (advertised and
 * sent to the PC after the existing ad-safe sanitizer).
 */
final class DeviceNames {
    static final int MAX_NAME_CHARS = 40;
    static final String PREFIX = "FastShare ";
    static final String FALLBACK_MODEL = "Android";

    private static final Map<String, String> KNOWN_MODEL_NAMES = new HashMap<>();

    static {
        // OnePlus 12 regional model codes.
        KNOWN_MODEL_NAMES.put("CPH2581", "OnePlus 12");
        KNOWN_MODEL_NAMES.put("CPH2583", "OnePlus 12");
        KNOWN_MODEL_NAMES.put("CPH2573", "OnePlus 12");
    }

    private DeviceNames() {
    }

    /** Marketing name for known codes, else a cleaned generic manufacturer + model. */
    static String friendlyModelName(String manufacturer, String model) {
        String maker = clean(manufacturer);
        String deviceModel = clean(model);
        String known = deviceModel.isEmpty()
                ? null : KNOWN_MODEL_NAMES.get(deviceModel.toUpperCase(Locale.ROOT));
        if (known != null) {
            return known;
        }
        boolean noMaker = maker.isEmpty() || "unknown".equalsIgnoreCase(maker);
        if (deviceModel.isEmpty()) {
            return noMaker ? FALLBACK_MODEL : maker;
        }
        if (noMaker || deviceModel.toLowerCase(Locale.ROOT)
                .startsWith(maker.toLowerCase(Locale.ROOT))) {
            return deviceModel;
        }
        return maker + " " + deviceModel;
    }

    /** Bounded default device name, e.g. "FastShare OnePlus 12". */
    static String defaultDeviceName(String manufacturer, String model) {
        String friendly = friendlyModelName(manufacturer, model);
        int budget = MAX_NAME_CHARS - PREFIX.length();
        if (friendly.codePointCount(0, friendly.length()) > budget) {
            friendly = friendly.substring(0, friendly.offsetByCodePoints(0, budget)).trim();
        }
        if (friendly.isEmpty()) {
            friendly = FALLBACK_MODEL;
        }
        return PREFIX + friendly;
    }

    private static String clean(String raw) {
        if (raw == null) {
            return "";
        }
        StringBuilder out = new StringBuilder();
        boolean pendingSpace = false;
        for (int index = 0; index < raw.length(); ) {
            int codePoint = raw.codePointAt(index);
            index += Character.charCount(codePoint);
            if (Character.isISOControl(codePoint) || Character.isWhitespace(codePoint)) {
                if (out.length() > 0) {
                    pendingSpace = true;
                }
                continue;
            }
            if (pendingSpace) {
                out.append(' ');
                pendingSpace = false;
            }
            out.appendCodePoint(codePoint);
        }
        return out.toString().trim();
    }
}
