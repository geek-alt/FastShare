package com.fastshare.app;

/**
 * Pure color-vision preference, persisted mode and accessible palettes.
 *
 * <p>Default leaves the existing FastShare palette unchanged. The other modes
 * never rely on hue alone: direction arrows/vertex positions, checkmark with
 * "Verified" label, warning icon with error text and action labels always
 * accompany color. Text pairs meet WCAG 2.1 >= 4.5:1; boundaries are >= 3:1.
 */
final class ColorBlindTheme {
    static final String PREFS_NAME = "fastshare_ui";
    static final String KEY_MODE = "color_palette_mode";
    static final String SWITCH_LABEL = "Color-blind mode";
    static final String VERIFIED_LABEL = "Verified";
    static final double MIN_NORMAL_TEXT_CONTRAST = 4.5;
    static final double MIN_BOUNDARY_CONTRAST = 3.0;
    static final int POPUP_WIDTH_DP = 232;
    static final int POPUP_MARGIN_DP = 16;
    static final int POPUP_ROW_MIN_HEIGHT_DP = 48;

    interface Store {
        String getString(String key, String defaultValue);
        void putString(String key, String value);
    }

    enum Mode {
        DEFAULT("Default", "default", "Standard cobalt and porcelain colors",
                "Color-blind mode: Default palette."),
        RED_GREEN("Red\u2013green", "red_green", "Blue and amber",
                "Color-blind mode: Red\u2013green — Blue and amber."),
        BLUE_YELLOW("Blue\u2013yellow", "blue_yellow", "Teal and raspberry",
                "Color-blind mode: Blue\u2013yellow — Teal and raspberry."),
        HIGH_CONTRAST("High contrast", "high_contrast", "Black and white",
                "Color-blind mode: High contrast — Black and white.");

        final String label;
        final String storedValue;
        final String description;
        final String appliedStatus;

        Mode(String label, String storedValue, String description, String appliedStatus) {
            this.label = label;
            this.storedValue = storedValue;
            this.description = description;
            this.appliedStatus = appliedStatus;
        }
    }

    static final class Palette {
        final Mode mode;
        final int paper;
        final int white;
        final int ink;
        final int muted;
        final int rule;
        final int primary;
        final int primaryPressed;
        final int mint;
        final int mintPressed;
        final int mintDisabled;
        final int accent;
        final int sky;
        final int track;
        final int destructive;
        final int destructivePressed;
        final int success;
        final int successSoft;
        final int disabledSurface;
        final int disabledText;
        final int hintText;
        final int selectedPressed;
        final int borderSelected;
        final int disabledStroke;
        final int folderBackTop;
        final int folderFrontTop;
        final int folderDeep;
        final int folderShadow;
        final int folderRule;
        final int folderRuleSoft;
        final int folderGlint;
        final int streakCore;
        final int endpointMutedFill;

        Palette(Mode mode, int paper, int white, int ink, int muted, int rule,
                int primary, int primaryPressed, int mint, int mintPressed,
                int mintDisabled, int accent, int sky, int track, int destructive,
                int destructivePressed, int success, int successSoft,
                int disabledSurface, int disabledText, int hintText,
                int selectedPressed, int borderSelected, int disabledStroke,
                int folderBackTop, int folderFrontTop, int folderDeep, int folderShadow,
                int folderRule, int folderRuleSoft, int folderGlint, int streakCore,
                int endpointMutedFill) {
            this.mode = mode;
            this.paper = paper;
            this.white = white;
            this.ink = ink;
            this.muted = muted;
            this.rule = rule;
            this.primary = primary;
            this.primaryPressed = primaryPressed;
            this.mint = mint;
            this.mintPressed = mintPressed;
            this.mintDisabled = mintDisabled;
            this.accent = accent;
            this.sky = sky;
            this.track = track;
            this.destructive = destructive;
            this.destructivePressed = destructivePressed;
            this.success = success;
            this.successSoft = successSoft;
            this.disabledSurface = disabledSurface;
            this.disabledText = disabledText;
            this.hintText = hintText;
            this.selectedPressed = selectedPressed;
            this.borderSelected = borderSelected;
            this.disabledStroke = disabledStroke;
            this.folderBackTop = folderBackTop;
            this.folderFrontTop = folderFrontTop;
            this.folderDeep = folderDeep;
            this.folderShadow = folderShadow;
            this.folderRule = folderRule;
            this.folderRuleSoft = folderRuleSoft;
            this.folderGlint = folderGlint;
            this.streakCore = streakCore;
            this.endpointMutedFill = endpointMutedFill;
        }
    }

    /** Existing FastShare visual system, byte-for-byte unchanged. */
    static final Palette NORMAL = new Palette(
            Mode.DEFAULT,
            0xFFF5F7FC, 0xFFFFFFFF, 0xFF101B38, 0xFF536380, 0xFFDFE5F0,
            0xFF2656E8, 0xFF1943CC, 0xFFEAF0FF, 0xFFDCE6FF, 0xFFEEF2FA,
            0xFF65CFFF, 0xFF9AD8FF, 0xFFE8EDF7, 0xFFC43B4E, 0xFFFCEBED,
            0xFF0E9F6E, 0xFFE4F7EF, 0xFFE9EEF7, 0x99536380, 0x99536380,
            0xFFDCE6FF, 0xFFB9CBFF, 0x80536380,
            0xFF3566F0, 0xFF4B7BFA, 0xFF173EAE, 0x1F101B38,
            0xFFB9CBFF, 0xFFC7D6FA, 0xFF65CFFF, 0xFFFFFFFF, 0xFFF0F3F9);

    /** Red-green color-blind safe: blue + deep amber on pale, ink and white. */
    static final Palette RED_GREEN = new Palette(
            Mode.RED_GREEN,
            0xFFFFF8E7, 0xFFFFFFFF, 0xFF0D1930, 0xFF40506A, 0xFF8E783B,
            0xFF1646A9, 0xFF0F3480, 0xFFFFF2CD, 0xFFF6E2A6, 0xFFF3EAD2,
            0xFF874600, 0xFF874600, 0xFFEAD9A9, 0xFF874600, 0xFFFBEBC8,
            0xFF1646A9, 0xFFFFF2CD, 0xFFF0E6CB, 0x9940506A, 0xFF40506A,
            0xFFF6E2A6, 0xFF1646A9, 0x9940506A,
            0xFF1D50B8, 0xFF2A5CC4, 0xFF0B2864, 0x330D1930,
            0xFF874600, 0xFFD9C38F, 0xFF874600, 0xFFFFFFFF, 0xFFFFF2CD);

    /** Blue-yellow color-blind safe: dark teal + raspberry with clear contrast. */
    static final Palette BLUE_YELLOW = new Palette(
            Mode.BLUE_YELLOW,
            0xFFF4F8F8, 0xFFFFFFFF, 0xFF0B1F24, 0xFF3F5B60, 0xFF62868B,
            0xFF0A5E63, 0xFF07484C, 0xFFDDF3F1, 0xFFC7E8E5, 0xFFEAF4F3,
            0xFF9C1D4D, 0xFF9C1D4D, 0xFFDCECEC, 0xFF9C1D4D, 0xFFFBE7EE,
            0xFF0A5E63, 0xFFDDF3F1, 0xFFE7F0F0, 0x993F5B60, 0xFF3F5B60,
            0xFFC7E8E5, 0xFF0A5E63, 0x993F5B60,
            0xFF0E7076, 0xFF1B858C, 0xFF063F42, 0x330B1F24,
            0xFF9C1D4D, 0xFFD8A3B8, 0xFF9C1D4D, 0xFFFFFFFF, 0xFFEEF4F4);

    /** Monochrome high contrast with strong black borders and bold symbols. */
    static final Palette HIGH_CONTRAST = new Palette(
            Mode.HIGH_CONTRAST,
            0xFFFFFFFF, 0xFFFFFFFF, 0xFF000000, 0xFF3D3D3D, 0xFF000000,
            0xFF111111, 0xFF2B2B2B, 0xFFF2F2F2, 0xFFE0E0E0, 0xFFF5F5F5,
            0xFF222222, 0xFF444444, 0xFFD9D9D9, 0xFF222222, 0xFFE6E6E6,
            0xFF191919, 0xFFF2F2F2, 0xFFEDEDED, 0xFF595959, 0xFF333333,
            0xFFE0E0E0, 0xFF000000, 0xFF666666,
            0xFF111111, 0xFF2B2B2B, 0xFF000000, 0x40000000,
            0xFF000000, 0xFF595959, 0xFF222222, 0xFFFFFFFF, 0xFFF2F2F2);

    private ColorBlindTheme() {
    }

    static final class WarningColors {
        final int background;
        final int border;
        final int text;

        WarningColors(int background, int border, int text) {
            this.background = background;
            this.border = border;
            this.text = text;
        }
    }

    /** Yellow 2.4 GHz warning styling adapted to each color-vision palette. */
    static WarningColors warningColors(Mode mode) {
        if (mode == null) {
            return warningColors(Mode.DEFAULT);
        }
        switch (mode) {
            case RED_GREEN:
                return new WarningColors(0xFFFFF2CD, 0xFF874600, 0xFF874600);
            case BLUE_YELLOW:
                return new WarningColors(0xFFFBE7EE, 0xFF9C1D4D, 0xFF9C1D4D);
            case HIGH_CONTRAST:
                return new WarningColors(0xFFF2F2F2, 0xFF000000, 0xFF000000);
            case DEFAULT:
            default:
                return new WarningColors(0xFFFFF6D6, 0xFFB07A00, 0xFF7A4A00);
        }
    }

    static Palette palette(Mode mode) {
        if (mode == null) {
            return NORMAL;
        }
        switch (mode) {
            case RED_GREEN:
                return RED_GREEN;
            case BLUE_YELLOW:
                return BLUE_YELLOW;
            case HIGH_CONTRAST:
                return HIGH_CONTRAST;
            case DEFAULT:
            default:
                return NORMAL;
        }
    }

    static Mode fromStored(String stored) {
        if (stored != null) {
            for (Mode mode : Mode.values()) {
                if (mode.storedValue.equals(stored)) {
                    return mode;
                }
            }
        }
        return Mode.DEFAULT;
    }

    static Mode readMode(Store store) {
        if (store == null) {
            return Mode.DEFAULT;
        }
        return fromStored(store.getString(KEY_MODE, Mode.DEFAULT.storedValue));
    }

    static void writeMode(Store store, Mode mode) {
        if (store != null) {
            store.putString(KEY_MODE, (mode == null ? Mode.DEFAULT : mode).storedValue);
        }
    }

    static String contentDescription(Mode mode) {
        Mode current = mode == null ? Mode.DEFAULT : mode;
        return SWITCH_LABEL + ", " + current.label;
    }

    /** Compact popup width in dp, leaving at least 16dp on both screen edges. */
    static int popupWidthDp(int screenWidthDp) {
        return Math.max(0, Math.min(POPUP_WIDTH_DP,
                screenWidthDp - POPUP_MARGIN_DP * 2));
    }

    /** Popup left in dp: right-aligned near the screen edge with 16dp margin. */
    static int popupLeftDp(int screenWidthDp, int popupWidthDp) {
        int width = Math.min(popupWidthDp, popupWidthDp(screenWidthDp));
        return Math.max(POPUP_MARGIN_DP,
                screenWidthDp - POPUP_MARGIN_DP - width);
    }

    /** Protected transfers, pairing, scanning and offline sessions keep the choice locked. */
    static boolean isChoiceAvailable(boolean protectedOrBusy) {
        return !protectedOrBusy;
    }

    /** WCAG 2.1 contrast ratio between two opaque ARGB/RGB colors. */
    static double contrastRatio(int foreground, int background) {
        double l1 = relativeLuminance(foreground);
        double l2 = relativeLuminance(background);
        double lighter = Math.max(l1, l2);
        double darker = Math.min(l1, l2);
        return (lighter + 0.05) / (darker + 0.05);
    }

    static boolean meetsNormalTextContrast(int foreground, int background) {
        return contrastRatio(foreground, background) >= MIN_NORMAL_TEXT_CONTRAST;
    }

    private static double relativeLuminance(int color) {
        double red = linearChannel((color >> 16) & 0xFF);
        double green = linearChannel((color >> 8) & 0xFF);
        double blue = linearChannel(color & 0xFF);
        return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
    }

    private static double linearChannel(int channel) {
        double value = channel / 255.0;
        return value <= 0.04045 ? value / 12.92 : Math.pow((value + 0.055) / 1.055, 2.4);
    }
}
