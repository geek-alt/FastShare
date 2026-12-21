package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

/** Pure offline tests for color-vision mode persistence, choices and contrast. */
public class ColorBlindThemeTest {
    private static final class FakeStore implements ColorBlindTheme.Store {
        final Map<String, String> values = new HashMap<>();
        int writes;

        @Override
        public String getString(String key, String defaultValue) {
            String value = values.get(key);
            return value == null ? defaultValue : value;
        }

        @Override
        public void putString(String key, String value) {
            writes++;
            values.put(key, value);
        }
    }

    @Test
    public void chosenModeDefaultsToDefaultAndPersists() {
        FakeStore store = new FakeStore();
        assertEquals(ColorBlindTheme.Mode.DEFAULT, ColorBlindTheme.readMode(store));
        assertEquals("reading must not write", 0, store.writes);
        assertTrue(ColorBlindTheme.KEY_MODE.length() > 0);
        assertTrue(ColorBlindTheme.PREFS_NAME.length() > 0);

        for (ColorBlindTheme.Mode mode : ColorBlindTheme.Mode.values()) {
            ColorBlindTheme.writeMode(store, mode);
            assertEquals(mode, ColorBlindTheme.readMode(store));
            assertEquals(mode.storedValue, store.values.get(ColorBlindTheme.KEY_MODE));
        }
        assertEquals(4, store.writes);
        assertEquals(ColorBlindTheme.Mode.DEFAULT, ColorBlindTheme.readMode(null));
        ColorBlindTheme.writeMode(null, ColorBlindTheme.Mode.HIGH_CONTRAST);
        assertEquals(ColorBlindTheme.Mode.DEFAULT, ColorBlindTheme.fromStored("unknown"));
        assertEquals(ColorBlindTheme.Mode.DEFAULT, ColorBlindTheme.fromStored(null));
    }

    @Test
    public void popupChoicesAreSingleSelectionLabelsWithDescriptions() {
        assertEquals("Default", ColorBlindTheme.Mode.DEFAULT.label);
        assertEquals("Red\u2013green", ColorBlindTheme.Mode.RED_GREEN.label);
        assertEquals("Blue\u2013yellow", ColorBlindTheme.Mode.BLUE_YELLOW.label);
        assertEquals("High contrast", ColorBlindTheme.Mode.HIGH_CONTRAST.label);
        assertEquals("Blue and amber", ColorBlindTheme.Mode.RED_GREEN.description);
        assertEquals("Teal and raspberry", ColorBlindTheme.Mode.BLUE_YELLOW.description);
        assertEquals("Black and white", ColorBlindTheme.Mode.HIGH_CONTRAST.description);
        assertTrue(ColorBlindTheme.Mode.HIGH_CONTRAST.appliedStatus.contains("Black and white"));
        assertTrue(ColorBlindTheme.POPUP_WIDTH_DP <= 232);
        assertTrue(ColorBlindTheme.POPUP_ROW_MIN_HEIGHT_DP >= 48);
        assertEquals("Color-blind mode", ColorBlindTheme.SWITCH_LABEL);
        assertEquals("Verified", ColorBlindTheme.VERIFIED_LABEL);
        assertEquals("Color-blind mode, Default",
                ColorBlindTheme.contentDescription(ColorBlindTheme.Mode.DEFAULT));
        assertEquals("Color-blind mode, High contrast",
                ColorBlindTheme.contentDescription(ColorBlindTheme.Mode.HIGH_CONTRAST));
        assertNotEquals(ColorBlindTheme.Mode.DEFAULT.label,
                ColorBlindTheme.Mode.HIGH_CONTRAST.label);
        assertFalse(ColorBlindTheme.isChoiceAvailable(true));
        assertTrue(ColorBlindTheme.isChoiceAvailable(false));
        for (ColorBlindTheme.Mode mode : ColorBlindTheme.Mode.values()) {
            assertFalse(mode.appliedStatus.isEmpty());
        }
    }

    @Test
    public void compactPopupStaysInsideSixteenDpRightAndLeftMargins() {
        int width320 = ColorBlindTheme.popupWidthDp(320);
        assertEquals(232, width320);
        assertEquals(72, ColorBlindTheme.popupLeftDp(320, width320));
        assertEquals(16, 320 - (72 + width320));

        int width360 = ColorBlindTheme.popupWidthDp(360);
        assertEquals(232, width360);
        assertEquals(112, ColorBlindTheme.popupLeftDp(360, width360));
        assertEquals(16, 360 - (112 + width360));

        int width240 = ColorBlindTheme.popupWidthDp(240);
        assertEquals(208, width240);
        assertEquals(16, ColorBlindTheme.popupLeftDp(240, width240));
        assertEquals(16, 240 - (16 + width240));

        int width180 = ColorBlindTheme.popupWidthDp(180);
        assertEquals(148, width180);
        assertEquals(16, ColorBlindTheme.popupLeftDp(180, width180));
        assertEquals(16, 180 - (16 + width180));
    }

    @Test
    public void normalPaletteIsUnchanged() {
        ColorBlindTheme.Palette p = ColorBlindTheme.NORMAL;
        assertEquals(ColorBlindTheme.Mode.DEFAULT, p.mode);
        assertEquals(0xFFF5F7FC, p.paper);
        assertEquals(0xFF101B38, p.ink);
        assertEquals(0xFF536380, p.muted);
        assertEquals(0xFFDFE5F0, p.rule);
        assertEquals(0xFF2656E8, p.primary);
        assertEquals(0xFF1943CC, p.primaryPressed);
        assertEquals(0xFFEAF0FF, p.mint);
        assertEquals(0xFF65CFFF, p.accent);
        assertEquals(0xFFC43B4E, p.destructive);
        assertEquals(0xFF0E9F6E, p.success);
        assertTrue(ColorBlindTheme.palette(ColorBlindTheme.Mode.DEFAULT) == ColorBlindTheme.NORMAL);
    }

    @Test
    public void redGreenPaletteUsesBlueAmberPaleInkWhite() {
        ColorBlindTheme.Palette p = ColorBlindTheme.palette(ColorBlindTheme.Mode.RED_GREEN);
        assertTrue(p == ColorBlindTheme.RED_GREEN);
        assertEquals(0xFF1646A9, p.primary);
        assertEquals(0xFF874600, p.destructive);
        assertEquals(0xFF874600, p.accent);
        assertEquals(0xFFFFF2CD, p.mint);
        assertEquals(0xFF0D1930, p.ink);
        assertEquals(0xFFFFFFFF, p.white);
        assertEquals(0xFF1646A9, p.success);
        assertEquals(0xFF1646A9, p.borderSelected);
    }

    @Test
    public void blueYellowPaletteUsesDarkTealAndRaspberry() {
        ColorBlindTheme.Palette p = ColorBlindTheme.palette(ColorBlindTheme.Mode.BLUE_YELLOW);
        assertTrue(p == ColorBlindTheme.BLUE_YELLOW);
        assertEquals(0xFF0A5E63, p.primary);
        assertEquals(0xFF9C1D4D, p.destructive);
        assertEquals(0xFF9C1D4D, p.accent);
        assertEquals(0xFF0B1F24, p.ink);
        assertEquals(0xFFFFFFFF, p.white);
        assertTrue(ColorBlindTheme.meetsNormalTextContrast(p.white, p.primary));
    }

    @Test
    public void highContrastPaletteIsMonochromeWithStrongBorders() {
        ColorBlindTheme.Palette p = ColorBlindTheme.palette(ColorBlindTheme.Mode.HIGH_CONTRAST);
        assertTrue(p == ColorBlindTheme.HIGH_CONTRAST);
        int[] colors = new int[]{p.paper, p.white, p.ink, p.muted, p.rule, p.primary,
                p.primaryPressed, p.mint, p.mintPressed, p.mintDisabled, p.accent,
                p.track, p.destructive, p.destructivePressed, p.success, p.successSoft,
                p.disabledSurface, p.disabledText, p.hintText, p.selectedPressed,
                p.borderSelected};
        for (int color : colors) {
            int red = (color >> 16) & 0xFF;
            int green = (color >> 8) & 0xFF;
            int blue = color & 0xFF;
            assertTrue("monochrome " + Integer.toHexString(color),
                    red == green && green == blue);
        }
        assertEquals(0xFF111111, p.primary);
        assertEquals(0xFF222222, p.destructive);
        assertEquals(0xFF000000, p.rule);
        assertTrue(ColorBlindTheme.contrastRatio(p.rule, p.white) >= 3.0);
        assertTrue(ColorBlindTheme.contrastRatio(p.white, p.primary) >= 18.0);
        // Distinct monochrome roles keep semantic tags recoverable after a mode switch.
        assertNotEquals(p.ink, p.primary);
        assertNotEquals(p.primary, p.destructive);
        assertNotEquals(p.destructive, p.success);
        assertNotEquals(p.muted, p.hintText);
    }

    @Test
    public void yellow2Point4WarningTextMeetsContrastInEveryPalette() {
        ColorBlindTheme.WarningColors normal = ColorBlindTheme.warningColors(ColorBlindTheme.Mode.DEFAULT);
        assertEquals(0xFFFFF6D6, normal.background);
        assertEquals(0xFF7A4A00, normal.text);
        assertTrue(ColorBlindTheme.contrastRatio(normal.text, normal.background) >= 4.5);
        assertTrue(ColorBlindTheme.contrastRatio(normal.border, normal.background) >= 3.0);
        for (ColorBlindTheme.Mode mode : ColorBlindTheme.Mode.values()) {
            ColorBlindTheme.WarningColors warning = ColorBlindTheme.warningColors(mode);
            assertTrue(mode + " warning text contrast",
                    ColorBlindTheme.contrastRatio(warning.text, warning.background) >= 4.5);
            assertTrue(mode + " warning border contrast",
                    ColorBlindTheme.contrastRatio(warning.border, warning.background) >= 3.0);
        }
        assertTrue(ColorBlindTheme.warningColors(null).background == normal.background);
    }

    @Test
    public void everyPaletteMeetsTextAndBoundaryContrast() {
        for (ColorBlindTheme.Mode mode : ColorBlindTheme.Mode.values()) {
            ColorBlindTheme.Palette p = ColorBlindTheme.palette(mode);
            int[] backgrounds = new int[]{p.white, p.mint, p.paper};
            int[] foregrounds = mode == ColorBlindTheme.Mode.DEFAULT
                    ? new int[]{p.ink, p.muted, p.primary, p.destructive}
                    : new int[]{p.ink, p.muted, p.primary, p.destructive, p.success};
            for (int foreground : foregrounds) {
                for (int background : backgrounds) {
                    double ratio = ColorBlindTheme.contrastRatio(foreground, background);
                    assertTrue(mode + " contrast " + ratio + " "
                                    + Integer.toHexString(foreground) + " on "
                                    + Integer.toHexString(background),
                            ratio >= ColorBlindTheme.MIN_NORMAL_TEXT_CONTRAST);
                }
            }
            assertTrue(mode + " white on primary",
                    ColorBlindTheme.meetsNormalTextContrast(p.white, p.primary));
            assertTrue(mode + " white on pressed",
                    ColorBlindTheme.meetsNormalTextContrast(p.white, p.primaryPressed));
            if (mode != ColorBlindTheme.Mode.DEFAULT) {
                for (int background : backgrounds) {
                    assertTrue(mode + " boundary on " + Integer.toHexString(background),
                            ColorBlindTheme.contrastRatio(p.rule, background)
                                    >= ColorBlindTheme.MIN_BOUNDARY_CONTRAST);
                }
            }
        }
        assertEquals(21.0, ColorBlindTheme.contrastRatio(0xFF000000, 0xFFFFFFFF), 0.01);
    }
}
