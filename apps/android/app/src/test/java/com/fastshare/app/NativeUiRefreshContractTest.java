package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/** Offline source/contract checks for the compact native Android UI refresh. */
public final class NativeUiRefreshContractTest {
    private static File appDir() {
        File dir = new File(System.getProperty("user.dir", "."));
        for (int i = 0; i < 5 && dir != null; i++) {
            if (new File(dir, "src/main/java/com/fastshare/app/MainActivity.java").isFile()) {
                return dir;
            }
            dir = dir.getParentFile();
        }
        throw new IllegalStateException("app module directory not found");
    }

    private static String readMain(String name) throws Exception {
        return new String(Files.readAllBytes(
                new File(appDir(), "src/main/java/com/fastshare/app/" + name).toPath()),
                StandardCharsets.UTF_8);
    }

    @Test
    public void bandDetailsAndConnectionChoicesShareOneResponsiveRow() throws Exception {
        String main = readMain("MainActivity.java");
        assertTrue(main.contains("rootLayout.addView(buildConnectionRow(), connectionLp);"));
        assertFalse("band chip must no longer be a separate stacked row",
                main.contains("rootLayout.addView(wifiBandStatusButton"));
        assertFalse("the separate Connection label row is gone",
                main.contains("FastShareUi.textView(this, \"Connection\""));
        int rowStart = main.indexOf("private ViewGroup buildConnectionRow()");
        int rowEnd = main.indexOf("// Compact Wi-Fi band status", rowStart);
        assertTrue(rowStart > 0 && rowEnd > rowStart);
        String row = main.substring(rowStart, rowEnd);
        assertTrue(row.contains("wifiBandStatusButton = FastShareUi.secondaryButton(this, \"Wi-Fi · Band unknown\");"));
        assertTrue(row.contains("bandSlot.addView(wifiBandStatusButton"));
        assertTrue("band details sit in the weighted left slot",
                row.contains("row.addView(bandSlot, new LinearLayout.LayoutParams(0,"));
        assertTrue("Wi-Fi choice stays on the right", row.contains("row.addView(wifiChip,"));
        assertTrue("USB choice stays on the right", row.contains("row.addView(usbChip, usbLp);"));
        assertTrue("band help popup stays wired",
                row.contains("wifiBandStatusButton.setOnClickListener(v -> showWifiBandDetailsDialog());"));
        assertTrue("band text wraps instead of clipping on narrow screens or large fonts",
                row.contains("wifiBandStatusButton.setSingleLine(false);"));
        assertTrue(row.contains("wifiBandStatusButton.setEllipsize(null);"));
        assertFalse("band text is never ellipsized",
                row.contains("wifiBandStatusButton.setEllipsize(TextUtils.TruncateAt"));
        assertTrue(main.contains("String text = WifiBandStatus.chipText(facts);"));
    }

    @Test
    public void readyPanelIsCompactWithSingleFooterStopAndClearCountdown() throws Exception {
        String main = readMain("MainActivity.java");
        assertFalse("no duplicate Stop inside the Ready panel", main.contains("readyStopButton"));
        assertFalse("no second Ready Stop action in the panel",
                main.contains("stop listening for trusted devices"));
        assertTrue("the footer Stop uses the shared Stop label",
                main.contains("footerActionButton.setText(ReadyForFiles.STOP_LABEL);"));
        assertTrue(main.contains("ReadyForFiles.activeStatus(ReadyForFiles.WINDOW_MS),\n                19f, FastShareUi.PRIMARY, FastShareUi.medium());"));
        assertTrue(main.contains("setTextIfChanged(readyActiveStatusView, ReadyForFiles.activeStatus(remaining));"));
        assertTrue("Ready panel keeps both helpers wired",
                main.contains("ReadyForFiles.IDLE_HELPER") && main.contains("ReadyForFiles.ACTIVE_HELPER"));
        assertFalse("verbose duplicate status line is not posted while Ready is armed",
                main.contains("Ready for files — visible as "));
        assertTrue("armed Ready clears the redundant footer status instead",
                main.contains("clearStatusInternal();\n            } else {"));
        assertTrue(ReadyForFiles.IDLE_HELPER.length() <= 64);
        assertTrue(ReadyForFiles.ACTIVE_HELPER.length() <= 64);
        assertTrue(main.indexOf("addContentSection(content, buildReadyPanel());")
                < main.indexOf("addContentSection(content, buildChooserCard());"));
    }

    @Test
    public void sendHeroIsSimplifiedAndReceiveHeroHidesWhileListening() throws Exception {
        String main = readMain("MainActivity.java");
        assertFalse(main.contains("Choose what to send"));
        assertTrue(main.contains("chooserTitleView = FastShareUi.textView(this, \"Choose files\", 24f,"));
        assertTrue(main.contains("chooserTitleView.setText(\"Choose files\");"));
        assertTrue(main.contains("chooserSubtitleView.setText(\"Files, folders or text\");"));
        assertTrue(main.contains("chooserCard.setContentDescription(\"Choose files. Files, folders or text.\");"));
        assertTrue(main.contains("chooserIllustration = new FolderIllustrationView(this);"));
        assertTrue(main.contains("private void refreshChooserVisibility()"));
        assertTrue(main.contains("boolean listening = currentMode == MODE_RECEIVE"));
        assertTrue(main.contains("int visibility = listening ? View.GONE : View.VISIBLE;"));
        assertTrue(main.contains("chooserCard.setVisibility(visibility);"));
        int calls = main.split("refreshChooserVisibility\\(\\);", -1).length - 1;
        assertTrue("visibility is refreshed from chooser and device refreshes", calls >= 2);
    }

    @Test
    public void selectedDeviceHasCheckmarkAndOutlinesAreSoftened() throws Exception {
        String main = readMain("MainActivity.java");
        String ui = readMain("FastShareUi.java");
        String glyphs = readMain("Glyphs.java");
        assertTrue(main.contains("badge.setImageDrawable(new Glyphs.SelectionCheckGlyph(this));"));
        assertTrue(main.contains("if (selected) {"));
        assertTrue(main.contains("topRow.addView(badge, new LinearLayout.LayoutParams(dp(26), dp(26)));"));
        assertTrue(glyphs.contains("class SelectionCheckGlyph extends TintGlyph"));
        assertTrue("selected device card uses the softer selected border token",
                ui.contains("roundRect(context, MINT, 17f, selectedStroke, BORDER_SELECTED)"));
        assertFalse("selected device card no longer uses a heavy primary outline",
                ui.contains("roundRect(context, MINT, 17f, selectedStroke, PRIMARY)"));
        assertTrue("selected connection chip uses the softer selected border token",
                ui.contains("roundRect(context, MINT, 16f, selectedStroke, BORDER_SELECTED)"));
        assertFalse(ui.contains("roundRect(context, MINT, 16f, selectedStroke, PRIMARY)"));
        assertNotEquals("normal palette softens the selected outline",
                ColorBlindTheme.NORMAL.borderSelected, ColorBlindTheme.NORMAL.primary);
        assertEquals("color-blind palettes keep their strong primary border",
                ColorBlindTheme.RED_GREEN.primary, ColorBlindTheme.RED_GREEN.borderSelected);
        assertEquals(ColorBlindTheme.BLUE_YELLOW.primary,
                ColorBlindTheme.BLUE_YELLOW.borderSelected);
        assertEquals("high contrast keeps a black selected outline",
                0xFF000000, ColorBlindTheme.HIGH_CONTRAST.borderSelected);
    }

    @Test
    public void pairingGuidanceIsShorterAndDirectResultAccessRemains() throws Exception {
        String main = readMain("MainActivity.java");
        assertFalse(main.contains("Scan the QR code on the other device"));
        assertTrue(main.contains("? \"Scan QR or show yours\" : \"Scan the QR on your PC\";"));
        assertTrue(PairDeviceUx.SHEET_HOW_TO.length() <= 115);
        assertTrue(main.contains("directReceiveButton.setOnClickListener(v -> reviewDirectReceive());"));
        assertTrue(main.contains("reviewDirectReceive()"));
        assertTrue(main.contains("\"Export signed receipt…\""));
        assertTrue(main.contains("\"Save a copy…\""));
        assertTrue(main.contains("chooserCard.setVisibility"));
        assertTrue("result card stays visible in Receive mode",
                main.contains("receivedCard.setVisibility(!send && receivedHasResult ? View.VISIBLE : View.GONE);"));
    }
}
