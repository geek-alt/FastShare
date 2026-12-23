package com.fastshare.app;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.InsetDrawable;
import android.graphics.drawable.StateListDrawable;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.accessibility.AccessibilityNodeInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

/**
 * Native Android styling primitives for FastShare's sleek light system.
 * Cool porcelain canvas, white surfaces, midnight ink, slate secondary text,
 * vivid cobalt actions, periwinkle wash, azure highlight, emerald success
 * and coral error states. Fine hairlines, generous radii and calm contrast.
 */
final class FastShareUi {
    // Mutable active palette tokens; normal values are unchanged, color-blind
    // mode swaps them at runtime without recreating the Activity.
    static int PAPER = 0xFFF5F7FC;
    static int WHITE = 0xFFFFFFFF;
    static int INK = 0xFF101B38;
    static int MUTED = 0xFF536380;
    static int RULE = 0xFFDFE5F0;
    static int PRIMARY = 0xFF2656E8;
    static int PRIMARY_PRESSED = 0xFF1943CC;
    static int MINT = 0xFFEAF0FF;
    static int MINT_PRESSED = 0xFFDCE6FF;
    static int MINT_DISABLED = 0xFFEEF2FA;
    /** Azure highlight in normal mode, deep amber in color-blind mode. */
    static int CITRUS = 0xFF65CFFF;
    static int AZURE = 0xFF65CFFF;
    static int SKY = 0xFF9AD8FF;
    static int TRACK = 0xFFE8EDF7;
    static int DESTRUCTIVE = 0xFFC43B4E;
    static int DESTRUCTIVE_PRESSED = 0xFFFCEBED;
    static int SUCCESS = 0xFF0E9F6E;
    static int SUCCESS_SOFT = 0xFFE4F7EF;
    static int DISABLED_SURFACE = 0xFFE9EEF7;
    static int DISABLED_TEXT = 0x99536380;
    static int HINT_TEXT = 0x99536380;
    static int SELECTED_PRESSED = 0xFFDCE6FF;
    static int BORDER_SELECTED = 0xFFB9CBFF;
    static int DISABLED_STROKE = 0x80536380;
    static int FOLDER_BACK_TOP = 0xFF3566F0;
    static int FOLDER_FRONT_TOP = 0xFF4B7BFA;
    static int FOLDER_DEEP = 0xFF173EAE;
    static int FOLDER_SHADOW = 0x1F101B38;
    static int FOLDER_RULE = 0xFF7FB0FF;
    static int FOLDER_RULE_SOFT = 0xFFC7D6FA;
    static int FOLDER_GLINT = 0xFF65CFFF;
    static int STREAK_CORE = 0xFFFFFFFF;
    static int ENDPOINT_MUTED_FILL = 0xFFF0F3F9;
    static int CHOOSER_TOP = 0xFFEAF0FF;
    static int CHOOSER_BOTTOM = 0xFFF8FAFF;
    static int CHOOSER_PRESS_TOP = 0xFFDDE7FF;
    static int CHOOSER_PRESS_BOTTOM = 0xFFF0F4FF;
    static int CHOOSER_SURFACE_TOP = 0xFFE8EFFF;
    static int CHOOSER_SURFACE_BOTTOM = 0xFFF7FAFF;
    static int CHOOSER_BORDER = 0xFFD3E0FA;
    static int FINGERPRINT_BOTTOM = 0xFFF2F6FF;
    static int WARNING_BG = 0xFFFFF6D6;
    static int WARNING_BORDER = 0xFFB07A00;
    static int WARNING_TEXT = 0xFF7A4A00;
    static float BORDER_DP = 1f;
    /** True for any non-default accessibility palette (symbols/labels reinforced). */
    static boolean colorBlindMode;
    static boolean highContrastMode;

    /** Applies a complete palette. Default mode produces the original tokens exactly. */
    static void applyPalette(ColorBlindTheme.Palette p) {
        PAPER = p.paper;
        WHITE = p.white;
        INK = p.ink;
        MUTED = p.muted;
        RULE = p.rule;
        PRIMARY = p.primary;
        PRIMARY_PRESSED = p.primaryPressed;
        MINT = p.mint;
        MINT_PRESSED = p.mintPressed;
        MINT_DISABLED = p.mintDisabled;
        CITRUS = p.accent;
        AZURE = p.accent;
        SKY = p.sky;
        TRACK = p.track;
        DESTRUCTIVE = p.destructive;
        DESTRUCTIVE_PRESSED = p.destructivePressed;
        SUCCESS = p.success;
        SUCCESS_SOFT = p.successSoft;
        DISABLED_SURFACE = p.disabledSurface;
        DISABLED_TEXT = p.disabledText;
        HINT_TEXT = p.hintText;
        SELECTED_PRESSED = p.selectedPressed;
        BORDER_SELECTED = p.borderSelected;
        DISABLED_STROKE = p.disabledStroke;
        FOLDER_BACK_TOP = p.folderBackTop;
        FOLDER_FRONT_TOP = p.folderFrontTop;
        FOLDER_DEEP = p.folderDeep;
        FOLDER_SHADOW = p.folderShadow;
        FOLDER_RULE = p.folderRule;
        FOLDER_RULE_SOFT = p.folderRuleSoft;
        FOLDER_GLINT = p.folderGlint;
        STREAK_CORE = p.streakCore;
        ENDPOINT_MUTED_FILL = p.endpointMutedFill;
        ColorBlindTheme.WarningColors warning = ColorBlindTheme.warningColors(p.mode);
        WARNING_BG = warning.background;
        WARNING_BORDER = warning.border;
        WARNING_TEXT = warning.text;
        boolean colorBlind = p.mode != ColorBlindTheme.Mode.DEFAULT;
        colorBlindMode = colorBlind;
        highContrastMode = p.mode == ColorBlindTheme.Mode.HIGH_CONTRAST;
        BORDER_DP = highContrastMode ? 2f : 1f;
        if (p.mode == ColorBlindTheme.Mode.RED_GREEN) {
            CHOOSER_TOP = p.mint;
            CHOOSER_BOTTOM = 0xFFFFFAEC;
            CHOOSER_PRESS_TOP = p.mintPressed;
            CHOOSER_PRESS_BOTTOM = 0xFFFFF7DE;
            CHOOSER_SURFACE_TOP = p.mint;
            CHOOSER_SURFACE_BOTTOM = 0xFFFFFAEC;
            CHOOSER_BORDER = p.primary;
            FINGERPRINT_BOTTOM = p.paper;
        } else if (p.mode == ColorBlindTheme.Mode.BLUE_YELLOW) {
            CHOOSER_TOP = p.mint;
            CHOOSER_BOTTOM = 0xFFF7FDFC;
            CHOOSER_PRESS_TOP = p.mintPressed;
            CHOOSER_PRESS_BOTTOM = 0xFFEDF9F8;
            CHOOSER_SURFACE_TOP = p.mint;
            CHOOSER_SURFACE_BOTTOM = 0xFFF7FDFC;
            CHOOSER_BORDER = p.primary;
            FINGERPRINT_BOTTOM = p.paper;
        } else if (p.mode == ColorBlindTheme.Mode.HIGH_CONTRAST) {
            CHOOSER_TOP = 0xFFFFFFFF;
            CHOOSER_BOTTOM = 0xFFF2F2F2;
            CHOOSER_PRESS_TOP = 0xFFE8E8E8;
            CHOOSER_PRESS_BOTTOM = 0xFFFFFFFF;
            CHOOSER_SURFACE_TOP = 0xFFF2F2F2;
            CHOOSER_SURFACE_BOTTOM = 0xFFFFFFFF;
            CHOOSER_BORDER = 0xFF000000;
            FINGERPRINT_BOTTOM = 0xFFF7F7F7;
        } else {
            CHOOSER_TOP = 0xFFEAF0FF;
            CHOOSER_BOTTOM = 0xFFF8FAFF;
            CHOOSER_PRESS_TOP = 0xFFDDE7FF;
            CHOOSER_PRESS_BOTTOM = 0xFFF0F4FF;
            CHOOSER_SURFACE_TOP = 0xFFE8EFFF;
            CHOOSER_SURFACE_BOTTOM = 0xFFF7FAFF;
            CHOOSER_BORDER = 0xFFD3E0FA;
            FINGERPRINT_BOTTOM = 0xFFF2F6FF;
        }
    }

    private static final int ENABLED = android.R.attr.state_enabled;
    private static final int DISABLED = -android.R.attr.state_enabled;
    private static final int PRESSED = android.R.attr.state_pressed;
    private static final int FOCUSED = android.R.attr.state_focused;
    private static final int SELECTED = android.R.attr.state_selected;

    private FastShareUi() {
    }

    static int dp(Context context, float value) {
        return Math.round(value * context.getResources().getDisplayMetrics().density);
    }

    static Typeface sans() {
        return Typeface.create("sans-serif", Typeface.NORMAL);
    }

    static Typeface medium() {
        return Typeface.create("sans-serif-medium", Typeface.NORMAL);
    }

    static Typeface bold() {
        return Typeface.create("sans-serif", Typeface.BOLD);
    }

    static Typeface mono() {
        return Typeface.create("monospace", Typeface.NORMAL);
    }

    static Typeface monoMedium() {
        return Typeface.create("monospace", Typeface.BOLD);
    }

    static GradientDrawable roundRect(Context context, int fillColor, float radiusDp,
                                       float strokeDp, int strokeColor) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setShape(GradientDrawable.RECTANGLE);
        drawable.setColor(fillColor);
        drawable.setCornerRadius(dp(context, radiusDp));
        if (strokeDp > 0f) {
            drawable.setStroke(Math.max(1, dp(context, strokeDp)), strokeColor);
        }
        return drawable;
    }

    /** Soft top-to-bottom tinted surface used by the blue-tinted chooser and accents. */
    static GradientDrawable gradientRoundRect(Context context, int topColor, int bottomColor,
                                              float radiusDp, float strokeDp, int strokeColor) {
        GradientDrawable drawable = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM, new int[]{topColor, bottomColor});
        drawable.setShape(GradientDrawable.RECTANGLE);
        drawable.setCornerRadius(dp(context, radiusDp));
        if (strokeDp > 0f) {
            drawable.setStroke(Math.max(1, dp(context, strokeDp)), strokeColor);
        }
        return drawable;
    }

    private static Drawable inset(Context context, Drawable drawable, float insetDp) {
        return new InsetDrawable(drawable, dp(context, insetDp));
    }

    private static void add(StateListDrawable list, int[] states, Drawable drawable) {
        list.addState(states, drawable);
    }

    private static int[] states(int... attrs) {
        return attrs;
    }

    // ------------------------------------------------------------------
    // Text helpers
    // ------------------------------------------------------------------

    static TextView textView(Context context, CharSequence text, float sizeSp, int color,
                             Typeface typeface) {
        TextView view = new TextView(context);
        view.setText(text);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, sizeSp);
        view.setTextColor(color);
        UiTheme.tagText(view, color);
        view.setTypeface(typeface);
        view.setIncludeFontPadding(false);
        return view;
    }

    static TextView sectionHeading(Context context, String text) {
        return textView(context, text, 18f, INK, medium());
    }

    static TextView fieldLabel(Context context, String text) {
        return textView(context, text, 13.5f, INK, medium());
    }

    static TextView caption(Context context, String text) {
        return textView(context, text, 12.5f, MUTED, sans());
    }

    static TextView helper(Context context, String text) {
        return textView(context, text, 12.5f, MUTED, sans());
    }

    // ------------------------------------------------------------------
    // Buttons
    // ------------------------------------------------------------------

    private static ColorStateList buttonTextColors(int normal, int pressed, int disabled) {
        return new ColorStateList(
                new int[][]{states(DISABLED), states(PRESSED), states()},
                new int[]{disabled, pressed, normal});
    }

    private static void baseButton(Button button, Context context) {
        button.setAllCaps(false);
        button.setIncludeFontPadding(false);
        button.setGravity(Gravity.CENTER);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.5f);
        button.setTypeface(medium());
        button.setMinHeight(dp(context, 52));
        button.setMinimumHeight(dp(context, 52));
        button.setMinWidth(dp(context, 48));
        button.setMinimumWidth(dp(context, 48));
        button.setPadding(dp(context, 18), dp(context, 11), dp(context, 18), dp(context, 11));
        button.setElevation(0f);
        button.setStateListAnimator(null);
        button.setClickable(true);
        button.setFocusable(true);
        button.setSoundEffectsEnabled(true);
        button.setLineSpacing(0f, 1.05f);
        button.setCompoundDrawablePadding(dp(context, 9));
        Motion.attachPressFeedback(button, Motion.PRESS_SCALE);
    }

    static Button primaryButton(Context context, String text) {
        Button button = new Button(context);
        baseButton(button, context);
        button.setText(text);
        button.setBackground(primaryButtonBackground(context));
        button.setTextColor(primaryButtonTextColors());
        UiTheme.tagButton(button, UiTheme.Style.PRIMARY);
        return button;
    }

    static Drawable primaryButtonBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        add(list, states(ENABLED, PRESSED), roundRect(context, PRIMARY_PRESSED, 15f, 0f, 0));
        add(list, states(ENABLED, FOCUSED), roundRect(context, PRIMARY, 15f, 2f, AZURE));
        add(list, states(ENABLED), roundRect(context, PRIMARY, 15f, 0f, 0));
        add(list, states(), roundRect(context, DISABLED_SURFACE, 15f, 0f, 0));
        return list;
    }

    static ColorStateList primaryButtonTextColors() {
        return buttonTextColors(WHITE, WHITE, MUTED);
    }

    static Button secondaryButton(Context context, String text) {
        Button button = new Button(context);
        baseButton(button, context);
        button.setText(text);
        button.setBackground(secondaryButtonBackground(context));
        button.setTextColor(secondaryButtonTextColors(PRIMARY, PRIMARY_PRESSED));
        UiTheme.tagButton(button, UiTheme.Style.SECONDARY);
        return button;
    }

    static Drawable secondaryButtonBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        add(list, states(ENABLED, PRESSED), roundRect(context, MINT_PRESSED, 15f, BORDER_DP, PRIMARY));
        add(list, states(ENABLED, FOCUSED), roundRect(context, WHITE, 15f, 2f, PRIMARY));
        add(list, states(ENABLED), roundRect(context, WHITE, 15f, BORDER_DP, RULE));
        add(list, states(), roundRect(context, PAPER, 15f, BORDER_DP, RULE));
        return list;
    }

    static ColorStateList secondaryButtonTextColors(int normal, int pressed) {
        return buttonTextColors(normal, pressed, DISABLED_TEXT);
    }

    static ColorStateList quietButtonTextColors(int normal, int pressed) {
        return buttonTextColors(normal, pressed, DISABLED_TEXT);
    }

    static Button destructiveOutlineButton(Context context, String text) {
        Button button = new Button(context);
        baseButton(button, context);
        button.setText(text);
        button.setBackground(destructiveOutlineBackground(context));
        button.setTextColor(destructiveButtonTextColors());
        UiTheme.tagButton(button, UiTheme.Style.DESTRUCTIVE_OUTLINE);
        return button;
    }

    static Drawable destructiveOutlineBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        add(list, states(ENABLED, PRESSED), roundRect(context, DESTRUCTIVE_PRESSED, 15f, BORDER_DP, DESTRUCTIVE));
        add(list, states(ENABLED, FOCUSED), roundRect(context, WHITE, 15f, 2f, DESTRUCTIVE));
        add(list, states(ENABLED), roundRect(context, WHITE, 15f, BORDER_DP, RULE));
        add(list, states(), roundRect(context, DISABLED_SURFACE, 15f, 0f, 0));
        return list;
    }

    static ColorStateList destructiveButtonTextColors() {
        return buttonTextColors(DESTRUCTIVE, DESTRUCTIVE, DISABLED_TEXT);
    }

    static Button destructiveTextButton(Context context, String text) {
        Button button = new Button(context);
        baseButton(button, context);
        button.setText(text);
        button.setPadding(dp(context, 8), dp(context, 10), dp(context, 8), dp(context, 10));
        button.setBackground(destructiveTextButtonBackground(context));
        button.setTextColor(buttonTextColors(DESTRUCTIVE, DESTRUCTIVE, DISABLED_TEXT));
        UiTheme.tagButton(button, UiTheme.Style.DESTRUCTIVE_TEXT);
        return button;
    }

    static Drawable destructiveTextButtonBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        add(list, states(ENABLED, PRESSED), roundRect(context, DESTRUCTIVE_PRESSED, 12f, 0f, 0));
        add(list, states(ENABLED, FOCUSED), roundRect(context, 0x00FFFFFF, 12f, 2f, DESTRUCTIVE));
        add(list, states(ENABLED), new ColorDrawable(0x00000000));
        add(list, states(), new ColorDrawable(0x00000000));
        return list;
    }

    /** Transparent cobalt/slate quiet action (My key, Find nearby, No router?). */
    static Button quietButton(Context context, String text, int textColor, int pressedColor) {
        Button button = new Button(context);
        button.setAllCaps(false);
        button.setIncludeFontPadding(false);
        button.setGravity(Gravity.CENTER);
        button.setText(text);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        button.setTypeface(medium());
        button.setMinHeight(dp(context, 48));
        button.setMinimumHeight(dp(context, 48));
        button.setMinWidth(dp(context, 48));
        button.setMinimumWidth(dp(context, 48));
        button.setPadding(dp(context, 10), dp(context, 8), dp(context, 10), dp(context, 8));
        button.setElevation(0f);
        button.setStateListAnimator(null);
        button.setClickable(true);
        button.setFocusable(true);
        button.setBackground(quietButtonBackground(context));
        button.setTextColor(buttonTextColors(textColor, pressedColor, DISABLED_TEXT));
        UiTheme.tagQuietButton(button, textColor, pressedColor);
        button.setCompoundDrawablePadding(dp(context, 7));
        Motion.attachPressFeedback(button, Motion.PRESS_SCALE);
        return button;
    }

    static Drawable quietButtonBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        add(list, states(ENABLED, PRESSED), roundRect(context, MINT, 12f, 0f, 0));
        add(list, states(ENABLED, FOCUSED), roundRect(context, 0x00FFFFFF, 12f, 2f, PRIMARY));
        add(list, states(ENABLED), new ColorDrawable(0x00000000));
        add(list, states(), new ColorDrawable(0x00000000));
        return list;
    }

    static Button keyButton(Context context, String text) {
        return quietButton(context, text, PRIMARY, PRIMARY_PRESSED);
    }

    /** Compact LAN/USB connection chip; selected state is visually and semantically distinct. */
    static Button connectionChip(Context context, String text) {
        Button button = new Button(context);
        button.setAllCaps(false);
        button.setIncludeFontPadding(false);
        button.setGravity(Gravity.CENTER);
        button.setText(text);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        button.setTypeface(medium());
        button.setSingleLine(true);
        button.setMinHeight(dp(context, 48));
        button.setMinimumHeight(dp(context, 48));
        button.setMinWidth(dp(context, 48));
        button.setMinimumWidth(dp(context, 48));
        button.setPadding(dp(context, 10), dp(context, 6), dp(context, 12), dp(context, 6));
        button.setCompoundDrawablePadding(dp(context, 5));
        button.setElevation(0f);
        button.setStateListAnimator(null);
        button.setClickable(true);
        button.setFocusable(true);
        button.setSoundEffectsEnabled(true);
        button.setBackground(connectionChipBackground(context));
        button.setTextColor(connectionChipTextColors());
        UiTheme.tagButton(button, UiTheme.Style.CONNECTION_CHIP);
        return button;
    }

    static Drawable connectionChipBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        // A single soft periwinkle edge (strong in color-blind/high-contrast
        // palettes) keeps the selected chip clear without a second heavy blue outline.
        float selectedStroke = Math.max(1.25f, BORDER_DP);
        add(list, states(ENABLED, SELECTED, PRESSED), roundRect(context, MINT_PRESSED, 16f, selectedStroke, BORDER_SELECTED));
        add(list, states(ENABLED, SELECTED), roundRect(context, MINT, 16f, selectedStroke, BORDER_SELECTED));
        add(list, states(ENABLED, FOCUSED), roundRect(context, WHITE, 16f, 2f, PRIMARY));
        add(list, states(ENABLED, PRESSED), roundRect(context, MINT_PRESSED, 16f, BORDER_DP, BORDER_SELECTED));
        add(list, states(ENABLED), roundRect(context, WHITE, 16f, BORDER_DP, RULE));
        add(list, states(), roundRect(context, PAPER, 16f, BORDER_DP, RULE));
        return list;
    }

    static ColorStateList connectionChipTextColors() {
        return new ColorStateList(
                new int[][]{states(DISABLED), states(SELECTED), states(PRESSED), states()},
                new int[]{DISABLED_TEXT, PRIMARY_PRESSED, PRIMARY, MUTED});
    }

    // ------------------------------------------------------------------
    // Inputs and surfaces
    // ------------------------------------------------------------------

    static Drawable inputBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        add(list, states(ENABLED, FOCUSED), roundRect(context, WHITE, 14f, 2f, PRIMARY));
        add(list, states(ENABLED), roundRect(context, WHITE, 14f, BORDER_DP, RULE));
        add(list, states(), roundRect(context, PAPER, 14f, BORDER_DP, RULE));
        return list;
    }

    static EditText input(Context context) {
        EditText field = new EditText(context);
        field.setTextColor(INK);
        UiTheme.tagText(field, INK);
        UiTheme.tagBackground(field, UiTheme.Bg.INPUT);
        field.setHintTextColor(HINT_TEXT);
        field.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.5f);
        field.setTypeface(sans());
        field.setBackground(inputBackground(context));
        field.setPadding(dp(context, 16), dp(context, 13), dp(context, 16), dp(context, 13));
        field.setMinHeight(dp(context, 52));
        field.setMinimumHeight(dp(context, 52));
        field.setIncludeFontPadding(false);
        field.setSelectAllOnFocus(false);
        field.setHighlightColor((PRIMARY & 0x00FFFFFF) | 0x40000000);
        return field;
    }

    static Drawable chooserBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        add(list, states(ENABLED, PRESSED), gradientRoundRect(context,
                CHOOSER_PRESS_TOP, CHOOSER_PRESS_BOTTOM, 24f, BORDER_DP, PRIMARY));
        add(list, states(ENABLED, FOCUSED), gradientRoundRect(context,
                CHOOSER_TOP, CHOOSER_BOTTOM, 24f, 2f, PRIMARY));
        add(list, states(ENABLED), gradientRoundRect(context,
                CHOOSER_TOP, CHOOSER_BOTTOM, 24f, BORDER_DP, CHOOSER_BORDER));
        add(list, states(), gradientRoundRect(context,
                MINT_DISABLED, 0xFFF8FAFF, 24f, BORDER_DP, RULE));
        return list;
    }

    static Drawable chooserSurface(Context context) {
        return gradientRoundRect(context, CHOOSER_SURFACE_TOP, CHOOSER_SURFACE_BOTTOM,
                24f, BORDER_DP, CHOOSER_BORDER);
    }

    /** Compact yellow (or palette-adapted) 2.4 GHz slow-band warning chip. */
    static Drawable warningChipBackground(Context context) {
        return roundRect(context, WARNING_BG, 15f, BORDER_DP, WARNING_BORDER);
    }

    static Drawable whiteCardBackground(Context context) {
        return roundRect(context, WHITE, 18f, BORDER_DP, RULE);
    }

    /** Clean white PC card with a soft periwinkle selected/focused state. */
    static Drawable deviceCardBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        // Selection is reinforced by the filled check badge on the card; the
        // outline stays soft here and remains strong in accessible palettes.
        float selectedStroke = Math.max(1.25f, BORDER_DP);
        add(list, states(ENABLED, SELECTED, PRESSED), roundRect(context, MINT_PRESSED, 17f, selectedStroke, BORDER_SELECTED));
        add(list, states(ENABLED, SELECTED), roundRect(context, MINT, 17f, selectedStroke, BORDER_SELECTED));
        add(list, states(ENABLED, FOCUSED), roundRect(context, WHITE, 17f, 2f, PRIMARY));
        add(list, states(ENABLED, PRESSED), roundRect(context, MINT, 17f, BORDER_DP, BORDER_SELECTED));
        add(list, states(ENABLED), roundRect(context, WHITE, 17f, BORDER_DP, RULE));
        add(list, states(), roundRect(context, PAPER, 17f, BORDER_DP, RULE));
        return list;
    }

    static Drawable peerRowBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        add(list, states(ENABLED, PRESSED), roundRect(context, MINT, 15f, BORDER_DP, PRIMARY));
        add(list, states(ENABLED, FOCUSED), roundRect(context, WHITE, 15f, 2f, PRIMARY));
        add(list, states(ENABLED), roundRect(context, WHITE, 15f, BORDER_DP, RULE));
        add(list, states(), roundRect(context, PAPER, 15f, BORDER_DP, RULE));
        return list;
    }

    static Drawable fingerprintBlockBackground(Context context) {
        return gradientRoundRect(context, MINT, FINGERPRINT_BOTTOM, 14f, BORDER_DP, BORDER_SELECTED);
    }

    static Drawable dialogPanelBackground(Context context) {
        return roundRect(context, WHITE, 24f, BORDER_DP, RULE);
    }

    // ------------------------------------------------------------------
    // Mode switch tab (white moving pill is drawn behind these tabs)
    // ------------------------------------------------------------------

    static Drawable tabBackground(Context context) {
        StateListDrawable list = new StateListDrawable();
        add(list, states(ENABLED, FOCUSED),
                inset(context, roundRect(context, 0x00FFFFFF, 12f, 2f, PRIMARY), 4f));
        add(list, states(ENABLED, PRESSED),
                inset(context, roundRect(context, 0x142656E8, 12f, 0f, 0), 4f));
        add(list, states(), new ColorDrawable(0x00000000));
        return list;
    }

    static ColorStateList tabTextColors() {
        return new ColorStateList(
                new int[][]{states(DISABLED), states(SELECTED), states(PRESSED), states()},
                new int[]{DISABLED_TEXT, PRIMARY, PRIMARY_PRESSED, MUTED});
    }

    /**
     * Actual selectable mode segment with keyboard focus, pressed, disabled
     * and selected states. Arrow + label stay centred with a 7dp gap; the
     * sliding white pill is positioned behind the tabs by MainActivity.
     */
    static final class ModeTabView extends TextView {
        private final Drawable arrow;
        private final float arrowGapPx;

        @SuppressWarnings("unused")
        ModeTabView(Context context) {
            this(context, "", false);
        }

        ModeTabView(Context context, String label, boolean receiveArrow) {
            super(context);
            arrow = new Glyphs.ArrowGlyph(context, receiveArrow);
            arrowGapPx = dp(context, 7);
            setText(label);
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
            setTypeface(medium());
            setGravity(Gravity.CENTER_VERTICAL);
            setIncludeFontPadding(false);
            setSingleLine(true);
            setBackground(tabBackground(context));
            setTextColor(tabTextColors());
            setClickable(true);
            setFocusable(true);
            setMinHeight(dp(context, 48));
            setMinimumHeight(dp(context, 48));
            setPadding(0, 0, 0, 0);
            setElevation(0f);
            setStateListAnimator(null);
            setSoundEffectsEnabled(true);
        }

        @Override
        protected void onDraw(Canvas canvas) {
            String label = getText() == null ? "" : getText().toString();
            getPaint().setColor(getCurrentTextColor());
            float textWidth = getPaint().measureText(label);
            int arrowWidth = arrow.getIntrinsicWidth();
            int arrowHeight = arrow.getIntrinsicHeight();
            float totalWidth = textWidth + arrowGapPx + arrowWidth;
            float startX = Math.max(0f, (getWidth() - totalWidth) / 2f);
            Paint.FontMetrics metrics = getPaint().getFontMetrics();
            float baseline = getHeight() / 2f - (metrics.ascent + metrics.descent) / 2f;
            canvas.drawText(label, startX, baseline, getPaint());
            int left = Math.round(startX + textWidth + arrowGapPx);
            int top = Math.round((getHeight() - arrowHeight) / 2f);
            arrow.setBounds(left, top, left + arrowWidth, top + arrowHeight);
            arrow.setState(getDrawableState());
            arrow.draw(canvas);
        }

        void applyPalette() {
            setBackground(tabBackground(getContext()));
            setTextColor(tabTextColors());
            invalidate();
        }

        @Override
        public void onInitializeAccessibilityNodeInfo(AccessibilityNodeInfo info) {
            super.onInitializeAccessibilityNodeInfo(info);
            info.setClassName("android.widget.Button");
            info.setCheckable(true);
            info.setChecked(isSelected());
        }
    }
}
