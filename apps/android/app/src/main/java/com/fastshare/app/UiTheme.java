package com.fastshare.app;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;

/**
 * Runtime theme application for the color-blind preference. Existing colors
 * are updated in place (no Activity recreation): text/button/background roles
 * are tagged on native views, live glyphs and custom canvas views resolve the
 * active palette when drawing, and dynamic device/receipt rows are refreshed
 * from existing state by the Activity.
 */
final class UiTheme {
    enum TextSlot {
        INK,
        MUTED,
        PRIMARY,
        PRIMARY_PRESSED,
        WHITE,
        DESTRUCTIVE,
        SUCCESS,
        ACCENT,
        WARNING,
        DISABLED
    }

    enum Style {
        PRIMARY,
        SECONDARY,
        DESTRUCTIVE_OUTLINE,
        DESTRUCTIVE_TEXT,
        QUIET,
        CONNECTION_CHIP,
        MODE_TAB
    }

    enum Bg {
        PAPER,
        WHITE_SOLID,
        RULE_LINE,
        WHITE_CARD,
        FINGERPRINT_BLOCK,
        DIALOG_PANEL,
        DEVICE_CARD,
        PEER_ROW,
        QUIET_HEADER,
        LOG_BLOCK,
        MODE_TRACK,
        MODE_PILL,
        INPUT
    }

    static final class ButtonSpec {
        final Style style;
        final TextSlot quietText;
        final TextSlot quietPressed;
        final int fallbackText;
        final int fallbackPressed;

        ButtonSpec(Style style, TextSlot quietText, TextSlot quietPressed,
                   int fallbackText, int fallbackPressed) {
            this.style = style;
            this.quietText = quietText;
            this.quietPressed = quietPressed;
            this.fallbackText = fallbackText;
            this.fallbackPressed = fallbackPressed;
        }
    }

    private UiTheme() {
    }

    static void applyPalette(ColorBlindTheme.Mode mode) {
        FastShareUi.applyPalette(ColorBlindTheme.palette(mode));
    }

    static ColorBlindTheme.Mode readColorBlindMode(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(
                ColorBlindTheme.PREFS_NAME, Context.MODE_PRIVATE);
        return ColorBlindTheme.readMode(new ColorBlindTheme.Store() {
            @Override
            public String getString(String key, String defaultValue) {
                return prefs.getString(key, defaultValue);
            }

            @Override
            public void putString(String key, String value) {
                prefs.edit().putString(key, value).apply();
            }
        });
    }

    static void writeColorBlindMode(Context context, ColorBlindTheme.Mode mode) {
        SharedPreferences prefs = context.getSharedPreferences(
                ColorBlindTheme.PREFS_NAME, Context.MODE_PRIVATE);
        ColorBlindTheme.writeMode(new ColorBlindTheme.Store() {
            @Override
            public String getString(String key, String defaultValue) {
                return prefs.getString(key, defaultValue);
            }

            @Override
            public void putString(String key, String value) {
                prefs.edit().putString(key, value).apply();
            }
        }, mode);
    }

    static String readLastSelectedPin(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(
                ColorBlindTheme.PREFS_NAME, Context.MODE_PRIVATE);
        return PeerSelectionMemory.read(new PeerSelectionMemory.Store() {
            @Override
            public String get(String key) {
                try {
                    return prefs.getString(key, null);
                } catch (ClassCastException error) {
                    return null;
                }
            }

            @Override
            public void put(String key, String value) {
                prefs.edit().putString(key, value).apply();
            }
        });
    }

    static void writeLastSelectedPin(Context context, String pin) {
        SharedPreferences prefs = context.getSharedPreferences(
                ColorBlindTheme.PREFS_NAME, Context.MODE_PRIVATE);
        PeerSelectionMemory.write(new PeerSelectionMemory.Store() {
            @Override
            public String get(String key) {
                return null;
            }

            @Override
            public void put(String key, String value) {
                SharedPreferences.Editor editor = prefs.edit();
                if (value == null) {
                    editor.remove(key);
                } else {
                    editor.putString(key, value);
                }
                editor.apply();
            }
        }, pin);
    }

    static int color(TextSlot slot) {
        if (slot == null) {
            return FastShareUi.INK;
        }
        switch (slot) {
            case INK:
                return FastShareUi.INK;
            case MUTED:
                return FastShareUi.MUTED;
            case PRIMARY:
                return FastShareUi.PRIMARY;
            case PRIMARY_PRESSED:
                return FastShareUi.PRIMARY_PRESSED;
            case WHITE:
                return FastShareUi.WHITE;
            case DESTRUCTIVE:
                return FastShareUi.DESTRUCTIVE;
            case SUCCESS:
                return FastShareUi.SUCCESS;
            case ACCENT:
                return FastShareUi.AZURE;
            case WARNING:
                return FastShareUi.WARNING_TEXT;
            case DISABLED:
            default:
                return FastShareUi.DISABLED_TEXT;
        }
    }

    static TextSlot textSlotForColor(int color) {
        if (color == FastShareUi.INK) {
            return TextSlot.INK;
        }
        if (color == FastShareUi.DESTRUCTIVE) {
            return TextSlot.DESTRUCTIVE;
        }
        if (color == FastShareUi.PRIMARY) {
            return TextSlot.PRIMARY;
        }
        if (color == FastShareUi.PRIMARY_PRESSED) {
            return TextSlot.PRIMARY_PRESSED;
        }
        if (color == FastShareUi.MUTED || color == FastShareUi.HINT_TEXT) {
            return TextSlot.MUTED;
        }
        if (color == FastShareUi.WHITE) {
            return TextSlot.WHITE;
        }
        if (color == FastShareUi.SUCCESS) {
            return TextSlot.SUCCESS;
        }
        if (color == FastShareUi.AZURE || color == FastShareUi.CITRUS) {
            return TextSlot.ACCENT;
        }
        if (color == FastShareUi.DISABLED_TEXT || color == FastShareUi.DISABLED_STROKE) {
            return TextSlot.DISABLED;
        }
        return null;
    }

    static void tagText(TextView view, int color) {
        TextSlot slot = textSlotForColor(color);
        if (slot != null) {
            view.setTag(R.id.tag_theme_text, slot);
        }
    }

    /** Sets an explicit semantic text slot so later palette switches keep its role. */
    static void setTextColor(TextView view, int color) {
        if (view == null) {
            return;
        }
        TextSlot slot = textSlotForColor(color);
        if (slot != null) {
            view.setTag(R.id.tag_theme_text, slot);
        } else {
            view.setTag(R.id.tag_theme_text, null);
        }
        view.setTextColor(color);
    }

    static void setTextSlot(TextView view, TextSlot slot, int currentColor) {
        if (view == null) {
            return;
        }
        view.setTag(R.id.tag_theme_text, slot);
        view.setTextColor(currentColor);
    }

    static void clearTextSlot(TextView view) {
        if (view != null) {
            view.setTag(R.id.tag_theme_text, null);
        }
    }

    static void tagButton(Button button, Style style) {
        button.setTag(R.id.tag_theme_button, new ButtonSpec(style, null, null, 0, 0));
    }

    static void tagQuietButton(Button button, int textColor, int pressedColor) {
        button.setTag(R.id.tag_theme_button, new ButtonSpec(Style.QUIET,
                textSlotForColor(textColor), textSlotForColor(pressedColor),
                textColor, pressedColor));
    }

    static void setButtonStyle(Button button, Style style) {
        button.setTag(R.id.tag_theme_button, new ButtonSpec(style, null, null, 0, 0));
    }

    static void tagBackground(View view, Bg role) {
        if (view != null) {
            view.setTag(R.id.tag_theme_bg, role);
        }
    }

    /** Small solid status marker; remembers its semantic slot for retheming. */
    static void setSolidBackground(View view, int color) {
        if (view == null) {
            return;
        }
        TextSlot slot = textSlotForColor(color);
        if (slot != null) {
            view.setTag(R.id.tag_theme_solid, slot);
        } else {
            view.setTag(R.id.tag_theme_solid, null);
        }
        applySolid(view, color);
    }

    private static void applySolid(View view, int color) {
        view.setBackground(FastShareUi.roundRect(view.getContext(), color, 3f, 0f, 0));
    }

    static void applyButton(Button button, ButtonSpec spec) {
        Context context = button.getContext();
        switch (spec.style) {
            case PRIMARY:
                button.setBackground(FastShareUi.primaryButtonBackground(context));
                button.setTextColor(FastShareUi.primaryButtonTextColors());
                break;
            case SECONDARY:
                button.setBackground(FastShareUi.secondaryButtonBackground(context));
                button.setTextColor(FastShareUi.secondaryButtonTextColors(
                        FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED));
                break;
            case DESTRUCTIVE_OUTLINE:
                button.setBackground(FastShareUi.destructiveOutlineBackground(context));
                button.setTextColor(FastShareUi.destructiveButtonTextColors());
                break;
            case DESTRUCTIVE_TEXT:
                button.setBackground(FastShareUi.destructiveTextButtonBackground(context));
                button.setTextColor(FastShareUi.destructiveButtonTextColors());
                break;
            case QUIET: {
                int normal = spec.quietText != null ? color(spec.quietText) : spec.fallbackText;
                int pressed = spec.quietPressed != null
                        ? color(spec.quietPressed) : spec.fallbackPressed;
                button.setBackground(FastShareUi.quietButtonBackground(context));
                button.setTextColor(FastShareUi.quietButtonTextColors(normal, pressed));
                break;
            }
            case CONNECTION_CHIP:
                button.setBackground(FastShareUi.connectionChipBackground(context));
                button.setTextColor(FastShareUi.connectionChipTextColors());
                break;
            case MODE_TAB:
                button.setBackground(FastShareUi.tabBackground(context));
                button.setTextColor(FastShareUi.tabTextColors());
                break;
            default:
                break;
        }
        button.refreshDrawableState();
    }

    static void applyBackground(View view, Bg role) {
        Context context = view.getContext();
        switch (role) {
            case PAPER:
                view.setBackgroundColor(FastShareUi.PAPER);
                break;
            case WHITE_SOLID:
                view.setBackgroundColor(FastShareUi.WHITE);
                break;
            case RULE_LINE:
                view.setBackgroundColor(FastShareUi.RULE);
                break;
            case WHITE_CARD:
                view.setBackground(FastShareUi.whiteCardBackground(context));
                break;
            case FINGERPRINT_BLOCK:
                view.setBackground(FastShareUi.fingerprintBlockBackground(context));
                break;
            case DIALOG_PANEL:
                view.setBackground(FastShareUi.dialogPanelBackground(context));
                break;
            case DEVICE_CARD:
                view.setBackground(FastShareUi.deviceCardBackground(context));
                break;
            case PEER_ROW:
                view.setBackground(FastShareUi.peerRowBackground(context));
                break;
            case QUIET_HEADER:
                view.setBackground(FastShareUi.quietButtonBackground(context));
                break;
            case LOG_BLOCK:
                view.setBackground(FastShareUi.roundRect(context, FastShareUi.PAPER,
                        10f, 1f, FastShareUi.RULE));
                break;
            case MODE_TRACK:
                view.setBackground(FastShareUi.roundRect(context, FastShareUi.WHITE,
                        16f, 1f, FastShareUi.RULE));
                break;
            case MODE_PILL:
                view.setBackground(FastShareUi.roundRect(context, FastShareUi.MINT,
                        13f, 1f, FastShareUi.BORDER_SELECTED));
                break;
            case INPUT:
                view.setBackground(FastShareUi.inputBackground(context));
                break;
            default:
                break;
        }
    }

    /** Applies active palette to every tagged view in the tree, in place. */
    static void retheme(View root) {
        if (root == null) {
            return;
        }
        rethemeSingle(root);
        if (root instanceof ViewGroup) {
            ViewGroup group = (ViewGroup) root;
            for (int index = 0; index < group.getChildCount(); index++) {
                retheme(group.getChildAt(index));
            }
        }
    }

    private static void rethemeSingle(View view) {
        Object backgroundTag = view.getTag(R.id.tag_theme_bg);
        if (backgroundTag instanceof Bg) {
            applyBackground(view, (Bg) backgroundTag);
        }
        Object solidTag = view.getTag(R.id.tag_theme_solid);
        if (solidTag instanceof TextSlot) {
            applySolid(view, color((TextSlot) solidTag));
        }
        Object buttonTag = view.getTag(R.id.tag_theme_button);
        if (buttonTag instanceof ButtonSpec && view instanceof Button) {
            applyButton((Button) view, (ButtonSpec) buttonTag);
        }
        Object textTag = view.getTag(R.id.tag_theme_text);
        if (textTag instanceof TextSlot && view instanceof TextView) {
            ((TextView) view).setTextColor(color((TextSlot) textTag));
        }
        if (view instanceof EditText) {
            ((EditText) view).setHintTextColor(FastShareUi.HINT_TEXT);
            ((EditText) view).setHighlightColor((FastShareUi.PRIMARY & 0x00FFFFFF) | 0x40000000);
        }
        view.invalidate();
    }
}
