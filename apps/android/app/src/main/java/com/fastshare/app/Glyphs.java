package com.fastshare.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.graphics.drawable.Drawable;

/**
 * Bespoke native canvas marks used by the FastShare UI. Every glyph is drawn
 * from clean rounded strokes on a 24-unit grid; no icon font, emoji or
 * downloaded asset is involved. All marks share the cobalt/slate palette.
 */
final class Glyphs {
    private Glyphs() {
    }

    /** State-aware stroke glyph: disabled, selected and default colors. */
    abstract static class TintGlyph extends Drawable {
        final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        final Path path = new Path();
        final UiTheme.TextSlot defaultSlot;
        final UiTheme.TextSlot selectedSlot;
        final UiTheme.TextSlot disabledSlot;
        final int fallbackDefault;
        final int fallbackSelected;
        final int fallbackDisabled;
        boolean stateEnabled = true;
        boolean stateSelected;
        boolean statePressed;
        final int sizePx;

        TintGlyph(Context context, int defaultColor, int selectedColor, int disabledColor) {
            this.defaultSlot = UiTheme.textSlotForColor(defaultColor);
            this.selectedSlot = UiTheme.textSlotForColor(selectedColor);
            this.disabledSlot = UiTheme.textSlotForColor(disabledColor);
            this.fallbackDefault = defaultColor;
            this.fallbackSelected = selectedColor;
            this.fallbackDisabled = disabledColor;
            this.sizePx = FastShareUi.dp(context, 20);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setStrokeJoin(Paint.Join.ROUND);
        }

        @Override
        public boolean isStateful() {
            return true;
        }

        @Override
        protected boolean onStateChange(int[] state) {
            boolean enabled = true;
            boolean selected = false;
            boolean pressed = false;
            for (int item : state) {
                if (item == android.R.attr.state_enabled) {
                    enabled = true;
                } else if (item == -android.R.attr.state_enabled) {
                    enabled = false;
                } else if (item == android.R.attr.state_selected) {
                    selected = true;
                } else if (item == android.R.attr.state_pressed) {
                    pressed = true;
                }
            }
            if (enabled == stateEnabled && selected == stateSelected
                    && pressed == statePressed) {
                return false;
            }
            stateEnabled = enabled;
            stateSelected = selected;
            statePressed = pressed;
            invalidateSelf();
            return true;
        }

        /** Resolves the active palette on every draw so a theme switch needs no rebuild. */
        int resolveColor() {
            if (!stateEnabled) {
                return disabledSlot != null ? UiTheme.color(disabledSlot) : fallbackDisabled;
            }
            if (stateSelected || statePressed) {
                return selectedSlot != null ? UiTheme.color(selectedSlot) : fallbackSelected;
            }
            return defaultSlot != null ? UiTheme.color(defaultSlot) : fallbackDefault;
        }

        @Override
        public int getIntrinsicWidth() {
            return sizePx;
        }

        @Override
        public int getIntrinsicHeight() {
            return sizePx;
        }

        @Override
        public void draw(Canvas canvas) {
            Rect bounds = getBounds();
            if (bounds.width() <= 0 || bounds.height() <= 0) {
                return;
            }
            float scale = Math.min(bounds.width(), bounds.height()) / 24f;
            canvas.save();
            canvas.translate(bounds.left + (bounds.width() - 24f * scale) / 2f,
                    bounds.top + (bounds.height() - 24f * scale) / 2f);
            canvas.scale(scale, scale);
            paint.setColor(resolveColor());
            drawGlyph(canvas, paint);
            canvas.restore();
        }

        abstract void drawGlyph(Canvas canvas, Paint paint);

        @Override
        public void setAlpha(int alpha) {
            paint.setAlpha(alpha);
            invalidateSelf();
        }

        @Override
        public void setColorFilter(ColorFilter colorFilter) {
            paint.setColorFilter(colorFilter);
            invalidateSelf();
        }

        @Override
        public int getOpacity() {
            return PixelFormat.TRANSLUCENT;
        }
    }

    /** Small outline directional arrow: up-right for Send, down-left for Receive. */
    static final class ArrowGlyph extends TintGlyph {
        final boolean downLeft;

        ArrowGlyph(Context context, boolean downLeft) {
            super(context, FastShareUi.MUTED, FastShareUi.PRIMARY, FastShareUi.DISABLED_STROKE);
            this.downLeft = downLeft;
            paint.setStrokeWidth(2.1f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            path.reset();
            if (downLeft) {
                path.moveTo(18f, 6f);
                path.lineTo(6f, 18f);
                path.moveTo(14.5f, 18f);
                path.lineTo(6f, 18f);
                path.lineTo(6f, 9.5f);
            } else {
                path.moveTo(6f, 18f);
                path.lineTo(18f, 6f);
                path.moveTo(9.5f, 6f);
                path.lineTo(18f, 6f);
                path.lineTo(18f, 14.5f);
            }
            canvas.drawPath(path, paint);
        }
    }

    /** Outline key for the My key button and panel. */
    static final class KeyGlyph extends TintGlyph {
        KeyGlyph(Context context) {
            super(context, FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED, FastShareUi.DISABLED_STROKE);
            paint.setStrokeWidth(1.9f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            path.reset();
            path.addCircle(7.6f, 12f, 3.4f, Path.Direction.CW);
            path.moveTo(11f, 12f);
            path.lineTo(21f, 12f);
            path.moveTo(17.2f, 12f);
            path.lineTo(17.2f, 15.6f);
            path.moveTo(20.4f, 12f);
            path.lineTo(20.4f, 14.8f);
            canvas.drawPath(path, paint);
        }
    }

    /** Compact action arrow: right for Send/Review, down for Start receiving. */
    static final class ActionArrowGlyph extends TintGlyph {
        final boolean down;

        ActionArrowGlyph(Context context, boolean down) {
            this(context, down, FastShareUi.WHITE, FastShareUi.WHITE, FastShareUi.MUTED);
        }

        ActionArrowGlyph(Context context, boolean down, int defaultColor,
                         int selectedColor, int disabledColor) {
            super(context, defaultColor, selectedColor, disabledColor);
            this.down = down;
            paint.setStrokeWidth(2.2f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            path.reset();
            if (down) {
                path.moveTo(12f, 4f);
                path.lineTo(12f, 20f);
                path.moveTo(6f, 14f);
                path.lineTo(12f, 20f);
                path.lineTo(18f, 14f);
            } else {
                path.moveTo(4f, 12f);
                path.lineTo(20f, 12f);
                path.moveTo(14f, 6f);
                path.lineTo(20f, 12f);
                path.lineTo(14f, 18f);
            }
            canvas.drawPath(path, paint);
        }
    }

    /** Rounded square stop outline for the in-place Stop footer action. */
    static final class StopGlyph extends TintGlyph {
        StopGlyph(Context context) {
            super(context, FastShareUi.DESTRUCTIVE, FastShareUi.DESTRUCTIVE, FastShareUi.MUTED);
            paint.setStrokeWidth(2.1f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            canvas.drawRoundRect(6f, 6f, 18f, 18f, 3.2f, 3.2f, paint);
        }
    }

    /** Minimal scan corners plus a centre dot. */
    static final class ScanGlyph extends TintGlyph {
        ScanGlyph(Context context) {
            super(context, FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED, FastShareUi.DISABLED_STROKE);
            paint.setStrokeWidth(1.9f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            path.reset();
            path.moveTo(4f, 9f);
            path.lineTo(4f, 4f);
            path.lineTo(9f, 4f);
            path.moveTo(15f, 4f);
            path.lineTo(20f, 4f);
            path.lineTo(20f, 9f);
            path.moveTo(20f, 15f);
            path.lineTo(20f, 20f);
            path.lineTo(15f, 20f);
            path.moveTo(9f, 20f);
            path.lineTo(4f, 20f);
            path.lineTo(4f, 15f);
            canvas.drawPath(path, paint);
            paint.setStyle(Paint.Style.FILL);
            canvas.drawCircle(12f, 12f, 1.5f, paint);
            paint.setStyle(Paint.Style.STROKE);
        }
    }

    /** Down arrow into a tray for Save a copy. */
    static final class SaveGlyph extends TintGlyph {
        SaveGlyph(Context context) {
            super(context, FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED, FastShareUi.DISABLED_STROKE);
            paint.setStrokeWidth(2.0f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            path.reset();
            path.moveTo(12f, 4f);
            path.lineTo(12f, 14.2f);
            path.moveTo(7.4f, 9.8f);
            path.lineTo(12f, 14.4f);
            path.lineTo(16.6f, 9.8f);
            path.moveTo(5f, 16.2f);
            path.lineTo(5f, 20f);
            path.lineTo(19f, 20f);
            path.lineTo(19f, 16.2f);
            canvas.drawPath(path, paint);
        }
    }

    /** Clean desktop-PC outline (screen, stand, foot) for device cards. */
    static final class PcGlyph extends TintGlyph {
        PcGlyph(Context context) {
            super(context, FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED, FastShareUi.DISABLED_STROKE);
            paint.setStrokeWidth(1.9f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            canvas.drawRoundRect(3.2f, 4.5f, 20.8f, 15.5f, 2.6f, 2.6f, paint);
            path.reset();
            path.moveTo(12f, 15.5f);
            path.lineTo(12f, 19.4f);
            path.moveTo(8f, 19.6f);
            path.lineTo(16f, 19.6f);
            canvas.drawPath(path, paint);
        }
    }

    /** Small QR tile mark for Pair PC actions. */
    static final class QrGlyph extends TintGlyph {
        QrGlyph(Context context) {
            super(context, FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED, FastShareUi.DISABLED_STROKE);
            paint.setStrokeWidth(1.8f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            canvas.drawRoundRect(4f, 4f, 10.5f, 10.5f, 1.8f, 1.8f, paint);
            canvas.drawRoundRect(13.5f, 4f, 20f, 10.5f, 1.8f, 1.8f, paint);
            canvas.drawRoundRect(4f, 13.5f, 10.5f, 20f, 1.8f, 1.8f, paint);
            paint.setStyle(Paint.Style.FILL);
            canvas.drawRect(14f, 14f, 16.2f, 16.2f, paint);
            canvas.drawRect(17.8f, 14f, 20f, 16.2f, paint);
            canvas.drawRect(14f, 17.8f, 16.2f, 20f, paint);
            canvas.drawRect(17.8f, 17.8f, 20f, 20f, paint);
            paint.setStyle(Paint.Style.STROKE);
        }
    }

    /** Clean Wi-Fi arcs for the connection selector. */
    static final class WifiGlyph extends TintGlyph {
        WifiGlyph(Context context) {
            super(context, FastShareUi.MUTED, FastShareUi.PRIMARY_PRESSED, FastShareUi.DISABLED_STROKE);
            paint.setStrokeWidth(1.9f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            path.reset();
            path.moveTo(4.2f, 9.2f);
            path.cubicTo(9.6f, 4.6f, 14.4f, 4.6f, 19.8f, 9.2f);
            path.moveTo(7.2f, 12.4f);
            path.cubicTo(10.6f, 9.4f, 13.4f, 9.4f, 16.8f, 12.4f);
            path.moveTo(10.1f, 15.5f);
            path.cubicTo(11.4f, 14.3f, 12.6f, 14.3f, 13.9f, 15.5f);
            canvas.drawPath(path, paint);
            paint.setStyle(Paint.Style.FILL);
            canvas.drawCircle(12f, 18.6f, 1.35f, paint);
            paint.setStyle(Paint.Style.STROKE);
        }
    }

    /** Clean USB plug mark for the connection selector. */
    static final class UsbGlyph extends TintGlyph {
        UsbGlyph(Context context) {
            super(context, FastShareUi.MUTED, FastShareUi.PRIMARY_PRESSED, FastShareUi.DISABLED_STROKE);
            paint.setStrokeWidth(1.9f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            path.reset();
            path.moveTo(12f, 3.5f);
            path.lineTo(12f, 20.5f);
            path.moveTo(8.5f, 6.5f);
            path.lineTo(12f, 3.5f);
            path.lineTo(15.5f, 6.5f);
            path.moveTo(12f, 13.5f);
            path.cubicTo(9.5f, 13.5f, 8.2f, 11.8f, 6.5f, 10.8f);
            path.moveTo(12f, 16.5f);
            path.cubicTo(14.4f, 16.5f, 15.8f, 14.8f, 17.6f, 13.8f);
            canvas.drawPath(path, paint);
            canvas.drawRoundRect(5.4f, 9.2f, 7.6f, 11.4f, 0.8f, 0.8f, paint);
            canvas.drawRoundRect(16.5f, 12.2f, 18.7f, 14.4f, 0.8f, 0.8f, paint);
            canvas.drawCircle(12f, 20.2f, 1.5f, paint);
        }
    }

    /** Two linked devices for the Direct (Wi-Fi Direct) selector. */
    static final class DirectGlyph extends TintGlyph {
        DirectGlyph(Context context) {
            super(context, FastShareUi.MUTED, FastShareUi.PRIMARY_PRESSED, FastShareUi.DISABLED_STROKE);
            paint.setStrokeWidth(1.9f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            path.reset();
            canvas.drawRoundRect(2.8f, 5.2f, 10.2f, 11.2f, 2f, 2f, paint);
            canvas.drawRoundRect(13.8f, 12.8f, 21.2f, 18.8f, 2f, 2f, paint);
            path.moveTo(10.6f, 10.2f);
            path.cubicTo(14.6f, 9.2f, 16.8f, 10.6f, 15.4f, 12.6f);
            canvas.drawPath(path, paint);
            paint.setStyle(Paint.Style.FILL);
            canvas.drawCircle(6.5f, 8.2f, 1.1f, paint);
            canvas.drawCircle(17.5f, 15.8f, 1.1f, paint);
            paint.setStyle(Paint.Style.STROKE);
        }
    }

    /** Warning triangle with exclamation for failure text in color-blind mode. */
    static final class WarningGlyph extends TintGlyph {
        WarningGlyph(Context context) {
            super(context, FastShareUi.DESTRUCTIVE, FastShareUi.DESTRUCTIVE,
                    FastShareUi.DISABLED_STROKE);
            paint.setStrokeWidth(1.9f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            path.reset();
            path.moveTo(12f, 3.6f);
            path.lineTo(21.2f, 19.6f);
            path.lineTo(2.8f, 19.6f);
            path.close();
            canvas.drawPath(path, paint);
            canvas.drawLine(12f, 9.2f, 12f, 14.2f, paint);
            paint.setStyle(Paint.Style.FILL);
            canvas.drawCircle(12f, 17.2f, 1.15f, paint);
            paint.setStyle(Paint.Style.STROKE);
        }
    }

    /** Check mark for the current choice in the Color-blind mode popup. */
    static final class CheckGlyph extends TintGlyph {
        CheckGlyph(Context context) {
            super(context, FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED,
                    FastShareUi.DISABLED_STROKE);
            paint.setStrokeWidth(2.4f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            paint.setStyle(Paint.Style.STROKE);
            path.reset();
            path.moveTo(4.5f, 12.6f);
            path.lineTo(9.7f, 17.6f);
            path.lineTo(19.6f, 6.6f);
            canvas.drawPath(path, paint);
        }
    }

    /** White check mark inside the filled selection badge on the chosen device card. */
    static final class SelectionCheckGlyph extends TintGlyph {
        SelectionCheckGlyph(Context context) {
            super(context, FastShareUi.WHITE, FastShareUi.WHITE, FastShareUi.WHITE);
            paint.setStrokeWidth(2.8f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            paint.setStyle(Paint.Style.STROKE);
            path.reset();
            path.moveTo(5.2f, 12.6f);
            path.lineTo(10.1f, 17.4f);
            path.lineTo(19.2f, 7.2f);
            canvas.drawPath(path, paint);
        }
    }

    /** Header-only circular half-filled contrast symbol (vector drawn, no text). */
    static final class ContrastGlyph extends TintGlyph {
        ContrastGlyph(Context context) {
            super(context, FastShareUi.INK, FastShareUi.PRIMARY, FastShareUi.MUTED);
            paint.setStrokeWidth(2.0f);
        }

        @Override
        void drawGlyph(Canvas canvas, Paint paint) {
            paint.setStyle(Paint.Style.FILL);
            canvas.drawArc(3.9f, 3.9f, 20.1f, 20.1f, -90f, 180f, true, paint);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(2.0f);
            canvas.drawCircle(12f, 12f, 8.1f, paint);
        }
    }

    /** Dark-amber (palette-adapted) warning triangle for 2.4 GHz slow Wi-Fi status. */
    static final class SlowWifiWarningGlyph extends Drawable {
        final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        final Path path = new Path();
        final int sizePx;

        SlowWifiWarningGlyph(Context context) {
            sizePx = FastShareUi.dp(context, 18);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(1.9f);
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setStrokeJoin(Paint.Join.ROUND);
        }

        @Override
        public int getIntrinsicWidth() {
            return sizePx;
        }

        @Override
        public int getIntrinsicHeight() {
            return sizePx;
        }

        @Override
        public void draw(Canvas canvas) {
            Rect bounds = getBounds();
            if (bounds.width() <= 0 || bounds.height() <= 0) {
                return;
            }
            float scale = Math.min(bounds.width(), bounds.height()) / 24f;
            canvas.save();
            canvas.translate(bounds.left + (bounds.width() - 24f * scale) / 2f,
                    bounds.top + (bounds.height() - 24f * scale) / 2f);
            canvas.scale(scale, scale);
            paint.setColor(FastShareUi.WARNING_TEXT);
            path.reset();
            path.moveTo(12f, 3.8f);
            path.lineTo(21f, 19.6f);
            path.lineTo(3f, 19.6f);
            path.close();
            canvas.drawPath(path, paint);
            canvas.drawLine(12f, 9.2f, 12f, 14.2f, paint);
            paint.setStyle(Paint.Style.FILL);
            canvas.drawCircle(12f, 17.1f, 1.1f, paint);
            paint.setStyle(Paint.Style.STROKE);
            canvas.restore();
        }

        @Override
        public void setAlpha(int alpha) {
            paint.setAlpha(alpha);
            invalidateSelf();
        }

        @Override
        public void setColorFilter(ColorFilter colorFilter) {
            paint.setColorFilter(colorFilter);
            invalidateSelf();
        }

        @Override
        public int getOpacity() {
            return PixelFormat.TRANSLUCENT;
        }
    }

    /** Expand/collapse chevron for Details and Advanced. */
    static final class ChevronGlyph extends Drawable {
        final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        final Path path = new Path();
        final int sizePx;
        boolean expanded;

        ChevronGlyph(Context context) {
            sizePx = FastShareUi.dp(context, 18);
            paint.setColor(FastShareUi.MUTED);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(2.0f);
            paint.setStrokeCap(Paint.Cap.ROUND);
            paint.setStrokeJoin(Paint.Join.ROUND);
        }

        void setExpanded(boolean expanded) {
            if (this.expanded != expanded) {
                this.expanded = expanded;
                invalidateSelf();
            }
        }

        @Override
        public int getIntrinsicWidth() {
            return sizePx;
        }

        @Override
        public int getIntrinsicHeight() {
            return sizePx;
        }

        @Override
        public void draw(Canvas canvas) {
            Rect bounds = getBounds();
            if (bounds.width() <= 0 || bounds.height() <= 0) {
                return;
            }
            float scale = Math.min(bounds.width(), bounds.height()) / 24f;
            canvas.save();
            canvas.translate(bounds.left + (bounds.width() - 24f * scale) / 2f,
                    bounds.top + (bounds.height() - 24f * scale) / 2f);
            canvas.scale(scale, scale);
            paint.setColor(FastShareUi.MUTED);
            path.reset();
            if (expanded) {
                path.moveTo(6f, 15f);
                path.lineTo(12f, 9f);
                path.lineTo(18f, 15f);
            } else {
                path.moveTo(6f, 9f);
                path.lineTo(12f, 15f);
                path.lineTo(18f, 9f);
            }
            canvas.drawPath(path, paint);
            canvas.restore();
        }

        @Override
        public void setAlpha(int alpha) {
            paint.setAlpha(alpha);
            invalidateSelf();
        }

        @Override
        public void setColorFilter(ColorFilter colorFilter) {
            paint.setColorFilter(colorFilter);
            invalidateSelf();
        }

        @Override
        public int getOpacity() {
            return PixelFormat.TRANSLUCENT;
        }
    }
}
