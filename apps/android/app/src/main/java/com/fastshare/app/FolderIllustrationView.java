package com.fastshare.app;

import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Shader;
import android.view.View;

/**
 * Bespoke dimensional cobalt folder artwork for the hero chooser. Layers a
 * sky-blue rear sheet, a deep cobalt back with tab, floating white document
 * tabs with azure rules, and a bright cobalt front pocket holding a clear
 * white arrow badge (up for Send, down for Receive). The chosen-file state
 * shows a lifted white document on the same sky/cobalt stack. No lime outline
 * art, no downloaded assets, no per-frame allocations.
 */
final class FolderIllustrationView extends View {
    static final int MODE_SEND = 0;
    static final int MODE_RECEIVE = 1;
    static final int MODE_SELECTED = 2;

    private static final float CONTENT_FRACTION = 0.94f;

    private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint softPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint backPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint frontPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint rulePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint arrowPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint shadowPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint whitePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path arrowPath = new Path();

    private int displayMode = MODE_SEND;
    private float paperLiftPx;
    private float directionProgress = 1f;
    private ValueAnimator liftAnimator;
    private ValueAnimator directionAnimator;

    FolderIllustrationView(Context context) {
        super(context);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);

        fill.setStyle(Paint.Style.FILL);
        softPaint.setStyle(Paint.Style.FILL);
        whitePaint.setStyle(Paint.Style.FILL);
        shadowPaint.setStyle(Paint.Style.FILL);
        backPaint.setStyle(Paint.Style.FILL);
        frontPaint.setStyle(Paint.Style.FILL);

        rulePaint.setStyle(Paint.Style.STROKE);
        rulePaint.setStrokeCap(Paint.Cap.ROUND);
        rulePaint.setStrokeJoin(Paint.Join.ROUND);
        rulePaint.setStrokeWidth(2.2f);

        arrowPaint.setStyle(Paint.Style.STROKE);
        arrowPaint.setStrokeCap(Paint.Cap.ROUND);
        arrowPaint.setStrokeJoin(Paint.Join.ROUND);
        arrowPaint.setStrokeWidth(2.9f);
        applyPalette();
    }

    /** Re-reads active palette tokens; normal mode keeps the original cobalt/sky art. */
    void applyPalette() {
        softPaint.setColor(FastShareUi.SKY);
        whitePaint.setColor(FastShareUi.WHITE);
        shadowPaint.setColor(FastShareUi.FOLDER_SHADOW);
        backPaint.setShader(new LinearGradient(0f, 26f, 0f, 82f,
                new int[]{FastShareUi.FOLDER_BACK_TOP, FastShareUi.PRIMARY_PRESSED},
                null, Shader.TileMode.CLAMP));
        frontPaint.setShader(new LinearGradient(0f, 46f, 0f, 82f,
                new int[]{FastShareUi.FOLDER_FRONT_TOP, FastShareUi.PRIMARY},
                null, Shader.TileMode.CLAMP));
        rulePaint.setColor(FastShareUi.FOLDER_RULE);
        arrowPaint.setColor(FastShareUi.PRIMARY);
        invalidate();
    }

    void setDisplayMode(int mode) {
        if (mode != MODE_SEND && mode != MODE_RECEIVE && mode != MODE_SELECTED) {
            return;
        }
        if (displayMode == mode) {
            return;
        }
        boolean directionsChanged = (displayMode == MODE_SEND && mode == MODE_RECEIVE)
                || (displayMode == MODE_RECEIVE && mode == MODE_SEND);
        displayMode = mode;
        if (directionsChanged) {
            animateDirectionChange();
        } else {
            cancelDirectionAnimator();
            directionProgress = 1f;
        }
        invalidate();
    }

    int getDisplayMode() {
        return displayMode;
    }

    /** Compatibility helper for callers that only toggle send/receive. */
    void setReceiveMode(boolean receiveMode) {
        setDisplayMode(receiveMode ? MODE_RECEIVE : MODE_SEND);
    }

    boolean isReceiveMode() {
        return displayMode == MODE_RECEIVE;
    }

    /** Snappy 200ms arrow swap when Send/Receive direction changes. */
    private void animateDirectionChange() {
        cancelDirectionAnimator();
        if (!Motion.enabled() || !isAttachedToWindow()) {
            directionProgress = 1f;
            return;
        }
        directionProgress = 0f;
        final ValueAnimator animation = ValueAnimator.ofFloat(0f, 1f);
        animation.setDuration(Motion.MODE_DIRECTION_MS);
        animation.setInterpolator(Motion.EASE);
        animation.addUpdateListener(valueAnimator -> {
            if (directionAnimator != animation) {
                return;
            }
            directionProgress = (float) valueAnimator.getAnimatedValue();
            invalidate();
        });
        animation.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(Animator animator) {
                if (directionAnimator == animation) {
                    directionAnimator = null;
                    directionProgress = 1f;
                    invalidate();
                }
            }
        });
        directionAnimator = animation;
        animation.start();
    }

    /**
     * Animate the floating papers a few dp upward or back down. Reduced motion
     * (or a non-animated request) keeps the papers settled at rest. Cancels any
     * prior lift animation before starting so rapid presses cannot stack.
     */
    void animatePaperLift(float targetDp, long durationMs, boolean animate) {
        cancelPaperLiftAnimator();
        if (!animate || !Motion.enabled()) {
            if (paperLiftPx != 0f) {
                paperLiftPx = 0f;
                invalidate();
            }
            return;
        }
        float density = getResources().getDisplayMetrics().density;
        float targetPx = targetDp * density;
        if (Math.abs(targetPx - paperLiftPx) < 0.25f) {
            paperLiftPx = targetPx;
            invalidate();
            return;
        }
        final ValueAnimator animation = ValueAnimator.ofFloat(paperLiftPx, targetPx);
        animation.setDuration(durationMs);
        animation.setInterpolator(Motion.EASE);
        animation.addUpdateListener(valueAnimator -> {
            if (liftAnimator != animation) {
                return;
            }
            paperLiftPx = (float) valueAnimator.getAnimatedValue();
            invalidate();
        });
        animation.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(Animator animator) {
                if (liftAnimator == animation) {
                    liftAnimator = null;
                }
            }
        });
        liftAnimator = animation;
        animation.start();
    }

    void cancelPaperLift(boolean snapToRest) {
        cancelPaperLiftAnimator();
        if (snapToRest && paperLiftPx != 0f) {
            paperLiftPx = 0f;
            invalidate();
        }
    }

    private void cancelPaperLiftAnimator() {
        ValueAnimator running = liftAnimator;
        liftAnimator = null;
        if (running != null) {
            running.cancel();
        }
    }

    private void cancelDirectionAnimator() {
        ValueAnimator running = directionAnimator;
        directionAnimator = null;
        if (running != null) {
            running.cancel();
        }
    }

    @Override
    protected void onDetachedFromWindow() {
        cancelPaperLiftAnimator();
        cancelDirectionAnimator();
        directionProgress = 1f;
        super.onDetachedFromWindow();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        int width = getWidth();
        int height = getHeight();
        if (width <= 16 || height <= 16) {
            return;
        }
        float viewportW = 112f / CONTENT_FRACTION;
        float viewportH = 88f / CONTENT_FRACTION;
        float scale = Math.min(width / viewportW, height / viewportH);
        if (scale <= 0f) {
            return;
        }
        float dx = (width - 112f * scale) / 2f;
        float dy = (height - 88f * scale) / 2f;
        float liftUnits = paperLiftPx / scale;
        canvas.save();
        canvas.translate(dx, dy);
        canvas.scale(scale, scale);
        if (displayMode == MODE_SELECTED) {
            drawSelected(canvas, liftUnits);
        } else {
            drawFolder(canvas, liftUnits);
        }
        canvas.restore();
    }

    private void drawFolder(Canvas canvas, float liftUnits) {
        // Soft grounded shadow.
        canvas.drawOval(18f, 74f, 102f, 87f, shadowPaint);

        // Sky-blue rear sheet tucked behind the cobalt folder, tilted back.
        canvas.save();
        canvas.rotate(-8f, 64f, 46f);
        canvas.drawRoundRect(28f, 17f, 102f, 68f, 9f, 9f, softPaint);
        canvas.drawRoundRect(34f, 22f, 96f, 31f, 4f, 4f, whitePaint);
        canvas.restore();

        // Deep cobalt back panel with folder tab.
        canvas.save();
        canvas.translate(0f, 2.4f);
        fill.setColor(FastShareUi.FOLDER_DEEP);
        canvas.drawRoundRect(18f, 32f, 96f, 80f, 11f, 11f, fill);
        canvas.restore();
        fill.setColor(FastShareUi.PRIMARY_PRESSED);
        canvas.drawRoundRect(19f, 25f, 48f, 42f, 6f, 6f, fill);
        fill.setColor(FastShareUi.PRIMARY);
        canvas.drawRoundRect(17f, 32f, 97f, 79f, 11f, 11f, backPaint);

        // Floating white document tabs rising from the folder.
        canvas.save();
        canvas.translate(0f, -liftUnits * 0.75f);
        canvas.save();
        canvas.rotate(4.5f, 60f, 34f);
        canvas.drawRoundRect(43f, 10f, 89f, 47f, 5f, 5f, whitePaint);
        rulePaint.setColor(FastShareUi.FOLDER_RULE);
        canvas.drawLine(50f, 18f, 81f, 18f, rulePaint);
        canvas.drawLine(50f, 25f, 74f, 25f, rulePaint);
        canvas.restore();
        canvas.save();
        canvas.rotate(-3.5f, 54f, 38f);
        canvas.drawRoundRect(28f, 14f, 78f, 50f, 5.5f, 5.5f, whitePaint);
        fill.setColor(FastShareUi.AZURE);
        canvas.drawRoundRect(35f, 21f, 46f, 25f, 2f, 2f, fill);
        rulePaint.setColor(FastShareUi.FOLDER_RULE_SOFT);
        canvas.drawLine(35f, 32f, 70f, 32f, rulePaint);
        canvas.drawLine(35f, 39f, 62f, 39f, rulePaint);
        canvas.restore();
        canvas.restore();

        // Bright cobalt front pocket.
        canvas.drawRoundRect(21f, 50f, 93f, 78f, 10f, 10f, frontPaint);
        // Thin inner highlight along the pocket rim.
        fill.setColor(0x33FFFFFF);
        canvas.drawRoundRect(25f, 52f, 89f, 54f, 1f, 1f, fill);

        // Clear white circular arrow badge (up for send, down for receive).
        float t = Math.max(0f, Math.min(1f, directionProgress));
        float arrowAlpha = 0.35f + 0.65f * t;
        float arrowShift = (1f - t) * (displayMode == MODE_RECEIVE ? -2.6f : 2.6f);
        canvas.save();
        canvas.translate(0f, arrowShift);
        whitePaint.setAlpha(Math.round(255f * (0.65f + 0.35f * t)));
        canvas.drawCircle(57f, 64f, 10.5f, whitePaint);
        whitePaint.setAlpha(255);
        arrowPaint.setAlpha(Math.round(255f * arrowAlpha));
        arrowPath.reset();
        if (displayMode == MODE_RECEIVE) {
            arrowPath.moveTo(57f, 59f);
            arrowPath.lineTo(57f, 69f);
            arrowPath.moveTo(52.6f, 64.6f);
            arrowPath.lineTo(57f, 69f);
            arrowPath.lineTo(61.4f, 64.6f);
        } else {
            arrowPath.moveTo(57f, 69f);
            arrowPath.lineTo(57f, 59f);
            arrowPath.moveTo(52.6f, 63.4f);
            arrowPath.lineTo(57f, 59f);
            arrowPath.lineTo(61.4f, 63.4f);
        }
        canvas.drawPath(arrowPath, arrowPaint);
        arrowPaint.setAlpha(255);
        canvas.restore();

        // Fine azure glints; restrained sparkle around the folder, never behind text.
        fill.setColor(FastShareUi.FOLDER_GLINT);
        canvas.drawCircle(100f, 20f, 2.2f, fill);
        canvas.drawCircle(9f, 30f, 1.6f, fill);
        fill.setColor(0x66FFFFFF);
        canvas.drawCircle(16f, 20f, 1.2f, fill);
    }

    private void drawSelected(Canvas canvas, float liftUnits) {
        canvas.drawOval(24f, 77f, 92f, 88f, shadowPaint);

        // Sky-blue rear folder sheet.
        canvas.save();
        canvas.rotate(5f, 60f, 48f);
        canvas.drawRoundRect(35f, 13f, 92f, 80f, 8f, 8f, softPaint);
        canvas.restore();

        // Cobalt folder back below the lifted white document.
        canvas.save();
        canvas.translate(0f, 2.2f);
        fill.setColor(FastShareUi.FOLDER_DEEP);
        canvas.drawRoundRect(22f, 49f, 92f, 82f, 10f, 10f, fill);
        canvas.restore();
        canvas.drawRoundRect(23f, 47f, 91f, 80f, 10f, 10f, backPaint);

        // Floating white document tab.
        canvas.save();
        canvas.translate(0f, -liftUnits * 0.8f);
        canvas.save();
        canvas.rotate(-4f, 56f, 42f);
        canvas.drawRoundRect(27f, 8f, 81f, 76f, 6f, 6f, whitePaint);
        fill.setColor(FastShareUi.MINT);
        canvas.drawRoundRect(33f, 15f, 58f, 22f, 3.5f, 3.5f, fill);
        fill.setColor(FastShareUi.AZURE);
        canvas.drawRoundRect(33f, 15f, 39f, 22f, 3.5f, 3.5f, fill);
        rulePaint.setColor(FastShareUi.FOLDER_RULE);
        canvas.drawLine(33f, 32f, 73f, 32f, rulePaint);
        canvas.drawLine(33f, 40f, 66f, 40f, rulePaint);
        rulePaint.setColor(FastShareUi.FOLDER_RULE_SOFT);
        canvas.drawLine(33f, 48f, 71f, 48f, rulePaint);
        canvas.drawLine(33f, 56f, 58f, 56f, rulePaint);
        // Tiny cobalt verified dot on the selected sheet.
        fill.setColor(FastShareUi.PRIMARY);
        canvas.drawCircle(71f, 63f, 4.2f, fill);
        fill.setColor(FastShareUi.WHITE);
        canvas.drawCircle(71f, 63f, 1.5f, fill);
        canvas.restore();
        canvas.restore();

        // Cobalt front lip.
        canvas.drawRoundRect(24f, 64f, 90f, 78f, 8f, 8f, frontPaint);
    }
}
