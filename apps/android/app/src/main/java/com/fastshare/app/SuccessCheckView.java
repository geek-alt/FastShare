package com.fastshare.app;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PathMeasure;
import android.view.View;

/**
 * Verified-result emerald checkmark: a soft emerald disc and a single drawn
 * stroke pop and settle once (~320ms) with tiny azure/cobalt sparks. Shown only
 * after a successful, verified receive result, never on staging or sending.
 * Reduced motion shows the finished static checkmark with no animation or
 * sparks. No per-frame allocations.
 */
final class SuccessCheckView extends View {
    private final Paint discPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint checkPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint glintPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint sparkPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path checkPath = new Path();
    private final Path partialPath = new Path();
    private final Path glintPath = new Path();
    private final PathMeasure measure = new PathMeasure();
    private float progress = 1f;
    private float glintProgress = 1f;
    private ValueAnimator animator;
    private boolean animating;

    SuccessCheckView(Context context) {
        super(context);
        discPaint.setStyle(Paint.Style.FILL);
        discPaint.setColor(FastShareUi.SUCCESS_SOFT);
        checkPaint.setStyle(Paint.Style.STROKE);
        checkPaint.setStrokeCap(Paint.Cap.ROUND);
        checkPaint.setStrokeJoin(Paint.Join.ROUND);
        checkPaint.setStrokeWidth(FastShareUi.dp(context, 2.7f));
        checkPaint.setColor(FastShareUi.SUCCESS);
        glintPaint.setStyle(Paint.Style.FILL);
        sparkPaint.setStyle(Paint.Style.FILL);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
        applyPalette();
    }

    /** Re-reads live palette tokens; the checkmark and label still carry success. */
    void applyPalette() {
        discPaint.setColor(FastShareUi.SUCCESS_SOFT);
        checkPaint.setColor(FastShareUi.SUCCESS);
        glintPaint.setColor(FastShareUi.AZURE);
        sparkPaint.setColor(FastShareUi.SUCCESS);
        invalidate();
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int preferred = FastShareUi.dp(getContext(), 38);
        setMeasuredDimension(resolveSize(preferred, widthMeasureSpec),
                resolveSize(preferred, heightMeasureSpec));
    }

    /** Start one bounded pop/glint animation, or snap static under reduced motion. */
    void play() {
        cancelInternal();
        setVisibility(VISIBLE);
        if (!Motion.enabled()) {
            showStatic();
            return;
        }
        progress = 0f;
        glintProgress = 0f;
        setScaleX(0.86f);
        setScaleY(0.86f);
        animating = true;
        final ValueAnimator animation = ValueAnimator.ofFloat(0f, 1f);
        animation.setDuration(Motion.SUCCESS_MS);
        animation.setInterpolator(Motion.EASE);
        animation.addUpdateListener(valueAnimator -> {
            if (animator != animation) {
                return;
            }
            float t = (float) valueAnimator.getAnimatedValue();
            progress = Math.min(1f, t / 0.64f);
            float grow = Math.min(1f, t / 0.58f);
            float scale = grow < 1f
                    ? 0.86f + 0.18f * grow
                    : 1.04f - 0.04f * ((t - 0.58f) / 0.42f);
            setScaleX(scale);
            setScaleY(scale);
            glintProgress = t < 0.28f ? 1f : Math.min(1f, (t - 0.28f) / 0.72f);
            invalidate();
        });
        animation.addListener(new android.animation.AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(android.animation.Animator a) {
                if (animator != animation) {
                    return;
                }
                animator = null;
                animating = false;
                progress = 1f;
                glintProgress = 1f;
                setScaleX(1f);
                setScaleY(1f);
                invalidate();
            }
        });
        animator = animation;
        animation.start();
    }

    /** Finish/cancel immediately at the static checked state (used on hide/toggle). */
    void cancelAnimation() {
        cancelInternal();
        progress = 1f;
        glintProgress = 1f;
        setScaleX(1f);
        setScaleY(1f);
        invalidate();
    }

    void showStatic() {
        cancelAnimation();
    }

    void reset() {
        cancelAnimation();
        setVisibility(GONE);
    }

    boolean isAnimating() {
        return animating;
    }

    private void cancelInternal() {
        ValueAnimator running = animator;
        animator = null;
        animating = false;
        if (running != null) {
            running.cancel();
        }
    }

    @Override
    protected void onDetachedFromWindow() {
        cancelInternal();
        super.onDetachedFromWindow();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        float width = getWidth();
        float height = getHeight();
        if (width <= 0f || height <= 0f) {
            return;
        }
        float size = Math.min(width, height);
        float cx = width / 2f;
        float cy = height / 2f;
        canvas.drawCircle(cx, cy, size * 0.46f, discPaint);

        float left = cx - size * 0.5f;
        float top = cy - size * 0.5f;
        checkPath.reset();
        checkPath.moveTo(left + size * 0.28f, top + size * 0.52f);
        checkPath.lineTo(left + size * 0.43f, top + size * 0.67f);
        checkPath.lineTo(left + size * 0.74f, top + size * 0.34f);

        partialPath.reset();
        if (progress >= 0.999f) {
            partialPath.set(checkPath);
        } else {
            measure.setPath(checkPath, false);
            measure.getSegment(0f, measure.getLength() * Math.max(0f, progress),
                    partialPath, true);
        }
        canvas.drawPath(partialPath, checkPaint);

        if (glintProgress < 0.999f) {
            int alpha = Math.round(255f * (1f - glintProgress));
            float grow = 0.55f + 0.45f * glintProgress;
            glintPaint.setAlpha(Math.max(0, Math.min(255, alpha)));
            drawGlint(canvas, glintPaint, width * 0.86f, height * 0.16f, width * 0.075f * grow);
            drawGlint(canvas, glintPaint, width * 0.12f, height * 0.22f, width * 0.05f * grow);
            sparkPaint.setAlpha(Math.max(0, Math.min(255, Math.round(alpha * 0.8f))));
            drawGlint(canvas, sparkPaint, width * 0.90f, height * 0.58f, width * 0.052f * grow);
        }
    }

    private void drawGlint(Canvas canvas, Paint paint, float cx, float cy, float radius) {
        glintPath.reset();
        float inner = radius * 0.28f;
        glintPath.moveTo(cx, cy - radius);
        glintPath.lineTo(cx + inner, cy - inner);
        glintPath.lineTo(cx + radius, cy);
        glintPath.lineTo(cx + inner, cy + inner);
        glintPath.lineTo(cx, cy + radius);
        glintPath.lineTo(cx - inner, cy + inner);
        glintPath.lineTo(cx - radius, cy);
        glintPath.lineTo(cx - inner, cy - inner);
        glintPath.close();
        canvas.drawPath(glintPath, paint);
    }
}
