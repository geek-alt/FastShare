package com.fastshare.app;

import android.animation.ValueAnimator;
import android.content.Context;
import android.graphics.Canvas;
import android.graphics.DashPathEffect;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PathMeasure;
import android.view.View;
import android.view.animation.LinearInterpolator;

/**
 * Premium actual-transfer visual: vector phone and PC endpoints linked by a
 * curved path. On real byte movement, small document/packet streaks travel
 * phone-to-PC on send and PC-to-phone on receive. Preflight/waiting uses a
 * subtle azure pulse instead of streaks; stalled, failed and hidden states
 * are static. Motion is native Canvas/ValueAnimator only, respects reduced
 * motion, stops on background/visibility loss/detach, and performs no
 * per-frame allocations.
 */
final class TransferPathView extends View {
    private static final long TRAVEL_MS = 1150L;
    private static final long PULSE_MS = 1500L;
    private static final int STREAK_COUNT = 4;

    private final float density;
    private final Paint pathPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint mutedPathPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint errorPathPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint endpointFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint endpointMutedFillPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint endpointStrokePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint endpointMutedPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint innerPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint streakPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint streakAccentPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint streakCorePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint pulsePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint arrowPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path curve = new Path();
    private final Path arrowPath = new Path();
    private final PathMeasure measure = new PathMeasure();
    private final float[] pos = new float[2];
    private final float[] pos2 = new float[2];
    private final LinearInterpolator linear = new LinearInterpolator();

    private float phoneCx;
    private float pcCx;
    private float centerY;
    private float pathLength;
    private TransferMotion.State state = TransferMotion.hidden();
    private ValueAnimator travelAnimator;
    private ValueAnimator pulseAnimator;
    private float travelPhase = 0.24f;
    private float pulsePhase;
    private boolean attached;
    private boolean appActive = true;
    private boolean windowVisible = true;

    TransferPathView(Context context) {
        super(context);
        density = getResources().getDisplayMetrics().density;
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);

        pathPaint.setStyle(Paint.Style.STROKE);
        pathPaint.setStrokeCap(Paint.Cap.ROUND);
        pathPaint.setStrokeWidth(dp(1.7f));
        pathPaint.setColor(0xFFB9CBFF);
        pathPaint.setPathEffect(new DashPathEffect(new float[]{dp(4f), dp(6f)}, 0f));

        mutedPathPaint.setStyle(Paint.Style.STROKE);
        mutedPathPaint.setStrokeCap(Paint.Cap.ROUND);
        mutedPathPaint.setStrokeWidth(dp(1.7f));
        mutedPathPaint.setColor(0xFFCBD5E8);
        mutedPathPaint.setPathEffect(new DashPathEffect(new float[]{dp(4f), dp(6f)}, 0f));

        errorPathPaint.setStyle(Paint.Style.STROKE);
        errorPathPaint.setStrokeCap(Paint.Cap.ROUND);
        errorPathPaint.setStrokeWidth(dp(1.7f));
        errorPathPaint.setColor(0xFFF0C4CA);
        errorPathPaint.setPathEffect(new DashPathEffect(new float[]{dp(4f), dp(6f)}, 0f));

        endpointFillPaint.setStyle(Paint.Style.FILL);
        endpointFillPaint.setColor(FastShareUi.MINT);
        endpointMutedFillPaint.setStyle(Paint.Style.FILL);
        endpointMutedFillPaint.setColor(0xFFF0F3F9);
        endpointStrokePaint.setStyle(Paint.Style.STROKE);
        endpointStrokePaint.setStrokeCap(Paint.Cap.ROUND);
        endpointStrokePaint.setStrokeJoin(Paint.Join.ROUND);
        endpointStrokePaint.setStrokeWidth(dp(1.8f));
        endpointStrokePaint.setColor(FastShareUi.PRIMARY);
        endpointMutedPaint.setStyle(Paint.Style.STROKE);
        endpointMutedPaint.setStrokeCap(Paint.Cap.ROUND);
        endpointMutedPaint.setStrokeJoin(Paint.Join.ROUND);
        endpointMutedPaint.setStrokeWidth(dp(1.8f));
        endpointMutedPaint.setColor(FastShareUi.MUTED);

        innerPaint.setStyle(Paint.Style.FILL);
        innerPaint.setColor(FastShareUi.WHITE);

        streakPaint.setStyle(Paint.Style.FILL);
        streakPaint.setColor(FastShareUi.PRIMARY);
        streakAccentPaint.setStyle(Paint.Style.FILL);
        streakAccentPaint.setColor(FastShareUi.AZURE);
        streakCorePaint.setStyle(Paint.Style.FILL);
        streakCorePaint.setColor(FastShareUi.WHITE);

        pulsePaint.setStyle(Paint.Style.STROKE);
        pulsePaint.setStrokeWidth(dp(1.8f));
        pulsePaint.setColor(FastShareUi.AZURE);

        arrowPaint.setStyle(Paint.Style.STROKE);
        arrowPaint.setStrokeCap(Paint.Cap.ROUND);
        arrowPaint.setStrokeJoin(Paint.Join.ROUND);
        arrowPaint.setStrokeWidth(dp(2.2f));
        arrowPaint.setColor(FastShareUi.PRIMARY);
        applyPalette();
    }

    /** Re-reads live palette tokens; normal mode keeps the original cobalt/azure visual. */
    void applyPalette() {
        boolean colorBlind = FastShareUi.colorBlindMode;
        pathPaint.setColor(colorBlind ? FastShareUi.PRIMARY : 0xFFB9CBFF);
        mutedPathPaint.setColor(colorBlind ? FastShareUi.RULE : 0xFFCBD5E8);
        errorPathPaint.setColor(colorBlind ? FastShareUi.AZURE : 0xFFF0C4CA);
        endpointFillPaint.setColor(FastShareUi.MINT);
        endpointMutedFillPaint.setColor(FastShareUi.ENDPOINT_MUTED_FILL);
        endpointStrokePaint.setColor(FastShareUi.PRIMARY);
        endpointMutedPaint.setColor(FastShareUi.MUTED);
        innerPaint.setColor(FastShareUi.WHITE);
        streakPaint.setColor(FastShareUi.PRIMARY);
        streakAccentPaint.setColor(colorBlind ? FastShareUi.PRIMARY_PRESSED : FastShareUi.AZURE);
        streakCorePaint.setColor(FastShareUi.STREAK_CORE);
        pulsePaint.setColor(FastShareUi.AZURE);
        arrowPaint.setColor(FastShareUi.PRIMARY);
        invalidate();
    }

    private float dp(float value) {
        return value * density;
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int desiredHeight = Math.round(dp(92f));
        int width = resolveSize(getSuggestedMinimumWidth(), widthMeasureSpec);
        int height = resolveSize(desiredHeight, heightMeasureSpec);
        setMeasuredDimension(width, height);
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        if (w <= 0 || h <= 0) {
            pathLength = 0f;
            return;
        }
        float edge = dp(32f);
        phoneCx = Math.min(edge, w * 0.2f);
        pcCx = w - Math.min(edge, w * 0.2f);
        centerY = h * 0.55f;
        float startX = phoneCx + dp(13f);
        float endX = pcCx - dp(23f);
        if (endX <= startX + dp(12f)) {
            endX = Math.max(startX + dp(12f), w - dp(40f));
        }
        float span = endX - startX;
        curve.reset();
        curve.moveTo(startX, centerY - dp(3f));
        curve.cubicTo(startX + span * 0.34f, centerY - dp(34f),
                startX + span * 0.66f, centerY - dp(34f),
                endX, centerY - dp(3f));
        measure.setPath(curve, false);
        pathLength = measure.getLength();
    }

    /** Applies a new pure motion state; starts or stops animators accordingly. */
    void setState(TransferMotion.State next) {
        TransferMotion.State resolved = next == null ? TransferMotion.hidden() : next;
        if (resolved.mode == state.mode && resolved.receiving == state.receiving) {
            syncAnimators();
            return;
        }
        state = resolved;
        if (state.mode == TransferMotion.Mode.HIDDEN) {
            stopAnimators();
        } else {
            syncAnimators();
        }
        invalidate();
    }

    TransferMotion.Mode currentMode() {
        return state.mode;
    }

    /** Called from Activity onResume/onStop so byte motion stops when backgrounded. */
    void setAppActive(boolean active) {
        appActive = active;
        if (!active) {
            stopAnimators();
        } else {
            syncAnimators();
        }
        invalidate();
    }

    private void syncAnimators() {
        boolean shouldRun = state.shouldAnimate(Motion.enabled(),
                attached && appActive && windowVisible && getVisibility() == View.VISIBLE);
        if (!shouldRun) {
            stopAnimators();
            return;
        }
        if (state.byteMotion()) {
            stopPulseAnimator();
            startTravelAnimator();
        } else if (state.pendingPulse()) {
            stopTravelAnimator();
            startPulseAnimator();
        } else {
            stopAnimators();
        }
    }

    private void startTravelAnimator() {
        if (travelAnimator != null) {
            return;
        }
        ValueAnimator animation = ValueAnimator.ofFloat(0f, 1f);
        animation.setDuration(TRAVEL_MS);
        animation.setRepeatCount(ValueAnimator.INFINITE);
        animation.setInterpolator(linear);
        animation.addUpdateListener(animator -> {
            if (travelAnimator != animator) {
                return;
            }
            if (!Motion.enabled()) {
                stopAnimators();
                invalidate();
                return;
            }
            travelPhase = (float) animator.getAnimatedValue();
            invalidate();
        });
        travelAnimator = animation;
        animation.start();
    }

    private void startPulseAnimator() {
        if (pulseAnimator != null) {
            return;
        }
        ValueAnimator animation = ValueAnimator.ofFloat(0f, 1f);
        animation.setDuration(PULSE_MS);
        animation.setRepeatCount(ValueAnimator.INFINITE);
        animation.setRepeatMode(ValueAnimator.REVERSE);
        animation.setInterpolator(Motion.EASE);
        animation.addUpdateListener(animator -> {
            if (pulseAnimator != animator) {
                return;
            }
            if (!Motion.enabled()) {
                stopAnimators();
                invalidate();
                return;
            }
            pulsePhase = (float) animator.getAnimatedValue();
            invalidate();
        });
        pulseAnimator = animation;
        animation.start();
    }

    private void stopTravelAnimator() {
        ValueAnimator running = travelAnimator;
        travelAnimator = null;
        if (running != null) {
            running.removeAllUpdateListeners();
            running.cancel();
        }
    }

    private void stopPulseAnimator() {
        ValueAnimator running = pulseAnimator;
        pulseAnimator = null;
        if (running != null) {
            running.removeAllUpdateListeners();
            running.cancel();
        }
    }

    private void stopAnimators() {
        stopTravelAnimator();
        stopPulseAnimator();
    }

    @Override
    protected void onAttachedToWindow() {
        super.onAttachedToWindow();
        attached = true;
        syncAnimators();
    }

    @Override
    protected void onDetachedFromWindow() {
        attached = false;
        stopAnimators();
        super.onDetachedFromWindow();
    }

    @Override
    protected void onVisibilityChanged(View changedView, int visibility) {
        super.onVisibilityChanged(changedView, visibility);
        if (changedView == this && state != null) {
            syncAnimators();
        }
    }

    @Override
    protected void onWindowVisibilityChanged(int visibility) {
        super.onWindowVisibilityChanged(visibility);
        windowVisible = visibility == View.VISIBLE;
        if (state == null) {
            return;
        }
        if (!windowVisible) {
            stopAnimators();
        } else {
            syncAnimators();
        }
    }

    @Override
    protected void onDraw(Canvas canvas) {
        if (pathLength <= 0f || state.mode == TransferMotion.Mode.HIDDEN) {
            return;
        }
        boolean colorBlind = FastShareUi.colorBlindMode;
        boolean failed = state.mode == TransferMotion.Mode.FAILED;
        boolean stalled = state.mode == TransferMotion.Mode.STALLED;
        boolean pending = state.mode == TransferMotion.Mode.PENDING;
        int directionColor = state.receiving ? FastShareUi.AZURE : FastShareUi.PRIMARY;
        int activeColor = colorBlind ? (pending ? FastShareUi.AZURE : directionColor) : FastShareUi.PRIMARY;
        Paint routePaint;
        if (failed) {
            routePaint = errorPathPaint;
        } else if (stalled) {
            routePaint = mutedPathPaint;
        } else if (colorBlind) {
            pathPaint.setColor(activeColor);
            routePaint = pathPaint;
        } else {
            routePaint = pathPaint;
        }
        canvas.drawPath(curve, routePaint);

        boolean hasPath = pathLength > dp(20f);
        // Direction chevron on the path, lighter while pending/stalled.
        if (hasPath) {
            float arrowT = state.receiving ? 0.42f : 0.58f;
            measure.getPosTan(pathLength * arrowT, pos, null);
            measure.getPosTan(Math.min(pathLength, pathLength * arrowT + dp(3f)), pos2, null);
            float angle = (float) Math.toDegrees(Math.atan2(pos2[1] - pos[1], pos2[0] - pos[0]));
            if (state.receiving) {
                angle += 180f;
            }
            arrowPaint.setColor(colorBlind ? activeColor : FastShareUi.PRIMARY);
            arrowPaint.setAlpha(failed ? 80 : (stalled ? 110 : (pending ? 130 : 235)));
            canvas.save();
            canvas.translate(pos[0], pos[1]);
            canvas.rotate(angle);
            arrowPath.reset();
            arrowPath.moveTo(-dp(4f), -dp(4f));
            arrowPath.lineTo(dp(1.5f), 0f);
            arrowPath.lineTo(-dp(4f), dp(4f));
            canvas.drawPath(arrowPath, arrowPaint);
            // Color-blind mode adds a second chevron so direction has a distinct shape too.
            if (colorBlind) {
                arrowPath.reset();
                arrowPath.moveTo(-dp(8.5f), -dp(4f));
                arrowPath.lineTo(-dp(3f), 0f);
                arrowPath.lineTo(-dp(8.5f), dp(4f));
                canvas.drawPath(arrowPath, arrowPaint);
            }
            canvas.restore();
            arrowPaint.setAlpha(255);
        }
        drawEndpoints(canvas, failed || stalled, colorBlind, activeColor);

        if (failed || stalled) {
            return;
        }
        if (state.byteMotion()) {
            drawStreaks(canvas, colorBlind, state.receiving);
        } else if (state.pendingPulse()) {
            drawPulse(canvas);
        }
    }

    private void drawEndpoints(Canvas canvas, boolean muted, boolean colorBlind, int activeColor) {
        // Every state draws with concrete non-null paints (muted fill included).
        if (!muted) {
            endpointStrokePaint.setColor(colorBlind ? activeColor : FastShareUi.PRIMARY);
        }
        Paint stroke = muted ? endpointMutedPaint : endpointStrokePaint;
        Paint fill = muted ? endpointMutedFillPaint : endpointFillPaint;

        // Phone endpoint (left).
        float phoneHalfW = dp(10f);
        float phoneHalfH = dp(17f);
        float phoneLeft = phoneCx - phoneHalfW;
        float phoneTop = centerY - phoneHalfH;
        float phoneRight = phoneCx + phoneHalfW;
        float phoneBottom = centerY + phoneHalfH;
        canvas.drawRoundRect(phoneLeft, phoneTop, phoneRight, phoneBottom, dp(6f), dp(6f), fill);
        canvas.drawRoundRect(phoneLeft, phoneTop, phoneRight, phoneBottom, dp(6f), dp(6f), stroke);
        if (!muted) {
            canvas.drawRoundRect(phoneCx - dp(6f), phoneTop + dp(4.5f),
                    phoneCx + dp(6f), phoneBottom - dp(7f), dp(2f), dp(2f), innerPaint);
        }
        canvas.drawLine(phoneCx - dp(2.5f), phoneBottom - dp(3.2f),
                phoneCx + dp(2.5f), phoneBottom - dp(3.2f), stroke);

        // PC endpoint (right): monitor, stand and foot.
        float pcHalfW = dp(19f);
        float pcHalfH = dp(13f);
        float pcLeft = pcCx - pcHalfW;
        float pcTop = centerY - pcHalfH - dp(2f);
        float pcRight = pcCx + pcHalfW;
        float pcBottom = centerY + pcHalfH - dp(2f);
        canvas.drawRoundRect(pcLeft, pcTop, pcRight, pcBottom, dp(4.5f), dp(4.5f), fill);
        canvas.drawRoundRect(pcLeft, pcTop, pcRight, pcBottom, dp(4.5f), dp(4.5f), stroke);
        if (!muted) {
            canvas.drawRoundRect(pcLeft + dp(4f), pcTop + dp(4f),
                    pcRight - dp(4f), pcBottom - dp(4f), dp(1.6f), dp(1.6f), innerPaint);
        }
        canvas.drawLine(pcCx, pcBottom, pcCx, pcBottom + dp(6f), stroke);
        canvas.drawLine(pcCx - dp(9f), pcBottom + dp(6f),
                pcCx + dp(9f), pcBottom + dp(6f), stroke);
    }

    private void drawStreaks(Canvas canvas, boolean colorBlind, boolean receiving) {
        if (colorBlind) {
            streakPaint.setColor(receiving ? FastShareUi.AZURE : FastShareUi.PRIMARY);
            streakAccentPaint.setColor(receiving ? FastShareUi.AZURE : FastShareUi.PRIMARY_PRESSED);
        } else {
            streakPaint.setColor(FastShareUi.PRIMARY);
            streakAccentPaint.setColor(FastShareUi.AZURE);
        }
        boolean animated = travelAnimator != null;
        float basePhase = animated ? travelPhase : 0.26f;
        for (int index = 0; index < STREAK_COUNT; index++) {
            float u = (basePhase + index * (1f / STREAK_COUNT)) % 1f;
            if (u < 0f) {
                u += 1f;
            }
            float along = state.receiving ? 1f - u : u;
            float distance = along * pathLength;
            measure.getPosTan(distance, pos, null);
            float probe = Math.min(pathLength, Math.max(0f, distance + dp(1.5f)));
            measure.getPosTan(probe, pos2, null);
            float dx = pos2[0] - pos[0];
            float dy = pos2[1] - pos[1];
            if (Math.abs(dx) + Math.abs(dy) < 0.01f) {
                measure.getPosTan(Math.max(0f, distance - dp(1.5f)), pos2, null);
                dx = pos[0] - pos2[0];
                dy = pos[1] - pos2[1];
            }
            float angle = (float) Math.toDegrees(Math.atan2(dy, dx));
            canvas.save();
            canvas.translate(pos[0], pos[1]);
            canvas.rotate(angle);
            // Alternate cobalt and azure packets with a white folded-document core.
            Paint body = (index % 2 == 0) ? streakPaint : streakAccentPaint;
            canvas.drawRoundRect(-dp(6.5f), -dp(3.6f), dp(6.5f), dp(3.6f),
                    dp(3.6f), dp(3.6f), body);
            canvas.drawRoundRect(-dp(2.8f), -dp(1.1f), dp(2.8f), dp(1.1f),
                    dp(1.1f), dp(1.1f), streakCorePaint);
            canvas.restore();
        }
    }

    private void drawPulse(Canvas canvas) {
        float destinationCx = state.receiving ? phoneCx : pcCx;
        float destinationCy = centerY;
        float phase = pulseAnimator != null ? pulsePhase : 0.35f;
        float radius = dp(20f) + dp(11f) * phase;
        int alpha = Math.round(125f * (1f - phase * 0.72f));
        pulsePaint.setAlpha(Math.max(0, Math.min(255, alpha)));
        canvas.drawCircle(destinationCx, destinationCy, radius, pulsePaint);
        // Small fixed dot keeps the pending destination readable without motion.
        pulsePaint.setAlpha(150);
        canvas.drawCircle(destinationCx, destinationCy, dp(2.2f), pulsePaint);
        pulsePaint.setAlpha(255);
    }
}
