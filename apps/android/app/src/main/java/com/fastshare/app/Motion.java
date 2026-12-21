package com.fastshare.app;

import android.animation.ValueAnimator;
import android.view.MotionEvent;
import android.view.View;
import android.view.animation.Interpolator;
import android.view.animation.PathInterpolator;

/**
 * Small platform-native motion helpers for the Astra second pass.
 *
 * <p>All motion is purely visual and bounded; no workflow, consent, error,
 * cancellation or staging action waits on an animation. Every helper checks
 * the OS animator setting ({@link ValueAnimator#areAnimatorsEnabled()}), cancels
 * any prior animation on the same view before starting another, and snaps to
 * the final state when reduced motion is requested.
 */
final class Motion {
    static final long MODE_PILL_MS = 220L;
    static final long MODE_CONTENT_MS = 200L;
    static final long MODE_DIRECTION_MS = 200L;
    static final int MODE_CONTENT_OFFSET_DP = 6;
    static final long PRESS_MS = 90L;
    static final long KEY_REVEAL_MS = 200L;
    static final long PAPER_LIFT_MS = 180L;
    static final long PAPER_SETTLE_MS = 220L;
    static final long SUCCESS_MS = 320L;
    static final float PRESS_SCALE = 0.97f;
    static final float HERO_PRESS_SCALE = 0.975f;

    static final Interpolator EASE = new PathInterpolator(0.2f, 0f, 0f, 1f);

    private Motion() {
    }

    /** True only when the OS has animations enabled (Android reduced motion off). */
    static boolean enabled() {
        return ValueAnimator.areAnimatorsEnabled();
    }

    /** Scale response for a pressed tile/button; snaps to rest when motion is off. */
    static void animateScale(View view, float targetScale, long durationMs) {
        if (view == null) {
            return;
        }
        view.animate().cancel();
        if (!enabled()) {
            view.setScaleX(1f);
            view.setScaleY(1f);
            return;
        }
        view.animate()
                .scaleX(targetScale)
                .scaleY(targetScale)
                .setDuration(durationMs)
                .setInterpolator(EASE)
                .start();
    }

    /** Attaches the ~90ms press response without consuming the touch/click. */
    static void attachPressFeedback(View view, float pressedScale) {
        if (view == null) {
            return;
        }
        view.setOnTouchListener((v, event) -> {
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN) {
                if (v.isEnabled()) {
                    animateScale(v, pressedScale, PRESS_MS);
                }
            } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
                animateScale(v, 1f, PRESS_MS);
            }
            return false;
        });
    }

    /** Fade in and rise by 6dp; visibility is already final before this runs. */
    static void fadeTranslateIn(View view, int offsetPx) {
        if (view == null) {
            return;
        }
        view.animate().cancel();
        if (!enabled() || view.getVisibility() != View.VISIBLE) {
            view.setAlpha(1f);
            view.setTranslationY(0f);
            return;
        }
        view.setAlpha(0f);
        view.setTranslationY(offsetPx);
        view.animate()
                .alpha(1f)
                .translationY(0f)
                .setDuration(MODE_CONTENT_MS)
                .setInterpolator(EASE)
                .start();
    }

    static void cancelAlphaTranslation(View view) {
        if (view == null) {
            return;
        }
        view.animate().cancel();
        view.setAlpha(1f);
        view.setTranslationY(0f);
    }

    static void cancelAll(View view) {
        if (view == null) {
            return;
        }
        view.animate().cancel();
        view.setAlpha(1f);
        view.setTranslationY(0f);
        view.setScaleX(1f);
        view.setScaleY(1f);
    }
}
