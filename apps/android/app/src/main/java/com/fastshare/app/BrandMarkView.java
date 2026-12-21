package com.fastshare.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.view.View;

/**
 * FastShare brand mark: a rounded cobalt tile carrying a bold folded white
 * paper plane with a bright azure wing. Drawn natively on a 34-unit grid; no
 * external assets or per-frame allocations.
 */
final class BrandMarkView extends View {
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Path whitePlane = new Path();
    private final Path blueWing = new Path();

    BrandMarkView(Context context) {
        super(context);
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_NO);
        whitePlane.moveTo(28.0f, 6.8f);
        whitePlane.lineTo(6.2f, 15.4f);
        whitePlane.lineTo(14.8f, 18.7f);
        whitePlane.close();

        blueWing.moveTo(28.0f, 6.8f);
        blueWing.lineTo(18.8f, 26.2f);
        blueWing.lineTo(14.8f, 18.7f);
        blueWing.close();
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int preferred = FastShareUi.dp(getContext(), 34);
        int width = resolveSize(preferred, widthMeasureSpec);
        int height = resolveSize(preferred, heightMeasureSpec);
        setMeasuredDimension(width, height);
    }

    @Override
    protected void onDraw(Canvas canvas) {
        int width = getWidth();
        int height = getHeight();
        float size = Math.min(width, height);
        if (size <= 0f) {
            return;
        }
        float left = (width - size) / 2f;
        float top = (height - size) / 2f;
        paint.setStyle(Paint.Style.FILL);
        float radius = size * (10f / 34f);
        boolean colorBlind = FastShareUi.colorBlindMode;
        if (colorBlind) {
            // Pale tile with blue plane and amber wing, bounded by a clear blue edge.
            paint.setColor(FastShareUi.MINT);
            canvas.drawRoundRect(left, top, left + size, top + size, radius, radius, paint);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(Math.max(1.2f, size * (1.3f / 34f)));
            paint.setColor(FastShareUi.PRIMARY);
            canvas.drawRoundRect(left + size * 0.02f, top + size * 0.02f,
                    left + size - size * 0.02f, top + size - size * 0.02f,
                    radius, radius, paint);
            paint.setStrokeWidth(1f);
        } else {
            paint.setColor(FastShareUi.PRIMARY);
            canvas.drawRoundRect(left, top, left + size, top + size, radius, radius, paint);
        }

        float scale = size / 34f;
        canvas.save();
        canvas.translate(left, top);
        canvas.scale(scale, scale);

        paint.setStyle(Paint.Style.FILL);
        paint.setColor(colorBlind ? FastShareUi.PRIMARY : FastShareUi.WHITE);
        canvas.drawPath(whitePlane, paint);
        paint.setColor(colorBlind ? FastShareUi.AZURE : FastShareUi.AZURE);
        canvas.drawPath(blueWing, paint);
        // A short crisp fold highlight keeps the paper plane dimensional.
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeCap(Paint.Cap.ROUND);
        paint.setStrokeWidth(1.15f);
        paint.setColor(colorBlind ? FastShareUi.WHITE : 0xCCFFFFFF);
        canvas.drawLine(14.8f, 18.7f, 22.8f, 13.2f, paint);
        canvas.restore();
    }
}
