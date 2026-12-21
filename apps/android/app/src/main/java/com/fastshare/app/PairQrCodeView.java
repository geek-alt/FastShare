package com.fastshare.app;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.view.View;

/**
 * Crisp black-and-white QR renderer using integer module rectangles. No anti-
 * aliasing, tinting, color filter or palette adaptation is applied, so QR
 * scanners always see pure black/white modules even in color-blind modes.
 */
final class PairQrCodeView extends View {
    private final Paint paint = new Paint();
    private PairQrCode code;

    PairQrCodeView(Context context) {
        super(context);
        paint.setAntiAlias(false);
        paint.setStyle(Paint.Style.FILL);
        paint.setColor(Color.BLACK);
        setContentDescription("One-time pairing QR code");
        setImportantForAccessibility(IMPORTANT_FOR_ACCESSIBILITY_YES);
    }

    void setCode(PairQrCode code) {
        this.code = code;
        invalidate();
    }

    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        int preferred = FastShareUi.dp(getContext(), 220);
        int width = resolveSize(preferred, widthMeasureSpec);
        int height = resolveSize(preferred, heightMeasureSpec);
        int square = Math.min(width, height);
        setMeasuredDimension(square, square);
    }

    @Override
    protected void onDraw(Canvas canvas) {
        canvas.drawColor(Color.WHITE);
        if (code == null || code.size <= 0) {
            return;
        }
        int available = Math.min(getWidth(), getHeight());
        int module = PairQrCode.integerModuleSize(available, code.size);
        if (module <= 0) {
            return;
        }
        int total = module * code.size;
        int left = (getWidth() - total) / 2;
        int top = (getHeight() - total) / 2;
        for (int y = 0; y < code.size; y++) {
            int rowTop = top + y * module;
            for (int x = 0; x < code.size; x++) {
                if (code.isDark(x, y)) {
                    int rowLeft = left + x * module;
                    canvas.drawRect(rowLeft, rowTop, rowLeft + module, rowTop + module, paint);
                }
            }
        }
    }
}
