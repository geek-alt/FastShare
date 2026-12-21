package com.fastshare.app;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.WriterException;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;

import java.util.EnumMap;
import java.util.Map;

/**
 * Pure ZXing QR matrix for the one-time host invitation. The URI is passed
 * straight to ZXing and never stored, logged or echoed in exceptions. Modules
 * include a four-module quiet zone and are drawn by the view at an integer
 * pixel size in pure black and white.
 */
final class PairQrCode {
    static final int QUIET_ZONE_MODULES = 4;

    final int size;
    private final boolean[] dark;

    private PairQrCode(int size, boolean[] dark) {
        this.size = size;
        this.dark = dark;
    }

    static PairQrCode encode(String invitationUri) {
        if (invitationUri == null || invitationUri.isEmpty()) {
            throw new IllegalArgumentException("invitation is empty");
        }
        Map<EncodeHintType, Object> hints = new EnumMap<>(EncodeHintType.class);
        hints.put(EncodeHintType.CHARACTER_SET, "UTF-8");
        hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M);
        hints.put(EncodeHintType.MARGIN, QUIET_ZONE_MODULES);
        try {
            BitMatrix matrix = new QRCodeWriter().encode(invitationUri,
                    BarcodeFormat.QR_CODE, 0, 0, hints);
            int width = matrix.getWidth();
            int height = matrix.getHeight();
            if (width <= 0 || width != height) {
                throw new IllegalArgumentException("QR matrix is invalid");
            }
            boolean[] modules = new boolean[width * height];
            for (int y = 0; y < height; y++) {
                int row = y * width;
                for (int x = 0; x < width; x++) {
                    modules[row + x] = matrix.get(x, y);
                }
            }
            return new PairQrCode(width, modules);
        } catch (WriterException error) {
            throw new IllegalArgumentException("could not encode pairing QR code");
        }
    }

    boolean isDark(int x, int y) {
        if (x < 0 || y < 0 || x >= size || y >= size) {
            return false;
        }
        return dark[y * size + x];
    }

    /** Largest integer module size that still fits inside {@code availablePx}. */
    static int integerModuleSize(int availablePx, int moduleCount) {
        if (availablePx <= 0 || moduleCount <= 0) {
            return 0;
        }
        return Math.max(1, availablePx / moduleCount);
    }
}
