package com.fastshare.app;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.NotFoundException;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;

/**
 * Pure-Java QR decoding helpers used by {@link PairScanActivity}: copies and
 * rotates a Camera2 Y-plane luminance frame and decodes it locally with
 * ZXing core. No network or external service is involved, and the helpers can
 * be unit-tested offline on a plain JVM.
 */
final class QrLuminanceDecoder {
    static final String PAIR_PREFIX = PairInvitation.PREFIX;

    static final class Frame {
        final byte[] data;
        final int width;
        final int height;

        Frame(byte[] data, int width, int height) {
            this.data = data;
            this.width = width;
            this.height = height;
        }
    }

    private QrLuminanceDecoder() {
    }

    /**
     * Copies a YUV_420_888 Y plane (honouring row and pixel stride) into a
     * tight 8-bit luminance frame and rotates it clockwise by
     * {@code rotationDegrees}. Returns {@code null} for unusable input.
     */
    static Frame fromYPlane(byte[] yPlane, int width, int height, int rowStride,
                            int pixelStride, int rotationDegrees) {
        if (yPlane == null || width <= 0 || height <= 0 || rowStride < width || pixelStride <= 0) {
            return null;
        }
        long needed = (long) (height - 1) * rowStride + (long) (width - 1) * pixelStride + 1L;
        if (needed > yPlane.length) {
            return null;
        }
        byte[] tight = new byte[width * height];
        if (pixelStride == 1 && rowStride == width) {
            System.arraycopy(yPlane, 0, tight, 0, tight.length);
        } else {
            int target = 0;
            for (int y = 0; y < height; y++) {
                int row = y * rowStride;
                for (int x = 0; x < width; x++) {
                    tight[target++] = yPlane[row + x * pixelStride];
                }
            }
        }
        return rotate(new Frame(tight, width, height), rotationDegrees);
    }

    /** Returns a clockwise-rotated copy; the source frame is unchanged. */
    static Frame rotate(Frame source, int degrees) {
        if (source == null || source.data == null || source.width <= 0 || source.height <= 0
                || source.data.length < source.width * source.height) {
            return null;
        }
        int normalized = ((degrees % 360) + 360) % 360;
        int width = source.width;
        int height = source.height;
        byte[] input = source.data;
        if (normalized == 0) {
            return new Frame(input.clone(), width, height);
        }
        byte[] output = new byte[width * height];
        if (normalized == 180) {
            for (int index = 0, count = width * height; index < count; index++) {
                output[index] = input[count - 1 - index];
            }
            return new Frame(output, width, height);
        }
        // 90 or 270 clockwise: destination is height wide and width tall.
        for (int y = 0; y < height; y++) {
            int row = y * width;
            for (int x = 0; x < width; x++) {
                int dstX;
                int dstY;
                if (normalized == 90) {
                    dstX = height - 1 - y;
                    dstY = x;
                } else {
                    dstX = y;
                    dstY = width - 1 - x;
                }
                output[dstY * height + dstX] = input[row + x];
            }
        }
        return new Frame(output, height, width);
    }

    /** Decodes one QR code from a luminance frame, or returns {@code null}. */
    static String decode(Frame frame) {
        if (frame == null || frame.data == null || frame.width <= 0 || frame.height <= 0
                || frame.data.length < frame.width * frame.height) {
            return null;
        }
        PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(
                frame.data, frame.width, frame.height, 0, 0, frame.width, frame.height, false);
        BinaryBitmap bitmap = new BinaryBitmap(new HybridBinarizer(source));
        Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        hints.put(DecodeHintType.CHARACTER_SET, "UTF-8");
        hints.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE));
        MultiFormatReader reader = new MultiFormatReader();
        reader.setHints(hints);
        try {
            Result result = reader.decodeWithState(bitmap);
            return result == null ? null : result.getText();
        } catch (NotFoundException | RuntimeException error) {
            return null;
        } finally {
            reader.reset();
        }
    }

    /**
     * Returns the trimmed pairing invitation text when the decoded QR payload
     * starts with {@code ftx://pair?}; otherwise {@code null} so unrelated QR
     * codes never reach the invitation parser or the network.
     */
    static String pairingTextOrNull(String decoded) {
        if (decoded == null) {
            return null;
        }
        String trimmed = decoded.trim();
        return trimmed.startsWith(PAIR_PREFIX) ? trimmed : null;
    }
}
