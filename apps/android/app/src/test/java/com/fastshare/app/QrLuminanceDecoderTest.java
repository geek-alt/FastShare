package com.fastshare.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;

import org.junit.Test;

import java.util.EnumMap;
import java.util.Map;

/** Offline tests: real ZXing QR generation -> luminance frame -> local decode. */
public class QrLuminanceDecoderTest {
    private static final String INVITATION = "ftx://pair?v=1&h=192%2E168%2E1%2E20&p=9450"
            + "&s=AAECAwQFBgcICQoLDA0ODw&n=EBESExQVFhcYGRobHB0eHw"
            + "&f=q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s&e=1797801810&name=My%20PC";

    /** Renders a QR code into a padded 8-bit luminance frame (black=0, white=255). */
    private static QrLuminanceDecoder.Frame qrFrame(String text, int size, int padding) throws Exception {
        Map<EncodeHintType, Object> hints = new EnumMap<>(EncodeHintType.class);
        hints.put(EncodeHintType.MARGIN, 4);
        BitMatrix matrix = new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size, hints);
        int width = matrix.getWidth() + padding * 2;
        int height = matrix.getHeight() + padding * 2;
        byte[] luminance = new byte[width * height];
        java.util.Arrays.fill(luminance, (byte) 0xFF);
        for (int y = 0; y < matrix.getHeight(); y++) {
            for (int x = 0; x < matrix.getWidth(); x++) {
                if (matrix.get(x, y)) {
                    luminance[(y + padding) * width + (x + padding)] = 0;
                }
            }
        }
        return new QrLuminanceDecoder.Frame(luminance, width, height);
    }

    @Test
    public void decodesGeneratedInvitationQrInEveryRotation() throws Exception {
        QrLuminanceDecoder.Frame frame = qrFrame(INVITATION, 240, 12);
        assertEquals(INVITATION, QrLuminanceDecoder.decode(frame));
        for (int degrees : new int[]{0, 90, 180, 270, -90, 450}) {
            QrLuminanceDecoder.Frame rotated = QrLuminanceDecoder.rotate(frame, degrees);
            assertNotNull(rotated);
            assertEquals("rotation " + degrees, INVITATION, QrLuminanceDecoder.decode(rotated));
        }
        // rotate() must not mutate the source frame.
        assertEquals(INVITATION, QrLuminanceDecoder.decode(frame));
    }

    @Test
    public void rotationSwapsDimensionsAndKeepsEveryPixel() {
        byte[] pixels = new byte[2 * 3];
        for (int i = 0; i < pixels.length; i++) {
            pixels[i] = (byte) (i + 1);
        }
        QrLuminanceDecoder.Frame source = new QrLuminanceDecoder.Frame(pixels, 2, 3);
        QrLuminanceDecoder.Frame quarter = QrLuminanceDecoder.rotate(source, 90);
        assertEquals(3, quarter.width);
        assertEquals(2, quarter.height);
        // Clockwise 90: source (x=0,y=0)=1 lands at top-right of a 3x2 frame.
        assertEquals(1, quarter.data[0 * 3 + 2]);
        assertEquals(2, quarter.data[1 * 3 + 2]);
        assertEquals(3, quarter.data[0 * 3 + 1]);
        QrLuminanceDecoder.Frame threeQuarter = QrLuminanceDecoder.rotate(source, 270);
        assertEquals(3, threeQuarter.width);
        assertEquals(2, threeQuarter.height);
        assertEquals(1, threeQuarter.data[1 * 3 + 0]);
        QrLuminanceDecoder.Frame half = QrLuminanceDecoder.rotate(source, 180);
        assertEquals(2, half.width);
        assertEquals(3, half.height);
        assertEquals(6, half.data[0]);
        assertEquals(1, half.data[5]);
        // Four quarter turns are the identity.
        QrLuminanceDecoder.Frame full = QrLuminanceDecoder.rotate(
                QrLuminanceDecoder.rotate(QrLuminanceDecoder.rotate(
                        QrLuminanceDecoder.rotate(source, 90), 90), 90), 90);
        assertEquals(2, full.width);
        assertEquals(3, full.height);
        for (int i = 0; i < pixels.length; i++) {
            assertEquals(pixels[i], full.data[i]);
        }
    }

    @Test
    public void copiesStridedYPlaneBeforeRotatingAndDecoding() throws Exception {
        QrLuminanceDecoder.Frame frame = qrFrame(INVITATION, 240, 20);
        int width = frame.width;
        int height = frame.height;
        // Pad row stride by 32 bytes and use the Android-style layout.
        int rowStride = width + 32;
        byte[] plane = new byte[rowStride * height];
        java.util.Arrays.fill(plane, (byte) 0x55); // padding bytes must be ignored
        for (int y = 0; y < height; y++) {
            System.arraycopy(frame.data, y * width, plane, y * rowStride, width);
        }
        for (int degrees : new int[]{0, 90, 270}) {
            QrLuminanceDecoder.Frame copied = QrLuminanceDecoder.fromYPlane(
                    plane, width, height, rowStride, 1, degrees);
            assertNotNull(copied);
            if (degrees == 90 || degrees == 270) {
                assertEquals(height, copied.width);
                assertEquals(width, copied.height);
            } else {
                assertEquals(width, copied.width);
                assertEquals(height, copied.height);
            }
            assertEquals("stride copy + rotation " + degrees, INVITATION,
                    QrLuminanceDecoder.decode(copied));
        }
        // pixelStride > 1 (interleaved planes) is sampled every Nth byte.
        int pixelStride = 2;
        int interleavedStride = width * pixelStride + 32;
        byte[] interleaved = new byte[interleavedStride * height];
        java.util.Arrays.fill(interleaved, (byte) 0x55);
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                interleaved[y * interleavedStride + x * pixelStride] = frame.data[y * width + x];
            }
        }
        QrLuminanceDecoder.Frame sampled = QrLuminanceDecoder.fromYPlane(
                interleaved, width, height, interleavedStride, pixelStride, 0);
        assertNotNull(sampled);
        assertEquals(INVITATION, QrLuminanceDecoder.decode(sampled));
    }

    @Test
    public void rejectsUnusableFramesAndNonQrNoise() {
        assertNull(QrLuminanceDecoder.fromYPlane(null, 10, 10, 10, 1, 0));
        assertNull(QrLuminanceDecoder.fromYPlane(new byte[10], 10, 10, 10, 1, 0));
        assertNull(QrLuminanceDecoder.fromYPlane(new byte[10], 0, 10, 10, 1, 0));
        assertNull(QrLuminanceDecoder.fromYPlane(new byte[10], 10, 10, 5, 1, 0));
        assertNull(QrLuminanceDecoder.fromYPlane(new byte[20], 10, 10, 10, 1, 0));
        assertNull(QrLuminanceDecoder.rotate(null, 90));
        assertNull(QrLuminanceDecoder.decode(null));
        byte[] white = new byte[120 * 120];
        java.util.Arrays.fill(white, (byte) 0xFF);
        assertNull(QrLuminanceDecoder.decode(new QrLuminanceDecoder.Frame(white, 120, 120)));
    }

    @Test
    public void onlyPairingInvitationPayloadsPassTheQrFilter() {
        assertEquals(INVITATION, QrLuminanceDecoder.pairingTextOrNull("  " + INVITATION + "\n"));
        assertNull(QrLuminanceDecoder.pairingTextOrNull(null));
        assertNull(QrLuminanceDecoder.pairingTextOrNull(""));
        assertNull(QrLuminanceDecoder.pairingTextOrNull("https://example.com"));
        assertNull(QrLuminanceDecoder.pairingTextOrNull("ftx://send?v=1"));
        assertNull(QrLuminanceDecoder.pairingTextOrNull("wifi:WPA:..."));
        assertTrue(QrLuminanceDecoder.PAIR_PREFIX.equals("ftx://pair?"));
    }
}
