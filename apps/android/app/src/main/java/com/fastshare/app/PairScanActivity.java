package com.fastshare.app;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.ColorMatrix;
import android.graphics.ColorMatrixColorFilter;
import android.graphics.Matrix;
import android.graphics.RectF;
import android.graphics.SurfaceTexture;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;
import android.util.Size;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.Surface;
import android.view.TextureView;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * In-app QR scanner for Windows {@code ftx://pair} invitations.
 *
 * <p>Uses the platform Camera2 API with a local ZXing decode on a background
 * handler thread; nothing leaves the device and no external scanner app or
 * service is involved. Only payloads starting with {@code ftx://pair?} are
 * returned to {@link MainActivity}, which validates and confirms the
 * invitation before any network call. Camera permission is checked here as a
 * defensive measure; it is requested only when the user taps "Pair PC".
 */
public class PairScanActivity extends Activity {
    /** Result payload extra: the raw decoded invitation URI text. */
    public static final String EXTRA_RESULT = "com.fastshare.app.PAIR_SCAN_RESULT";
    /** Result code: the user asked to enter the invitation manually instead. */
    public static final int RESULT_MANUAL = RESULT_FIRST_USER;

    private static final long DECODE_INTERVAL_MS = 160L;
    private static final long FOREIGN_HINT_INTERVAL_MS = 1500L;
    private static final int SCRIM = 0xD9101B38;
    private static final int SOFT_WHITE = 0xFFE3EBFC;
    private static final int MIDNIGHT = 0xFF101B38;
    private int scanMidnight = MIDNIGHT;
    private int scanScrim = SCRIM;
    private int scanSoftWhite = SOFT_WHITE;
    private int scanWarnColor = FastShareUi.AZURE;
    private int scanGuideColor = 0xE665CFFF;

    private final Handler mainHandler = new Handler(android.os.Looper.getMainLooper());

    private TextureView textureView;
    private View guideView;
    private TextView hintView;

    private HandlerThread cameraThread;
    private Handler cameraHandler;
    private CameraDevice cameraDevice;
    private CameraCaptureSession captureSession;
    private ImageReader imageReader;
    private Surface previewSurface;
    private String cameraId;
    private CameraCharacteristics characteristics;
    private Size previewSize;
    private Size analysisSize;
    private int sensorOrientation;

    private volatile boolean cameraRunning;
    private volatile boolean finishedWithResult;
    private boolean surfaceReady;
    private long lastDecodeMs;
    private long lastForeignHintMs;

    private final TextureView.SurfaceTextureListener surfaceListener =
            new TextureView.SurfaceTextureListener() {
                @Override
                public void onSurfaceTextureAvailable(SurfaceTexture surface, int width, int height) {
                    surfaceReady = true;
                    startCamera();
                }

                @Override
                public void onSurfaceTextureSizeChanged(SurfaceTexture surface, int width, int height) {
                    configureTransform(width, height);
                }

                @Override
                public boolean onSurfaceTextureDestroyed(SurfaceTexture surface) {
                    surfaceReady = false;
                    stopCamera();
                    return true;
                }

                @Override
                public void onSurfaceTextureUpdated(SurfaceTexture surface) {
                    // Preview frames are decoded from ImageReader, not TextureView.
                }
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ColorBlindTheme.Mode mode = UiTheme.readColorBlindMode(this);
        UiTheme.applyPalette(mode);
        boolean cb = FastShareUi.colorBlindMode;
        scanMidnight = cb ? FastShareUi.INK : MIDNIGHT;
        scanScrim = cb ? (mode == ColorBlindTheme.Mode.HIGH_CONTRAST ? 0xE6000000 : 0xE60D1930) : SCRIM;
        scanSoftWhite = cb ? FastShareUi.MINT : SOFT_WHITE;
        scanWarnColor = cb ? FastShareUi.MINT : FastShareUi.AZURE;
        scanGuideColor = cb ? FastShareUi.MINT : 0xE665CFFF;
        Window window = getWindow();
        window.setBackgroundDrawable(new ColorDrawable(scanMidnight));
        setContentView(buildUi());
        configureWindow();
    }

    private View buildUi() {
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(scanMidnight);

        textureView = new TextureView(this);
        textureView.setSurfaceTextureListener(surfaceListener);
        root.addView(textureView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        guideView = new View(this);
        GradientDrawable guide = new GradientDrawable();
        guide.setShape(GradientDrawable.RECTANGLE);
        guide.setColor(0x00000000);
        guide.setCornerRadius(FastShareUi.dp(this, 28));
        guide.setStroke(Math.max(2, FastShareUi.dp(this, 2)), scanGuideColor);
        guideView.setBackground(guide);
        FrameLayout.LayoutParams guideLp = new FrameLayout.LayoutParams(
                FastShareUi.dp(this, 232), FastShareUi.dp(this, 232), Gravity.CENTER);
        root.addView(guideView, guideLp);

        FrameLayout overlay = new FrameLayout(this);
        root.addView(overlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        LinearLayout topCard = new LinearLayout(this);
        topCard.setOrientation(LinearLayout.VERTICAL);
        topCard.setBackground(FastShareUi.roundRect(this, scanScrim, 20f, 1f, 0x33FFFFFF));
        topCard.setPadding(FastShareUi.dp(this, 18), FastShareUi.dp(this, 16),
                FastShareUi.dp(this, 18), FastShareUi.dp(this, 16));
        TextView title = FastShareUi.textView(this, "Scan QR code", 19f,
                Color.WHITE, FastShareUi.medium());
        topCard.addView(title);
        hintView = FastShareUi.textView(this,
                "Point at the QR code shown by FastShare on the other device.", 13f,
                scanSoftWhite, FastShareUi.sans());
        hintView.setLineSpacing(FastShareUi.dp(this, 2), 1.08f);
        LinearLayout.LayoutParams hintLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hintLp.topMargin = FastShareUi.dp(this, 6);
        topCard.addView(hintView, hintLp);
        FrameLayout.LayoutParams topLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        topLp.setMargins(FastShareUi.dp(this, 20), FastShareUi.dp(this, 16),
                FastShareUi.dp(this, 20), 0);
        overlay.addView(topCard, topLp);

        LinearLayout bottomCard = new LinearLayout(this);
        bottomCard.setOrientation(LinearLayout.VERTICAL);
        bottomCard.setBackground(FastShareUi.roundRect(this, scanScrim, 20f, 1f, 0x33FFFFFF));
        bottomCard.setPadding(FastShareUi.dp(this, 16), FastShareUi.dp(this, 16),
                FastShareUi.dp(this, 16), FastShareUi.dp(this, 12));
        Button manualButton = FastShareUi.primaryButton(this, "Enter invitation manually");
        manualButton.setContentDescription("Enter the pairing invitation manually instead");
        manualButton.setOnClickListener(v -> {
            if (finishedWithResult) {
                return;
            }
            finishedWithResult = true;
            setResult(RESULT_MANUAL);
            finish();
        });
        bottomCard.addView(manualButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        Button cancelButton = FastShareUi.quietButton(this, "Cancel", scanSoftWhite, Color.WHITE);
        cancelButton.setContentDescription("Cancel pairing scan");
        cancelButton.setOnClickListener(v -> {
            if (finishedWithResult) {
                return;
            }
            finishedWithResult = true;
            setResult(RESULT_CANCELED);
            finish();
        });
        LinearLayout.LayoutParams cancelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cancelLp.topMargin = FastShareUi.dp(this, 4);
        bottomCard.addView(cancelButton, cancelLp);
        FrameLayout.LayoutParams bottomLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        bottomLp.setMargins(FastShareUi.dp(this, 20), 0, FastShareUi.dp(this, 20),
                FastShareUi.dp(this, 16));
        overlay.addView(bottomCard, bottomLp);

        if (Build.VERSION.SDK_INT >= 30) {
            root.setOnApplyWindowInsetsListener((view, insets) -> {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                overlay.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                return insets;
            });
            root.requestApplyInsets();
        }
        return root;
    }

    @SuppressWarnings("deprecation")
    private void configureWindow() {
        Window window = getWindow();
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false);
            window.setStatusBarColor(Color.TRANSPARENT);
            window.setNavigationBarColor(Color.TRANSPARENT);
            window.setStatusBarContrastEnforced(false);
            window.setNavigationBarContrastEnforced(false);
            WindowInsetsController controller = window.getDecorView().getWindowInsetsController();
            if (controller != null) {
                int mask = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                        | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                controller.setSystemBarsAppearance(0, mask);
            }
        } else {
            window.setStatusBarColor(scanMidnight);
            window.setNavigationBarColor(scanMidnight);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            showHint("Camera permission is not granted. Allow Camera for FastShare in Settings, or use “Enter invitation manually” below.", true);
            return;
        }
        if (textureView != null) {
            if (textureView.isAvailable()) {
                surfaceReady = true;
                startCamera();
            } else {
                textureView.setSurfaceTextureListener(surfaceListener);
            }
        }
    }

    @Override
    protected void onPause() {
        stopCamera();
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        stopCamera();
        mainHandler.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    private void showHint(final String message, final boolean warn) {
        mainHandler.post(() -> {
            if (hintView == null || isFinishing() || isDestroyed()) {
                return;
            }
            hintView.setText(message);
            hintView.setTextColor(warn ? scanWarnColor : scanSoftWhite);
        });
    }

    private void showCameraUnavailable(final String message) {
        stopCamera();
        showHint(message + " Check camera access in Settings, or use “Enter invitation manually” below.", true);
    }

    // ------------------------------------------------------------------
    // Camera2 setup on a background handler thread
    // ------------------------------------------------------------------

    private void startCamera() {
        if (cameraRunning || !surfaceReady || finishedWithResult || textureView == null) {
            return;
        }
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            return;
        }
        cameraRunning = true;
        cameraThread = new HandlerThread("fastshare-qr-scan");
        cameraThread.start();
        cameraHandler = new Handler(cameraThread.getLooper());
        cameraHandler.post(this::openCamera);
    }

    private void openCamera() {
        if (!cameraRunning || finishedWithResult) {
            return;
        }
        try {
            CameraManager manager = (CameraManager) getSystemService(Context.CAMERA_SERVICE);
            if (manager == null) {
                showCameraUnavailable("Camera is unavailable on this device.");
                return;
            }
            String back = null;
            String any = null;
            CameraCharacteristics chosen = null;
            for (String id : manager.getCameraIdList()) {
                CameraCharacteristics props = manager.getCameraCharacteristics(id);
                if (any == null) {
                    any = id;
                }
                Integer facing = props.get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                    back = id;
                    chosen = props;
                    break;
                }
            }
            if (back == null) {
                back = any;
                chosen = back == null ? null : manager.getCameraCharacteristics(back);
            }
            if (back == null || chosen == null) {
                showCameraUnavailable("No camera was found.");
                return;
            }
            cameraId = back;
            characteristics = chosen;
            if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                showCameraUnavailable("Camera permission is not granted.");
                return;
            }
            Integer orientation = chosen.get(CameraCharacteristics.SENSOR_ORIENTATION);
            sensorOrientation = orientation == null ? 0 : orientation;
            StreamConfigurationMap map = chosen.get(
                    CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            if (map == null) {
                showCameraUnavailable("Camera configuration is unavailable.");
                return;
            }
            Size[] previewSizes = map.getOutputSizes(SurfaceTexture.class);
            Size[] analysisSizes = map.getOutputSizes(android.graphics.ImageFormat.YUV_420_888);
            previewSize = chooseSize(previewSizes, 1280, 720);
            analysisSize = chooseSize(analysisSizes, 1280, 720);
            if (previewSize == null || analysisSize == null) {
                showCameraUnavailable("Camera sizes are unavailable.");
                return;
            }
            manager.openCamera(cameraId, deviceCallback, cameraHandler);
        } catch (CameraAccessException | RuntimeException error) {
            showCameraUnavailable("Camera could not be opened.");
        }
    }

    private static Size chooseSize(Size[] sizes, int maxWidth, int maxHeight) {
        if (sizes == null || sizes.length == 0) {
            return null;
        }
        Size best = null;
        for (Size size : sizes) {
            if (size.getWidth() <= maxWidth && size.getHeight() <= maxHeight) {
                if (best == null || (long) size.getWidth() * size.getHeight()
                        > (long) best.getWidth() * best.getHeight()) {
                    best = size;
                }
            }
        }
        if (best != null) {
            return best;
        }
        for (Size size : sizes) {
            if (best == null || (long) size.getWidth() * size.getHeight()
                    < (long) best.getWidth() * best.getHeight()) {
                best = size;
            }
        }
        return best;
    }

    private final CameraDevice.StateCallback deviceCallback = new CameraDevice.StateCallback() {
        @Override
        public void onOpened(CameraDevice camera) {
            if (!cameraRunning || finishedWithResult) {
                camera.close();
                return;
            }
            cameraDevice = camera;
            createSession(camera);
        }

        @Override
        public void onDisconnected(CameraDevice camera) {
            if (cameraDevice == camera) {
                cameraDevice = null;
            }
            camera.close();
            if (cameraRunning && !finishedWithResult) {
                showCameraUnavailable("Camera was disconnected.");
            }
        }

        @Override
        public void onError(CameraDevice camera, int error) {
            if (cameraDevice == camera) {
                cameraDevice = null;
            }
            camera.close();
            if (cameraRunning && !finishedWithResult) {
                showCameraUnavailable("Camera error " + error + ".");
            }
        }
    };

    private void createSession(CameraDevice camera) {
        try {
            SurfaceTexture texture = textureView == null ? null : textureView.getSurfaceTexture();
            if (texture == null || previewSize == null || analysisSize == null) {
                showCameraUnavailable("Camera preview is unavailable.");
                return;
            }
            texture.setDefaultBufferSize(previewSize.getWidth(), previewSize.getHeight());
            previewSurface = new Surface(texture);
            imageReader = ImageReader.newInstance(analysisSize.getWidth(), analysisSize.getHeight(),
                    android.graphics.ImageFormat.YUV_420_888, 2);
            imageReader.setOnImageAvailableListener(this::onImageAvailable, cameraHandler);
            if (textureView != null) {
                textureView.post(() -> {
                    if (textureView != null) {
                        configureTransform(textureView.getWidth(), textureView.getHeight());
                    }
                });
            }
            List<Surface> surfaces = new ArrayList<>(Arrays.asList(
                    previewSurface, imageReader.getSurface()));
            camera.createCaptureSession(surfaces, sessionCallback, cameraHandler);
        } catch (CameraAccessException | RuntimeException error) {
            showCameraUnavailable("Camera session could not start.");
        }
    }

    private final CameraCaptureSession.StateCallback sessionCallback =
            new CameraCaptureSession.StateCallback() {
                @Override
                public void onConfigured(CameraCaptureSession session) {
                    if (!cameraRunning || finishedWithResult || cameraDevice == null) {
                        try {
                            session.close();
                        } catch (RuntimeException ignored) {
                            // Already closed.
                        }
                        return;
                    }
                    captureSession = session;
                    try {
                        CaptureRequest.Builder builder = cameraDevice.createCaptureRequest(
                                CameraDevice.TEMPLATE_PREVIEW);
                        builder.addTarget(previewSurface);
                        builder.addTarget(imageReader.getSurface());
                        builder.set(CaptureRequest.CONTROL_AE_MODE,
                                CaptureRequest.CONTROL_AE_MODE_ON);
                        int[] afModes = characteristics == null ? null
                                : characteristics.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES);
                        if (afModes != null) {
                            for (int mode : afModes) {
                                if (mode == CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE) {
                                    builder.set(CaptureRequest.CONTROL_AF_MODE,
                                            CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
                                    break;
                                }
                            }
                        }
                        session.setRepeatingRequest(builder.build(), null, cameraHandler);
                    } catch (CameraAccessException | RuntimeException error) {
                        showCameraUnavailable("Camera preview could not start.");
                    }
                }

                @Override
                public void onConfigureFailed(CameraCaptureSession session) {
                    if (cameraRunning && !finishedWithResult) {
                        showCameraUnavailable("Camera session configuration failed.");
                    }
                }
            };

    /** Keeps the TextureView preview upright for the current display rotation. */
    private void configureTransform(int viewWidth, int viewHeight) {
        if (textureView == null || previewSize == null || viewWidth <= 0 || viewHeight <= 0) {
            return;
        }
        int rotation = displayRotationDegrees();
        Matrix matrix = new Matrix();
        RectF viewRect = new RectF(0f, 0f, viewWidth, viewHeight);
        RectF bufferRect = new RectF(0f, 0f, previewSize.getHeight(), previewSize.getWidth());
        float centerX = viewRect.centerX();
        float centerY = viewRect.centerY();
        if (rotation == Surface.ROTATION_90 || rotation == Surface.ROTATION_270) {
            bufferRect.offset(centerX - bufferRect.centerX(), centerY - bufferRect.centerY());
            matrix.setRectToRect(viewRect, bufferRect, Matrix.ScaleToFit.FILL);
            float scale = Math.max((float) viewHeight / previewSize.getHeight(),
                    (float) viewWidth / previewSize.getWidth());
            matrix.postScale(scale, scale, centerX, centerY);
            matrix.postRotate(90f * (rotation - 2), centerX, centerY);
        } else if (rotation == Surface.ROTATION_180) {
            matrix.postRotate(180f, centerX, centerY);
        }
        textureView.setTransform(matrix);
    }

    @SuppressWarnings("deprecation")
    private int displayRotationDegrees() {
        int rotation = Surface.ROTATION_0;
        if (getWindowManager() != null && getWindowManager().getDefaultDisplay() != null) {
            rotation = getWindowManager().getDefaultDisplay().getRotation();
        }
        switch (rotation) {
            case Surface.ROTATION_90:
                return 90;
            case Surface.ROTATION_180:
                return 180;
            case Surface.ROTATION_270:
                return 270;
            default:
                return 0;
        }
    }

    /** Clockwise rotation that makes the back-camera Y plane upright on screen. */
    private int relativeFrameRotation() {
        int display = displayRotationDegrees();
        return ((sensorOrientation - display) % 360 + 360) % 360;
    }

    // ------------------------------------------------------------------
    // Local decode on the camera handler thread
    // ------------------------------------------------------------------

    private void onImageAvailable(ImageReader reader) {
        Image image = null;
        try {
            image = reader.acquireLatestImage();
            if (image == null || finishedWithResult || !cameraRunning) {
                return;
            }
            long now = SystemClock.elapsedRealtime();
            if (now - lastDecodeMs < DECODE_INTERVAL_MS) {
                return;
            }
            lastDecodeMs = now;
            Image.Plane plane = image.getPlanes()[0];
            ByteBuffer buffer = plane.getBuffer();
            int width = image.getWidth();
            int height = image.getHeight();
            int rowStride = plane.getRowStride();
            int pixelStride = plane.getPixelStride();
            int remaining = buffer.remaining();
            if (remaining <= 0) {
                return;
            }
            byte[] bytes = new byte[remaining];
            buffer.get(bytes);
            QrLuminanceDecoder.Frame frame = QrLuminanceDecoder.fromYPlane(
                    bytes, width, height, rowStride, pixelStride, relativeFrameRotation());
            String decoded = QrLuminanceDecoder.decode(frame);
            if (decoded == null) {
                return;
            }
            final String pairingText = QrLuminanceDecoder.pairingTextOrNull(decoded);
            if (pairingText != null) {
                deliverResult(pairingText);
            } else {
                long elapsed = SystemClock.elapsedRealtime();
                if (elapsed - lastForeignHintMs >= FOREIGN_HINT_INTERVAL_MS) {
                    lastForeignHintMs = elapsed;
                    showHint("That is not a FastShare pairing code. Keep scanning, or enter the invitation manually.", false);
                }
            }
        } catch (RuntimeException | OutOfMemoryError error) {
            // A single undecodable frame must never stop the preview.
        } finally {
            if (image != null) {
                try {
                    image.close();
                } catch (RuntimeException ignored) {
                    // Already closed.
                }
            }
        }
    }

    private void deliverResult(final String invitationUri) {
        if (finishedWithResult) {
            return;
        }
        finishedWithResult = true;
        mainHandler.post(() -> {
            if (isFinishing() || isDestroyed()) {
                return;
            }
            Intent result = new Intent();
            result.putExtra(EXTRA_RESULT, invitationUri);
            setResult(RESULT_OK, result);
            finish();
        });
    }

    private void stopCamera() {
        cameraRunning = false;
        CameraCaptureSession session = captureSession;
        captureSession = null;
        if (session != null) {
            try {
                session.close();
            } catch (RuntimeException ignored) {
                // Already closed.
            }
        }
        ImageReader reader = imageReader;
        imageReader = null;
        if (reader != null) {
            try {
                reader.setOnImageAvailableListener(null, null);
            } catch (RuntimeException ignored) {
                // Already released.
            }
            try {
                reader.close();
            } catch (RuntimeException ignored) {
                // Already closed.
            }
        }
        CameraDevice device = cameraDevice;
        cameraDevice = null;
        if (device != null) {
            try {
                device.close();
            } catch (RuntimeException ignored) {
                // Already closed.
            }
        }
        Surface surface = previewSurface;
        previewSurface = null;
        if (surface != null) {
            surface.release();
        }
        HandlerThread thread = cameraThread;
        cameraThread = null;
        cameraHandler = null;
        if (thread != null) {
            thread.quitSafely();
        }
    }
}
