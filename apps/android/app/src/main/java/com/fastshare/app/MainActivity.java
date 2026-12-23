package com.fastshare.app;

import android.Manifest;
import android.animation.Animator;
import android.animation.AnimatorListenerAdapter;
import android.animation.ValueAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Rect;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.StateListDrawable;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.Uri;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.os.SystemClock;
import android.text.InputType;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.StyleSpan;
import android.text.style.TypefaceSpan;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewParent;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.PopupWindow;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Space;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

/**
 * Android framework harness for FastShare first contact.
 *
 * <p>The activity is both the manual launcher and the single-file
 * {@code ACTION_SEND} share target. Shared files are copied into private
 * staging storage on a background executor while the user chooses a receiver.
 * A discovered advertisement is only an unauthenticated address hint: it
 * never supplies the pinned fingerprint or starts a transfer. Every normal
 * transfer requires a final confirmation dialog showing the prepared file and
 * the manually entered receiver identity. Discovery runs only after an
 * explicit tap and stops after a 10 second budget or when the activity is
 * hidden or destroyed.
 *
 * <p>ADB harness extras are honored only in a debuggable build when an
 * explicit {@code MAIN} launch comes from {@code com.android.shell}. They are
 * ignored for share intents and for other callers.
 */
public class MainActivity extends Activity {
    private static final String TAG = "FastShare";
    private static final int REQUEST_FOLDER = 1010;
    private static final int REQUEST_ZIP_FOLDER = 1011;
    private static final int REQUEST_ZIP_FILES = 1012;
    private static final int REQUEST_SAVE_TREE = 1013;
    private int pendingTreeGeneration = -1;
    private static final int REQUEST_EXPORT_RECEIPT = 1014;
    private static final int PERMISSION_ANY_TRUSTED = 24;
    private boolean listeningToTrusted;
    private String currentProof;
    // Signed receipt of the last verified received result (kept across ready rearm).
    private String receivedReceiptProof;
    // True when the displayed verified result came from the trusted Ready receiver,
    // so its receipt export stays pinned in the card. Manual/Direct cards are unchanged.
    private boolean receivedReceiptPinned;
    // "Ready for files" one-tap trusted LAN receive: foreground-only, absolute 10 min window.
    private LinearLayout readyPanel;
    private LinearLayout readyIdleGroup;
    private Button readyButton;
    private TextView readyIdleHelperView;
    private LinearLayout readyActiveGroup;
    private TextView readyActiveStatusView;
    private TextView readyActiveHelperView;
    private final ReadyForFiles.Session readySession = new ReadyForFiles.Session();
    private boolean readyPendingStart;
    private boolean readyActivityStarted;
    private String readyLanFingerprint = "";
    // True while an auto-rearmed attempt owns the receiver and must keep the last verified result.
    private boolean activeReceivePreservesResults;
    // Safe receipt hash filename of the first file in the opt-in two-file Direct flow.
    private volatile String firstDirectProof;
    // Elapsed-realtime when the first receipt completed; used only for safe timing logs.
    private volatile long directFirstReceiptAtMs;
    private File pendingProof;
    private static final int REQUEST_FILE = 1001;
    private static final int REQUEST_LOCAL_NETWORK = 1002;
    private static final int REQUEST_SAVE_COPY = 1003;
    private static final int REQUEST_PAIR_SCAN = 1004;
    private static final int REQUEST_CAMERA_PERMISSION = 1005;
    private static final int REQUEST_NEARBY_WIFI_PERMISSION = 1006;
    private static final int COPY_BUFFER_BYTES = 64 * 1024;
    private static final long PROGRESS_POLL_MS = 250L;
    // Aligned with the native pairing budget (crates/ftx-jni PAIR_TOTAL_TIMEOUT = 30 s):
    // the user confirmation must resolve inside the same 30 s window from startPairing.
    private static final long PAIR_CONFIRM_TIMEOUT_MS = 30_000L;
    private static final long PAIR_TOTAL_BUDGET_MS = 30_000L;
    private static final long NEARBY_EXPIRY_SLACK_MS = 40L;
    private static final String PAIR_TIMEOUT_MESSAGE =
            "Pairing timed out — nothing was paired. Create a fresh QR code and try again.";
    private static final String CAMERA_PERMISSION = Manifest.permission.CAMERA;
    private static final int PERMISSION_ACTION_NONE = 0;
    private static final int PERMISSION_ACTION_SCAN = 1;
    private static final int PERMISSION_ACTION_RECEIVE = 2;
    private static final int PERMISSION_ACTION_SEND = 3;
    private static final int PERMISSION_ACTION_PAIR = 4;
    private static final int PERMISSION_ACTION_NEARBY = 5;
    private static final int PERMISSION_ACTION_HOST_PAIR = 6;
    private static final long OFFER_CONFIRM_TIMEOUT_MS = 30_000L;
    private static final int MAX_NEARBY_NAME_CHARS = 32;
    private static final String STATE_SELECTED_PIN = "fastshare.selectedPin";
    private static final String STATE_CONNECTION_MODE = "fastshare.connectionMode";
    private static final String STATE_CURRENT_MODE = "fastshare.currentMode";
    private static final String STATE_LAN_ADDRESS = "fastshare.lanAddress";
    private static final String LOCAL_NETWORK_PERMISSION = "android.permission.ACCESS_LOCAL_NETWORK";
    private static final String NEARBY_WIFI_PERMISSION = "android.permission.NEARBY_WIFI_DEVICES";
    private static final String ADB_SHELL_PACKAGE = "com.android.shell";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final ExecutorService prepareExecutor = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "fastshare-prepare");
        thread.setDaemon(true);
        return thread;
    });
    private final ExecutorService exportExecutor = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "fastshare-save-copy");
        thread.setDaemon(true);
        return thread;
    });
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private FastShareDiscovery discovery;
    // Opt-in Offline Wi-Fi (local-only hotspot). Owned for this Activity instance only.
    private OfflineHotspotController offlineHotspot;
    // Session-only offline routes learned from QR pairing on the current hotspot;
    // never written to prefs or substituted for saved LAN addresses.
    private final Map<String, OfflineRoute> offlineRoutes = new HashMap<>();
    private static final class OfflineRoute {
        final String host;
        final int port;

        OfflineRoute(String host, int port) {
            this.host = host;
            this.port = port;
        }
    }

    private static final int MODE_SEND = 0;
    private static final int MODE_RECEIVE = 1;
    private static final int STATUS_IDLE = 0;
    private static final int STATUS_ACTIVE = 1;
    private static final int STATUS_ERROR = 2;
    private static final String PIN_HELPER_DEFAULT = "Match all 64 characters with the other device.";
    private int currentMode = MODE_SEND;
    private boolean detailsExpanded;
    private String identityError;
    private boolean imeWasVisible;
    private boolean settlePaperOnResume;
    private boolean stoppingReceive;

    private LinearLayout rootLayout;
    private Button wifiBandStatusButton;
    private Dialog wifiBandDialog;
    private ConnectivityManager wifiBandConnectivity;
    private ConnectivityManager.NetworkCallback wifiBandNetworkCallback;
    private boolean wifiBandCallbackRegistered;
    private String lastWifiBandSignature = "";
    private Glyphs.SlowWifiWarningGlyph wifiBandWarningGlyph;
    private ScrollView mainScroll;
    private FrameLayout modeTrack;
    private View modePill;
    private ValueAnimator modePillAnimator;
    private FastShareUi.ModeTabView sendTab;
    private FastShareUi.ModeTabView receiveTab;
    private Button myKeyButton;

    // Transforming mint hero: empty chooser / receive illustration / selected file.
    private LinearLayout chooserCard;
    private FolderIllustrationView chooserIllustration;
    private LinearLayout chooserEmptyColumn;
    private TextView chooserTitleView;
    private TextView chooserSubtitleView;
    private LinearLayout chooserSelectedColumn;
    private TextView selectedNameView;
    private TextView selectedMetaView;
    private TextView selectedStateView;
    private Button changeFileButton;
    private Button removeButton;

    private LinearLayout sendFieldsSection;
    private EditText addressField;

    private LinearLayout fingerprintSection;
    private TextView pinLabelView;
    private Button pasteButton;
    private EditText pinField;
    private TextView pinHelperView;

    private LinearLayout receiveFieldsSection;
    private EditText portField;
    private EditText nameField;

    private LinearLayout receivedCard;
    private TextView receivedView;
    private TextView receivedVerifiedLabel;
    private LinearLayout receivedActionsBox;
    private SuccessCheckView successCheckView;
    private boolean receivedHasResult;
    private boolean receivedHasVerifiedResult;

    private LinearLayout detailsHeader;
    private Glyphs.ChevronGlyph detailsChevron;
    private LinearLayout detailsContent;
    private LinearLayout deviceNameGroup;
    private TextView logView;
    private final List<String> pendingLogLines = new ArrayList<>();
    private static final int MAX_PENDING_LOG_LINES = 300;

    private LinearLayout statusRow;
    private View statusGlyph;
    private TextView statusView;
    private Glyphs.WarningGlyph statusWarningGlyph;
    private String lastStatusMessage = "";
    private Button footerActionButton;

    // My key panel and explicit Copy action (created lazily when first opened).
    private TextView identityView;
    private Button copyFingerprintButton;
    private TextView keyCopyFeedbackView;
    private LinearLayout myKeyPanel;

    // Explicit LAN vs USB transport, remembered devices and pairing (UI thread).
    private TrustedPeers trustedPeers;
    private TrustedPeers.Peer selectedPeer;
    private String manualPinDraft = "";
    private int connectionMode = ConnectionMode.LAN;
    private TextView wifiChip;
    private TextView usbChip;
    private TextView directChip;
    private String lanAddressDraft = "";
    private LinearLayout deviceSection;
    private TextView deviceHeadingView;
    private Button findNearbyButton;
    private LinearLayout deviceCardsHost;
    // Receive nearby + standard Wi-Fi visibility: default off, bounded to 10 minutes.
    private LinearLayout visibilityPanel;
    private Button receiveNearbyButton;
    private TextView nearbyHelperView;
    private boolean visibleNearby;
    private long nearbyDeadlineMs;
    private boolean activeReceiveAdvertised;
    private int activeReceivePort = -1;
    private String activeReceiveName = "";
    private final Runnable nearbyVisibilityTimeout = () -> {
        if (readySession.isArmed()) {
            onReadyDeadlineReached();
            return;
        }
        if (visibleNearby) {
            if (listeningToTrusted && this.receiving) {
                if (NativeBridge.preparation()[0] == 0) stopReceiving();
                else disableNearbyVisibility(true, null);
                return;
            }
            disableNearbyVisibility(true, "Nearby visibility ended after 10 minutes — receiver is still listening only for your selected device.");
        }
    };
    /** Once-per-second remaining-time refresh while Ready for files is active. */
    private final Runnable readyTickRunnable = new Runnable() {
        @Override
        public void run() {
            if (!readySession.isArmed() || !readyActivityStarted || isFinishing() || isDestroyed()) {
                return;
            }
            long now = SystemClock.elapsedRealtime();
            if (!readySession.inWindow(now)) {
                onReadyDeadlineReached();
                return;
            }
            refreshReadyPanelUi();
            mainHandler.postDelayed(this, 1000L);
        }
    };
    // Explicit Find nearby refresh tracking (bounded up to 8 s, multiple results).
    private long scanStartedAtElapsedMs = -1L;
    private final Set<String> scanSeenKeys = new HashSet<>();
    private boolean scanMatchedSelected;
    private String scanMatchedName = "";
    private boolean activeReceiveOffline;
    private LinearLayout offlineStrip;
    private TextView offlineStripTitleView;
    private TextView offlineStripDetailView;
    private Button offlineShowButton;
    private Button offlineStopButton;
    private Button noRouterButton;
    private Dialog offlineConsentDialog;
    private Dialog offlineSetupDialog;
    private TextView offlineSsidValueView;
    private TextView offlinePassphraseValueView;
    private AlertDialog offlineGuideDialog;
    private boolean pendingOfflineRequest5Ghz;
    // Pairing flow origin: offline-hotspot QR pairing must never fall back to normal LAN.
    private boolean pairingFlowOffline;
    private int pairingFlowSessionId;
    private boolean pairingOffline;
    private int pairingOfflineSessionId;
    private String pairingOfflineLocalIp;
    private int pairingOfflinePrefix = -1;
    private final Runnable nearbyExpiryRunnable = () -> {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        refreshDeviceUi();
    };
    private String lastCardSignature = "";
    // Ephemeral "Find nearby" results: memory only, never persisted or trusted.
    private final NearbyPeers nearbyPeers = new NearbyPeers();
    private LinearLayout advancedHeader;
    private Glyphs.ChevronGlyph advancedChevron;
    private LinearLayout advancedContent;
    private boolean advancedExpanded;
    private TextView advancedIntroView;
    private Button manualModeButton;
    private Button manageSavedButton;
    private Button wifiDirectCheckButton;
    private Button directOptionsButton;
    private ColorBlindTheme.Mode colorBlindMode = ColorBlindTheme.Mode.DEFAULT;
    private ImageButton colorBlindButton;
    private PopupWindow colorBlindPopup;
    private BrandMarkView brandMarkView;
    private LinearLayout manualPinGroup;
    private LinearLayout savedPeerCard;
    private TextView savedPeerNameView;
    private TextView savedPeerAddressView;
    private TextView savedPeerKeyView;
    private TextView usbSendNote;
    private LinearLayout receivePortGroup;
    private TextView usbReceiveNote;
    private Dialog deviceDialog;
    private AlertDialog manualInvitationDialog;
    private EditText invitationField;
    private TextView invitationErrorView;
    private AlertDialog invitationConfirmDialog;
    private AlertDialog renameDialog;
    private AlertDialog forgetDialog;
    private AlertDialog rememberDialog;
    private AlertDialog nearbyPairDialog;
    private AlertDialog pairingGuideDialog;
    private AlertDialog wifiDirectCheckDialog;
    private WifiDirectReadinessProbe.LiveCheck wifiDirectLiveCheck;
    private int wifiDirectCheckGeneration;

    // Live progress panel: one fixed set of views, updated at most every 250 ms.
    private LinearLayout progressCard;
    private TransferPathView transferPathView;
    private TextView progressTitleView;
    private TextView progressPercentView;
    private TextView progressDetailView;
    private ProgressBar progressDeterminateBar;
    private ProgressBar progressIndeterminateBar;
    private Glyphs.WarningGlyph progressWarningGlyph;
    private boolean lastProgressTitleIsError;
    private final TransferProgressTracker progressTracker = new TransferProgressTracker();
    private final LocalCopyProgressTracker copyTracker = new LocalCopyProgressTracker();
    private int progressToken;
    private boolean regularTransferActive;
    private TransferProgressTracker.Snapshot lastTransferSnapshot;
    private String lastTransferStageNote = "";
    private boolean transferReceiving;
    private boolean transferUsb;
    private String activeTransferDestination = "";
    private boolean stagingProgressActive;
    private int stagingProgressToken;
    private volatile long stagingCopiedBytes;
    private volatile long stagingTotalBytes = -1L;

    // Incoming offer approval (NativeBridge.receiveApproved -> OfferConfirmation).
    private boolean offerActive;
    private boolean offerCancelled;
    private boolean offerResolved;
    private boolean offerDialogActive;
    private int offerGeneration;
    private int offerDialogGeneration;
    private long offerDeadlineMs;
    private String offerOutcomeMessage;
    private final Object offerLock = new Object();
    private CountDownLatch offerLatch;
    private boolean offerDecision;
    private AlertDialog offerDialog;
    private TextView offerTimeoutView;

    // Manual "Remember" candidates captured when a regular transfer starts.
    private boolean activeSendManualPin;
    private String activeSendPin;
    private String activeSendAddress;
    private boolean activeReceiveManualPin;
    private String activeReceivePin;
    private boolean activeReceiveUsb;

    // User-triggered local-network permission that resumes one operation on grant.
    private int pendingLocalNetworkAction = PERMISSION_ACTION_NONE;
    private PairInvitation pendingPairInvitation;
    private Target pendingSendTarget;
    private LocalStager.PreparedSource pendingSendSource;

    // Pairing (ftx://pair invitation -> NativeBridge.joinInvitation with explicit SAS confirm).
    private boolean pairingActive;
    private volatile boolean pairingCancelled;
    private boolean pairingConfirmed;
    private long pairingStartedAtMs;
    private long pairingDeadlineMs;
    private TextView pairingBudgetView;
    private int pairingGeneration;
    private String pairingCancelMessage;
    private PairInvitation pairingInvitation;
    private Dialog pairingDialog;
    private TextView pairingDialogTitle;
    private TextView pairingDialogState;
    private TextView pairingSasCaption;
    private TextView pairingSasView;
    private Button pairingConfirmButton;
    private Button pairingCancelButton;
    private final Object pairLock = new Object();
    private CountDownLatch pairConfirmLatch;
    private boolean pairConfirmDecision;

    // Android-to-Android host pairing on existing Wi-Fi (bounded 90 s QR).
    private boolean hostPairingActive;
    private int hostPairingGeneration;
    private Dialog hostQrDialog;
    private PairQrCodeView hostQrView;
    private TextView hostQrStatusView;
    private TextView hostQrCountdownView;
    private long hostQrDeadlineMs;
    private Dialog pairDeviceSheetDialog;
    private final Runnable hostQrCountdownTick = new Runnable() {
        @Override
        public void run() {
            if (!hostPairingActive || pairingCancelled || pairingConfirmed
                    || hostQrDialog == null) {
                return;
            }
            long remainingMs = hostQrDeadlineMs - SystemClock.elapsedRealtime();
            if (hostQrCountdownView != null) {
                setTextIfChanged(hostQrCountdownView,
                        HostInvitationSupport.countdownLabel(remainingMs));
            }
            if (HostInvitationSupport.expired(remainingMs)) {
                cancelHostPairing("Pairing QR code expired — nothing was paired.");
                return;
            }
            mainHandler.postDelayed(this, 500L);
        }
    };

    private String identityDir;
    private String journalPath;
    private WifiManager.WifiLock wifiLock;
    private int wifiLockMode = WifiLockPolicy.MODE_NONE;
    private PowerManager.WakeLock cpuLock;
    private String fingerprint = "";
    private volatile boolean receiving;
    private volatile boolean scanning;

    private boolean harnessAllowed;
    private boolean harnessActionsStarted;

    // Owned by the UI thread unless noted otherwise.
    private LocalStager.PreparedSource preparedSource;
    private Future<?> prepareFuture;
    private volatile int prepareGeneration;
    private boolean preparing;
    private String activeTransferName;
    private Dialog confirmDialog;
    private Dialog myKeyDialog;
    private boolean transferring;

    // Only files checked from the just-completed successful JNI receive result.
    // Owned by the UI thread. A new receive or a failure clears this list.
    private final List<ReceivedFiles.ExportFile> receivedExports = new ArrayList<>();
    private final List<String> receivedUnavailable = new ArrayList<>();
    private String receivedHeadline = "No received files yet.";
    private int receivedGeneration;
    private boolean savingReceived;
    private ReceivedFiles.ExportFile pendingSaveFile;

    private final Runnable scanTimeout = () -> {
        if (scanning) {
            stopScan(buildScanTimeoutMessage());
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        colorBlindMode = UiTheme.readColorBlindMode(this);
        UiTheme.applyPalette(colorBlindMode);
        discovery = new FastShareDiscovery(this);
        offlineHotspot = new OfflineHotspotController(this, offlineHotspotListener);
        trustedPeers = new TrustedPeers(new SharedPreferencesPeerStore(this));
        identityDir = new File(getFilesDir(), "identity").getAbsolutePath();
        journalPath = new File(getFilesDir(), "ftx.sqlite").getAbsolutePath();

        // Queue orphan cleanup before any preparation can be submitted so both
        // run in order on the single preparation thread.
        prepareExecutor.execute(() -> LocalStager.cleanupStale(getApplicationContext()));

        Intent intent = getIntent();
        boolean shareArrival = savedInstanceState == null && ShareIntentParser.isShareAction(intent);
        harnessAllowed = savedInstanceState == null && !shareArrival && isHarnessInvocation(intent);
        if (savedInstanceState != null) {
            int savedConnection = savedInstanceState.getInt(STATE_CONNECTION_MODE, ConnectionMode.LAN);
            if (ConnectionMode.isValid(savedConnection)) {
                connectionMode = savedConnection;
            }
            int savedModeValue = savedInstanceState.getInt(STATE_CURRENT_MODE, MODE_SEND);
            if (savedModeValue == MODE_SEND || savedModeValue == MODE_RECEIVE) {
                currentMode = savedModeValue;
            }
            String savedPin = savedInstanceState.getString(STATE_SELECTED_PIN);
            if (savedPin != null) {
                selectedPeer = trustedPeers.find(savedPin);
            }
            lanAddressDraft = savedInstanceState.getString(STATE_LAN_ADDRESS, "");
        }
        if (shareArrival) {
            currentMode = MODE_SEND;
        }
        if (harnessAllowed && intent != null
                && (intent.getBooleanExtra("receive", false) || intent.getBooleanExtra("advertise", false))) {
            currentMode = MODE_RECEIVE;
        }

        setContentView(buildUi());
        configureEdgeToEdge();
        if (savedInstanceState == null && harnessAllowed) {
            applyHarnessExtras(intent);
        }
        applyConnectionModeUi(savedInstanceState != null);
        if (savedInstanceState != null && selectedPeer != null && !selectedPeer.address.isEmpty()) {
            if (connectionMode == ConnectionMode.LAN) {
                addressField.setText(selectedPeer.address);
                lanAddressDraft = selectedPeer.address;
            } else {
                lanAddressDraft = selectedPeer.address;
            }
        }
        if (savedInstanceState == null) {
            restoreInitialSavedPeer();
        }
        applyModeUi(false);
        updatePreparedUi();
        updateReceivedUi();
        clearStatus();

        if (savedInstanceState == null && shareArrival) {
            harnessAllowed = false;
            acceptShareIntent(intent);
        }
        // ACCESS_LOCAL_NETWORK is requested only when the user triggers a LAN action
        // (Scan, Start receiving, Send now, Join & pair); never at startup or in USB mode.
        loadIdentity();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putInt(STATE_CONNECTION_MODE, connectionMode);
        outState.putInt(STATE_CURRENT_MODE, currentMode);
        outState.putString(STATE_SELECTED_PIN, selectedPeer == null ? null : selectedPeer.pin);
        String lanAddress = connectionMode == ConnectionMode.LAN
                ? (addressField == null ? "" : addressField.getText().toString())
                : lanAddressDraft;
        outState.putString(STATE_LAN_ADDRESS, lanAddress);
    }

    /** Android 17 edge-to-edge window with paper canvas behind system bars. */
    @SuppressWarnings("deprecation")
    private void configureEdgeToEdge() {
        Window window = getWindow();
        // PhoneWindow#getInsetsController() dereferences the decor view, which
        // does not exist until after setContentView(). Resolve the decor first
        // and use the decor's own controller so launch cannot NPE on Android 17.
        View decor = window.getDecorView();
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false);
            window.setStatusBarColor(Color.TRANSPARENT);
            window.setNavigationBarColor(Color.TRANSPARENT);
            window.setStatusBarContrastEnforced(false);
            window.setNavigationBarContrastEnforced(false);
            WindowInsetsController controller = decor == null ? null : decor.getWindowInsetsController();
            if (controller != null) {
                int appearance = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                        | WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS;
                controller.setSystemBarsAppearance(appearance, appearance);
                controller.setSystemBarsBehavior(
                        WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
            }
        } else {
            window.setStatusBarColor(FastShareUi.PAPER);
            window.setNavigationBarColor(FastShareUi.PAPER);
            if (decor != null) {
                decor.setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                        | View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
            }
        }
        if (Build.VERSION.SDK_INT >= 28) {
            WindowManager.LayoutParams attributes = window.getAttributes();
            attributes.layoutInDisplayCutoutMode =
                    WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
            window.setAttributes(attributes);
        }
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE
                | WindowManager.LayoutParams.SOFT_INPUT_STATE_UNSPECIFIED);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        // Harness extras are accepted only from the initial launch record, where
        // getLaunchedFromPackage() is authoritative. Never re-arm them for an
        // intent delivered to an existing instance.
        harnessAllowed = false;
        if (ShareIntentParser.isShareAction(intent)) {
            if (currentMode != MODE_SEND) {
                if (isModeSwitchBlocked()) {
                    status(modeSwitchBlockedReason() + " Share not accepted.");
                    toast("Finish the current operation first");
                    return;
                }
                setMode(MODE_SEND, false);
            }
            acceptShareIntent(intent);
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        readyActivityStarted = true;
        refreshReadyPanelUi();
    }

    @Override
    protected void onResume() {
        super.onResume();
        stationResumed = true;
        if (pendingStation && stationAllowed()) {
            pendingStation = false;
            startStationCheck();
        }
        if (transferPathView != null) {
            transferPathView.setAppActive(true);
        }
        registerWifiBandCallback();
        refreshWifiBandUi();
        if (settlePaperOnResume) {
            settlePaperOnResume = false;
            resetHeroScaleOnly();
            if (chooserIllustration != null) {
                chooserIllustration.animatePaperLift(0f, Motion.PAPER_SETTLE_MS, true);
            }
        }
        // Re-evaluate nearby hints against the current Wi-Fi subnet and expiry
        // when returning to the screen, so no stale "Seen nearby" badge lingers.
        refreshDeviceUi();
    }

    // ---------------------------------------------------------------------
    // Native Astra UI construction (second pass: minimalist, playful motion)
    // ---------------------------------------------------------------------

    private ViewGroup buildUi() {
        rootLayout = new LinearLayout(this);
        rootLayout.setOrientation(LinearLayout.VERTICAL);
        rootLayout.setBackgroundColor(FastShareUi.PAPER);
        UiTheme.tagBackground(rootLayout, UiTheme.Bg.PAPER);
        rootLayout.setLayoutParams(new ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        if (Build.VERSION.SDK_INT >= 30) {
            rootLayout.setOnApplyWindowInsetsListener((view, insets) -> {
                int mask = WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout()
                        | WindowInsets.Type.ime();
                android.graphics.Insets bars = insets.getInsets(mask);
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
                boolean imeVisible = insets.isVisible(WindowInsets.Type.ime());
                if (imeVisible && !imeWasVisible) {
                    view.post(this::ensureFocusedFieldVisible);
                }
                imeWasVisible = imeVisible;
                return insets;
            });
        }

        rootLayout.addView(buildHeader(), new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        modeTrack = buildModeSwitch();
        LinearLayout.LayoutParams trackLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48));
        trackLp.setMargins(dp(20), dp(12), dp(20), 0);
        rootLayout.addView(modeTrack, trackLp);

        // Band details on the left and compact Wi-Fi / USB choices on the right
        // share one responsive row instead of two stacked rows.
        LinearLayout.LayoutParams connectionLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        connectionLp.setMargins(dp(20), dp(8), dp(20), 0);
        rootLayout.addView(buildConnectionRow(), connectionLp);

        mainScroll = new ScrollView(this);
        mainScroll.setFillViewport(true);
        mainScroll.setClipToPadding(false);
        mainScroll.setBackgroundColor(FastShareUi.PAPER);
        UiTheme.tagBackground(mainScroll, UiTheme.Bg.PAPER);
        mainScroll.setVerticalScrollBarEnabled(false);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(12), dp(20), dp(12));
        mainScroll.addView(content, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        rootLayout.addView(mainScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        // Prominent one-tap trusted receive stays at the top of the main screen,
        // before the file chooser, in both Send and Receive modes.
        addContentSection(content, buildReadyPanel());
        addContentSection(content, buildChooserCard());
        addContentSection(content, buildProgressCard());
        addContentSection(content, buildOfflineStrip());
        addContentSection(content, buildDeviceSection());
        addContentSection(content, buildVisibilityPanel());
        addContentSection(content, buildAdvancedSection());
        addContentSection(content, buildReceivedCard());
        LinearLayout.LayoutParams detailsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        detailsLp.bottomMargin = dp(4);
        content.addView(buildDetailsSection(), detailsLp);

        rootLayout.addView(buildBottomBar(), new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        if (Build.VERSION.SDK_INT >= 30) {
            rootLayout.requestApplyInsets();
        }
        return rootLayout;
    }

    private void ensureFocusedFieldVisible() {
        if (mainScroll == null) {
            return;
        }
        View focused = getCurrentFocus();
        if (focused == null) {
            return;
        }
        boolean inside = false;
        ViewParent parent = focused.getParent();
        while (parent != null) {
            if (parent == mainScroll) {
                inside = true;
                break;
            }
            if (!(parent instanceof View)) {
                break;
            }
            parent = parent.getParent();
        }
        if (!inside) {
            return;
        }
        Rect rect = new Rect();
        focused.getDrawingRect(rect);
        mainScroll.offsetDescendantRectToMyCoords(focused, rect);
        int viewport = mainScroll.getHeight();
        if (viewport <= 0) {
            return;
        }
        int margin = dp(16);
        int delta = 0;
        if (rect.bottom > viewport - margin) {
            delta = rect.bottom - (viewport - margin);
        } else if (rect.top < margin) {
            delta = rect.top - margin;
        }
        if (delta != 0) {
            if (Motion.enabled()) {
                mainScroll.smoothScrollBy(0, delta);
            } else {
                mainScroll.scrollBy(0, delta);
            }
        }
    }

    private void addContentSection(LinearLayout parent, View child) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        params.bottomMargin = dp(16);
        parent.addView(child, params);
    }

    private ViewGroup buildHeader() {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setBackgroundColor(FastShareUi.PAPER);
        UiTheme.tagBackground(header, UiTheme.Bg.PAPER);

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(16), dp(2), dp(6), dp(2));
        row.setMinimumHeight(dp(54));

        brandMarkView = new BrandMarkView(this);
        row.addView(brandMarkView, new LinearLayout.LayoutParams(dp(32), dp(32)));

        TextView wordmark = FastShareUi.textView(this, "FastShare", 19.5f,
                FastShareUi.INK, FastShareUi.bold());
        wordmark.setLetterSpacing(-0.025f);
        wordmark.setSingleLine(true);
        wordmark.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams wordLp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        wordLp.leftMargin = dp(8);
        row.addView(wordmark, wordLp);

        colorBlindButton = new ImageButton(this);
        colorBlindButton.setImageDrawable(new Glyphs.ContrastGlyph(this));
        colorBlindButton.setScaleType(ImageView.ScaleType.CENTER);
        colorBlindButton.setBackground(FastShareUi.quietButtonBackground(this));
        UiTheme.tagBackground(colorBlindButton, UiTheme.Bg.QUIET_HEADER);
        colorBlindButton.setPadding(dp(12), dp(12), dp(12), dp(12));
        colorBlindButton.setMinimumWidth(dp(48));
        colorBlindButton.setMinimumHeight(dp(48));
        colorBlindButton.setElevation(0f);
        colorBlindButton.setStateListAnimator(null);
        colorBlindButton.setContentDescription(ColorBlindTheme.contentDescription(colorBlindMode));
        colorBlindButton.setTooltipText(ColorBlindTheme.SWITCH_LABEL);
        colorBlindButton.setClickable(true);
        colorBlindButton.setFocusable(true);
        colorBlindButton.setOnClickListener(v -> showColorBlindPopup());
        Motion.attachPressFeedback(colorBlindButton, Motion.PRESS_SCALE);
        LinearLayout.LayoutParams cbLp = new LinearLayout.LayoutParams(dp(48), dp(48));
        cbLp.rightMargin = dp(2);
        row.addView(colorBlindButton, cbLp);

        myKeyButton = FastShareUi.keyButton(this, "My key");
        myKeyButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        myKeyButton.setPadding(dp(8), dp(8), dp(8), dp(8));
        myKeyButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                new Glyphs.KeyGlyph(this), null, null, null);
        myKeyButton.setCompoundDrawablePadding(dp(5));
        myKeyButton.setContentDescription("My key");
        myKeyButton.setOnClickListener(v -> showMyKeyDialog());
        row.addView(myKeyButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        header.addView(row, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        View underline = new View(this);
        underline.setBackgroundColor(FastShareUi.RULE);
        UiTheme.tagBackground(underline, UiTheme.Bg.RULE_LINE);
        header.addView(underline, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(1))));
        return header;
    }

    private FrameLayout buildModeSwitch() {
        FrameLayout track = new FrameLayout(this);
        track.setBackground(FastShareUi.roundRect(this, FastShareUi.WHITE, 16f, 1f, FastShareUi.RULE));
        UiTheme.tagBackground(track, UiTheme.Bg.MODE_TRACK);
        track.setElevation(dp(2));
        track.setClipChildren(false);
        track.setClipToPadding(false);

        modePill = new View(this);
        modePill.setBackground(FastShareUi.roundRect(this, FastShareUi.MINT, 13f, 1f, FastShareUi.BORDER_SELECTED));
        UiTheme.tagBackground(modePill, UiTheme.Bg.MODE_PILL);
        modePill.setElevation(0f);
        // Keep the pill strictly behind the sibling tab row; elevation on a
        // FrameLayout child would hoist it above the tabs and cover their text.
        modePill.setElevation(0f);
        modePill.setTranslationZ(0f);
        FrameLayout.LayoutParams pillLp = new FrameLayout.LayoutParams(0, 0);
        pillLp.gravity = Gravity.TOP | Gravity.START;
        track.addView(modePill, pillLp);

        LinearLayout tabRow = new LinearLayout(this);
        tabRow.setOrientation(LinearLayout.HORIZONTAL);
        sendTab = new FastShareUi.ModeTabView(this, "Send", false);
        receiveTab = new FastShareUi.ModeTabView(this, "Receive", true);
        sendTab.setContentDescription("Send");
        receiveTab.setContentDescription("Receive");
        sendTab.setOnClickListener(v -> setMode(MODE_SEND, true));
        receiveTab.setOnClickListener(v -> setMode(MODE_RECEIVE, true));
        tabRow.addView(sendTab, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.MATCH_PARENT, 1f));
        tabRow.addView(receiveTab, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.MATCH_PARENT, 1f));
        track.addView(tabRow, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        track.addOnLayoutChangeListener((v, left, top, right, bottom, oldLeft, oldTop, oldRight, oldBottom) -> {
            if ((right - left) != (oldRight - oldLeft) || (bottom - top) != (oldBottom - oldTop)) {
                positionModePill(false);
            }
        });
        return track;
    }

    /**
     * One compact header row: tappable Wi-Fi band details on the left, compact
     * Wi-Fi (LAN), USB cable or Direct (Wi-Fi Direct) choices on the right.
     * None is a fallback for another. The band button wraps to two lines on
     * narrow screens or large fonts so neither it nor the chips are clipped.
     */
    private ViewGroup buildConnectionRow() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(48));

        wifiBandStatusButton = FastShareUi.secondaryButton(this, "Wi-Fi · Band unknown");
        wifiBandStatusButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        // No line cap or ellipsis: long warnings or large font scales wrap fully.
        wifiBandStatusButton.setSingleLine(false);
        wifiBandStatusButton.setEllipsize(null);
        wifiBandStatusButton.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        wifiBandStatusButton.setMinHeight(dp(48));
        wifiBandStatusButton.setMinimumHeight(dp(48));
        wifiBandStatusButton.setMinWidth(0);
        wifiBandStatusButton.setMinimumWidth(0);
        wifiBandStatusButton.setPadding(dp(10), dp(4), dp(10), dp(4));
        wifiBandStatusButton.setContentDescription(
                "Wi-Fi band unknown. Tap for Wi-Fi band and capability details.");
        wifiBandStatusButton.setOnClickListener(v -> showWifiBandDetailsDialog());
        wifiBandStatusButton.setVisibility(View.GONE);
        FrameLayout bandSlot = new FrameLayout(this);
        bandSlot.addView(wifiBandStatusButton, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER_VERTICAL));
        android.content.res.Configuration config = getResources().getConfiguration();
        boolean compact = config.screenWidthDp < 490 * Math.max(1f, config.fontScale);
        if (!compact) row.addView(bandSlot, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        wifiChip = FastShareUi.connectionChip(this, "Wi-Fi");
        wifiChip.setCompoundDrawablesRelativeWithIntrinsicBounds(
                new Glyphs.WifiGlyph(this), null, null, null);
        wifiChip.setContentDescription("Wi-Fi connection");
        wifiChip.setOnClickListener(v -> setConnectionMode(ConnectionMode.LAN, true));
        row.addView(wifiChip, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        usbChip = FastShareUi.connectionChip(this, "USB");
        usbChip.setCompoundDrawablesRelativeWithIntrinsicBounds(
                new Glyphs.UsbGlyph(this), null, null, null);
        usbChip.setContentDescription("USB connection");
        usbChip.setOnClickListener(v -> setConnectionMode(ConnectionMode.USB, true));
        LinearLayout.LayoutParams usbLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        usbLp.leftMargin = dp(6);
        row.addView(usbChip, usbLp);
        directChip = FastShareUi.connectionChip(this, "Wi-Fi Direct");
        directChip.setCompoundDrawablesRelativeWithIntrinsicBounds(
                new Glyphs.DirectGlyph(this), null, null, null);
        directChip.setContentDescription("Wi-Fi Direct connection");
        directChip.setOnClickListener(v -> setConnectionMode(ConnectionMode.DIRECT, true));
        LinearLayout.LayoutParams directLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        directLp.leftMargin = dp(6);
        row.addView(directChip, directLp);
        if (compact) {
            for (TextView chip : new TextView[] {wifiChip, usbChip, directChip}) {
                LinearLayout.LayoutParams lp = (LinearLayout.LayoutParams) chip.getLayoutParams();
                lp.width = 0;
                lp.weight = chip == directChip ? 1.45f : 1f;
                chip.setSingleLine(false);
                chip.setEllipsize(null);
                chip.setPadding(dp(6), dp(6), dp(6), dp(6));
                if (config.screenWidthDp < 355 || config.fontScale > 1.15f) {
                    chip.setCompoundDrawablesRelative(null, null, null, null);
                }
            }
            LinearLayout stack = new LinearLayout(this);
            stack.setOrientation(LinearLayout.VERTICAL);
            stack.addView(row, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            stack.addView(bandSlot, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            return stack;
        }
        return row;
    }


    // ---------------------------------------------------------------------
    // Compact Wi-Fi band status + small details dialog (public metadata only)
    // ---------------------------------------------------------------------

    private void registerWifiBandCallback() {
        if (wifiBandCallbackRegistered) {
            return;
        }
        try {
            if (wifiBandConnectivity == null) {
                wifiBandConnectivity = (ConnectivityManager) getSystemService(
                        CONNECTIVITY_SERVICE);
            }
            if (wifiBandConnectivity == null) {
                return;
            }
            if (wifiBandNetworkCallback == null) {
                wifiBandNetworkCallback = new ConnectivityManager.NetworkCallback() {
                    @Override
                    public void onAvailable(Network network) {
                        postRefreshWifiBandUi();
                    }

                    @Override
                    public void onCapabilitiesChanged(Network network,
                                                      NetworkCapabilities capabilities) {
                        if (capabilities != null
                                && capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                            postRefreshWifiBandUi();
                        }
                    }

                    @Override
                    public void onLinkPropertiesChanged(Network network,
                                                        LinkProperties properties) {
                        postRefreshWifiBandUi();
                    }

                    @Override
                    public void onLost(Network network) {
                        postRefreshWifiBandUi();
                    }

                    @Override
                    public void onUnavailable() {
                        postRefreshWifiBandUi();
                    }
                };
            }
            NetworkRequest request = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .build();
            wifiBandConnectivity.registerNetworkCallback(request, wifiBandNetworkCallback);
            wifiBandCallbackRegistered = true;
        } catch (RuntimeException ignored) {
            // Status still refreshes on resume/theme changes if callbacks are unavailable.
        }
    }

    private void unregisterWifiBandCallback() {
        if (!wifiBandCallbackRegistered) {
            return;
        }
        wifiBandCallbackRegistered = false;
        try {
            if (wifiBandConnectivity != null && wifiBandNetworkCallback != null) {
                wifiBandConnectivity.unregisterNetworkCallback(wifiBandNetworkCallback);
            }
        } catch (RuntimeException ignored) {
            // Already unregistered or binder unavailable.
        }
    }

    private void postRefreshWifiBandUi() {
        runOnUiThread(() -> {
            if (!isFinishing() && !isDestroyed()) {
                refreshWifiBandUi();
                // Any Wi-Fi network/link change while Ready for files is active
                // disarms the ready session and stops an idle trusted listener.
                enforceReadyNetworkGuard();
            }
        });
    }

    /** Compact top status for normal Wi-Fi Send/Receive; hidden in USB/Offline. */
    private void refreshWifiBandUi() {
        if (wifiBandStatusButton == null) {
            return;
        }
        boolean normalWifi = connectionMode == ConnectionMode.LAN && !offlineSessionBusy();
        int visibility = normalWifi ? View.VISIBLE : View.GONE;
        if (wifiBandStatusButton.getVisibility() != visibility) {
            wifiBandStatusButton.setVisibility(visibility);
        }
        if (!normalWifi) {
            lastWifiBandSignature = "";
            return;
        }
        WifiBandStatus.Facts facts = WifiBandProbe.read(this);
        boolean warning = WifiBandStatus.showsWarning(facts);
        String text = WifiBandStatus.chipText(facts);
        String description = WifiBandStatus.accessibilityLabel(facts);
        String signature = facts.frequencyMhz + "|" + facts.connected + "|"
                + facts.supported24 + "|" + facts.supported5 + "|"
                + facts.supported6 + "|" + facts.staApSupported + "|"
                + warning + "|" + text + "|" + description + "|"
                + FastShareUi.colorBlindMode + "|" + FastShareUi.WARNING_BG + "|"
                + FastShareUi.WARNING_TEXT + "|" + FastShareUi.PRIMARY;
        if (signature.equals(lastWifiBandSignature)) {
            return;
        }
        setTextIfChanged(wifiBandStatusButton, text);
        wifiBandStatusButton.setContentDescription(description);
        if (warning) {
            if (wifiBandWarningGlyph == null) {
                wifiBandWarningGlyph = new Glyphs.SlowWifiWarningGlyph(this);
            }
            wifiBandStatusButton.setBackground(FastShareUi.warningChipBackground(this));
            UiTheme.setTextSlot(wifiBandStatusButton, UiTheme.TextSlot.WARNING,
                    FastShareUi.WARNING_TEXT);
            wifiBandStatusButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    wifiBandWarningGlyph, null, null, null);
            wifiBandStatusButton.setCompoundDrawablePadding(dp(5));
            wifiBandStatusButton.setPadding(dp(8), dp(3), dp(10), dp(3));
        } else {
            wifiBandStatusButton.setBackground(FastShareUi.secondaryButtonBackground(this));
            wifiBandStatusButton.setTextColor(FastShareUi.secondaryButtonTextColors(
                    FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED));
            UiTheme.setButtonStyle(wifiBandStatusButton, UiTheme.Style.SECONDARY);
            UiTheme.clearTextSlot(wifiBandStatusButton);
            wifiBandStatusButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    null, null, null, null);
            wifiBandStatusButton.setPadding(dp(10), dp(4), dp(10), dp(4));
        }
        wifiBandStatusButton.refreshDrawableState();
        lastWifiBandSignature = signature;
    }

    private void dismissWifiBandDialog() {
        Dialog dialog = wifiBandDialog;
        wifiBandDialog = null;
        dismissDialogSafely(dialog);
    }

    private void showWifiBandDetailsDialog() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        dismissWifiBandDialog();
        WifiBandStatus.Facts facts = WifiBandProbe.read(this);
        FrameLayout outer = new FrameLayout(this);
        int pad = dp(20);
        outer.setPadding(pad, pad, pad, pad);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(FastShareUi.dialogPanelBackground(this));
        panel.setPadding(dp(20), dp(18), dp(20), dp(16));
        panel.addView(FastShareUi.textView(this, "Wi-Fi band details", 20f,
                        FastShareUi.INK, FastShareUi.medium()),
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView body = FastShareUi.textView(this, WifiBandStatus.detailsMessage(facts), 13f,
                FastShareUi.INK, FastShareUi.sans());
        body.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams bodyLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bodyLp.topMargin = dp(10);
        panel.addView(body, bodyLp);
        Button ok = FastShareUi.primaryButton(this, "OK");
        ok.setContentDescription("Close Wi-Fi band details");
        LinearLayout.LayoutParams okLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        okLp.topMargin = dp(14);
        panel.addView(ok, okLp);
        outer.addView(panel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(outer);
        dialog.setOnDismissListener(d -> {
            if (wifiBandDialog == d) {
                wifiBandDialog = null;
            }
        });
        ok.setOnClickListener(v -> dialog.dismiss());
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT);
            window.setGravity(Gravity.CENTER);
        }
        wifiBandDialog = dialog;
        dialog.show();
    }

    // ---------------------------------------------------------------------
    // Progress panel: one fixed, reusable set of views (no per-tick rebuilds)
    // ---------------------------------------------------------------------

    private ViewGroup buildProgressCard() {
        progressCard = new LinearLayout(this);
        progressCard.setOrientation(LinearLayout.VERTICAL);
        progressCard.setBackground(FastShareUi.whiteCardBackground(this));
        UiTheme.tagBackground(progressCard, UiTheme.Bg.WHITE_CARD);
        progressCard.setPadding(dp(18), dp(16), dp(18), dp(16));
        progressCard.setElevation(0f);
        progressCard.setVisibility(View.GONE);

        transferPathView = new TransferPathView(this);
        progressCard.addView(transferPathView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(92)));

        LinearLayout topRow = new LinearLayout(this);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);
        progressTitleView = FastShareUi.textView(this, "", 14.5f,
                FastShareUi.INK, FastShareUi.medium());
        progressTitleView.setSingleLine(true);
        progressTitleView.setEllipsize(TextUtils.TruncateAt.END);
        topRow.addView(progressTitleView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        progressPercentView = FastShareUi.textView(this, "", 28f,
                FastShareUi.PRIMARY, FastShareUi.monoMedium());
        progressPercentView.setGravity(Gravity.END);
        progressPercentView.setVisibility(View.GONE);
        LinearLayout.LayoutParams percentLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        percentLp.leftMargin = dp(12);
        topRow.addView(progressPercentView, percentLp);
        LinearLayout.LayoutParams topLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        topLp.topMargin = dp(2);
        progressCard.addView(topRow, topLp);

        FrameLayout barFrame = new FrameLayout(this);
        progressDeterminateBar = new ProgressBar(this, null,
                android.R.attr.progressBarStyleHorizontal);
        progressDeterminateBar.setMax(1000);
        progressDeterminateBar.setProgress(0);
        progressDeterminateBar.setProgressTintList(ColorStateList.valueOf(FastShareUi.PRIMARY));
        progressDeterminateBar.setProgressBackgroundTintList(
                ColorStateList.valueOf(FastShareUi.TRACK));
        progressDeterminateBar.setVisibility(View.GONE);
        barFrame.addView(progressDeterminateBar, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(8), Gravity.CENTER_VERTICAL));

        progressIndeterminateBar = new ProgressBar(this, null,
                android.R.attr.progressBarStyleHorizontal);
        progressIndeterminateBar.setIndeterminate(true);
        progressIndeterminateBar.setIndeterminateTintList(
                ColorStateList.valueOf(FastShareUi.PRIMARY));
        barFrame.addView(progressIndeterminateBar, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(8), Gravity.CENTER_VERTICAL));
        LinearLayout.LayoutParams barLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(8));
        barLp.topMargin = dp(14);
        progressCard.addView(barFrame, barLp);

        progressDetailView = FastShareUi.textView(this, "", 12.5f,
                FastShareUi.MUTED, FastShareUi.sans());
        progressDetailView.setLineSpacing(dp(1), 1.08f);
        LinearLayout.LayoutParams detailLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        detailLp.topMargin = dp(10);
        progressCard.addView(progressDetailView, detailLp);
        return progressCard;
    }

    private static void setTextIfChanged(TextView view, CharSequence text) {
        if (view == null) {
            return;
        }
        CharSequence current = view.getText();
        if (current == null ? text == null : current.toString().contentEquals(text == null ? "" : text)) {
            return;
        }
        view.setText(text);
    }

    private void renderProgressPanel(String title, String percentText, boolean showPercent,
                                     boolean determinate, int barMax, int barProgress,
                                     String detail, int titleColor) {
        if (progressCard == null) {
            return;
        }
        if (progressCard.getVisibility() != View.VISIBLE) {
            progressCard.setVisibility(View.VISIBLE);
            Motion.fadeTranslateIn(progressCard, dp(Motion.MODE_CONTENT_OFFSET_DP));
        }
        setTextIfChanged(progressTitleView, title);
        lastProgressTitleIsError = titleColor == FastShareUi.DESTRUCTIVE;
        UiTheme.setTextColor(progressTitleView, titleColor);
        updateProgressDecorations();
        if (showPercent) {
            if (progressPercentView.getVisibility() != View.VISIBLE) {
                progressPercentView.setVisibility(View.VISIBLE);
            }
            setTextIfChanged(progressPercentView, percentText);
        } else if (progressPercentView.getVisibility() != View.GONE) {
            progressPercentView.setVisibility(View.GONE);
        }
        if (determinate) {
            if (progressDeterminateBar.getVisibility() != View.VISIBLE) {
                progressDeterminateBar.setVisibility(View.VISIBLE);
            }
            if (progressIndeterminateBar.getVisibility() != View.GONE) {
                progressIndeterminateBar.setVisibility(View.GONE);
            }
            if (progressDeterminateBar.getMax() != barMax) {
                progressDeterminateBar.setMax(barMax);
            }
            if (progressDeterminateBar.getProgress() != barProgress) {
                progressDeterminateBar.setProgress(barProgress, Motion.enabled());
            }
        } else if (barProgress < 0) {
            if (progressDeterminateBar.getVisibility() != View.GONE) {
                progressDeterminateBar.setVisibility(View.GONE);
            }
            if (progressIndeterminateBar.getVisibility() != View.GONE) {
                progressIndeterminateBar.setVisibility(View.GONE);
            }
        } else {
            if (progressDeterminateBar.getVisibility() != View.GONE) {
                progressDeterminateBar.setVisibility(View.GONE);
            }
            if (progressIndeterminateBar.getVisibility() != View.VISIBLE) {
                progressIndeterminateBar.setVisibility(View.VISIBLE);
            }
        }
        setTextIfChanged(progressDetailView, detail);
    }

    private void hideProgressCard() {
        if (progressCard == null) {
            return;
        }
        updateTransferMotion(TransferMotion.hidden());
        progressCard.animate().cancel();
        progressCard.setAlpha(1f);
        progressCard.setTranslationY(0f);
        if (progressCard.getVisibility() != View.GONE) {
            progressCard.setVisibility(View.GONE);
        }
    }

    private void updateTransferMotion(TransferMotion.State state) {
        if (transferPathView != null) {
            transferPathView.setState(state);
        }
    }

    private void scrollToTopSoon() {
        if (mainScroll != null) {
            mainScroll.post(() -> mainScroll.smoothScrollTo(0, 0));
        }
    }

    // ---------------------------------------------------------------------
    // Live transfer progress: progress() + preparation() polled every 250 ms
    // ---------------------------------------------------------------------

    private void startRegularTransferProgress(boolean receiving, boolean usb, String destination) {
        regularTransferActive = true;
        transferReceiving = receiving;
        transferUsb = usb;
        activeTransferDestination = destination == null ? "" : destination;
        lastTransferStageNote = "";
        progressTracker.reset();
        final int token = ++progressToken;
        // Immediate first frame so the panel never shows a blank or stale state
        // while the worker thread is still starting the native call.
        TransferProgressTracker.Snapshot initial = progressTracker.update(
                0, 0, false, 0, 0, receiving, System.nanoTime());
        if (token == progressToken) {
            lastTransferSnapshot = initial;
            renderTransferSnapshot(initial);
        }
        scrollToTopSoon();
        mainHandler.removeCallbacks(progressPoll);
        mainHandler.postDelayed(progressPoll, PROGRESS_POLL_MS);
    }

    private void finishRegularTransferProgress() {
        regularTransferActive = false;
        progressToken++;
        mainHandler.removeCallbacks(progressPoll);
        progressTracker.reset();
        lastTransferSnapshot = null;
    }

    /** Re-renders the last polled stage (for example when the offer dialog opens or closes). */
    private void rerenderTransferSnapshot() {
        if (regularTransferActive && lastTransferSnapshot != null) {
            renderTransferSnapshot(lastTransferSnapshot);
        }
    }

    /**
     * Keeps the hero's secondary line in step with the real stage (once per
     * stage change, never per poll tick) so it cannot stay on "waiting for
     * receiver" after the connection is established.
     */
    private void updateTransferStageNote(String note) {
        if (note == null || note.equals(lastTransferStageNote)) {
            return;
        }
        lastTransferStageNote = note;
        if (currentMode == MODE_SEND && selectedStateView != null) {
            setTextIfChanged(selectedStateView, note);
        }
    }

    private final Runnable progressPoll = new Runnable() {
        @Override
        public void run() {
            if (!regularTransferActive) {
                return;
            }
            final int token = progressToken;
            long done = 0;
            long total = 0;
            boolean authenticated = false;
            long hashed = 0;
            long hashTotal = 0;
            try {
                // Both JNI polls are documented as cheap and never block on I/O.
                long[] bytes = NativeBridge.progress();
                if (bytes != null && bytes.length >= 2) {
                    done = bytes[0];
                    total = bytes[1];
                }
                long[] prep = NativeBridge.preparation();
                if (prep != null && prep.length >= 3) {
                    authenticated = prep[0] == 1;
                    hashed = prep[1];
                    hashTotal = prep[2];
                }
            } catch (Throwable ignored) {
                // A polling hiccup must never crash or freeze the UI.
            }
            if (!regularTransferActive || token != progressToken || isFinishing() || isDestroyed()) {
                return;
            }
            TransferProgressTracker.Snapshot snapshot = progressTracker.update(
                    done, total, authenticated, hashed, hashTotal, transferReceiving,
                    System.nanoTime());
            lastTransferSnapshot = snapshot;
            renderTransferSnapshot(snapshot);
            mainHandler.postDelayed(this, PROGRESS_POLL_MS);
        }
    };

    private void renderTransferSnapshot(TransferProgressTracker.Snapshot snapshot) {
        boolean receive = transferReceiving;
        boolean usb = transferUsb;
        boolean pcWording = usb || activeReceiveOffline;
        String deviceWord = pcWording ? "PC" : "device";
        updateTransferMotion(TransferMotion.fromSnapshot(snapshot, receive));
        switch (snapshot.stage) {
            case CONNECTING:
                updateTransferStageNote(receive
                        ? "Receiving — waiting for the " + (pcWording ? "PC" : "other device") + " to connect…"
                        : "Sending — connecting…");
                if (receive) {
                    String targetName = listeningToTrusted ? "a trusted device" : selectedPeer == null ? "the paired sender" : selectedPeer.name;
                    String detail;
                    if (usb) {
                        detail = "Listening on 127.0.0.1:9440 over USB — waiting for "
                                + (selectedPeer == null ? "the paired PC" : selectedPeer.name)
                                + " to connect…";
                    } else if (directReceiver != null) {
                        detail = "Waiting for " + targetName + " on Wi-Fi Direct…";
                    } else if (activeReceiveOffline) {
                        detail = "Listening on Offline Wi-Fi (" + activeTransferDestination
                                + ") — waiting for "
                                + (selectedPeer == null ? "the paired PC" : selectedPeer.name)
                                + " to connect…";
                    } else {
                        detail = "Listening on " + activeTransferDestination
                                + (activeReceiveAdvertised
                                        ? " — visible nearby; waiting for " + targetName + " to connect…"
                                        : " — not shown nearby; waiting for " + targetName + " to connect…");
                    }
                    renderProgressPanel("Waiting for sender", "", false, false, 0, 0,
                            detail, FastShareUi.INK);
                } else {
                    String target = usb
                            ? "the PC over USB (" + ConnectionMode.usbAddress() + ")"
                            : (activeTransferDestination.isEmpty()
                                    ? "the device" : activeTransferDestination);
                    renderProgressPanel("Connecting", "", false, false, 0, 0,
                            "Connecting to " + target + "…", FastShareUi.INK);
                }
                break;
            case CHECKING:
                updateTransferStageNote("Connected — checking file…");
                if (receive) {
                    renderProgressPanel("Connected · Waiting for file", "", false, false, 0, 0,
                            "The " + deviceWord + " is connected. Waiting for the file to start arriving…",
                            FastShareUi.INK);
                } else if (snapshot.checkingKnown) {
                    boolean checked = snapshot.hashedBytes >= snapshot.hashTotalBytes;
                    String detail = checked
                            ? "File checked (" + formatBytes(snapshot.hashTotalBytes)
                                    + ") — starting to send…"
                            : "Checking file — " + formatBytes(snapshot.hashedBytes) + " of "
                                    + formatBytes(snapshot.hashTotalBytes) + " hashed";
                    renderProgressPanel("Connected · Checking file",
                            snapshot.checkingPercent + "%", true, true, 1000,
                            snapshot.checkingPermille, detail, FastShareUi.INK);
                } else {
                    renderProgressPanel("Connected · Checking file", "", false, false, 0, 0,
                            "Connected securely — preparing the file to send…", FastShareUi.INK);
                }
                break;
            case AWAITING:
                if (receive) {
                    updateTransferStageNote("Connected — waiting for file…");
                    String detail = offerDialogActive
                            ? "Incoming offer on screen — accept or decline it to continue."
                            : "The " + deviceWord + " is connected. Waiting for the sender to start sending the file…";
                    renderProgressPanel("Connected · Waiting for file", "", false, false, 0, 0,
                            detail, FastShareUi.INK);
                } else {
                    // Sender checking completed (hashed >= total) and no payload yet.
                    updateTransferStageNote("Connected — waiting for receiver…");
                    renderProgressPanel("Waiting for receiver", "", false, false, 0, 0,
                            "Connected — file checked. Waiting for the receiver to accept the file…",
                            FastShareUi.INK);
                }
                break;
            case TRANSFERRING: {
                updateTransferStageNote(receive ? "Connected — receiving…" : "Connected — sending…");
                String title = receive ? "Connected · Receiving" : "Connected · Sending";
                String waiting = receive ? "waiting for the sender…" : "waiting for the receiver…";
                boolean determinate = snapshot.byteTotalKnown;
                String percent = determinate ? snapshot.bytePercent + "%" : "";
                StringBuilder detail = new StringBuilder();
                if (determinate) {
                    detail.append(formatBytes(snapshot.doneBytes)).append(" of ")
                            .append(formatBytes(snapshot.totalBytes));
                } else {
                    detail.append(formatBytes(snapshot.doneBytes))
                            .append(receive ? " received" : " sent");
                }
                if (snapshot.stalled) {
                    // Never show a stale speed or ETA while bytes are not moving.
                    detail.append(" · ").append(waiting);
                } else if (snapshot.hasRate) {
                    detail.append(" · ").append(RateMeter.formatRate(snapshot.bytesPerSecond));
                    if (snapshot.hasEta) {
                        detail.append(" · ").append(RateMeter.formatEta(snapshot.etaSeconds))
                                .append(" left");
                    }
                }
                renderProgressPanel(title, percent, determinate, determinate, 1000,
                        snapshot.bytePermille, detail.toString(), FastShareUi.INK);
                break;
            }
            case FINALIZING:
                updateTransferStageNote("Finalizing — waiting for confirmation…");
                renderProgressPanel("Finalizing", "", false, false, 0, 0,
                        receive
                                ? "Verifying and saving the received file — waiting for authenticated confirmation…"
                                : "Waiting for the receiver to verify and confirm the file — not complete yet…",
                        FastShareUi.INK);
                break;
            default:
                break;
        }
    }

    /** Keeps a failure visible in the panel; bars are hidden and nothing claims success. */
    private void showProgressFailure(String detail) {
        finishRegularTransferProgress();
        updateTransferMotion(TransferMotion.failed(transferReceiving));
        String message = detail == null ? "" : detail.trim();
        if (message.isEmpty()) {
            message = "The transfer did not complete.";
        }
        if (message.length() > 180) {
            message = message.substring(0, 180) + "…";
        }
        renderProgressPanel("Transfer failed", "", false, false, 0, -1, message,
                FastShareUi.DESTRUCTIVE);
    }

    /** Explicit partial completion when the first opted-in Direct file stays saved but the second fails. */
    private void showPartialCompletion(String detail) {
        finishRegularTransferProgress();
        updateTransferMotion(TransferMotion.failed(true));
        String message = detail == null ? "" : detail.trim();
        if (message.isEmpty()) {
            message = "Partial completion: the first file was saved, but the second file failed.";
        }
        if (message.length() > 240) {
            message = message.substring(0, 240) + ".";
        }
        renderProgressPanel("Partial completion", "", false, false, 0, -1, message,
                FastShareUi.DESTRUCTIVE);
    }

    // ---------------------------------------------------------------------
    // Local staging copy progress (actual copied bytes from LocalStager)
    // ---------------------------------------------------------------------

    private void startStagingProgress() {
        stagingProgressActive = true;
        final int token = ++stagingProgressToken;
        copyTracker.reset();
        LocalCopyProgressTracker.Snapshot initial =
                copyTracker.update(0, -1, System.nanoTime());
        if (token == stagingProgressToken) {
            renderStagingSnapshot(initial);
        }
        scrollToTopSoon();
        mainHandler.removeCallbacks(stagingPoll);
        mainHandler.postDelayed(stagingPoll, PROGRESS_POLL_MS);
    }

    private void stopStagingProgress() {
        stagingProgressActive = false;
        stagingProgressToken++;
        mainHandler.removeCallbacks(stagingPoll);
        copyTracker.reset();
    }

    private final Runnable stagingPoll = new Runnable() {
        @Override
        public void run() {
            if (!stagingProgressActive) {
                return;
            }
            final int token = stagingProgressToken;
            LocalCopyProgressTracker.Snapshot snapshot = copyTracker.update(
                    stagingCopiedBytes, stagingTotalBytes, System.nanoTime());
            if (!stagingProgressActive || token != stagingProgressToken
                    || isFinishing() || isDestroyed()) {
                return;
            }
            renderStagingSnapshot(snapshot);
            mainHandler.postDelayed(this, PROGRESS_POLL_MS);
        }
    };

    private void renderStagingSnapshot(LocalCopyProgressTracker.Snapshot snapshot) {
        updateTransferMotion(TransferMotion.fromStagingSnapshot(snapshot));
        StringBuilder detail = new StringBuilder("Preparing file — ");
        if (snapshot.totalKnown) {
            detail.append(formatBytes(snapshot.copiedBytes)).append(" of ")
                    .append(formatBytes(snapshot.totalBytes));
        } else {
            detail.append(formatBytes(snapshot.copiedBytes)).append(" copied");
        }
        if (snapshot.stalled) {
            detail.append(" · waiting for the storage provider…");
        } else if (snapshot.hasRate) {
            detail.append(" · ").append(RateMeter.formatRate(snapshot.bytesPerSecond));
            if (snapshot.hasEta) {
                detail.append(" · ").append(RateMeter.formatEta(snapshot.etaSeconds)).append(" left");
            }
        }
        if (snapshot.totalKnown) {
            renderProgressPanel("Preparing file", snapshot.percent + "%", true, true, 1000,
                    snapshot.permille, detail.toString(), FastShareUi.INK);
        } else {
            renderProgressPanel("Preparing file", "", false, false, 0, 0,
                    detail.toString(), FastShareUi.INK);
        }
    }

    // ---------------------------------------------------------------------
    // Device selector (remembered devices; Pair PC; never from advertisements)
    // ---------------------------------------------------------------------

    private ViewGroup buildDeviceSection() {
        deviceSection = new LinearLayout(this);
        deviceSection.setOrientation(LinearLayout.VERTICAL);

        LinearLayout headerRow = new LinearLayout(this);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);
        deviceHeadingView = FastShareUi.textView(this, "Send to", 19f,
                FastShareUi.INK, FastShareUi.medium());
        headerRow.addView(deviceHeadingView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        noRouterButton = FastShareUi.quietButton(this, "No router?",
                FastShareUi.MUTED, FastShareUi.PRIMARY);
        noRouterButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        noRouterButton.setContentDescription("No router? Use Offline Wi-Fi with a local-only hotspot");
        noRouterButton.setOnClickListener(v -> onNoRouterClicked());
        noRouterButton.setVisibility(View.GONE);
        LinearLayout.LayoutParams noRouterLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        noRouterLp.rightMargin = dp(2);
        headerRow.addView(noRouterButton, noRouterLp);
        findNearbyButton = FastShareUi.quietButton(this, "Find nearby",
                FastShareUi.MUTED, FastShareUi.PRIMARY);
        findNearbyButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        findNearbyButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                new Glyphs.ScanGlyph(this), null, null, null);
        findNearbyButton.setContentDescription("Find nearby devices on Wi-Fi");
        findNearbyButton.setOnClickListener(v -> toggleScan());
        headerRow.addView(findNearbyButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        deviceSection.addView(headerRow);

        deviceCardsHost = new LinearLayout(this);
        deviceCardsHost.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams cardsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cardsLp.topMargin = dp(10);
        deviceSection.addView(deviceCardsHost, cardsLp);
        directReceiveButton = FastShareUi.quietButton(this, "Receive via Wi-Fi Direct",
                FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED);
        directReceiveButton.setOnClickListener(v -> reviewDirectReceive());
        directReceiveButton.setVisibility(View.GONE);
        deviceSection.addView(directReceiveButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        // Direct mode keeps the advanced diagnostic/two-file dialog separately
        // reachable; the normal Direct receive footer starts simple mode.
        directOptionsButton = FastShareUi.quietButton(this, "More options",
                FastShareUi.MUTED, FastShareUi.PRIMARY);
        directOptionsButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        directOptionsButton.setContentDescription(
                "Wi-Fi Direct options: diagnostic roles, two-file reuse and idle group cleanup");
        directOptionsButton.setOnClickListener(v -> reviewDirectReceive());
        directOptionsButton.setVisibility(View.GONE);
        headerRow.addView(directOptionsButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return deviceSection;
    }

    // ---------------------------------------------------------------------
    // "Ready for files": one-tap trusted-device LAN receive (foreground, 10 min)
    // ---------------------------------------------------------------------

    private ViewGroup buildReadyPanel() {
        readyPanel = new LinearLayout(this);
        readyPanel.setOrientation(LinearLayout.VERTICAL);
        readyPanel.setBackground(FastShareUi.whiteCardBackground(this));
        UiTheme.tagBackground(readyPanel, UiTheme.Bg.WHITE_CARD);
        readyPanel.setPadding(dp(14), dp(12), dp(14), dp(12));
        readyPanel.setVisibility(View.GONE);

        readyIdleGroup = new LinearLayout(this);
        readyIdleGroup.setOrientation(LinearLayout.VERTICAL);
        readyButton = FastShareUi.primaryButton(this, ReadyForFiles.IDLE_LABEL);
        readyButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        readyButton.setContentDescription(ReadyForFiles.IDLE_DESCRIPTION);
        readyButton.setOnClickListener(v -> onReadyForFilesClicked());
        readyIdleGroup.addView(readyButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        readyIdleHelperView = FastShareUi.helper(this, ReadyForFiles.IDLE_HELPER);
        readyIdleHelperView.setLineSpacing(dp(1), 1.06f);
        LinearLayout.LayoutParams idleHintLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        idleHintLp.topMargin = dp(6);
        readyIdleGroup.addView(readyIdleHelperView, idleHintLp);
        readyPanel.addView(readyIdleGroup, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // Active state: a clear countdown leads the panel and the single Stop
        // action lives in the always-reachable footer (no duplicate Stop here).
        readyActiveGroup = new LinearLayout(this);
        readyActiveGroup.setOrientation(LinearLayout.VERTICAL);
        readyActiveGroup.setVisibility(View.GONE);
        readyActiveStatusView = FastShareUi.textView(this,
                ReadyForFiles.activeStatus(ReadyForFiles.WINDOW_MS),
                19f, FastShareUi.PRIMARY, FastShareUi.medium());
        readyActiveStatusView.setLineSpacing(dp(1), 1.05f);
        readyActiveGroup.addView(readyActiveStatusView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        readyActiveHelperView = FastShareUi.helper(this, ReadyForFiles.ACTIVE_HELPER);
        readyActiveHelperView.setLineSpacing(dp(1), 1.06f);
        LinearLayout.LayoutParams activeHintLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        activeHintLp.topMargin = dp(6);
        readyActiveGroup.addView(readyActiveHelperView, activeHintLp);
        readyPanel.addView(readyActiveGroup, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return readyPanel;
    }

    /** True while any send/receive/save/pair/scan/stage operation makes one-tap ready ineligible. */
    private boolean readyBusyForOneTap() {
        return receiving || stoppingReceive || transferring || preparing || savingReceived
                || pairingActive || scanning || offlineStarting() || directReceiver != null
                || preparedSource != null || isFinishing() || isDestroyed();
    }

    private boolean readyIdleEligible() {
        return ReadyForFiles.eligible(
                readyActivityStarted && !isFinishing() && !isDestroyed(),
                connectionMode == ConnectionMode.LAN,
                offlineSessionBusy() || isOfflineActive(),
                trustedPeers != null && trustedPeers.size() > 0,
                readyBusyForOneTap());
    }

    private void refreshReadyPanelUi() {
        if (readyPanel == null || readyIdleGroup == null || readyActiveGroup == null) {
            return;
        }
        long now = SystemClock.elapsedRealtime();
        boolean armed = readySession.isArmed();
        boolean show = armed || readyIdleEligible();
        int visibility = show ? View.VISIBLE : View.GONE;
        if (readyPanel.getVisibility() != visibility) {
            readyPanel.setVisibility(visibility);
        }
        if (!show) {
            return;
        }
        if (armed) {
            if (readyIdleGroup.getVisibility() != View.GONE) {
                readyIdleGroup.setVisibility(View.GONE);
            }
            if (readyActiveGroup.getVisibility() != View.VISIBLE) {
                readyActiveGroup.setVisibility(View.VISIBLE);
            }
            long remaining = readySession.remainingMs(now);
            if (readyActiveStatusView != null) {
                setTextIfChanged(readyActiveStatusView, ReadyForFiles.activeStatus(remaining));
                String spoken = "Ready for files. " + ReadyForFiles.remainingPhrase(remaining)
                        + ". " + ReadyForFiles.ACTIVE_HELPER;
                CharSequence previous = readyActiveStatusView.getContentDescription();
                if (previous == null || !spoken.contentEquals(previous.toString())) {
                    readyActiveStatusView.setContentDescription(spoken);
                }
            }
            if (readyActiveHelperView != null) {
                setTextIfChanged(readyActiveHelperView, ReadyForFiles.ACTIVE_HELPER);
            }
        } else {
            if (readyActiveGroup.getVisibility() != View.GONE) {
                readyActiveGroup.setVisibility(View.GONE);
            }
            if (readyIdleGroup.getVisibility() != View.VISIBLE) {
                readyIdleGroup.setVisibility(View.VISIBLE);
            }
            if (readyButton != null) {
                setTextIfChanged(readyButton, ReadyForFiles.IDLE_LABEL);
                readyButton.setContentDescription(ReadyForFiles.IDLE_DESCRIPTION);
                boolean enabled = !readyPendingStart && pendingLocalNetworkAction == PERMISSION_ACTION_NONE;
                if (readyButton.isEnabled() != enabled) {
                    readyButton.setEnabled(enabled);
                }
            }
            if (readyIdleHelperView != null) {
                setTextIfChanged(readyIdleHelperView, ReadyForFiles.IDLE_HELPER);
            }
        }
    }

    private void onReadyForFilesClicked() {
        if (isFinishing() || isDestroyed() || !readyActivityStarted) {
            return;
        }
        if (readySession.isArmed()) {
            stopReadyForFiles(true);
            return;
        }
        if (pendingLocalNetworkAction != PERMISSION_ACTION_NONE || readyPendingStart) {
            return;
        }
        if (connectionMode != ConnectionMode.LAN || offlineSessionBusy() || isOfflineActive()) {
            status("Ready for files works on standard Wi-Fi only.");
            return;
        }
        if (trustedPeers == null || trustedPeers.size() == 0) {
            status("Pair a device first to get ready for files.");
            return;
        }
        if (isModeSwitchBlocked() || hasPreparedWork() || savingReceived || pairingActive
                || scanning || offlineStarting() || directReceiver != null) {
            status("Finish the current activity before getting ready for files.");
            return;
        }
        // One tap: no sender choice and no extra review; Receive opens automatically.
        setMode(MODE_RECEIVE, true);
        if (currentMode != MODE_RECEIVE) {
            return;
        }
        if (scanning) {
            stopScan(null);
        }
        readyPendingStart = true;
        requestLocalNetworkFor(PERMISSION_ANY_TRUSTED, null, null, null);
        if (pendingLocalNetworkAction != PERMISSION_ANY_TRUSTED && !readySession.isArmed()) {
            // Permission was already granted (action ran synchronously and failed), or
            // no prompt is pending: never leave the tap half-armed.
            readyPendingStart = false;
        }
        refreshReadyPanelUi();
    }

    private void startReadyForFilesSession() {
        readyPendingStart = false;
        if (!readyIdleEligible()) {
            status("Ready for files did not start. Check Wi-Fi and try again.");
            refreshReadyPanelUi();
            return;
        }
        readySession.arm(SystemClock.elapsedRealtime());
        readyLanFingerprint = currentWifiLanFingerprint();
        // A fresh opt-in window keeps any previous verified result/receipt exportable.
        boolean keepPriorVerified = receivedHasVerifiedResult;
        visibleNearby = true;
        startReceivingInternal(true, true, null, keepPriorVerified, false);
        if (!receiving) {
            visibleNearby = false;
            activeReceivePreservesResults = false;
            disarmReadyStateOnly();
            mainHandler.removeCallbacks(nearbyVisibilityTimeout);
            mainHandler.removeCallbacks(readyTickRunnable);
            refreshDeviceUi();
            return;
        }
        scheduleReadyTick();
        refreshDeviceUi();
    }

    private void scheduleReadyTick() {
        mainHandler.removeCallbacks(readyTickRunnable);
        if (readySession.isArmed()) {
            mainHandler.post(readyTickRunnable);
        }
    }

    /** Clears ready-session flags/timers without touching the active receiver. */
    private void disarmReadyStateOnly() {
        readyPendingStart = false;
        if (readySession.isArmed()) {
            readySession.disarm();
        }
        readyLanFingerprint = "";
        mainHandler.removeCallbacks(readyTickRunnable);
    }

    /** Explicit stop/background/mode/network disarm; an authenticated transfer may finish. */
    private void stopReadyForFiles(boolean userInitiated) {
        boolean was = readySession.isArmed();
        boolean pending = readyPendingStart;
        disarmReadyStateOnly();
        mainHandler.removeCallbacks(nearbyVisibilityTimeout);
        nearbyDeadlineMs = 0L;
        boolean trustedReceiver = receiving && listeningToTrusted && !activeReceiveUsb && !activeReceiveOffline;
        boolean transferActive = trustedReceiver && !stoppingReceive
                && (offerDialogActive || NativeBridge.preparation()[0] != 0);
        if (trustedReceiver && !stoppingReceive) {
            if (transferActive) {
                disableNearbyVisibility(true, null);
                if (userInitiated) {
                    status("Ready for files stopped — the current transfer can finish.");
                }
            } else {
                stopReceiving();
                if (userInitiated) {
                    // finishReceive reports this after the native stop completes.
                    offerOutcomeMessage = "Ready for files stopped — no new file was received.";
                    status(offerOutcomeMessage);
                }
            }
        } else {
            disableNearbyVisibility(true, null);
            if (userInitiated && (was || pending)) {
                status("Ready for files stopped.");
            }
        }
        refreshDeviceUi();
    }

    /** Deadline reached: disarm; stop only when no authenticated transfer is in progress. */
    private void onReadyDeadlineReached() {
        long now = SystemClock.elapsedRealtime();
        if (readySession.isArmed() && readySession.inWindow(now)) {
            armNearbyVisibilityDeadline();
            return;
        }
        boolean trustedReceiver = receiving && listeningToTrusted && !activeReceiveUsb && !activeReceiveOffline;
        boolean transferActive = trustedReceiver && !stoppingReceive
                && (offerDialogActive || NativeBridge.preparation()[0] != 0);
        disarmReadyStateOnly();
        mainHandler.removeCallbacks(nearbyVisibilityTimeout);
        nearbyDeadlineMs = 0L;
        if (trustedReceiver && !stoppingReceive && transferActive) {
            disableNearbyVisibility(true, null);
            status("Ready for files ended after 10 minutes — the current transfer can finish; no new files will be accepted afterwards.");
        } else if (trustedReceiver && !stoppingReceive) {
            stopReceiving();
            offerOutcomeMessage = "Ready for files ended after 10 minutes. Tap Ready for files to start a new 10-minute window.";
            status(offerOutcomeMessage);
        } else {
            disableNearbyVisibility(true, null);
            status("Ready for files ended after 10 minutes.");
        }
        refreshDeviceUi();
    }

    /** After a failed/declined/stopped attempt: disarm ready mode and refresh both panels. */
    private void disarmReadyAfterAttempt() {
        activeReceivePreservesResults = false;
        disarmReadyStateOnly();
        mainHandler.removeCallbacks(nearbyVisibilityTimeout);
        nearbyDeadlineMs = 0L;
        refreshDeviceUi();
    }

    /** Rearms the same trusted LAN receiver with the original absolute deadline; never auto-accepts. */
    private boolean rearmReadyAfterVerifiedDelivery() {
        long now = SystemClock.elapsedRealtime();
        if (!readySession.canRearm(now)) {
            disarmReadyAfterAttempt();
            return false;
        }
        boolean networkMoved = ReadyForFiles.networkChanged(readyLanFingerprint, currentWifiLanFingerprint());
        if (networkMoved || !readyActivityStarted || isFinishing() || isDestroyed()
                || connectionMode != ConnectionMode.LAN || isOfflineActive() || offlineSessionBusy()
                || trustedPeers == null || trustedPeers.size() == 0
                || preparedSource != null || preparing || transferring || pairingActive) {
            disarmReadyAfterAttempt();
            if (networkMoved) {
                status("Ready for files stopped — Wi-Fi network changed.");
            }
            return false;
        }
        visibleNearby = true;
        startReceivingInternal(true, true, null, true, true);
        if (!receiving) {
            visibleNearby = false;
            disarmReadyAfterAttempt();
            return false;
        }
        scheduleReadyTick();
        return true;
    }

    /** Wi-Fi LAN fingerprint used only to detect network changes during ready mode. */
    private String currentWifiLanFingerprint() {
        try {
            ConnectivityManager connectivity = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (connectivity == null) {
                return "";
            }
            java.util.List<String> networks = new java.util.ArrayList<>();
            for (Network network : connectivity.getAllNetworks()) {
                NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
                if (capabilities == null
                        || !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        || !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    continue;
                }
                LinkProperties properties = connectivity.getLinkProperties(network);
                if (properties == null) {
                    continue;
                }
                for (LinkAddress linkAddress : properties.getLinkAddresses()) {
                    InetAddress address = linkAddress.getAddress();
                    if (address instanceof Inet4Address && !address.isLoopbackAddress()) {
                        networks.add(network.getNetworkHandle() + ":" + address.getHostAddress()
                                + "/" + linkAddress.getPrefixLength());
                        break;
                    }
                }
            }
            java.util.Collections.sort(networks);
            return String.join(";", networks);
        } catch (RuntimeException ignored) {
            return "";
        }
    }

    private void enforceReadyNetworkGuard() {
        if (!readySession.isArmed() || isFinishing() || isDestroyed()) {
            return;
        }
        String current = currentWifiLanFingerprint();
        if (ReadyForFiles.networkChanged(readyLanFingerprint, current)) {
            stopReadyForFiles(false);
            status("Ready for files stopped — Wi-Fi network changed.");
        }
    }

    /**
     * One-tap "Receive nearby": shown only in Receive mode on standard Wi-Fi.
     * Visible for up to 10 minutes, anyone on Wi-Fi can see this phone's name,
     * only the selected saved PC can send, and every offer still asks.
     */
    private ViewGroup buildVisibilityPanel() {
        visibilityPanel = new LinearLayout(this);
        visibilityPanel.setOrientation(LinearLayout.VERTICAL);
        visibilityPanel.setBackground(FastShareUi.whiteCardBackground(this));
        UiTheme.tagBackground(visibilityPanel, UiTheme.Bg.WHITE_CARD);
        visibilityPanel.setPadding(dp(16), dp(14), dp(16), dp(14));
        visibilityPanel.setVisibility(View.GONE);

        receiveNearbyButton = FastShareUi.primaryButton(this, NearbyPolicy.RECEIVE_NEARBY_LABEL);
        receiveNearbyButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15.5f);
        receiveNearbyButton.setContentDescription(
                "Receive nearby on standard Wi-Fi, visible for up to 10 minutes");
        receiveNearbyButton.setOnClickListener(v -> onReceiveNearbyClicked());
        visibilityPanel.addView(receiveNearbyButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        nearbyHelperView = FastShareUi.helper(this, NearbyPolicy.receiveNearbyHelper(null));
        nearbyHelperView.setLineSpacing(dp(1), 1.08f);
        LinearLayout.LayoutParams hintLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hintLp.topMargin = dp(8);
        visibilityPanel.addView(nearbyHelperView, hintLp);
        return visibilityPanel;
    }

    /** Hidden in Send mode, USB mode and Offline Wi-Fi; nearby state is session-only. */
    private void refreshVisibilityPanelUi() {
        if (visibilityPanel == null) {
            return;
        }
        boolean showOnReceiveWifi = currentMode == MODE_RECEIVE
                && connectionMode == ConnectionMode.LAN && !offlineSessionBusy()
                && !readySession.isArmed()
                && !(listeningToTrusted && receiving);
        int visibility = showOnReceiveWifi ? View.VISIBLE : View.GONE;
        if (visibilityPanel.getVisibility() != visibility) {
            visibilityPanel.setVisibility(visibility);
        }
        boolean active = visibleNearby && (activeReceiveAdvertised || nearbyDeadlineMs > 0L);
        if (receiveNearbyButton != null) {
            setTextIfChanged(receiveNearbyButton, active
                    ? NearbyPolicy.STOP_NEARBY_LABEL : NearbyPolicy.RECEIVE_NEARBY_LABEL);
            receiveNearbyButton.setContentDescription(active
                    ? (listeningToTrusted ? "Stop nearby listening" : "Stop nearby visibility. Receiver keeps listening only for your selected saved device.")
                    : "Receive nearby on standard Wi-Fi, visible for up to 10 minutes; every offer still asks.");
            applyReceiveNearbyButtonStyle(active);
            boolean idleBlocked = pairingActive || savingReceived || preparing || transferring
                    || offlineStarting();
            boolean enabled = active || !idleBlocked;
            if (receiveNearbyButton.isEnabled() != enabled) {
                receiveNearbyButton.setEnabled(enabled);
            }
        }
        if (nearbyHelperView != null) {
            String selectedName = selectedPeer == null ? null : selectedPeer.name;
            String helper;
            if (active && listeningToTrusted) {
                helper = "Visible to nearby devices. Only trusted devices can offer files. Accept each transfer.";
            } else if (active && selectedName != null) {
                String phoneName = nameField == null || nameField.getText() == null
                        ? "" : sanitize(nameField.getText().toString());
                helper = "Visible on this Wi-Fi as " + phoneName
                        + " for up to 10 minutes. Anyone on this Wi-Fi can see this phone's name; only "
                        + selectedName + " can send, and every offer still asks you.";
            } else {
                helper = NearbyPolicy.receiveNearbyHelper(selectedName);
            }
            setTextIfChanged(nearbyHelperView, helper);
        }
    }

    private void applyReceiveNearbyButtonStyle(boolean active) {
        if (receiveNearbyButton == null) {
            return;
        }
        if (active) {
            receiveNearbyButton.setBackground(FastShareUi.secondaryButtonBackground(this));
            receiveNearbyButton.setTextColor(FastShareUi.secondaryButtonTextColors(
                    FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED));
            UiTheme.setButtonStyle(receiveNearbyButton, UiTheme.Style.SECONDARY);
        } else {
            receiveNearbyButton.setBackground(FastShareUi.primaryButtonBackground(this));
            receiveNearbyButton.setTextColor(FastShareUi.primaryButtonTextColors());
            UiTheme.setButtonStyle(receiveNearbyButton, UiTheme.Style.PRIMARY);
        }
        receiveNearbyButton.refreshDrawableState();
    }

    private void onReceiveNearbyClicked() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (currentMode != MODE_RECEIVE || connectionMode != ConnectionMode.LAN
                || offlineSessionBusy()) {
            status("Receive nearby works on standard Wi-Fi only.");
            return;
        }
        if (listeningToTrusted && receiving && !readySession.isArmed()) {
            status("Ready for files is stopped — wait for the current transfer to finish.");
            return;
        }
        if (visibleNearby && (activeReceiveAdvertised || nearbyDeadlineMs > 0L)) {
            if (listeningToTrusted && receiving) {
                if (NativeBridge.preparation()[0] == 0) stopReceiving();
                else disableNearbyVisibility(true, null);
                return;
            }
            disableNearbyVisibility(true,
                    "Nearby visibility off — receiver is still listening only for your selected device.");
            return;
        }
        if (selectedPeer == null) {
            if (trustedPeers != null && trustedPeers.size() == 0) {
                status("Pair a device first to receive nearby.");
                onPairPcClicked();
            } else {
                status("Choose a saved device under Receive from first — only a selected saved device can send.");
            }
            return;
        }
        if (receiving) {
            if (activeReceiveUsb || activeReceiveOffline) {
                status("Receive nearby works on standard Wi-Fi only.");
                return;
            }
            startNearbyAdvertisingForActiveReceive();
            return;
        }
        if (pairingActive || savingReceived || preparing || transferring || offlineStarting()) {
            status("Finish the current activity before starting Receive nearby.");
            return;
        }
        if (scanning) {
            stopScan(null);
        }
        requestLocalNetworkFor(PERMISSION_ACTION_NEARBY, null, null, null);
    }

    /** Permission-gated one-tap start: pinned GUI receive + bounded advertisement. */
    private void startReceiveNearbyNow() {
        if (currentMode != MODE_RECEIVE || connectionMode != ConnectionMode.LAN
                || offlineSessionBusy()) {
            return;
        }
        if (selectedPeer == null) {
            refreshVisibilityPanelUi();
            return;
        }
        if (receiving) {
            startNearbyAdvertisingForActiveReceive();
            return;
        }
        visibleNearby = true;
        startReceivingInternal(true);
        if (!receiving) {
            visibleNearby = false;
            nearbyDeadlineMs = 0L;
            mainHandler.removeCallbacks(nearbyVisibilityTimeout);
            refreshVisibilityPanelUi();
            return;
        }
        refreshVisibilityPanelUi();
    }

    /** Turn visibility on for an already running standard-Wi-Fi pinned receiver. */
    private void startNearbyAdvertisingForActiveReceive() {
        if (!receiving || activeReceiveUsb || activeReceiveOffline) {
            status("Receive nearby works on standard Wi-Fi only.");
            return;
        }
        if (selectedPeer == null) {
            status("Choose a saved device under Receive from first — only a selected saved device can send.");
            return;
        }
        if (activeReceiveAdvertised) {
            armNearbyVisibilityDeadline();
            refreshVisibilityPanelUi();
            return;
        }
        if (activeReceivePort < 1 || activeReceivePort > 65535) {
            status("Receive nearby unavailable — stop and start receiving again.");
            return;
        }
        String displayName = activeReceiveName == null || activeReceiveName.isEmpty()
                ? (nameField == null || nameField.getText() == null
                        ? "" : sanitize(nameField.getText().toString()))
                : activeReceiveName;
        try {
            discovery.advertise(displayName, activeReceivePort,
                    fingerprint == null || fingerprint.isEmpty() ? null : fingerprint,
                    advertiseListener);
        } catch (RuntimeException error) {
            handleNearbyAdvertiseFailure(describeNearbyAdvertiseError(error));
            return;
        }
        activeReceiveName = displayName;
        activeReceiveAdvertised = true;
        visibleNearby = true;
        armNearbyVisibilityDeadline();
        refreshVisibilityPanelUi();
        updateFooterAction();
        status("Receive nearby on — visible as " + displayName
                + " on this Wi-Fi for up to 10 minutes. Only " + selectedPeer.name
                + " can send; every offer asks.");
    }

    private void armNearbyVisibilityDeadline() {
        mainHandler.removeCallbacks(nearbyVisibilityTimeout);
        long now = SystemClock.elapsedRealtime();
        if (readySession.isArmed()) {
            // Ready for files keeps the ORIGINAL absolute deadline across rearms.
            nearbyDeadlineMs = readySession.deadlineMs();
        } else {
            nearbyDeadlineMs = now + NearbyPolicy.RECEIVE_NEARBY_BUDGET_MS;
        }
        long delay = Math.max(0L, nearbyDeadlineMs - now);
        mainHandler.postDelayed(nearbyVisibilityTimeout, delay);
    }

    /**
     * Ends only the nearby visibility layer; a running pinned receiver or active
     * authentication/transfer is never interrupted or restarted.
     */
    private void disableNearbyVisibility(boolean stopAdvertising, String message) {
        mainHandler.removeCallbacks(nearbyVisibilityTimeout);
        nearbyDeadlineMs = 0L;
        boolean was = visibleNearby || activeReceiveAdvertised;
        visibleNearby = false;
        activeReceiveAdvertised = false;
        if (stopAdvertising && discovery != null) {
            try {
                discovery.stopAdvertising();
            } catch (RuntimeException ignored) {
                // Already stopped or unavailable.
            }
        }
        refreshVisibilityPanelUi();
        updateFooterAction();
        if (was && message != null && !transferring) {
            status(message);
        }
    }

    private void clearNearbySessionState() {
        mainHandler.removeCallbacks(nearbyVisibilityTimeout);
        nearbyDeadlineMs = 0L;
        visibleNearby = false;
        activeReceiveAdvertised = false;
        activeReceivePort = -1;
        activeReceiveName = "";
        refreshVisibilityPanelUi();
    }

    private static String describeNearbyAdvertiseError(RuntimeException error) {
        String message = error == null ? null : error.getMessage();
        if (error instanceof IllegalStateException
                && message != null && message.contains("Wi-Fi")) {
            return "standard Wi-Fi is not connected";
        }
        if (message != null && !message.trim().isEmpty()) {
            return message.trim();
        }
        return error == null ? "the nearby listener could not start" : error.getClass().getSimpleName();
    }

    /** Async NSD registration failure while nearby ready is on: guide and stop visibility only. */
    private void handleNearbyAdvertiseFailure(String reason) {
        boolean wasVisible = visibleNearby || activeReceiveAdvertised;
        if (listeningToTrusted && receiving && wasVisible) {
            if (NativeBridge.preparation()[0] == 0) stopReceiving();
            else disableNearbyVisibility(true, null);
            status("Nearby discovery stopped. " + reason);
            return;
        }
        mainHandler.removeCallbacks(nearbyVisibilityTimeout);
        nearbyDeadlineMs = 0L;
        visibleNearby = false;
        activeReceiveAdvertised = false;
        if (discovery != null) {
            try {
                discovery.stopAdvertising();
            } catch (RuntimeException ignored) {
                // Already stopped or unavailable.
            }
        }
        refreshVisibilityPanelUi();
        updateFooterAction();
        log("nearby advertise failed: " + reason);
        if (wasVisible) {
            status("Receive nearby unavailable — " + reason
                    + ". Standard Wi-Fi is required; the receiver is still listening only for your selected saved device.");
        }
    }

    // ---------------------------------------------------------------------
    // Opt-in Offline Wi-Fi (no router): explicit local-only hotspot session
    // ---------------------------------------------------------------------

    /** Active-session strip: state text plus Show (credentials) and Stop. Never shows keys. */
    private ViewGroup buildOfflineStrip() {
        offlineStrip = new LinearLayout(this);
        offlineStrip.setOrientation(LinearLayout.HORIZONTAL);
        offlineStrip.setGravity(Gravity.CENTER_VERTICAL);
        offlineStrip.setBackground(FastShareUi.fingerprintBlockBackground(this));
        UiTheme.tagBackground(offlineStrip, UiTheme.Bg.FINGERPRINT_BLOCK);
        offlineStrip.setPadding(dp(12), dp(6), dp(6), dp(6));
        offlineStrip.setMinimumHeight(dp(56));
        offlineStrip.setVisibility(View.GONE);

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        offlineStripTitleView = FastShareUi.textView(this, "", 14.5f,
                FastShareUi.INK, FastShareUi.medium());
        offlineStripTitleView.setSingleLine(true);
        offlineStripTitleView.setEllipsize(TextUtils.TruncateAt.END);
        texts.addView(offlineStripTitleView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        offlineStripDetailView = FastShareUi.textView(this, "", 12.5f,
                FastShareUi.MUTED, FastShareUi.sans());
        offlineStripDetailView.setMaxLines(2);
        offlineStripDetailView.setEllipsize(TextUtils.TruncateAt.END);
        offlineStripDetailView.setLineSpacing(dp(1), 1.06f);
        LinearLayout.LayoutParams detailLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        detailLp.topMargin = dp(2);
        texts.addView(offlineStripDetailView, detailLp);
        offlineStrip.addView(texts, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        offlineShowButton = FastShareUi.quietButton(this, "Show",
                FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED);
        offlineShowButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        offlineShowButton.setContentDescription("Show Offline Wi-Fi network name and password");
        offlineShowButton.setOnClickListener(v -> showOfflineSetupDialog());
        offlineShowButton.setVisibility(View.GONE);
        offlineStrip.addView(offlineShowButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        offlineStopButton = FastShareUi.quietButton(this, "Stop",
                FastShareUi.DESTRUCTIVE, FastShareUi.DESTRUCTIVE);
        offlineStopButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        offlineStopButton.setContentDescription("Stop Offline Wi-Fi and close the hotspot");
        offlineStopButton.setOnClickListener(v -> stopOfflineHotspot());
        offlineStrip.addView(offlineStopButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return offlineStrip;
    }

    private final OfflineHotspotController.Listener offlineHotspotListener =
            new OfflineHotspotController.Listener() {
                @Override
                public void onOfflineStateChanged(OfflineHotspotController.State state) {
                    if (isFinishing() || isDestroyed()) {
                        return;
                    }
                    refreshOfflineUi();
                    refreshDeviceUi();
                    updateFooterAction();
                    updateModeTabsEnabled();
                }

                @Override
                public void onOfflineReady(OfflineHotspotController.Credentials credentials,
                                           String localIp, int prefixLength) {
                    if (isFinishing() || isDestroyed()) {
                        return;
                    }
                    // New hotspot subnet: drop every previous-session route and nearby hint.
                    offlineRoutes.clear();
                    nearbyPeers.clear();
                    lastCardSignature = "";
                    mainHandler.removeCallbacks(nearbyExpiryRunnable);
                    refreshOfflineUi();
                    refreshDeviceUi();
                    updateFooterAction();
                    updateModeTabsEnabled();
                    status("Offline Wi-Fi is ready — pair a PC on this hotspot to send or receive.");
                    showOfflineSetupDialog();
                }

                @Override
                public void onOfflineUnavailable(String title, String guidance) {
                    if (isFinishing() || isDestroyed()) {
                        return;
                    }
                    refreshOfflineUi();
                    refreshDeviceUi();
                    updateFooterAction();
                    updateModeTabsEnabled();
                    status(title + " — see details.");
                    showOfflineGuideDialog(title, guidance);
                }

                @Override
                public void onOfflineInterrupted(String title, String guidance) {
                    if (isFinishing() || isDestroyed()) {
                        return;
                    }
                    offlineRoutes.clear();
                    dismissOfflineSetupDialog();
                    if (pairingActive) {
                        cancelPairing("Offline Wi-Fi closed — pairing cancelled.");
                    }
                    if (offerActive && !offerResolved && !offerCancelled) {
                        declineOffer(offerGeneration, "Offline Wi-Fi closed — no file was received.", null);
                    }
                    refreshOfflineUi();
                    refreshDeviceUi();
                    updateFooterAction();
                    updateModeTabsEnabled();
                    status(title);
                    showOfflineGuideDialog(title, guidance);
                }
            };

    private boolean offlineSessionBusy() {
        return offlineHotspot != null && offlineHotspot.isSessionBusy();
    }

    private boolean offlineStarting() {
        return offlineHotspot != null && offlineHotspot.isStarting();
    }

    private boolean isOfflineActive() {
        return offlineHotspot != null && offlineHotspot.isActive();
    }

    private void refreshOfflineUi() {
        OfflineHotspotController.State state = offlineHotspot == null
                ? OfflineHotspotController.State.IDLE : offlineHotspot.state();
        boolean busy = transferring || receiving || preparing || savingReceived
                || pairingActive || scanning;
        if (offlineStrip != null) {
            int visibility = state == OfflineHotspotController.State.IDLE ? View.GONE : View.VISIBLE;
            if (offlineStrip.getVisibility() != visibility) {
                offlineStrip.setVisibility(visibility);
            }
            if (state != OfflineHotspotController.State.IDLE) {
                String title;
                String detail;
                if (state == OfflineHotspotController.State.STARTING) {
                    title = "Starting Offline Wi-Fi…";
                    detail = "Starting a local-only hotspot — nothing is shared yet.";
                } else if (state == OfflineHotspotController.State.CHECKING) {
                    title = "Checking Offline Wi-Fi…";
                    detail = "Confirming this hotspot's private address…";
                } else {
                    title = "Offline Wi-Fi active";
                    detail = "No router needed — pair a PC on this hotspot to send or receive.";
                }
                setTextIfChanged(offlineStripTitleView, title);
                setTextIfChanged(offlineStripDetailView, detail);
                int showVisibility = state == OfflineHotspotController.State.ACTIVE
                        && offlineHotspot.credentials() != null ? View.VISIBLE : View.GONE;
                if (offlineShowButton.getVisibility() != showVisibility) {
                    offlineShowButton.setVisibility(showVisibility);
                }
                if (!offlineStopButton.isEnabled()) {
                    offlineStopButton.setEnabled(true);
                }
            }
        }
        if (noRouterButton != null) {
            int visibility = connectionMode == ConnectionMode.LAN
                    && state == OfflineHotspotController.State.IDLE ? View.VISIBLE : View.GONE;
            if (noRouterButton.getVisibility() != visibility) {
                noRouterButton.setVisibility(visibility);
            }
            boolean enabled = !busy;
            if (noRouterButton.isEnabled() != enabled) {
                noRouterButton.setEnabled(enabled);
            }
        }
        if (state != OfflineHotspotController.State.ACTIVE) {
            dismissOfflineSetupDialog();
        }
        if (state != OfflineHotspotController.State.IDLE) {
            dismissOfflineConsentDialog();
        }
    }

    private void onNoRouterClicked() {
        if (offlineHotspot == null || isFinishing() || isDestroyed()) {
            return;
        }
        if (connectionMode != ConnectionMode.LAN) {
            status("Offline Wi-Fi works on Wi-Fi only.");
            return;
        }
        if (offlineSessionBusy()) {
            return;
        }
        if (transferring || receiving || preparing || savingReceived || pairingActive || scanning) {
            toast("Finish the current activity first");
            status("Finish the current transfer, pairing or search before starting Offline Wi-Fi.");
            return;
        }
        OfflineWifiPolicy.Verdict verdict = offlineHotspot.preflight();
        if (verdict != OfflineWifiPolicy.Verdict.ALLOW) {
            String guidance = OfflineWifiPolicy.verdictGuidance(verdict);
            status("Offline Wi-Fi unavailable — " + guidance);
            showOfflineGuideDialog("Offline Wi-Fi unavailable", guidance);
            return;
        }
        showOfflineConsentDialog();
    }

    /** Clear consent + explicit Standard / 5 GHz-request start choice; never auto-starts. */
    private void showOfflineConsentDialog() {
        if (isFinishing() || isDestroyed() || offlineHotspot == null) {
            return;
        }
        dismissOfflineConsentDialog();
        final boolean fiveGhzSupported = offlineHotspot.fiveGhzRequestSupported();

        FrameLayout outer = new FrameLayout(this);
        int outerPad = dp(20);
        outer.setPadding(outerPad, outerPad, outerPad, outerPad);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(FastShareUi.dialogPanelBackground(this));
        panel.setPadding(dp(20), dp(18), dp(20), dp(16));

        TextView title = FastShareUi.textView(this, "Offline Wi-Fi", 20f,
                FastShareUi.INK, FastShareUi.medium());
        panel.addView(title, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView intro = FastShareUi.textView(this,
                "Start a temporary, local-only Wi-Fi hotspot on this phone so a nearby PC can connect directly — no router or internet needed.",
                14f, FastShareUi.INK, FastShareUi.sans());
        intro.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams introLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        introLp.topMargin = dp(8);
        panel.addView(intro, introLp);

        TextView bullets = FastShareUi.textView(this,
                "• Only starts when Wi-Fi is on, this phone isn't connected to Wi-Fi, and there's no active mobile data, VPN or other network to disturb.\n"
                        + "• You'll get a temporary network name and password to enter on your PC. Nothing is shared automatically; every send and incoming file still needs your confirmation.\n"
                        + "• The hotspot stays only for this session and stops when you tap Stop, FastShare is closed, or another network appears. FastShare won't toggle Wi-Fi or change routes.",
                13f, FastShareUi.MUTED, FastShareUi.sans());
        bullets.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams bulletsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bulletsLp.topMargin = dp(8);
        panel.addView(bullets, bulletsLp);

        TextView speedNote = FastShareUi.helper(this, fiveGhzSupported
                ? "Suggested: 5 GHz (request) when supported — Android chooses the final band and channel. 6 GHz-only hosting isn't offered; the PC uses 2.4/5 GHz."
                : "5 GHz hosting isn't supported on this device or Android version — Standard (2.4 GHz) will be used; 6 GHz-only hosting isn't offered.");
        speedNote.setLineSpacing(dp(1), 1.08f);
        LinearLayout.LayoutParams speedLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        speedLp.topMargin = dp(10);
        panel.addView(speedNote, speedLp);

        if (fiveGhzSupported) {
            Button fiveButton = FastShareUi.primaryButton(this, "Start 5 GHz (request)");
            fiveButton.setContentDescription(
                    "Suggested: start Offline Wi-Fi requesting the 5 GHz band, only when supported");
            fiveButton.setOnClickListener(v -> {
                dismissOfflineConsentDialog();
                startOfflineHotspot(true);
            });
            LinearLayout.LayoutParams fiveLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            fiveLp.topMargin = dp(12);
            panel.addView(fiveButton, fiveLp);

            Button standardButton = FastShareUi.secondaryButton(this, "Start Standard");
            standardButton.setContentDescription("Start Offline Wi-Fi with the standard band request");
            standardButton.setOnClickListener(v -> {
                dismissOfflineConsentDialog();
                startOfflineHotspot(false);
            });
            LinearLayout.LayoutParams standardLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            standardLp.topMargin = dp(8);
            panel.addView(standardButton, standardLp);
        } else {
            Button startButton = FastShareUi.primaryButton(this, "Start Offline Wi-Fi");
            startButton.setContentDescription("Start Offline Wi-Fi");
            startButton.setOnClickListener(v -> {
                dismissOfflineConsentDialog();
                startOfflineHotspot(false);
            });
            LinearLayout.LayoutParams startLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            startLp.topMargin = dp(12);
            panel.addView(startButton, startLp);
        }

        Button cancelButton = FastShareUi.secondaryButton(this, "Cancel");
        cancelButton.setContentDescription("Cancel starting Offline Wi-Fi");
        cancelButton.setOnClickListener(v -> dismissOfflineConsentDialog());
        LinearLayout.LayoutParams cancelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cancelLp.topMargin = dp(8);
        panel.addView(cancelButton, cancelLp);

        outer.addView(panel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(outer);
        dialog.setCanceledOnTouchOutside(true);
        dialog.setCancelable(true);
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT);
            window.setGravity(Gravity.CENTER);
        }
        dialog.setOnDismissListener(d -> {
            if (offlineConsentDialog == d) {
                offlineConsentDialog = null;
            }
        });
        offlineConsentDialog = dialog;
        dialog.show();
    }

    private void dismissOfflineConsentDialog() {
        Dialog dialog = offlineConsentDialog;
        offlineConsentDialog = null;
        dismissDialogSafely(dialog);
    }

    /**
     * Explicit start after consent and button choice. Requests the optional
     * NEARBY_WIFI_DEVICES (neverForLocation) permission on Android 13+ only on
     * this tap; never asks for location and never toggles Wi-Fi.
     */
    private void startOfflineHotspot(boolean request5Ghz) {
        if (offlineHotspot == null || isFinishing() || isDestroyed()) {
            return;
        }
        if (connectionMode != ConnectionMode.LAN) {
            status("Offline Wi-Fi works on Wi-Fi only.");
            return;
        }
        if (offlineSessionBusy()) {
            return;
        }
        if (transferring || receiving || preparing || savingReceived || pairingActive || scanning) {
            toast("Finish the current activity first");
            status("Finish the current transfer, pairing or search before starting Offline Wi-Fi.");
            return;
        }
        if (request5Ghz && !offlineHotspot.fiveGhzRequestSupported()) {
            showOfflineGuideDialog("5 GHz request unavailable",
                    "5 GHz Offline Wi-Fi needs Android 16 or newer and a phone that supports 5 GHz hotspots. "
                            + "Tap No router? again and choose Standard. Nothing was started.");
            return;
        }
        if (Build.VERSION.SDK_INT >= 33
                && checkSelfPermission(NEARBY_WIFI_PERMISSION) != PackageManager.PERMISSION_GRANTED) {
            pendingOfflineRequest5Ghz = request5Ghz;
            try {
                requestPermissions(new String[]{NEARBY_WIFI_PERMISSION},
                        REQUEST_NEARBY_WIFI_PERMISSION);
            } catch (RuntimeException error) {
                pendingOfflineRequest5Ghz = false;
                showOfflineGuideDialog("Nearby devices permission needed",
                        "Android needs the Nearby devices (Wi-Fi, never used for location) permission to start Offline Wi-Fi. "
                                + "Allow Nearby devices for FastShare in Settings and tap No router? again, or use regular Wi-Fi or USB.");
            }
            return;
        }
        if (readySession.isArmed() || readyPendingStart) {
            // Starting Offline Wi-Fi changes the LAN; disarm Ready for files first.
            stopReadyForFiles(false);
        }
        if (scanning) {
            stopScan(null);
        }
        dismissOfflineConsentDialog();
        hideSoftKeyboard();
        offlineHotspot.start(request5Ghz);
    }

    private void stopOfflineHotspot() {
        dismissOfflineSetupDialog();
        boolean hadSession = offlineSessionBusy();
        offlineRoutes.clear();
        if (offlineHotspot != null) {
            offlineHotspot.stop();
        }
        if (hadSession) {
            status("Offline Wi-Fi stopped.");
        }
        refreshOfflineUi();
        refreshDeviceUi();
        updateFooterAction();
        updateModeTabsEnabled();
    }

    /** FLAG_SECURE setup dialog: OS-provided SSID/passphrase only here; no copy or logs. */
    private void showOfflineSetupDialog() {
        if (isFinishing() || isDestroyed() || offlineHotspot == null
                || offlineHotspot.state() != OfflineHotspotController.State.ACTIVE) {
            return;
        }
        OfflineHotspotController.Credentials credentials = offlineHotspot.credentials();
        if (credentials == null) {
            return;
        }
        if (offlineSetupDialog != null && offlineSetupDialog.isShowing()) {
            return;
        }
        dismissOfflineSetupDialog();

        FrameLayout outer = new FrameLayout(this);
        int outerPad = dp(20);
        outer.setPadding(outerPad, outerPad, outerPad, outerPad);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(FastShareUi.dialogPanelBackground(this));
        panel.setPadding(dp(20), dp(18), dp(20), dp(16));

        panel.addView(FastShareUi.textView(this, "Offline Wi-Fi", 20f,
                        FastShareUi.INK, FastShareUi.medium()),
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView caption = FastShareUi.textView(this, "On your PC, join this Wi-Fi network:",
                14f, FastShareUi.MUTED, FastShareUi.sans());
        caption.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams captionLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        captionLp.topMargin = dp(8);
        panel.addView(caption, captionLp);

        TextView ssidLabel = FastShareUi.fieldLabel(this, "Network name");
        LinearLayout.LayoutParams labelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        labelLp.topMargin = dp(14);
        panel.addView(ssidLabel, labelLp);
        offlineSsidValueView = FastShareUi.textView(this, credentials.ssid, 15f,
                FastShareUi.INK, FastShareUi.mono());
        offlineSsidValueView.setTextIsSelectable(false);
        offlineSsidValueView.setBackground(FastShareUi.fingerprintBlockBackground(this));
        offlineSsidValueView.setPadding(dp(12), dp(12), dp(12), dp(12));
        offlineSsidValueView.setContentDescription("Offline Wi-Fi network name");
        LinearLayout.LayoutParams valueLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        valueLp.topMargin = dp(6);
        panel.addView(offlineSsidValueView, valueLp);

        TextView passLabel = FastShareUi.fieldLabel(this, "Password");
        LinearLayout.LayoutParams passLabelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        passLabelLp.topMargin = dp(12);
        panel.addView(passLabel, passLabelLp);
        offlinePassphraseValueView = FastShareUi.textView(this, credentials.passphrase, 15f,
                FastShareUi.INK, FastShareUi.mono());
        offlinePassphraseValueView.setTextIsSelectable(false);
        offlinePassphraseValueView.setSingleLine(false);
        offlinePassphraseValueView.setBackground(FastShareUi.fingerprintBlockBackground(this));
        offlinePassphraseValueView.setPadding(dp(12), dp(12), dp(12), dp(12));
        offlinePassphraseValueView.setContentDescription("Offline Wi-Fi password");
        LinearLayout.LayoutParams passValueLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        passValueLp.topMargin = dp(6);
        panel.addView(offlinePassphraseValueView, passValueLp);

        TextView note = FastShareUi.helper(this,
                "Android generated this temporary name and password for this session only. "
                        + "FastShare never saves, copies or logs them.");
        note.setLineSpacing(dp(1), 1.08f);
        LinearLayout.LayoutParams noteLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        noteLp.topMargin = dp(10);
        panel.addView(note, noteLp);
        if (credentials.requested5Ghz) {
            TextView requestNote = FastShareUi.helper(this,
                    "5 GHz was requested — Android chooses the final band and channel.");
            requestNote.setLineSpacing(dp(1), 1.08f);
            LinearLayout.LayoutParams requestLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            requestLp.topMargin = dp(4);
            panel.addView(requestNote, requestLp);
        }

        Button hideButton = FastShareUi.primaryButton(this, "Hide");
        hideButton.setContentDescription("Hide Offline Wi-Fi details — hotspot stays on");
        hideButton.setOnClickListener(v -> dismissOfflineSetupDialog());
        LinearLayout.LayoutParams hideLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hideLp.topMargin = dp(14);
        panel.addView(hideButton, hideLp);

        Button stopButton = FastShareUi.destructiveOutlineButton(this, "Stop Offline Wi-Fi");
        stopButton.setContentDescription("Stop Offline Wi-Fi and close the hotspot");
        stopButton.setOnClickListener(v -> {
            dismissOfflineSetupDialog();
            stopOfflineHotspot();
        });
        LinearLayout.LayoutParams stopLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        stopLp.topMargin = dp(8);
        panel.addView(stopButton, stopLp);

        outer.addView(panel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(outer);
        dialog.setCanceledOnTouchOutside(true);
        dialog.setCancelable(true);
        dialog.setOnDismissListener(d -> {
            if (offlineSetupDialog == d) {
                offlineSetupDialog = null;
                offlineSsidValueView = null;
                offlinePassphraseValueView = null;
            }
        });
        Window window = dialog.getWindow();
        if (window != null) {
            // Block screenshots/screen recording while the credentials are on screen.
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT);
            window.setGravity(Gravity.CENTER);
        }
        offlineSetupDialog = dialog;
        dialog.show();
    }

    private void dismissOfflineSetupDialog() {
        Dialog dialog = offlineSetupDialog;
        offlineSetupDialog = null;
        offlineSsidValueView = null;
        offlinePassphraseValueView = null;
        dismissDialogSafely(dialog);
    }

    /** Advice dialog for Offline Wi-Fi refusals, failures and automatic closures. */
    private void showOfflineGuideDialog(String title, String message) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        dismissDialogSafely(offlineGuideDialog);
        offlineGuideDialog = null;
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton("OK", null)
                .create();
        dialog.setOnDismissListener(d -> {
            if (offlineGuideDialog == d) {
                offlineGuideDialog = null;
            }
        });
        offlineGuideDialog = dialog;
        dialog.show();
    }

    // Optional second step after the passive Wi-Fi Direct status dialog.
    private static final int REQUEST_DIRECT_STATION = 1015;
    private DirectStationWatch stationWatch;
    private boolean pendingStation;
    private boolean stationResumed;

    private void explainStationCheck() {
        if (Build.VERSION.SDK_INT < 31 || !stationResumed || isModeSwitchBlocked()) return;
        new AlertDialog.Builder(this).setTitle("Verify Wi-Fi connection")
                .setMessage("Android requires Precise location to identify the connected access point. Choose Precise and Only this time. Nearby devices lets FastShare check Wi-Fi Direct. No GPS coordinates are requested. The access point ID stays in memory during the check only.\n\nThis checks network stability for six seconds without making a connection.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Continue", (d, w) -> {
                    if (!stationResumed || isModeSwitchBlocked()) return;
                    if (stationAllowed()) { startStationCheck(); return; }
                    pendingStation = true;
                    java.util.ArrayList<String> permissions = new java.util.ArrayList<>();
                    if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
                        permissions.add(Manifest.permission.ACCESS_COARSE_LOCATION);
                        permissions.add(Manifest.permission.ACCESS_FINE_LOCATION);
                    }
                    if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
                            != PackageManager.PERMISSION_GRANTED) permissions.add(Manifest.permission.NEARBY_WIFI_DEVICES);
                    requestPermissions(permissions.toArray(new String[0]), REQUEST_DIRECT_STATION);
                }).show();
    }

    private boolean stationAllowed() {
        return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
                && (Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
                        == PackageManager.PERMISSION_GRANTED);
    }

    private void startStationCheck() {
        if (Build.VERSION.SDK_INT < 31 || !stationResumed || !stationAllowed()
                || isModeSwitchBlocked() || connectionMode != ConnectionMode.LAN || offlineSessionBusy()) return;
        cancelWifiDirectReadinessCheck();
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("Wi-Fi connection check")
                .setMessage("Watching the access point and default network for six seconds…")
                .setPositiveButton("Close", null).create();
        wifiDirectCheckDialog = dialog;
        dialog.setOnDismissListener(d -> {
            if (wifiDirectCheckDialog == dialog) cancelWifiDirectReadinessCheck();
        });
        dialog.show();
        wifiDirectLiveCheck = WifiDirectReadinessProbe.start(this, wifiDirectCheckGeneration, (generation, facts) -> {
            if (generation != wifiDirectCheckGeneration || wifiDirectCheckDialog != dialog || !stationResumed) return;
            wifiDirectLiveCheck = null;
            boolean ready = Boolean.TRUE.equals(facts.p2pEnabled)
                    && WifiDirectReadiness.resolveGroupPresence(facts.groupInfoPresent, facts.connectionGroupFormed)
                        == WifiDirectReadiness.GroupPresence.ABSENT;
            String radio = ready ? "Wi-Fi Direct enabled. No existing group." : "Wi-Fi Direct not ready or group state unavailable.";
            stationWatch = new DirectStationWatch(this, message -> {
                if (wifiDirectCheckDialog == dialog && dialog.isShowing()) dialog.setMessage(radio + "\n\n" + message);
            });
            stationWatch.start();
        });
    }

    @Override protected void onPause() {
        stationResumed = false;
        cancelWifiDirectReadinessCheck();
        super.onPause();
    }
    private void showWifiDirectReadinessDialog() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (connectionMode != ConnectionMode.LAN || offlineSessionBusy()) {
            return;
        }
        cancelWifiDirectReadinessCheck();
        final int generation = wifiDirectCheckGeneration;
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(WifiDirectReadiness.DIALOG_TITLE)
                .setMessage(WifiDirectReadiness.CHECKING_MESSAGE)
                .setPositiveButton("Use normal Wi-Fi", null)
                .create();
        dialog.setOnDismissListener(d -> {
            if (wifiDirectCheckDialog == d) {
                wifiDirectCheckDialog = null;
                cancelWifiDirectReadinessCheck();
            }
        });
        if (Build.VERSION.SDK_INT >= 31) {
            dialog.setButton(AlertDialog.BUTTON_NEUTRAL, "Verify connection",
                    (android.content.DialogInterface.OnClickListener) (d, w) -> explainStationCheck());
        }
        wifiDirectCheckDialog = dialog;
        dialog.show();
        try {
            wifiDirectLiveCheck = WifiDirectReadinessProbe.start(this, generation,
                    (resultGeneration, facts) -> {
                        if (resultGeneration != wifiDirectCheckGeneration) {
                            return;
                        }
                        wifiDirectLiveCheck = null;
                        AlertDialog current = wifiDirectCheckDialog;
                        if (current == null || !current.isShowing()) {
                            return;
                        }
                        current.setMessage(WifiDirectReadiness.evaluate(facts).dialogMessage);
                    });
        } catch (RuntimeException ignored) {
            if (generation == wifiDirectCheckGeneration && wifiDirectCheckDialog == dialog) {
                WifiDirectReadiness.Facts facts = WifiDirectReadinessProbe.readBase(this);
                dialog.setMessage(WifiDirectReadiness.evaluate(facts).dialogMessage);
            }
        }
    }

    /** Cancels any temporary read-only P2P probe, closes its channel and dismisses the dialog. */
    private void cancelWifiDirectReadinessCheck() {
        if (stationWatch != null) {
            stationWatch.close();
            stationWatch = null;
        }
        wifiDirectCheckGeneration++;
        WifiDirectReadinessProbe.LiveCheck check = wifiDirectLiveCheck;
        wifiDirectLiveCheck = null;
        if (check != null) {
            check.cancel();
        }
        AlertDialog dialog = wifiDirectCheckDialog;
        wifiDirectCheckDialog = null;
        dismissDialogSafely(dialog);
    }

    /**
     * Collapsed-by-default Advanced disclosure. All manual IP/port/key fields
     * and saved-device credentials live here; the main surface stays device-only.
     */
    private ViewGroup buildAdvancedSection() {
        LinearLayout wrapper = new LinearLayout(this);
        wrapper.setOrientation(LinearLayout.VERTICAL);

        advancedHeader = new LinearLayout(this);
        advancedHeader.setOrientation(LinearLayout.HORIZONTAL);
        advancedHeader.setGravity(Gravity.CENTER_VERTICAL);
        advancedHeader.setBackground(FastShareUi.quietButtonBackground(this));
        UiTheme.tagBackground(advancedHeader, UiTheme.Bg.QUIET_HEADER);
        advancedHeader.setMinimumHeight(dp(48));
        advancedHeader.setPadding(dp(8), dp(6), dp(8), dp(6));
        advancedHeader.setClickable(true);
        advancedHeader.setFocusable(true);
        advancedHeader.setElevation(0f);
        advancedHeader.setStateListAnimator(null);
        advancedHeader.setContentDescription("Advanced, collapsed");
        advancedHeader.setOnClickListener(v -> toggleAdvanced());
        advancedChevron = new Glyphs.ChevronGlyph(this);
        TextView label = FastShareUi.textView(this, "Advanced", 14f,
                FastShareUi.MUTED, FastShareUi.medium());
        label.setCompoundDrawablesRelativeWithIntrinsicBounds(null, null, advancedChevron, null);
        label.setCompoundDrawablePadding(dp(8));
        label.setGravity(Gravity.CENTER_VERTICAL);
        advancedHeader.addView(label, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        wrapper.addView(advancedHeader, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        advancedContent = new LinearLayout(this);
        advancedContent.setOrientation(LinearLayout.VERTICAL);
        advancedContent.setBackground(FastShareUi.whiteCardBackground(this));
        UiTheme.tagBackground(advancedContent, UiTheme.Bg.WHITE_CARD);
        advancedContent.setPadding(dp(16), dp(14), dp(16), dp(14));
        advancedContent.setVisibility(View.GONE);

        advancedIntroView = FastShareUi.helper(this, "");
        advancedIntroView.setLineSpacing(dp(1), 1.08f);
        advancedContent.addView(advancedIntroView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        manualModeButton = FastShareUi.secondaryButton(this, "Enter details manually");
        manualModeButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        manualModeButton.setContentDescription("Stop using the saved device and enter details manually");
        manualModeButton.setOnClickListener(v -> {
            selectPeerInternal(null, true);
            refreshDeviceUi();
        });
        LinearLayout.LayoutParams manualLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        manualLp.topMargin = dp(12);
        advancedContent.addView(manualModeButton, manualLp);

        Button enterInvitationButton = FastShareUi.secondaryButton(this,
                NearbyPolicy.MANUAL_INVITATION_LABEL);
        enterInvitationButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        enterInvitationButton.setContentDescription(
                "Enter a PC pairing invitation manually without using the camera");
        enterInvitationButton.setOnClickListener(v -> openManualInvitationFromAdvanced());
        LinearLayout.LayoutParams invitationLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        invitationLp.topMargin = dp(8);
        advancedContent.addView(enterInvitationButton, invitationLp);

        manageSavedButton = FastShareUi.secondaryButton(this, "Manage devices");
        manageSavedButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        manageSavedButton.setContentDescription("Rename or forget saved devices");
        manageSavedButton.setOnClickListener(v -> showDeviceDialog());
        LinearLayout.LayoutParams manageLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        manageLp.topMargin = dp(8);
        advancedContent.addView(manageSavedButton, manageLp);

        LinearLayout.LayoutParams fingerprintLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        fingerprintLp.topMargin = dp(12);
        advancedContent.addView(buildFingerprintSection(), fingerprintLp);
        LinearLayout.LayoutParams sendLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        sendLp.topMargin = dp(12);
        advancedContent.addView(buildSendFieldsSection(), sendLp);
        LinearLayout.LayoutParams receiveLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        receiveLp.topMargin = dp(12);
        advancedContent.addView(buildReceiveFieldsSection(), receiveLp);

        wifiDirectCheckButton = FastShareUi.quietButton(this, WifiDirectReadiness.DIALOG_TITLE,
                FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED);
        wifiDirectCheckButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        wifiDirectCheckButton.setContentDescription(
                "Check Wi-Fi Direct readiness. Read-only; changes nothing");
        wifiDirectCheckButton.setOnClickListener(v -> showWifiDirectReadinessDialog());
        wifiDirectCheckButton.setVisibility(View.GONE);
        LinearLayout.LayoutParams wifiDirectLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        wifiDirectLp.topMargin = dp(10);
        advancedContent.addView(wifiDirectCheckButton, wifiDirectLp);
        LinearLayout.LayoutParams contentLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        contentLp.topMargin = dp(8);
        wrapper.addView(advancedContent, contentLp);
        return wrapper;
    }

    private void toggleAdvanced() {
        setAdvancedExpanded(!advancedExpanded);
    }

    private void setAdvancedExpanded(boolean expanded) {
        if (!expanded) {
            // Collapsing the manual fields must leave progress and controls unobstructed.
            hideSoftKeyboard();
        }
        advancedExpanded = expanded;
        if (advancedChevron != null) {
            advancedChevron.setExpanded(expanded);
        }
        if (advancedHeader != null) {
            advancedHeader.setContentDescription(expanded ? "Advanced, expanded" : "Advanced, collapsed");
        }
        refreshDeviceUi();
    }

    private boolean isColorBlindToggleLocked() {
        return scanning || stoppingReceive || isModeSwitchBlocked()
                || offerActive || offerDialogActive;
    }

    private void updateColorBlindButtonDescription() {
        if (colorBlindButton == null) {
            return;
        }
        colorBlindButton.setContentDescription(ColorBlindTheme.contentDescription(colorBlindMode));
        colorBlindButton.setTooltipText(ColorBlindTheme.SWITCH_LABEL);
        colorBlindButton.invalidate();
    }

    private Drawable colorBlindPopupRowBackground(boolean selected) {
        StateListDrawable list = new StateListDrawable();
        if (selected) {
            list.addState(new int[]{android.R.attr.state_enabled, android.R.attr.state_pressed},
                    FastShareUi.roundRect(this, FastShareUi.MINT_PRESSED, 12f,
                            FastShareUi.BORDER_DP, FastShareUi.PRIMARY));
            list.addState(new int[]{android.R.attr.state_enabled},
                    FastShareUi.roundRect(this, FastShareUi.MINT, 12f,
                            FastShareUi.BORDER_DP, FastShareUi.PRIMARY));
        } else {
            list.addState(new int[]{android.R.attr.state_enabled, android.R.attr.state_pressed},
                    FastShareUi.roundRect(this, FastShareUi.MINT, 12f, 0f, 0));
            list.addState(new int[]{}, new ColorDrawable(Color.TRANSPARENT));
        }
        return list;
    }

    private void showColorBlindPopup() {
        dismissColorBlindPopup();
        if (isFinishing() || isDestroyed() || colorBlindButton == null) {
            return;
        }
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(FastShareUi.dialogPanelBackground(this));
        panel.setPadding(dp(6), dp(6), dp(6), dp(6));
        ColorBlindTheme.Mode[] modes = ColorBlindTheme.Mode.values();
        for (int index = 0; index < modes.length; index++) {
            final ColorBlindTheme.Mode mode = modes[index];
            final boolean selected = mode == colorBlindMode;
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setMinimumHeight(dp(ColorBlindTheme.POPUP_ROW_MIN_HEIGHT_DP));
            row.setPadding(dp(10), dp(6), dp(10), dp(6));
            row.setBackground(colorBlindPopupRowBackground(selected));
            row.setClickable(true);
            row.setFocusable(true);
            row.setSelected(selected);
            ImageView check = new ImageView(this);
            check.setImageDrawable(selected ? new Glyphs.CheckGlyph(this) : null);
            check.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            LinearLayout.LayoutParams checkLp = new LinearLayout.LayoutParams(dp(22), dp(22));
            checkLp.rightMargin = dp(8);
            row.addView(check, checkLp);

            LinearLayout textColumn = new LinearLayout(this);
            textColumn.setOrientation(LinearLayout.VERTICAL);
            TextView label = FastShareUi.textView(this, mode.label, 15f,
                    selected ? FastShareUi.PRIMARY : FastShareUi.INK, FastShareUi.medium());
            label.setSingleLine(true);
            textColumn.addView(label, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
            if (mode != ColorBlindTheme.Mode.DEFAULT) {
                TextView description = FastShareUi.textView(this, mode.description, 11.5f,
                        FastShareUi.MUTED, FastShareUi.sans());
                description.setSingleLine(true);
                description.setEllipsize(TextUtils.TruncateAt.END);
                LinearLayout.LayoutParams descLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                descLp.topMargin = dp(1);
                textColumn.addView(description, descLp);
            }
            row.addView(textColumn, new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            row.setContentDescription(mode.label
                    + (mode == ColorBlindTheme.Mode.DEFAULT ? "" : ", " + mode.description)
                    + (selected ? ", selected" : ""));
            row.setOnClickListener(v -> {
                dismissColorBlindPopup();
                applyColorBlindMode(mode);
            });
            LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            rowLp.topMargin = index == 0 ? 0 : dp(2);
            panel.addView(row, rowLp);
        }

        float density = getResources().getDisplayMetrics().density;
        int screenWidth = getResources().getDisplayMetrics().widthPixels;
        int screenWidthDp = Math.round(screenWidth / Math.max(0.01f, density));
        int popupWidthDp = ColorBlindTheme.popupWidthDp(screenWidthDp);
        int popupWidth = dp(popupWidthDp);
        PopupWindow popup = new PopupWindow(panel, popupWidth,
                ViewGroup.LayoutParams.WRAP_CONTENT, true);
        popup.setFocusable(true);
        popup.setOutsideTouchable(true);
        popup.setTouchable(true);
        popup.setClippingEnabled(true);
        popup.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
        popup.setElevation(dp(8));
        popup.setOnDismissListener(() -> {
            if (colorBlindPopup == popup) {
                colorBlindPopup = null;
            }
        });
        colorBlindPopup = popup;
        int[] location = new int[2];
        colorBlindButton.getLocationOnScreen(location);
        int leftDp = ColorBlindTheme.popupLeftDp(screenWidthDp, popupWidthDp);
        int offsetX = dp(leftDp) - location[0];
        popup.showAsDropDown(colorBlindButton, offsetX, dp(4));
    }

    private void dismissColorBlindPopup() {
        PopupWindow popup = colorBlindPopup;
        colorBlindPopup = null;
        if (popup != null) {
            try {
                popup.dismiss();
            } catch (RuntimeException ignored) {
                // Popup already detached.
            }
        }
    }

    private void applyColorBlindMode(ColorBlindTheme.Mode mode) {
        ColorBlindTheme.Mode next = mode == null ? ColorBlindTheme.Mode.DEFAULT : mode;
        if (isColorBlindToggleLocked()) {
            status("Finish the active transfer, pairing, scan or Offline Wi-Fi session before changing Color-blind mode.");
            return;
        }
        if (next == colorBlindMode) {
            updateColorBlindButtonDescription();
            announceColorBlindSelection(next);
            return;
        }
        colorBlindMode = next;
        UiTheme.writeColorBlindMode(this, next);
        UiTheme.applyPalette(next);
        applyThemeInPlace();
        announceColorBlindSelection(next);
    }

    /** Selection feedback stays in accessibility instead of overriding the transfer status. */
    private void announceColorBlindSelection(ColorBlindTheme.Mode mode) {
        if (colorBlindButton != null) {
            colorBlindButton.announceForAccessibility(mode.appliedStatus);
        }
    }

    private void applyStatusWarning(boolean show) {
        if (statusView == null) {
            return;
        }
        android.graphics.drawable.Drawable[] existing = statusView.getCompoundDrawablesRelative();
        if (show) {
            if (statusWarningGlyph == null) {
                statusWarningGlyph = new Glyphs.WarningGlyph(this);
            }
            if (existing.length == 0 || existing[0] != statusWarningGlyph) {
                statusView.setCompoundDrawablesRelativeWithIntrinsicBounds(
                        statusWarningGlyph, null, null, null);
                statusView.setCompoundDrawablePadding(dp(6));
            }
        } else if (existing.length > 0 && existing[0] != null) {
            statusView.setCompoundDrawablesRelativeWithIntrinsicBounds(null, null, null, null);
        }
    }

    private void applyStatusPalette() {
        if (statusView == null || statusGlyph == null) {
            return;
        }
        if (lastStatusMessage == null || lastStatusMessage.isEmpty()) {
            applyStatusWarning(false);
            return;
        }
        int color = statusColorFor(lastStatusMessage);
        UiTheme.setSolidBackground(statusGlyph, color);
        applyStatusWarning(FastShareUi.colorBlindMode && color == FastShareUi.DESTRUCTIVE);
        UiTheme.setTextColor(statusView, FastShareUi.colorBlindMode ? color : FastShareUi.INK);
    }

    private void updateProgressDecorations() {
        if (progressTitleView == null) {
            return;
        }
        if (progressDetailView != null) {
            int detailColor = (FastShareUi.colorBlindMode && lastProgressTitleIsError)
                    ? FastShareUi.DESTRUCTIVE : FastShareUi.MUTED;
            UiTheme.setTextColor(progressDetailView, detailColor);
        }
        boolean showWarning = FastShareUi.colorBlindMode && lastProgressTitleIsError;
        android.graphics.drawable.Drawable[] existing =
                progressTitleView.getCompoundDrawablesRelative();
        if (showWarning) {
            if (progressWarningGlyph == null) {
                progressWarningGlyph = new Glyphs.WarningGlyph(this);
            }
            if (existing.length == 0 || existing[0] != progressWarningGlyph) {
                progressTitleView.setCompoundDrawablesRelativeWithIntrinsicBounds(
                        progressWarningGlyph, null, null, null);
                progressTitleView.setCompoundDrawablePadding(dp(7));
            }
        } else if (existing.length > 0 && existing[0] != null) {
            progressTitleView.setCompoundDrawablesRelativeWithIntrinsicBounds(null, null, null, null);
        }
    }

    /** Applies the newly selected palette to the live view tree in place. */
    private void applyThemeInPlace() {
        if (getWindow() != null) {
            getWindow().setStatusBarColor(FastShareUi.PAPER);
            getWindow().setNavigationBarColor(FastShareUi.PAPER);
        }
        UiTheme.retheme(rootLayout);
        if (sendTab != null) {
            sendTab.applyPalette();
        }
        if (receiveTab != null) {
            receiveTab.applyPalette();
        }
        if (chooserIllustration != null) {
            chooserIllustration.applyPalette();
        }
        if (transferPathView != null) {
            transferPathView.applyPalette();
        }
        if (successCheckView != null) {
            successCheckView.applyPalette();
        }
        if (brandMarkView != null) {
            brandMarkView.invalidate();
        }
        if (progressDeterminateBar != null) {
            progressDeterminateBar.setProgressTintList(
                    ColorStateList.valueOf(FastShareUi.PRIMARY));
            progressDeterminateBar.setProgressBackgroundTintList(
                    ColorStateList.valueOf(FastShareUi.TRACK));
        }
        if (progressIndeterminateBar != null) {
            progressIndeterminateBar.setIndeterminateTintList(
                    ColorStateList.valueOf(FastShareUi.PRIMARY));
        }
        updateColorBlindButtonDescription();
        applyStatusPalette();
        updateProgressDecorations();
        // Refresh dynamic rows and state-dependent backgrounds using the active
        // palette. No Activity recreation: selection, inputs, devices, receive
        // state, Advanced expansion and scroll position are untouched.
        lastCardSignature = "";
        refreshDeviceUi();
        updateReceivedUi();
        updateChooserUi();
        updateFooterAction();
        syncConnectionChips();
        if (rootLayout != null) {
            rootLayout.invalidate();
        }
    }


    private ViewGroup buildChooserCard() {
        chooserCard = new LinearLayout(this);
        chooserCard.setOrientation(LinearLayout.HORIZONTAL);
        chooserCard.setGravity(Gravity.CENTER_VERTICAL);
        chooserCard.setClickable(true);
        chooserCard.setFocusable(true);
        chooserCard.setBackground(FastShareUi.chooserBackground(this));
        chooserCard.setMinimumHeight(dp(150));
        chooserCard.setPadding(dp(14), dp(12), dp(14), dp(12));
        chooserCard.setElevation(0f);
        chooserCard.setStateListAnimator(null);
        chooserCard.setClipChildren(false);
        chooserCard.setClipToPadding(false);
        chooserCard.setOnClickListener(v -> onChooserClicked());
        chooserCard.setOnTouchListener((v, event) -> {
            if (currentMode != MODE_SEND || hasPreparedWork() || !chooserCard.isClickable()
                    || !chooserCard.isEnabled()) {
                return false;
            }
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN) {
                Motion.animateScale(chooserCard, Motion.HERO_PRESS_SCALE, Motion.PRESS_MS);
                if (chooserIllustration != null) {
                    chooserIllustration.animatePaperLift(8f, Motion.PAPER_LIFT_MS, true);
                }
            } else if (action == MotionEvent.ACTION_UP) {
                boolean willClick = chooserCard.isPressed() && chooserCard.isEnabled();
                Motion.animateScale(chooserCard, 1f, Motion.PRESS_MS);
                if (!willClick && !settlePaperOnResume && chooserIllustration != null) {
                    chooserIllustration.animatePaperLift(0f, Motion.PAPER_SETTLE_MS, true);
                }
            } else if (action == MotionEvent.ACTION_CANCEL) {
                Motion.animateScale(chooserCard, 1f, Motion.PRESS_MS);
                if (!settlePaperOnResume && chooserIllustration != null) {
                    chooserIllustration.animatePaperLift(0f, Motion.PAPER_SETTLE_MS, true);
                }
            }
            return false;
        });

        chooserIllustration = new FolderIllustrationView(this);
        LinearLayout.LayoutParams artLp = new LinearLayout.LayoutParams(dp(124), dp(102));
        artLp.rightMargin = dp(10);
        chooserCard.addView(chooserIllustration, artLp);

        FrameLayout textHost = new FrameLayout(this);
        chooserEmptyColumn = new LinearLayout(this);
        chooserEmptyColumn.setOrientation(LinearLayout.VERTICAL);
        chooserEmptyColumn.setGravity(Gravity.CENTER_VERTICAL);
        chooserTitleView = FastShareUi.textView(this, "Choose files", 24f,
                FastShareUi.INK, FastShareUi.bold());
        chooserTitleView.setLetterSpacing(-0.02f);
        chooserTitleView.setLineSpacing(dp(1), 1.04f);
        chooserSubtitleView = FastShareUi.textView(this, "Files, folders or text", 14.5f,
                FastShareUi.MUTED, FastShareUi.sans());
        chooserEmptyColumn.addView(chooserTitleView);
        LinearLayout.LayoutParams subtitleLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        subtitleLp.topMargin = dp(6);
        chooserEmptyColumn.addView(chooserSubtitleView, subtitleLp);
        textHost.addView(chooserEmptyColumn, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER_VERTICAL));

        chooserSelectedColumn = new LinearLayout(this);
        chooserSelectedColumn.setOrientation(LinearLayout.VERTICAL);
        chooserSelectedColumn.setGravity(Gravity.CENTER_VERTICAL);
        chooserSelectedColumn.setVisibility(View.GONE);
        selectedNameView = FastShareUi.textView(this, "", 19f,
                FastShareUi.INK, FastShareUi.medium());
        selectedNameView.setSingleLine(true);
        selectedNameView.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        chooserSelectedColumn.addView(selectedNameView);
        selectedMetaView = FastShareUi.textView(this, "", 12f,
                FastShareUi.MUTED, FastShareUi.mono());
        LinearLayout.LayoutParams metaLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        metaLp.topMargin = dp(3);
        chooserSelectedColumn.addView(selectedMetaView, metaLp);
        selectedStateView = FastShareUi.textView(this, "", 12f,
                FastShareUi.PRIMARY, FastShareUi.medium());
        selectedStateView.setSingleLine(true);
        selectedStateView.setEllipsize(TextUtils.TruncateAt.END);
        LinearLayout.LayoutParams stateLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        stateLp.topMargin = dp(2);
        chooserSelectedColumn.addView(selectedStateView, stateLp);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.CENTER_VERTICAL);
        changeFileButton = FastShareUi.secondaryButton(this, "Change");
        changeFileButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        changeFileButton.setMinHeight(dp(48));
        changeFileButton.setMinimumHeight(dp(48));
        changeFileButton.setPadding(dp(10), dp(8), dp(10), dp(8));
        changeFileButton.setOnClickListener(v -> chooseFile());
        removeButton = FastShareUi.destructiveTextButton(this, "Remove");
        removeButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        removeButton.setMinHeight(dp(48));
        removeButton.setMinimumHeight(dp(48));
        removeButton.setOnClickListener(v ->
                discardPreparedSource("Prepared file discarded — nothing was sent."));
        actions.addView(changeFileButton, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams removeLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        removeLp.leftMargin = dp(4);
        actions.addView(removeButton, removeLp);
        LinearLayout.LayoutParams actionsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        actionsLp.topMargin = dp(3);
        chooserSelectedColumn.addView(actions, actionsLp);

        textHost.addView(chooserSelectedColumn, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER_VERTICAL));
        LinearLayout.LayoutParams hostLp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        chooserCard.addView(textHost, hostLp);
        return chooserCard;
    }

    private ViewGroup buildSendFieldsSection() {
        sendFieldsSection = new LinearLayout(this);
        sendFieldsSection.setOrientation(LinearLayout.VERTICAL);

        sendFieldsSection.addView(FastShareUi.fieldLabel(this, "Receiver address (manual)"));

        addressField = FastShareUi.input(this);
        addressField.setTypeface(FastShareUi.mono());
        addressField.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
        addressField.setSingleLine(true);
        addressField.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_URI
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        addressField.setTypeface(FastShareUi.mono());
        addressField.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        addressField.setHint("192.168.1.20:9440");
        addressField.setImeOptions(EditorInfo.IME_ACTION_NEXT);
        addressField.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        LinearLayout.LayoutParams addressLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        addressLp.topMargin = dp(6);
        sendFieldsSection.addView(addressField, addressLp);

        usbSendNote = FastShareUi.helper(this,
                "USB cable only — sends to 127.0.0.1:9440 through the Windows ADB bridge. No Wi-Fi is used.");
        usbSendNote.setLineSpacing(dp(1), 1.08f);
        usbSendNote.setVisibility(View.GONE);
        LinearLayout.LayoutParams usbNoteLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        usbNoteLp.topMargin = dp(6);
        sendFieldsSection.addView(usbSendNote, usbNoteLp);
        return sendFieldsSection;
    }

    private ViewGroup buildFingerprintSection() {
        fingerprintSection = new LinearLayout(this);
        fingerprintSection.setOrientation(LinearLayout.VERTICAL);

        // Manual 64-hex entry; collapsed to savedPeerCard whenever a saved device is selected.
        manualPinGroup = new LinearLayout(this);
        manualPinGroup.setOrientation(LinearLayout.VERTICAL);

        LinearLayout headerRow = new LinearLayout(this);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);
        pinLabelView = FastShareUi.fieldLabel(this, "Receiver fingerprint");
        headerRow.addView(pinLabelView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        pasteButton = FastShareUi.quietButton(this, "Paste", FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED);
        pasteButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        pasteButton.setContentDescription("Paste fingerprint");
        pasteButton.setOnClickListener(v -> pastePeerFingerprint());
        headerRow.addView(pasteButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        manualPinGroup.addView(headerRow);

        pinField = FastShareUi.input(this);
        pinField.setTypeface(FastShareUi.mono());
        pinField.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
        pinField.setSingleLine(false);
        pinField.setMaxLines(4);
        pinField.setMinLines(2);
        pinField.setHorizontallyScrolling(false);
        pinField.setGravity(Gravity.TOP | Gravity.START);
        pinField.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        pinField.setTypeface(FastShareUi.mono());
        pinField.setImeOptions(EditorInfo.IME_ACTION_DONE);
        pinField.setHint("64 hex characters (SPKI SHA-256)");
        pinField.setMinHeight(dp(68));
        pinField.setMinimumHeight(dp(68));
        pinField.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        LinearLayout.LayoutParams pinLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        pinLp.topMargin = dp(6);
        manualPinGroup.addView(pinField, pinLp);

        pinHelperView = FastShareUi.helper(this, PIN_HELPER_DEFAULT);
        LinearLayout.LayoutParams helperLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        helperLp.topMargin = dp(6);
        manualPinGroup.addView(pinHelperView, helperLp);
        fingerprintSection.addView(manualPinGroup, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        savedPeerCard = new LinearLayout(this);
        savedPeerCard.setOrientation(LinearLayout.VERTICAL);
        savedPeerCard.setBackground(FastShareUi.fingerprintBlockBackground(this));
        UiTheme.tagBackground(savedPeerCard, UiTheme.Bg.FINGERPRINT_BLOCK);
        savedPeerCard.setPadding(dp(14), dp(12), dp(14), dp(12));
        savedPeerCard.setVisibility(View.GONE);
        savedPeerNameView = FastShareUi.textView(this, "", 15f,
                FastShareUi.INK, FastShareUi.medium());
        savedPeerNameView.setSingleLine(true);
        savedPeerNameView.setEllipsize(TextUtils.TruncateAt.END);
        savedPeerCard.addView(savedPeerNameView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        savedPeerAddressView = FastShareUi.helper(this, "");
        savedPeerAddressView.setLineSpacing(dp(1), 1.08f);
        LinearLayout.LayoutParams noteLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        noteLp.topMargin = dp(3);
        savedPeerCard.addView(savedPeerAddressView, noteLp);
        savedPeerKeyView = FastShareUi.textView(this, "", 12.5f,
                FastShareUi.INK, FastShareUi.mono());
        savedPeerKeyView.setLineSpacing(dp(3), 1.05f);
        savedPeerKeyView.setPadding(0, dp(8), 0, 0);
        savedPeerCard.addView(savedPeerKeyView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        fingerprintSection.addView(savedPeerCard, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return fingerprintSection;
    }

    private ViewGroup buildReceiveFieldsSection() {
        receiveFieldsSection = new LinearLayout(this);
        receiveFieldsSection.setOrientation(LinearLayout.VERTICAL);

        receivePortGroup = new LinearLayout(this);
        receivePortGroup.setOrientation(LinearLayout.VERTICAL);
        receivePortGroup.addView(FastShareUi.fieldLabel(this, "Port"));
        portField = FastShareUi.input(this);
        portField.setTypeface(FastShareUi.mono());
        portField.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f);
        portField.setSingleLine(true);
        portField.setInputType(InputType.TYPE_CLASS_NUMBER);
        portField.setTypeface(FastShareUi.mono());
        portField.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        portField.setText("9440");
        portField.setHint("9440");
        portField.setImeOptions(EditorInfo.IME_ACTION_DONE);
        portField.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        LinearLayout.LayoutParams portLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        portLp.topMargin = dp(6);
        receivePortGroup.addView(portField, portLp);
        receiveFieldsSection.addView(receivePortGroup, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        usbReceiveNote = FastShareUi.helper(this,
                "USB cable only — listens on 127.0.0.1:9440 for the Windows ADB bridge. No Wi-Fi is used.");
        usbReceiveNote.setLineSpacing(dp(1), 1.08f);
        usbReceiveNote.setVisibility(View.GONE);
        LinearLayout.LayoutParams usbLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        usbLp.topMargin = dp(6);
        receiveFieldsSection.addView(usbReceiveNote, usbLp);
        return receiveFieldsSection;
    }

    private ViewGroup buildReceivedCard() {
        receivedCard = new LinearLayout(this);
        receivedCard.setOrientation(LinearLayout.VERTICAL);
        receivedCard.setBackground(FastShareUi.whiteCardBackground(this));
        UiTheme.tagBackground(receivedCard, UiTheme.Bg.WHITE_CARD);
        receivedCard.setPadding(dp(18), dp(16), dp(18), dp(16));
        receivedCard.setElevation(0f);
        receivedCard.setVisibility(View.GONE);

        LinearLayout headerRow = new LinearLayout(this);
        headerRow.setOrientation(LinearLayout.HORIZONTAL);
        headerRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView heading = FastShareUi.textView(this, "Received files", 16.5f,
                FastShareUi.INK, FastShareUi.medium());
        headerRow.addView(heading, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        successCheckView = new SuccessCheckView(this);
        successCheckView.setVisibility(View.GONE);
        headerRow.addView(successCheckView, new LinearLayout.LayoutParams(dp(36), dp(36)));
        receivedVerifiedLabel = FastShareUi.textView(this, ColorBlindTheme.VERIFIED_LABEL, 12f,
                FastShareUi.SUCCESS, FastShareUi.medium());
        UiTheme.setTextSlot(receivedVerifiedLabel, UiTheme.TextSlot.SUCCESS, FastShareUi.SUCCESS);
        receivedVerifiedLabel.setContentDescription(ColorBlindTheme.VERIFIED_LABEL);
        receivedVerifiedLabel.setVisibility(View.GONE);
        LinearLayout.LayoutParams verifiedLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        verifiedLp.leftMargin = dp(4);
        headerRow.addView(receivedVerifiedLabel, verifiedLp);
        receivedCard.addView(headerRow);

        receivedView = FastShareUi.textView(this, "", 13.5f,
                FastShareUi.INK, FastShareUi.sans());
        receivedView.setTextIsSelectable(true);
        receivedView.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams receivedLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        receivedLp.topMargin = dp(6);
        receivedCard.addView(receivedView, receivedLp);

        receivedActionsBox = new LinearLayout(this);
        receivedActionsBox.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams actionsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        actionsLp.topMargin = dp(4);
        receivedCard.addView(receivedActionsBox, actionsLp);
        return receivedCard;
    }

    private ViewGroup buildDetailsSection() {
        LinearLayout wrapper = new LinearLayout(this);
        wrapper.setOrientation(LinearLayout.VERTICAL);

        detailsHeader = new LinearLayout(this);
        detailsHeader.setOrientation(LinearLayout.HORIZONTAL);
        detailsHeader.setGravity(Gravity.CENTER_VERTICAL);
        detailsHeader.setBackground(FastShareUi.quietButtonBackground(this));
        UiTheme.tagBackground(detailsHeader, UiTheme.Bg.QUIET_HEADER);
        detailsHeader.setMinimumHeight(dp(48));
        detailsHeader.setPadding(dp(10), dp(8), dp(10), dp(8));
        detailsHeader.setClickable(true);
        detailsHeader.setFocusable(true);
        detailsHeader.setElevation(0f);
        detailsHeader.setStateListAnimator(null);
        detailsHeader.setContentDescription("Details, collapsed");
        detailsHeader.setOnClickListener(v -> toggleDetails());

        detailsChevron = new Glyphs.ChevronGlyph(this);
        TextView detailsLabel = FastShareUi.textView(this, "Details", 14f,
                FastShareUi.MUTED, FastShareUi.medium());
        detailsLabel.setCompoundDrawablesRelativeWithIntrinsicBounds(null, null, detailsChevron, null);
        detailsLabel.setCompoundDrawablePadding(dp(8));
        detailsLabel.setGravity(Gravity.CENTER_VERTICAL);
        detailsHeader.addView(detailsLabel, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        wrapper.addView(detailsHeader, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        detailsContent = new LinearLayout(this);
        detailsContent.setOrientation(LinearLayout.VERTICAL);
        detailsContent.setBackground(FastShareUi.whiteCardBackground(this));
        UiTheme.tagBackground(detailsContent, UiTheme.Bg.WHITE_CARD);
        detailsContent.setPadding(dp(16), dp(14), dp(16), dp(14));
        detailsContent.setVisibility(View.GONE);

        deviceNameGroup = new LinearLayout(this);
        deviceNameGroup.setOrientation(LinearLayout.VERTICAL);
        deviceNameGroup.setVisibility(View.GONE);
        deviceNameGroup.addView(FastShareUi.fieldLabel(this, "Device name (shown while receiving)"));
        nameField = FastShareUi.input(this);
        nameField.setSingleLine(true);
        nameField.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        nameField.setGravity(Gravity.CENTER_VERTICAL | Gravity.START);
        nameField.setText(defaultName());
        nameField.setHint("FastShare-Android");
        nameField.setImeOptions(EditorInfo.IME_ACTION_DONE);
        nameField.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        LinearLayout.LayoutParams nameLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        nameLp.topMargin = dp(6);
        deviceNameGroup.addView(nameField, nameLp);
        detailsContent.addView(deviceNameGroup, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView logCaption = FastShareUi.fieldLabel(this, "Activity log");
        LinearLayout.LayoutParams logCaptionLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        logCaptionLp.topMargin = dp(12);
        detailsContent.addView(logCaption, logCaptionLp);

        logView = FastShareUi.textView(this, "", 11.5f, FastShareUi.INK, FastShareUi.mono());
        logView.setTextIsSelectable(true);
        logView.setLineSpacing(dp(2), 1.06f);
        logView.setBackground(FastShareUi.roundRect(this, FastShareUi.PAPER, 10f, 1f, FastShareUi.RULE));
        UiTheme.tagBackground(logView, UiTheme.Bg.LOG_BLOCK);
        logView.setPadding(dp(10), dp(10), dp(10), dp(10));
        logView.setMinHeight(dp(48));
        LinearLayout.LayoutParams logLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        logLp.topMargin = dp(6);
        detailsContent.addView(logView, logLp);

        LinearLayout.LayoutParams contentLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        contentLp.topMargin = dp(8);
        wrapper.addView(detailsContent, contentLp);
        return wrapper;
    }

    private ViewGroup buildBottomBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.VERTICAL);
        bar.setBackgroundColor(FastShareUi.WHITE);
        UiTheme.tagBackground(bar, UiTheme.Bg.WHITE_SOLID);
        bar.setElevation(dp(6));

        View rule = new View(this);
        rule.setBackgroundColor(FastShareUi.RULE);
        UiTheme.tagBackground(rule, UiTheme.Bg.RULE_LINE);
        bar.addView(rule, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(1))));

        statusRow = new LinearLayout(this);
        statusRow.setOrientation(LinearLayout.HORIZONTAL);
        statusRow.setGravity(Gravity.CENTER_VERTICAL);
        statusRow.setPadding(dp(20), dp(8), dp(20), 0);
        statusRow.setVisibility(View.GONE);
        statusGlyph = new View(this);
        UiTheme.setSolidBackground(statusGlyph, FastShareUi.MUTED);
        LinearLayout.LayoutParams glyphLp = new LinearLayout.LayoutParams(dp(9), dp(9));
        glyphLp.rightMargin = dp(10);
        statusRow.addView(statusGlyph, glyphLp);
        statusView = FastShareUi.textView(this, "", 13f, FastShareUi.INK, FastShareUi.sans());
        statusView.setMaxLines(2);
        statusView.setEllipsize(TextUtils.TruncateAt.END);
        statusView.setLineSpacing(dp(1), 1.08f);
        statusRow.addView(statusView, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        bar.addView(statusRow, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        LinearLayout buttonWrap = new LinearLayout(this);
        buttonWrap.setOrientation(LinearLayout.VERTICAL);
        buttonWrap.setPadding(dp(20), dp(12), dp(20), dp(14));
        footerActionButton = FastShareUi.primaryButton(this, "Review & send");
        footerActionButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        footerActionButton.setMinHeight(dp(56));
        footerActionButton.setMinimumHeight(dp(56));
        footerActionButton.setPadding(dp(18), dp(10), dp(18), dp(10));
        footerActionButton.setGravity(Gravity.CENTER);
        footerActionButton.setCompoundDrawablePadding(dp(9));
        footerActionButton.setContentDescription("Review and send selected file");
        footerActionButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                null, null, new Glyphs.ActionArrowGlyph(this, false), null);
        footerActionButton.setOnClickListener(v -> onFooterAction());
        buttonWrap.addView(footerActionButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        bar.addView(buttonWrap, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return bar;
    }

    // ---------------------------------------------------------------------
    // Motion: sliding pill, form transition, hero press, footer binding
    // ---------------------------------------------------------------------

    private void positionModePill(boolean animate) {
        if (modeTrack == null || modePill == null) {
            return;
        }
        int width = modeTrack.getWidth();
        int height = modeTrack.getHeight();
        if (width <= 0 || height <= 0) {
            return;
        }
        int inset = dp(4);
        int slotWidth = Math.max(1, width / 2);
        int pillWidth = Math.max(1, slotWidth - inset * 2);
        int pillHeight = Math.max(1, height - inset * 2);
        float targetX = (currentMode == MODE_RECEIVE ? 1 : 0) * (float) slotWidth;
        ViewGroup.LayoutParams raw = modePill.getLayoutParams();
        if (raw instanceof FrameLayout.LayoutParams) {
            FrameLayout.LayoutParams lp = (FrameLayout.LayoutParams) raw;
            boolean changed = lp.width != pillWidth || lp.height != pillHeight
                    || lp.leftMargin != inset || lp.topMargin != inset;
            if (changed) {
                lp.width = pillWidth;
                lp.height = pillHeight;
                lp.leftMargin = inset;
                lp.topMargin = inset;
                lp.gravity = Gravity.TOP | Gravity.START;
                modePill.setLayoutParams(lp);
                if (modePillAnimator != null) {
                    ValueAnimator running = modePillAnimator;
                    modePillAnimator = null;
                    running.cancel();
                }
                modePill.setTranslationX(targetX);
                return;
            }
        }
        if (modePillAnimator != null) {
            ValueAnimator running = modePillAnimator;
            modePillAnimator = null;
            running.cancel();
        }
        if (!animate || !Motion.enabled() || !modeTrack.isLaidOut()) {
            modePill.setTranslationX(targetX);
            return;
        }
        float startX = modePill.getTranslationX();
        if (Math.abs(startX - targetX) < 0.5f) {
            modePill.setTranslationX(targetX);
            return;
        }
        final ValueAnimator animation = ValueAnimator.ofFloat(startX, targetX);
        animation.setDuration(Motion.MODE_PILL_MS);
        animation.setInterpolator(Motion.EASE);
        animation.addUpdateListener(valueAnimator -> {
            if (modePillAnimator == animation) {
                modePill.setTranslationX((float) valueAnimator.getAnimatedValue());
            }
        });
        animation.addListener(new AnimatorListenerAdapter() {
            @Override
            public void onAnimationEnd(Animator animator) {
                if (modePillAnimator == animation) {
                    modePillAnimator = null;
                }
            }
        });
        modePillAnimator = animation;
        animation.start();
    }

    private void cancelModePillAnimation() {
        ValueAnimator running = modePillAnimator;
        modePillAnimator = null;
        if (running != null) {
            running.cancel();
        }
    }

    private void cancelModeContentAnimations() {
        Motion.cancelAlphaTranslation(sendFieldsSection);
        Motion.cancelAlphaTranslation(fingerprintSection);
        Motion.cancelAlphaTranslation(receiveFieldsSection);
        Motion.cancelAlphaTranslation(receivedCard);
    }

    private void animateModeContentIn(boolean send) {
        if (send) {
            Motion.fadeTranslateIn(sendFieldsSection, dp(Motion.MODE_CONTENT_OFFSET_DP));
            Motion.fadeTranslateIn(fingerprintSection, dp(Motion.MODE_CONTENT_OFFSET_DP));
        } else {
            Motion.fadeTranslateIn(fingerprintSection, dp(Motion.MODE_CONTENT_OFFSET_DP));
            Motion.fadeTranslateIn(receiveFieldsSection, dp(Motion.MODE_CONTENT_OFFSET_DP));
            if (receivedCard != null && receivedCard.getVisibility() == View.VISIBLE) {
                Motion.fadeTranslateIn(receivedCard, dp(Motion.MODE_CONTENT_OFFSET_DP));
            }
        }
    }

    private void resetHeroScaleOnly() {
        if (chooserCard == null) {
            return;
        }
        chooserCard.animate().cancel();
        chooserCard.setScaleX(1f);
        chooserCard.setScaleY(1f);
    }

    private void resetHeroForModeSwitch() {
        settlePaperOnResume = false;
        resetHeroScaleOnly();
        if (chooserIllustration != null) {
            chooserIllustration.cancelPaperLift(true);
        }
    }

    private void updateFooterAction() {
        if (footerActionButton == null) {
            return;
        }
        boolean send = currentMode == MODE_SEND;
        if (send) {
            boolean direct = connectionMode == ConnectionMode.DIRECT;
            footerActionButton.setText(direct ? "Send" : "Review & send");
            footerActionButton.setContentDescription(direct
                    ? "Send over Wi-Fi Direct" : "Review and send selected file");
            footerActionButton.setBackground(FastShareUi.primaryButtonBackground(this));
            footerActionButton.setTextColor(FastShareUi.primaryButtonTextColors());
            UiTheme.setButtonStyle(footerActionButton, UiTheme.Style.PRIMARY);
            footerActionButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    null, null, new Glyphs.ActionArrowGlyph(this, false), null);
            footerActionButton.setEnabled(!transferring && !preparing && !pairingActive
                    && !offlineStarting() && preparedSource != null);
        } else if (receiving) {
            // Single always-reachable Stop for an active receiver, including
            // Ready for files (the panel itself no longer repeats a Stop button).
            footerActionButton.setText(ReadyForFiles.STOP_LABEL);
            footerActionButton.setContentDescription(stoppingReceive ? "Stopping receiver" : "Stop receiving");
            footerActionButton.setBackground(FastShareUi.destructiveOutlineBackground(this));
            footerActionButton.setTextColor(FastShareUi.destructiveButtonTextColors());
            UiTheme.setButtonStyle(footerActionButton, UiTheme.Style.DESTRUCTIVE_OUTLINE);
            footerActionButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    null, null, new Glyphs.StopGlyph(this), null);
            footerActionButton.setEnabled(!stoppingReceive);
        } else if (connectionMode == ConnectionMode.LAN && !offlineSessionBusy()) {
            // Standard Wi-Fi Receive: Receive nearby is visible as the primary CTA,
            // so this manual no-advertising footer stays clearly secondary.
            footerActionButton.setText(NearbyPolicy.RECEIVE_PRIVATELY_LABEL);
            footerActionButton.setContentDescription(
                    NearbyPolicy.RECEIVE_PRIVATELY_DESCRIPTION);
            footerActionButton.setBackground(FastShareUi.secondaryButtonBackground(this));
            footerActionButton.setTextColor(FastShareUi.secondaryButtonTextColors(
                    FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED));
            UiTheme.setButtonStyle(footerActionButton, UiTheme.Style.SECONDARY);
            footerActionButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    null, null, new Glyphs.ActionArrowGlyph(this, true,
                            FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED,
                            FastShareUi.DISABLED_TEXT), null);
            footerActionButton.setEnabled(!savingReceived && !pairingActive && !offlineStarting());
        } else if (connectionMode == ConnectionMode.DIRECT) {
            // Simple Direct receive: one explicit action starts the owner group
            // and the single-manifest pinned receiver; every offer still asks.
            footerActionButton.setText("Start receiving");
            footerActionButton.setContentDescription("Start receiving over Wi-Fi Direct");
            footerActionButton.setBackground(FastShareUi.primaryButtonBackground(this));
            footerActionButton.setTextColor(FastShareUi.primaryButtonTextColors());
            UiTheme.setButtonStyle(footerActionButton, UiTheme.Style.PRIMARY);
            footerActionButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    null, null, new Glyphs.ActionArrowGlyph(this, true), null);
            footerActionButton.setEnabled(!savingReceived && !pairingActive && !offlineStarting());
        } else {
            // USB and Offline Wi-Fi keep the original manual footer unchanged.
            footerActionButton.setText("Start receiving");
            footerActionButton.setContentDescription("Start receiving");
            footerActionButton.setBackground(FastShareUi.primaryButtonBackground(this));
            footerActionButton.setTextColor(FastShareUi.primaryButtonTextColors());
            UiTheme.setButtonStyle(footerActionButton, UiTheme.Style.PRIMARY);
            footerActionButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    null, null, new Glyphs.ActionArrowGlyph(this, true), null);
            footerActionButton.setEnabled(!savingReceived && !pairingActive && !offlineStarting());
        }
        footerActionButton.refreshDrawableState();
        Drawable[] glyphs = footerActionButton.getCompoundDrawablesRelative();
        if (glyphs.length > 2 && glyphs[2] != null) {
            glyphs[2].setState(footerActionButton.getDrawableState());
        }
    }

    private void onFooterAction() {
        if (footerActionButton == null || !footerActionButton.isEnabled()) {
            return;
        }
        if (currentMode == MODE_SEND) {
            if (connectionMode == ConnectionMode.DIRECT) {
                directSendNow();
            } else {
                reviewAndConfirm();
            }
        } else if (receiving) {
            stopReceiving();
        } else if (connectionMode == ConnectionMode.DIRECT) {
            startSimpleDirectReceive();
        } else {
            // User-triggered action: ask for ACCESS_LOCAL_NETWORK only here, only in LAN mode.
            requestLocalNetworkFor(PERMISSION_ACTION_RECEIVE, null, null, null);
        }
    }

    // ---------------------------------------------------------------------
    // Mode, chooser, paste and My key interactions
    // ---------------------------------------------------------------------

    private boolean hasPreparedWork() {
        return preparing || preparedSource != null || transferring;
    }

    private boolean isModeSwitchBlocked() {
        return receiving || transferring || preparing || savingReceived || pairingActive
                || offlineSessionBusy();
    }

    private String modeSwitchBlockedReason() {
        if (offlineSessionBusy()) {
            return "Stop Offline Wi-Fi before switching.";
        }
        if (receiving) {
            return "Stop receiving before switching.";
        }
        if (transferring) {
            return "Wait for the send to finish before switching.";
        }
        if (preparing) {
            return "Wait for local preparation to finish before switching.";
        }
        if (savingReceived) {
            return "Wait for the copy save to finish before switching.";
        }
        if (pairingActive) {
            return "Finish or cancel pairing before switching.";
        }
        return "Wait for the current operation to finish before switching.";
    }

    private void syncModeSelection() {
        if (sendTab == null || receiveTab == null) {
            return;
        }
        boolean send = currentMode == MODE_SEND;
        sendTab.setSelected(send);
        receiveTab.setSelected(!send);
    }

    private void updateModeTabsEnabled() {
        boolean locked = isModeSwitchBlocked();
        if (sendTab != null) {
            sendTab.setEnabled(!locked);
        }
        if (receiveTab != null) {
            receiveTab.setEnabled(!locked);
        }
        syncModeSelection();
        syncConnectionChips();
    }

    /** Visibility, labels and primary footer action for the selected mode only. */
    private void applyModeUi(boolean animateModeChange) {
        if (sendTab == null) {
            return;
        }
        boolean send = currentMode == MODE_SEND;
        cancelModeContentAnimations();
        syncModeSelection();
        positionModePill(animateModeChange);
        if (fingerprintSection != null) {
            fingerprintSection.setVisibility(View.VISIBLE);
        }
        if (receivedCard != null) {
            receivedCard.setVisibility(!send && receivedHasResult ? View.VISIBLE : View.GONE);
        }
        if (deviceNameGroup != null) {
            deviceNameGroup.setVisibility(!send && detailsExpanded ? View.VISIBLE : View.GONE);
        }
        if (!regularTransferActive && !stagingProgressActive) {
            hideProgressCard();
        }
        refreshDeviceUi();
        updateChooserUi();
        updateFooterAction();
        updateModeTabsEnabled();
        if (animateModeChange) {
            animateModeContentIn(send);
        }
    }

    /**
     * While Receive is actively listening, the waiting state is already shown
     * by the Ready panel or live progress card, so the "Receive a file" hero
     * is hidden to avoid duplicate copy and free vertical room for results.
     */
    private void refreshChooserVisibility() {
        if (chooserCard == null) {
            return;
        }
        boolean listening = currentMode == MODE_RECEIVE
                && (receiving || readySession.isArmed());
        int visibility = listening ? View.GONE : View.VISIBLE;
        if (chooserCard.getVisibility() != visibility) {
            chooserCard.setVisibility(visibility);
        }
    }

    private void updateChooserUi() {
        if (chooserCard == null) {
            return;
        }
        refreshChooserVisibility();
        boolean send = currentMode == MODE_SEND;
        boolean selected = send && hasPreparedWork();
        chooserEmptyColumn.setVisibility(selected ? View.GONE : View.VISIBLE);
        chooserSelectedColumn.setVisibility(selected ? View.VISIBLE : View.GONE);
        if (selected) {
            chooserIllustration.setDisplayMode(FolderIllustrationView.MODE_SELECTED);
            chooserCard.setBackground(FastShareUi.chooserSurface(this));
            chooserCard.setClickable(false);
            chooserCard.setFocusable(false);
            chooserCard.setEnabled(true);
            chooserCard.setContentDescription(null);
            chooserCard.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            chooserEmptyColumn.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
            resetHeroScaleOnly();
        } else if (send) {
            chooserIllustration.setDisplayMode(FolderIllustrationView.MODE_SEND);
            chooserTitleView.setText("Choose files");
            chooserSubtitleView.setText("Files, folders or text");
            chooserCard.setBackground(FastShareUi.chooserBackground(this));
            chooserCard.setClickable(true);
            chooserCard.setFocusable(true);
            chooserCard.setEnabled(true);
            chooserCard.setContentDescription("Choose files. Files, folders or text.");
            chooserCard.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_YES);
            chooserEmptyColumn.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        } else {
            chooserIllustration.setDisplayMode(FolderIllustrationView.MODE_RECEIVE);
            chooserTitleView.setText("Receive a file");
            chooserSubtitleView.setText(directReceiver == null ? "Keep this screen open while waiting." : "Return here to approve the file offer.");
            chooserCard.setBackground(FastShareUi.chooserSurface(this));
            chooserCard.setClickable(false);
            chooserCard.setFocusable(false);
            chooserCard.setEnabled(true);
            chooserCard.setContentDescription(null);
            chooserCard.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            chooserEmptyColumn.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
            resetHeroScaleOnly();
        }
    }

    private void onChooserClicked() {
        if (currentMode == MODE_SEND && !hasPreparedWork() && !transferring) {
            chooseFile();
        }
    }

    // ---------------------------------------------------------------------
    // Explicit LAN / USB connection mode and saved-device selection
    // ---------------------------------------------------------------------

    private void setConnectionMode(int mode, boolean userAction) {
        if (!ConnectionMode.isValid(mode) || mode == connectionMode) {
            syncConnectionChips();
            return;
        }
        if (isModeSwitchBlocked()) {
            syncConnectionChips();
            if (userAction) {
                status(modeSwitchBlockedReason());
            }
            return;
        }
        if (readySession.isArmed() || readyPendingStart) {
            // Switching between LAN and USB always disarms Ready for files.
            boolean pendingReadyPermission = readyPendingStart
                    && pendingLocalNetworkAction == PERMISSION_ANY_TRUSTED;
            stopReadyForFiles(false);
            if (pendingReadyPermission && pendingLocalNetworkAction == PERMISSION_ANY_TRUSTED) {
                clearPendingLocalNetwork();
            }
        }
        if (scanning) {
            stopScan(null);
        }
        dismissConfirmDialog();
        dismissDeviceDialog();
        // Nearby sightings are Wi-Fi-only, memory-only hints: switching transports clears them.
        nearbyPeers.clear();
        lastCardSignature = "";
        mainHandler.removeCallbacks(nearbyExpiryRunnable);
        if (mode == ConnectionMode.LAN) {
            connectionMode = ConnectionMode.LAN;
            applyConnectionModeUi(true);
            status("Wi-Fi mode — choose a device or find one nearby.");
        } else {
            // Keep the typed LAN address so switching back restores it.
            lanAddressDraft = addressField == null ? "" : addressField.getText().toString();
            connectionMode = mode;
            applyConnectionModeUi(false);
            status(mode == ConnectionMode.USB
                    ? "USB mode — transfers use only the USB cable."
                    : currentMode == MODE_SEND ? "On the PC, choose Receive → Wi-Fi Direct."
                    : "Tap Start receiving, then send from your PC.");
        }
        updateFooterAction();
    }

    /** Reflects connectionMode in chips, address/port fields, notes and the device row. */
    private void applyConnectionModeUi(boolean restoreLanText) {
        boolean usb = connectionMode == ConnectionMode.USB;
        boolean direct = connectionMode == ConnectionMode.DIRECT;
        syncConnectionChips();
        if (addressField != null) {
            if (usb) {
                addressField.setText(ConnectionMode.usbAddress());
                addressField.setEnabled(false);
                addressField.setFocusable(false);
                addressField.setFocusableInTouchMode(false);
            } else if (direct) {
                // Direct never uses a typed or saved LAN address.
                addressField.setText("");
                addressField.setEnabled(false);
                addressField.setFocusable(false);
                addressField.setFocusableInTouchMode(false);
            } else {
                addressField.setEnabled(true);
                addressField.setFocusable(true);
                addressField.setFocusableInTouchMode(true);
                if (restoreLanText) {
                    addressField.setText(lanAddressDraft == null ? "" : lanAddressDraft);
                }
            }
        }
        if (usbSendNote != null) {
            usbSendNote.setVisibility(usb ? View.VISIBLE : View.GONE);
        }
        if (receivePortGroup != null) {
            receivePortGroup.setVisibility(usb || direct ? View.GONE : View.VISIBLE);
        }
        if (usbReceiveNote != null) {
            usbReceiveNote.setVisibility(usb ? View.VISIBLE : View.GONE);
        }
        refreshDeviceUi();
    }

    private void syncConnectionChips() {
        if (wifiChip == null || usbChip == null || directChip == null) {
            return;
        }
        boolean lan = connectionMode == ConnectionMode.LAN;
        boolean usb = connectionMode == ConnectionMode.USB;
        boolean direct = connectionMode == ConnectionMode.DIRECT;
        if (wifiChip.isSelected() != lan) {
            wifiChip.setSelected(lan);
        }
        if (usbChip.isSelected() != usb) {
            usbChip.setSelected(usb);
        }
        if (directChip.isSelected() != direct) {
            directChip.setSelected(direct);
        }
        wifiChip.setContentDescription(lan
                ? "Wi-Fi connection, selected"
                : "Wi-Fi connection, not selected. Switch to Wi-Fi.");
        usbChip.setContentDescription(usb
                ? "USB connection, selected"
                : "USB connection, not selected. Switch to USB cable.");
        directChip.setContentDescription(direct
                ? "Wi-Fi Direct connection, selected"
                : "Wi-Fi Direct connection, not selected. Switch to Direct.");
        boolean enabled = !isModeSwitchBlocked();
        if (wifiChip.isEnabled() != enabled) {
            wifiChip.setEnabled(enabled);
            usbChip.setEnabled(enabled);
            directChip.setEnabled(enabled);
        }
    }

    private Set<String> knownPinSet() {
        Set<String> known = new HashSet<>();
        if (trustedPeers != null) {
            for (TrustedPeers.Peer peer : trustedPeers.all()) {
                known.add(peer.pin);
            }
        }
        return known;
    }

    /** Bounded clean label for an advertised name; ads never supply credentials. */
    private static String sanitizeNearbyLabel(String raw) {
        String cleaned = TrustedPeers.friendlyName(raw, NearbyPeers.FALLBACK_NAME);
        if (cleaned == null || cleaned.isEmpty()) {
            cleaned = NearbyPeers.FALLBACK_NAME;
        }
        if (cleaned.codePointCount(0, cleaned.length()) > MAX_NEARBY_NAME_CHARS) {
            cleaned = cleaned.substring(0,
                    cleaned.offsetByCodePoints(0, MAX_NEARBY_NAME_CHARS - 1)) + "\u2026";
        }
        return cleaned;
    }

    private void updateFindNearbyUi() {
        if (findNearbyButton == null) {
            return;
        }
        // No nearby search while hosting Offline Wi-Fi (Windows disables advertising/multicast too).
        boolean lan = connectionMode == ConnectionMode.LAN && !offlineSessionBusy();
        boolean busy = pairingActive || transferring || receiving || preparing || savingReceived;
        int visibility = lan ? View.VISIBLE : View.GONE;
        if (findNearbyButton.getVisibility() != visibility) {
            findNearbyButton.setVisibility(visibility);
        }
        setTextIfChanged(findNearbyButton, scanning ? "Stop search" : "Find nearby");
        findNearbyButton.setContentDescription(scanning
                ? "Stop searching for nearby devices" : "Find nearby devices on Wi-Fi");
        boolean enabled = lan && (scanning || !busy);
        if (findNearbyButton.isEnabled() != enabled) {
            findNearbyButton.setEnabled(enabled);
        }
    }

    /** Recomputes the device heading, card grid, Advanced disclosure and Find nearby control. */
    private void refreshDeviceUi() {
        if (deviceCardsHost == null) {
            return;
        }
        refreshChooserVisibility();
        boolean send = currentMode == MODE_SEND;
        boolean usb = connectionMode == ConnectionMode.USB;
        boolean direct = connectionMode == ConnectionMode.DIRECT;
        boolean offlineActive = isOfflineActive();
        long nowElapsed = SystemClock.elapsedRealtime();
        nearbyPeers.pruneExpired(nowElapsed);
        LanSubnet localSubnet = currentWifiLanSubnet();
        if (selectedPeer != null) {
            selectedPeer = trustedPeers == null ? null : trustedPeers.find(selectedPeer.pin);
        }
        if (deviceHeadingView != null) {
            setTextIfChanged(deviceHeadingView, send ? "Send to" : "Receive from");
        }
        updateFindNearbyUi();
        refreshReadyPanelUi();
        refreshVisibilityPanelUi();
        refreshOfflineUi();
        String signature = buildCardSignature(localSubnet, nowElapsed);
        if (!signature.equals(lastCardSignature)) {
            lastCardSignature = signature;
            rebuildDeviceCards(localSubnet, nowElapsed);
        }
        boolean savedSelected = selectedPeer != null;
        int savedCount = trustedPeers == null ? 0 : trustedPeers.size();
        if (advancedContent != null) {
            int visibility = advancedExpanded ? View.VISIBLE : View.GONE;
            if (advancedContent.getVisibility() != visibility) {
                advancedContent.setVisibility(visibility);
            }
        }
        if (manualPinGroup != null) {
            // Direct mode never accepts a manually entered key or address.
            int visibility = (savedSelected || direct) ? View.GONE : View.VISIBLE;
            if (manualPinGroup.getVisibility() != visibility) {
                manualPinGroup.setVisibility(visibility);
            }
        }
        if (savedPeerCard != null) {
            int visibility = savedSelected ? View.VISIBLE : View.GONE;
            if (savedPeerCard.getVisibility() != visibility) {
                savedPeerCard.setVisibility(visibility);
            }
        }
        if (savedSelected) {
            setTextIfChanged(savedPeerNameView, selectedPeer.name);
            String addressText;
            if (usb) {
                addressText = "USB cable mode uses the bridge at 127.0.0.1:9440.";
            } else if (direct) {
                addressText = send
                        ? "Wi-Fi Direct — this phone hosts the group and sends directly to this saved PC. Approve the file on the PC."
                        : "Wi-Fi Direct — this phone hosts the group. Only this saved PC can offer a file, and you approve it here.";
            } else if (offlineActive) {
                OfflineRoute route = offlineRoutes.get(selectedPeer.pin);
                if (route != null && offlineHotspot != null
                        && OfflineWifiPolicy.isHostOnOfflineSubnet(route.host,
                                offlineHotspot.subnet(), offlineHotspot.localIp())) {
                    addressText = "Offline Wi-Fi session route: "
                            + PeerAddress.format(route.host, route.port) + " (not saved).";
                } else {
                    addressText = "No Offline Wi-Fi route for this PC yet — tap Pair PC to pair it on this hotspot. Old Wi-Fi addresses aren't used.";
                }
            } else if (isHintUsable(selectedPeer.pin, localSubnet, nowElapsed)) {
                addressText = "Seen nearby — using the nearby address for this session only (not saved).";
            } else if (!selectedPeer.address.isEmpty()) {
                addressText = "Last address: " + selectedPeer.address + " (filled automatically).";
            } else {
                addressText = "No saved address yet — use Find nearby, or enter one manually below.";
            }
            setTextIfChanged(savedPeerAddressView, addressText);
            setTextIfChanged(savedPeerKeyView, groupFingerprint(selectedPeer.pin));
        }
        if (advancedIntroView != null) {
            boolean pcWording = pairingPcWording();
            String intro;
            if (savedSelected) {
                if (direct) {
                    intro = (pcWording ? "Using saved PC " : "Using saved device ") + selectedPeer.name
                            + ". Wi-Fi Direct uses only Direct addresses assigned by Android and the saved key. No IP address or port is needed, and there is no fallback to Wi-Fi or USB.";
                } else {
                intro = (pcWording ? "Using saved PC " : "Using saved device ") + selectedPeer.name
                        + (offlineActive
                        ? ". Offline Wi-Fi uses only a route paired on this hotspot; old Wi-Fi addresses are ignored."
                        : ". Its details are filled automatically; manual fields are ignored while it is selected.");
                }
            } else if (direct) {
                intro = "Wi-Fi Direct is simple mode only here. Pair the PC over Wi-Fi first, then choose it above. Manual addresses, ports and keys are not used; the advanced Wi-Fi Direct options stay below.";
            } else if (offlineActive) {
                intro = "Offline Wi-Fi is active — pair the PC with its fresh QR code, or enter its Offline Wi-Fi IPv4 address and key. Old Wi-Fi addresses are never used.";
            } else if (send) {
                intro = pcWording
                        ? "Manual setup — enter the PC's address and key from FastShare on your PC."
                        : "Manual setup — enter the other device's address and key from FastShare there.";
            } else {
                intro = pcWording
                        ? "Manual setup — enter the sender's key from FastShare on your PC, and the listening port if needed."
                        : "Manual setup — enter the sender's key from FastShare on the other device, and the listening port if needed.";
            }
            setTextIfChanged(advancedIntroView, intro);
        }
        boolean normalWifiLabels = normalWifiPairingContext();
        if (manualModeButton != null) {
            int visibility = savedSelected && savedCount > 0 && !direct ? View.VISIBLE : View.GONE;
            if (manualModeButton.getVisibility() != visibility) {
                manualModeButton.setVisibility(visibility);
            }
            manualModeButton.setContentDescription(normalWifiLabels
                    ? "Stop using the saved device and enter details manually"
                    : "Stop using the saved PC and enter details manually");
        }
        if (manageSavedButton != null) {
            int visibility = savedCount > 0 ? View.VISIBLE : View.GONE;
            if (manageSavedButton.getVisibility() != visibility) {
                manageSavedButton.setVisibility(visibility);
            }
            setTextIfChanged(manageSavedButton, normalWifiLabels
                    ? "Manage devices" : "Manage saved PCs");
            manageSavedButton.setContentDescription(normalWifiLabels
                    ? "Rename or forget saved devices" : "Rename or forget saved PCs");
        }
        if (wifiDirectCheckButton != null) {
            // Readiness is offered only in normal Wi-Fi Advanced, never USB or Offline Wi-Fi.
            int visibility = connectionMode == ConnectionMode.LAN && !offlineSessionBusy()
                    ? View.VISIBLE : View.GONE;
            if (directReceiveButton != null) {
                directReceiveButton.setVisibility(!send && !receiving && Build.VERSION.SDK_INT >= 35 ? visibility : View.GONE);
                directReceiveButton.setEnabled(!isModeSwitchBlocked());
            }
            if (wifiDirectCheckButton.getVisibility() != visibility) {
                wifiDirectCheckButton.setVisibility(visibility);
            }
        }
        if (directOptionsButton != null) {
            // Old advanced Direct dialog stays separately reachable in Direct receive.
            int visibility = direct && !send && !receiving && Build.VERSION.SDK_INT >= 35
                    ? View.VISIBLE : View.GONE;
            if (directOptionsButton.getVisibility() != visibility) {
                directOptionsButton.setVisibility(visibility);
            }
            boolean enabled = !isModeSwitchBlocked();
            if (directOptionsButton.isEnabled() != enabled) {
                directOptionsButton.setEnabled(enabled);
            }
        }
        if (sendFieldsSection != null) {
            // Direct never shows a manually entered receiver address.
            int visibility = (send && !savedSelected && !direct) ? View.VISIBLE : View.GONE;
            if (sendFieldsSection.getVisibility() != visibility) {
                sendFieldsSection.setVisibility(visibility);
            }
        }
        if (receiveFieldsSection != null) {
            int visibility = send ? View.GONE : View.VISIBLE;
            if (receiveFieldsSection.getVisibility() != visibility) {
                receiveFieldsSection.setVisibility(visibility);
            }
        }
        if (pinLabelView != null) {
            setTextIfChanged(pinLabelView,
                    send ? "Receiver fingerprint (manual)" : "Sender fingerprint (manual)");
        }
        syncConnectionChips();
        refreshOfflineUi();
        refreshWifiBandUi();
        scheduleNearbyExpiryRefresh();
    }

    /** True when a saved pin has a fresh hint that is valid on the current Wi-Fi subnet. */
    private boolean isHintUsable(String pin, LanSubnet localSubnet, long nowMs) {
        if (isOfflineActive() || offlineSessionBusy()) {
            return false; // no discovery or nearby hints while hosting Offline Wi-Fi
        }
        NearbyPeers.Hint hint = nearbyPeers.hintFor(pin, nowMs);
        if (hint == null) {
            return false;
        }
        if (!LanSubnet.isPrivateLanIpv4(hint.host)) {
            return false;
        }
        return localSubnet == null || localSubnet.contains(hint.host);
    }

    /** Fresh, subnet-valid hint for sending, or null (falls back to the saved last address). */
    private NearbyPeers.Hint freshHintFor(String pin) {
        long now = SystemClock.elapsedRealtime();
        NearbyPeers.Hint hint = nearbyPeers.hintFor(pin, now);
        if (hint == null || !LanSubnet.isPrivateLanIpv4(hint.host)) {
            return null;
        }
        LanSubnet localSubnet = currentWifiLanSubnet();
        if (localSubnet != null && !localSubnet.contains(hint.host)) {
            return null;
        }
        return hint;
    }

    private List<NearbyPeers.Unknown> freshUnknownsForSubnet(LanSubnet localSubnet, long nowMs) {
        if (isOfflineActive() || offlineSessionBusy() || connectionMode != ConnectionMode.LAN) {
            return new ArrayList<>();
        }
        List<NearbyPeers.Unknown> all = nearbyPeers.unknowns(nowMs, knownPinSet());
        if (localSubnet == null) {
            return all;
        }
        List<NearbyPeers.Unknown> filtered = new ArrayList<>();
        for (NearbyPeers.Unknown unknown : all) {
            if (localSubnet.contains(unknown.host)) {
                filtered.add(unknown);
            }
        }
        return filtered;
    }

    /**
     * Current Wi-Fi IPv4 local subnet from public LinkProperties (uses only the
     * already-declared ACCESS_NETWORK_STATE normal permission; no new permission,
     * routing change or VPN change). Returns null when it cannot be determined;
     * strict private-LAN IPv4 validation still applies in that case.
     */
    private LanSubnet currentWifiLanSubnet() {
        try {
            ConnectivityManager connectivity =
                    (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (connectivity == null) {
                return null;
            }
            for (Network network : connectivity.getAllNetworks()) {
                NetworkCapabilities capabilities = connectivity.getNetworkCapabilities(network);
                if (capabilities == null
                        || !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        || !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    continue;
                }
                LinkProperties properties = connectivity.getLinkProperties(network);
                if (properties == null) {
                    continue;
                }
                for (LinkAddress linkAddress : properties.getLinkAddresses()) {
                    InetAddress address = linkAddress.getAddress();
                    if (address instanceof Inet4Address && !address.isLoopbackAddress()) {
                        LanSubnet subnet = LanSubnet.from(address.getHostAddress(),
                                linkAddress.getPrefixLength());
                        if (subnet != null) {
                            return subnet;
                        }
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // Fall back to strict private IPv4 validation only.
        }
        return null;
    }

    /** One-shot refresh exactly when the earliest nearby hint/unknown expires (no idle polling). */
    private void scheduleNearbyExpiryRefresh() {
        mainHandler.removeCallbacks(nearbyExpiryRunnable);
        long delay = nearbyPeers.nextExpiryDelayMs(SystemClock.elapsedRealtime());
        if (delay >= 0L) {
            mainHandler.postDelayed(nearbyExpiryRunnable, delay + NEARBY_EXPIRY_SLACK_MS);
        }
    }

    private String buildCardSignature(LanSubnet localSubnet, long now) {
        Set<String> known = knownPinSet();
        boolean busy = pairingActive || transferring || receiving || preparing || offlineStarting();
        StringBuilder signature = new StringBuilder();
        signature.append(prepareGeneration).append(preparedSource == null ? '-' : '+');
        signature.append(currentMode == MODE_SEND ? 'S' : 'R')
                .append(connectionMode == ConnectionMode.USB ? 'U'
                        : (connectionMode == ConnectionMode.DIRECT ? 'D' : 'L'))
                .append(isOfflineActive() ? 'A' : (offlineSessionBusy() ? 'B' : 'i'))
                .append(scanning ? '1' : '0')
                .append(busy ? '1' : '0')
                .append('|');
        signature.append(selectedPeer == null ? "" : selectedPeer.pin).append('|');
        List<TrustedPeers.Peer> peers = trustedPeers == null
                ? new ArrayList<TrustedPeers.Peer>() : trustedPeers.all();
        for (TrustedPeers.Peer peer : peers) {
            signature.append(peer.pin, 0, 12)
                    .append(peer.name.length()).append(':').append(peer.name.hashCode())
                    .append(isHintUsable(peer.pin, localSubnet, now) ? 'H' : 'h')
                    .append(';');
        }
        signature.append('|');
        for (NearbyPeers.Unknown unknown : freshUnknownsForSubnet(localSubnet, now)) {
            signature.append(unknown.key()).append(unknown.name).append(';');
        }
        return signature.toString();
    }

    private ImageView deviceAvatar(Drawable glyph, boolean whiteBackground, float radiusDp, int paddingDp) {
        ImageView avatar = new ImageView(this);
        avatar.setImageDrawable(glyph);
        avatar.setBackground(FastShareUi.roundRect(this,
                whiteBackground ? FastShareUi.WHITE : FastShareUi.MINT, radiusDp, 0f, 0));
        avatar.setPadding(dp(paddingDp), dp(paddingDp), dp(paddingDp), dp(paddingDp));
        avatar.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return avatar;
    }

    /**
     * Rebuilds the named-PC cards from saved devices plus ephemeral nearby
     * sightings. Called only when the card state signature changes, never on a
     * progress tick. No address, port or pin is ever rendered here.
     */
    private void rebuildDeviceCards(LanSubnet localSubnet, long now) {
        if (deviceCardsHost == null) {
            return;
        }
        deviceCardsHost.removeAllViews();
        List<TrustedPeers.Peer> peers = trustedPeers == null
                ? new ArrayList<TrustedPeers.Peer>() : trustedPeers.all();
        List<NearbyPeers.Unknown> unknowns = freshUnknownsForSubnet(localSubnet, now);
        boolean usb = connectionMode == ConnectionMode.USB;
        boolean direct = connectionMode == ConnectionMode.DIRECT;
        boolean lan = connectionMode == ConnectionMode.LAN;
        boolean busy = pairingActive || transferring || receiving || preparing || offlineStarting();
        if (peers.isEmpty()) {
            deviceCardsHost.addView(usb ? buildUsbModePanel()
                    : (direct ? buildDirectModePanel() : buildProminentPairPanel(busy)));
        }
        if (scanning) {
            TextView searching = FastShareUi.textView(this, "Searching for nearby devices…", 13f,
                    FastShareUi.MUTED, FastShareUi.sans());
            LinearLayout.LayoutParams searchLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            searchLp.topMargin = peers.isEmpty() ? dp(10) : 0;
            searchLp.bottomMargin = dp(2);
            deviceCardsHost.addView(searching, searchLp);
        }
        List<View> cards = new ArrayList<>();
        for (TrustedPeers.Peer peer : peers) {
            cards.add(buildSavedDeviceCard(peer, isHintUsable(peer.pin, localSubnet, now), busy));
        }
        for (NearbyPeers.Unknown unknown : unknowns) {
            cards.add(buildUnknownDeviceCard(unknown, busy));
        }
        if (!peers.isEmpty() && lan) {
            cards.add(buildPairDeviceCard(busy));
        }
        int index = 0;
        while (index < cards.size()) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setBaselineAligned(false);
            LinearLayout.LayoutParams firstLp = new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            firstLp.rightMargin = dp(4);
            row.addView(cards.get(index), firstLp);
            if (index + 1 < cards.size()) {
                LinearLayout.LayoutParams secondLp = new LinearLayout.LayoutParams(0,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                secondLp.leftMargin = dp(4);
                row.addView(cards.get(index + 1), secondLp);
            } else {
                View spacer = new View(this);
                LinearLayout.LayoutParams spacerLp = new LinearLayout.LayoutParams(0,
                        ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                spacerLp.leftMargin = dp(4);
                row.addView(spacer, spacerLp);
            }
            LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            rowLp.topMargin = dp(8);
            deviceCardsHost.addView(row, rowLp);
            index += 2;
        }
    }

    private View buildSavedDeviceCard(final TrustedPeers.Peer peer, boolean seenNearby, boolean busy) {
        final boolean isSelected = selectedPeer != null && selectedPeer.pin.equals(peer.pin);
        String label = NearbyPeers.savedCardLabel(seenNearby, isSelected);
        int labelColor = isSelected ? FastShareUi.PRIMARY_PRESSED
                : (seenNearby ? FastShareUi.PRIMARY : FastShareUi.MUTED);
        View card = buildDeviceCard(new Glyphs.PcGlyph(this), peer.name, label, labelColor,
                isSelected, busy);
        card.setOnClickListener(v -> {
            if (isModeSwitchBlocked()) {
                status(modeSwitchBlockedReason());
                return;
            }
            if (scanning) {
                stopScan(null);
            }
            selectPeerInternal(peer, true);
        });
        card.setOnLongClickListener(v -> {
            if (isModeSwitchBlocked()) {
                return true;
            }
            if (scanning) {
                stopScan(null);
            }
            showDeviceDialog();
            return true;
        });
        card.setContentDescription(peer.name + ", " + label
                + (isSelected ? ", selected" : "")
                + ". Double tap to select, long press to rename or forget.");
        final LocalStager.PreparedSource selection = preparedSource;
        if (selection != null && currentMode == MODE_SEND && !busy && !scanning
                && connectionMode == ConnectionMode.LAN && !offlineSessionBusy()
                && (seenNearby || !peer.address.isEmpty())) {
            for (TrustedPeers.Peer other : trustedPeers.all()) {
                if (!other.pin.equals(peer.pin) && other.name.equalsIgnoreCase(peer.name)) return card;
            }
            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.VERTICAL);
            actions.addView(card);
            Button send = FastShareUi.secondaryButton(this, "Send now");
            send.setContentDescription("Send now to " + peer.name);
            send.setOnClickListener(v -> {
                if (currentMode != MODE_SEND || preparedSource != selection || isModeSwitchBlocked()
                        || scanning || connectionMode != ConnectionMode.LAN || trustedPeers.find(peer.pin) == null) return;
                selectPeerInternal(peer, false);
                Target target = readTargetOrNull();
                if (target != null && target.savedPeer && peer.pin.equalsIgnoreCase(target.pin))
                    onSendConfirmed(selection, target);
            });
            actions.addView(send);
            return actions;
        }
        return card;
    }

    private View buildUnknownDeviceCard(final NearbyPeers.Unknown unknown, boolean busy) {
        View card = buildDeviceCard(new Glyphs.PcGlyph(this), unknown.name,
                NearbyPeers.UNKNOWN_CARD_LABEL, FastShareUi.MUTED, false, busy);
        card.setOnClickListener(v -> {
            if (isModeSwitchBlocked()) {
                status(modeSwitchBlockedReason());
                return;
            }
            if (scanning) {
                stopScan(null);
            }
            showUnknownNearbyDialog(unknown);
        });
        card.setContentDescription(unknown.name
                + ", seen nearby, not paired. Double tap to pair this device.");
        return card;
    }

    private View buildPairDeviceCard(boolean busy) {
        boolean normalWifi = normalWifiPairingContext();
        String title = PairDeviceUx.pairActionLabel(normalWifi);
        String label = normalWifi
                ? "Scan QR or show yours" : "Scan the QR on your PC";
        View card = buildDeviceCard(new Glyphs.QrGlyph(this), title,
                label, FastShareUi.PRIMARY, false, busy);
        card.setOnClickListener(v -> {
            if (scanning) {
                stopScan(null);
            }
            onPairPcClicked();
        });
        card.setOnLongClickListener(v -> {
            openManualInvitationFromAdvanced();
            return true;
        });
        card.setContentDescription(normalWifi
                ? "Pair device. Scan a QR code from a PC or another Android, show your own QR code, or long press to enter the invitation manually."
                : "Pair PC. Scan the QR code on your PC, or long press to enter the invitation manually.");
        return card;
    }

    /** Shared named-PC card: white sheet, simple PC/QR glyph, name and factual label only. */
    private View buildDeviceCard(Drawable glyph, String title, String label, int labelColor,
                                 boolean selected, boolean busy) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(FastShareUi.deviceCardBackground(this));
        card.setPadding(dp(14), dp(14), dp(14), dp(14));
        card.setMinimumHeight(dp(122));
        card.setSelected(selected);
        card.setClickable(!busy);
        card.setFocusable(true);
        card.setEnabled(!busy);
        card.setElevation(0f);
        card.setStateListAnimator(null);
        LinearLayout topRow = new LinearLayout(this);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);
        ImageView avatar = deviceAvatar(glyph, selected, 13f, 9);
        topRow.addView(avatar, new LinearLayout.LayoutParams(dp(38), dp(38)));
        if (selected) {
            // Unmistakable selection marker: filled blue badge with a white
            // check at the card's top-right, so the card outline can stay soft.
            Space spacer = new Space(this);
            topRow.addView(spacer, new LinearLayout.LayoutParams(0, 1, 1f));
            ImageView badge = new ImageView(this);
            badge.setImageDrawable(new Glyphs.SelectionCheckGlyph(this));
            badge.setBackground(FastShareUi.roundRect(this, FastShareUi.PRIMARY, 13f, 0f, 0));
            badge.setPadding(dp(4), dp(4), dp(4), dp(4));
            badge.setScaleType(ImageView.ScaleType.FIT_CENTER);
            badge.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            topRow.addView(badge, new LinearLayout.LayoutParams(dp(26), dp(26)));
        }
        card.addView(topRow, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView titleView = FastShareUi.textView(this, title, 15f,
                FastShareUi.INK, FastShareUi.medium());
        titleView.setMaxLines(2);
        titleView.setEllipsize(TextUtils.TruncateAt.END);
        titleView.setLineSpacing(dp(1), 1.05f);
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        titleLp.topMargin = dp(10);
        card.addView(titleView, titleLp);
        TextView labelView = FastShareUi.textView(this, label, 13f,
                labelColor, FastShareUi.sans());
        labelView.setMaxLines(2);
        labelView.setEllipsize(TextUtils.TruncateAt.END);
        labelView.setLineSpacing(dp(1), 1.05f);
        LinearLayout.LayoutParams labelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        labelLp.topMargin = dp(3);
        card.addView(labelView, labelLp);
        Motion.attachPressFeedback(card, Motion.PRESS_SCALE);
        return card;
    }

    /** First-use panel: prominent Pair device (normal Wi-Fi) or Pair PC (Offline/USB). */
    private View buildProminentPairPanel(boolean busy) {
        final boolean normalWifi = normalWifiPairingContext();
        final String pairTitle = PairDeviceUx.pairActionLabel(normalWifi);
        final String pairHint = normalWifi
                ? "Scan QR or show yours" : "Scan the QR on your PC";
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.HORIZONTAL);
        panel.setGravity(Gravity.CENTER_VERTICAL);
        panel.setBackground(FastShareUi.whiteCardBackground(this));
        panel.setPadding(dp(18), dp(16), dp(18), dp(16));
        panel.setMinimumHeight(dp(116));
        panel.setClickable(!busy);
        panel.setFocusable(true);
        panel.setEnabled(!busy);
        panel.setElevation(0f);
        panel.setStateListAnimator(null);
        panel.setOnClickListener(v -> onPairPcClicked());
        panel.setOnLongClickListener(v -> {
            openManualInvitationFromAdvanced();
            return true;
        });
        Motion.attachPressFeedback(panel, Motion.PRESS_SCALE);

        ImageView avatar = deviceAvatar(new Glyphs.QrGlyph(this), false, 18f, 14);
        panel.addView(avatar, new LinearLayout.LayoutParams(dp(56), dp(56)));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.addView(FastShareUi.textView(this, pairTitle, 20f,
                        FastShareUi.INK, FastShareUi.medium()),
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView hint = FastShareUi.textView(this, pairHint, 14.5f,
                FastShareUi.MUTED, FastShareUi.sans());
        hint.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams hintLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hintLp.topMargin = dp(6);
        texts.addView(hint, hintLp);
        LinearLayout.LayoutParams textLp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        textLp.leftMargin = dp(14);
        panel.addView(texts, textLp);
        panel.setContentDescription(normalWifi
                ? "Pair device. Scan a QR code from a PC or another Android, show your own QR code, or long press to enter the invitation manually."
                : "Pair PC. Scan the QR code on your PC, or long press to enter the invitation manually.");
        return panel;
    }

    /** First-use USB notice: pairing stays a Wi-Fi action; manual details live in Advanced. */
    private View buildUsbModePanel() {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.HORIZONTAL);
        panel.setGravity(Gravity.CENTER_VERTICAL);
        panel.setBackground(FastShareUi.whiteCardBackground(this));
        panel.setPadding(dp(16), dp(16), dp(16), dp(16));
        panel.setMinimumHeight(dp(112));
        ImageView avatar = deviceAvatar(new Glyphs.PcGlyph(this), false, 16f, 12);
        panel.addView(avatar, new LinearLayout.LayoutParams(dp(48), dp(48)));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.addView(FastShareUi.textView(this, "USB mode", 18f,
                        FastShareUi.INK, FastShareUi.medium()),
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView hint = FastShareUi.textView(this,
                "Pair a PC in Wi-Fi mode first, or open Advanced to enter its details manually.",
                13.5f, FastShareUi.MUTED, FastShareUi.sans());
        hint.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams hintLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hintLp.topMargin = dp(6);
        texts.addView(hint, hintLp);
        LinearLayout.LayoutParams textLp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        textLp.leftMargin = dp(14);
        panel.addView(texts, textLp);
        panel.setContentDescription(
                "USB mode. Pair a PC in Wi-Fi mode first, or open Advanced to enter its details manually.");
        return panel;
    }

    /** First-use Direct notice: saved devices only; pairing happens over Wi-Fi. */
    private View buildDirectModePanel() {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.HORIZONTAL);
        panel.setGravity(Gravity.CENTER_VERTICAL);
        panel.setBackground(FastShareUi.whiteCardBackground(this));
        panel.setPadding(dp(16), dp(16), dp(16), dp(16));
        panel.setMinimumHeight(dp(112));
        ImageView avatar = deviceAvatar(new Glyphs.DirectGlyph(this), false, 16f, 12);
        panel.addView(avatar, new LinearLayout.LayoutParams(dp(48), dp(48)));

        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.addView(FastShareUi.textView(this, "Wi-Fi Direct", 18f,
                        FastShareUi.INK, FastShareUi.medium()),
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        String hint = currentMode == MODE_SEND
                ? "No saved PC yet. Pair a PC over Wi-Fi first. Direct sends to a saved PC only and never asks for an IP address."
                : "No saved PC yet. Pair a PC over Wi-Fi first. Direct receives from a saved PC only and asks you to Accept each file.";
        TextView hintView = FastShareUi.textView(this, hint,
                13.5f, FastShareUi.MUTED, FastShareUi.sans());
        hintView.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams hintLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hintLp.topMargin = dp(6);
        texts.addView(hintView, hintLp);
        LinearLayout.LayoutParams textLp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        textLp.leftMargin = dp(14);
        panel.addView(texts, textLp);
        panel.setContentDescription("Wi-Fi Direct. " + hint);
        return panel;
    }

    /** Tapping an unpaired nearby PC never connects: it only invites pairing. */
    private void showUnknownNearbyDialog(final NearbyPeers.Unknown nearby) {
        if (isFinishing() || isDestroyed() || nearby == null) {
            return;
        }
        dismissDialogSafely(nearbyPairDialog);
        nearbyPairDialog = null;
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Pair " + nearby.name + " first?")
                .setMessage(pairingPcWording()
                        ? "This PC isn't paired with this phone yet. FastShare never trusts a nearby advertisement. Pair the PC with its QR code to send or receive safely."
                        : "This device isn't paired with this phone yet. FastShare never trusts a nearby advertisement. Pair it with its QR code to send or receive safely.")
                .setNegativeButton("Not now", null)
                .setPositiveButton(PairDeviceUx.pairActionLabel(normalWifiPairingContext()),
                        (d, w) -> onPairPcClicked())
                .create();
        dialog.setOnDismissListener(d -> {
            if (nearbyPairDialog == d) {
                nearbyPairDialog = null;
            }
        });
        nearbyPairDialog = dialog;
        dialog.show();
    }

    /** The pin actually used for transfers: the selected saved peer, else the manual field. */
    private String effectivePin() {
        if (selectedPeer != null) {
            return selectedPeer.pin;
        }
        if (pinField == null || pinField.getText() == null) {
            return "";
        }
        return pinField.getText().toString().trim();
    }

    /**
     * Selects a saved peer (collapsing manual fingerprint entry), or returns to
     * manual entry with {@code null}. Selection never happens from an advertisement.
     */
    private void selectPeerInternal(TrustedPeers.Peer peer, boolean announce) {
        hideSoftKeyboard();
        TrustedPeers.Peer previous = selectedPeer;
        if (peer == null) {
            if (previous == null) {
                refreshDeviceUi();
                return;
            }
            selectedPeer = null;
            UiTheme.writeLastSelectedPin(this, null);
            if (pinField != null) {
                pinField.setText(manualPinDraft == null ? "" : manualPinDraft);
            }
            resetPinHelper();
            refreshDeviceUi();
            if (announce) {
                status("Manual setup — open Advanced to enter details.");
                toast("Manual setup");
            }
            return;
        }
        TrustedPeers.Peer latest = trustedPeers == null ? null : trustedPeers.find(peer.pin);
        if (latest == null) {
            refreshDeviceUi();
            return;
        }
        if (previous == null) {
            manualPinDraft = pinField == null ? "" : pinField.getText().toString();
        }
        selectedPeer = latest;
        UiTheme.writeLastSelectedPin(this, latest.pin);
        if (currentMode == MODE_SEND) {
            if (isOfflineActive() && connectionMode == ConnectionMode.LAN) {
                // Offline Wi-Fi: only a route paired on this hotspot is usable; a
                // saved LAN address or nearby hint is never used.
                OfflineRoute route = offlineRoutes.get(latest.pin);
                if (route != null && addressField != null) {
                    addressField.setText(PeerAddress.format(route.host, route.port));
                }
            } else if (!latest.address.isEmpty()) {
                if (connectionMode == ConnectionMode.LAN) {
                    if (addressField != null) {
                        addressField.setText(latest.address);
                    }
                } else {
                    lanAddressDraft = latest.address;
                }
            }
        }
        if (pinField != null) {
            pinField.setText("");
        }
        refreshDeviceUi();
        if (announce) {
            status("Selected " + latest.name + ".");
            toast("Selected " + latest.name);
        }
    }

    /** Fresh-launch restore: sole saved PC, or an explicit last-selected pin when several exist. */
    private void restoreInitialSavedPeer() {
        if (selectedPeer != null || trustedPeers == null) {
            return;
        }
        List<TrustedPeers.Peer> saved = trustedPeers.all();
        String pin = PeerSelectionMemory.chooseInitialPin(saved,
                UiTheme.readLastSelectedPin(this));
        if (pin == null) {
            return;
        }
        TrustedPeers.Peer restored = trustedPeers.find(pin);
        if (restored != null) {
            selectPeerInternal(restored, false);
        }
    }

    private void dismissDeviceDialog() {
        Dialog dialog = deviceDialog;
        deviceDialog = null;
        dismissDialogSafely(dialog);
    }

    private static void dismissDialogSafely(Dialog dialog) {
        if (dialog == null) {
            return;
        }
        try {
            dialog.dismiss();
        } catch (RuntimeException ignored) {
            // Already dismissed or detached.
        }
    }

    /** Dialog listing only explicitly saved devices, with Rename, Forget and Pair PC. */
    private void showDeviceDialog() {
        if (isFinishing() || isDestroyed() || trustedPeers == null) {
            return;
        }
        dismissDeviceDialog();
        final List<TrustedPeers.Peer> peers = trustedPeers.all();
        final boolean usb = connectionMode == ConnectionMode.USB;
        final boolean direct = connectionMode == ConnectionMode.DIRECT;

        FrameLayout outer = new FrameLayout(this);
        int outerPad = dp(20);
        outer.setPadding(outerPad, outerPad, outerPad, outerPad);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(FastShareUi.dialogPanelBackground(this));
        panel.setPadding(dp(20), dp(18), dp(20), dp(14));

        TextView title = FastShareUi.textView(this, "Saved devices", 20f,
                FastShareUi.INK, FastShareUi.medium());
        panel.addView(title, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView caption = FastShareUi.textView(this,
                "Only devices you paired or chose to remember. Advertisements are never saved here.",
                13f, FastShareUi.MUTED, FastShareUi.sans());
        caption.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams captionLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        captionLp.topMargin = dp(6);
        panel.addView(caption, captionLp);

        if (peers.isEmpty()) {
            TextView empty = FastShareUi.textView(this,
                    usb
                            ? "No saved devices yet. Switch to Wi-Fi to pair a PC, or enter its fingerprint manually."
                            : (direct
                                    ? "No saved devices yet. Switch to Wi-Fi to pair a PC first; Direct mode uses saved devices only."
                                    : (normalWifiPairingContext()
                                    ? "No saved devices yet. Tap Pair device to scan a QR code or show your own QR code on this Wi-Fi, or enter the fingerprint manually."
                                    : "No saved devices yet. Tap Pair PC to scan the invitation shown on your PC, or enter the fingerprint manually.")),
                    13.5f, FastShareUi.MUTED, FastShareUi.sans());
            empty.setLineSpacing(dp(2), 1.08f);
            LinearLayout.LayoutParams emptyLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            emptyLp.topMargin = dp(12);
            panel.addView(empty, emptyLp);
        } else {
            ScrollView scroll = new ScrollView(this);
            scroll.setVerticalScrollBarEnabled(false);
            LinearLayout list = new LinearLayout(this);
            list.setOrientation(LinearLayout.VERTICAL);
            scroll.addView(list, new ScrollView.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
            for (TrustedPeers.Peer peer : peers) {
                list.addView(buildPeerRow(peer, usb));
            }
            LinearLayout.LayoutParams scrollLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    peers.size() > 4 ? dp(320) : ViewGroup.LayoutParams.WRAP_CONTENT);
            scrollLp.topMargin = dp(10);
            panel.addView(scroll, scrollLp);
        }

        if ((peers.isEmpty() || selectedPeer != null) && !direct) {
            Button manual = FastShareUi.secondaryButton(this, "Enter fingerprint manually");
            manual.setOnClickListener(v -> {
                selectPeerInternal(null, true);
                dismissDeviceDialog();
                // Bring the manual fallback fields into view immediately.
                setAdvancedExpanded(true);
            });
            LinearLayout.LayoutParams manualLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            manualLp.topMargin = dp(10);
            panel.addView(manual, manualLp);
        }
        if (!usb && !direct) {
            boolean normalWifi = normalWifiPairingContext();
            Button pair = FastShareUi.secondaryButton(this, PairDeviceUx.pairActionLabel(normalWifi));
            pair.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    new Glyphs.QrGlyph(this), null, null, null);
            pair.setContentDescription(normalWifi
                    ? "Pair a PC or another Android with a QR code or invitation"
                    : "Pair a PC by scanning its QR invitation");
            pair.setOnClickListener(v -> {
                dismissDeviceDialog();
                onPairPcClicked();
            });
            LinearLayout.LayoutParams pairLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            pairLp.topMargin = dp(8);
            panel.addView(pair, pairLp);
        } else {
            TextView usbNote = FastShareUi.helper(this, direct
                    ? "Switch to Wi-Fi to pair a new PC. Direct mode uses saved devices only."
                    : "Switch to Wi-Fi to pair a new PC. USB mode uses saved devices or a manual fingerprint.");
            usbNote.setLineSpacing(dp(1), 1.08f);
            LinearLayout.LayoutParams usbNoteLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            usbNoteLp.topMargin = dp(10);
            panel.addView(usbNote, usbNoteLp);
        }
        Button close = FastShareUi.secondaryButton(this, "Close");
        close.setContentDescription("Close saved devices");
        close.setOnClickListener(v -> dismissDeviceDialog());
        LinearLayout.LayoutParams closeLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        closeLp.topMargin = dp(8);
        panel.addView(close, closeLp);

        outer.addView(panel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(outer);
        dialog.setCanceledOnTouchOutside(true);
        dialog.setCancelable(true);
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT);
            window.setGravity(Gravity.CENTER);
        }
        dialog.setOnDismissListener(d -> {
            if (deviceDialog == d) {
                deviceDialog = null;
            }
        });
        deviceDialog = dialog;
        dialog.show();
    }

    private View buildPeerRow(final TrustedPeers.Peer peer, boolean usb) {
        boolean isSelected = selectedPeer != null && selectedPeer.pin.equals(peer.pin);
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setBackground(FastShareUi.peerRowBackground(this));
        container.setPadding(dp(12), dp(6), dp(8), dp(8));
        container.setMinimumHeight(dp(56));
        container.setClickable(true);
        container.setFocusable(true);
        container.setElevation(0f);
        container.setStateListAnimator(null);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        TextView name = FastShareUi.textView(this, peer.name, 15f,
                isSelected ? FastShareUi.PRIMARY : FastShareUi.INK, FastShareUi.medium());
        name.setSingleLine(true);
        name.setEllipsize(TextUtils.TruncateAt.END);
        top.addView(name, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button rename = FastShareUi.quietButton(this, "Rename",
                FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED);
        rename.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        rename.setContentDescription("Rename " + peer.name);
        rename.setOnClickListener(v -> {
            dismissDeviceDialog();
            showRenameDialog(peer);
        });
        top.addView(rename, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        Button forget = FastShareUi.quietButton(this, "Forget",
                FastShareUi.DESTRUCTIVE, FastShareUi.DESTRUCTIVE_PRESSED);
        forget.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        forget.setContentDescription("Forget " + peer.name);
        forget.setOnClickListener(v -> {
            dismissDeviceDialog();
            confirmForgetDialog(peer);
        });
        top.addView(forget, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        container.addView(top, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView detail = FastShareUi.textView(this,
                (isSelected ? "Selected · " : "") + peer.shortPin() + " · "
                        + (peer.address.isEmpty() ? "no saved address" : peer.address),
                12.5f, FastShareUi.MUTED, FastShareUi.mono());
        detail.setSingleLine(true);
        detail.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        container.addView(detail, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        container.setContentDescription((isSelected ? "Selected. " : "") + peer.name
                + ", saved device. "
                + (peer.address.isEmpty() ? "No saved address. " : "Address " + peer.address + ". ")
                + "Fingerprint " + peer.shortPin() + ". Double tap to use.");
        container.setOnClickListener(v -> {
            selectPeerInternal(peer, true);
            dismissDeviceDialog();
        });

        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        rowLp.topMargin = dp(8);
        container.setLayoutParams(rowLp);
        return container;
    }

    private void showRenameDialog(final TrustedPeers.Peer peer) {
        if (isFinishing() || isDestroyed() || peer == null) {
            return;
        }
        dismissDialogSafely(renameDialog);
        renameDialog = null;
        final EditText input = FastShareUi.input(this);
        input.setSingleLine(true);
        input.setText(peer.name);
        input.setSelection(input.getText().length());
        input.setHint("Friendly name");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        FrameLayout wrap = new FrameLayout(this);
        int pad = dp(20);
        wrap.setPadding(pad, dp(8), pad, 0);
        wrap.addView(input, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Rename device")
                .setView(wrap)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Rename", null)
                .create();
        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    String raw = input.getText() == null ? "" : input.getText().toString();
                    if (raw.trim().isEmpty()) {
                        input.setError("Enter a friendly name");
                        return;
                    }
                    TrustedPeers.Peer updated = trustedPeers.rename(peer.pin, raw);
                    if (updated == null) {
                        input.setError("Enter a shorter name");
                        return;
                    }
                    if (selectedPeer != null && selectedPeer.pin.equals(updated.pin)) {
                        selectedPeer = updated;
                    }
                    refreshDeviceUi();
                    status("Renamed to " + updated.name + ".");
                    toast("Renamed to " + updated.name);
                    dialog.dismiss();
                    showDeviceDialog();
                }));
        dialog.setOnDismissListener(d -> {
            if (renameDialog == d) {
                renameDialog = null;
            }
        });
        renameDialog = dialog;
        dialog.show();
    }

    private void confirmForgetDialog(final TrustedPeers.Peer peer) {
        if (isFinishing() || isDestroyed() || peer == null) {
            return;
        }
        dismissDialogSafely(forgetDialog);
        forgetDialog = null;
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Forget " + peer.name + "?")
                .setMessage("FastShare will remove this saved fingerprint, name and address from this phone. You can pair the PC again later.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Forget", (d, w) -> {
                    boolean removed = trustedPeers.forget(peer.pin);
                    if (selectedPeer != null && selectedPeer.pin.equals(peer.pin)) {
                        selectedPeer = null;
                        UiTheme.writeLastSelectedPin(this, null);
                        if (pinField != null) {
                            pinField.setText(manualPinDraft == null ? "" : manualPinDraft);
                        }
                        resetPinHelper();
                    }
                    refreshDeviceUi();
                    if (removed) {
                        status("Forgot " + peer.name + " — its fingerprint is no longer saved.");
                        toast("Forgot " + peer.name);
                        log("forgot saved device " + peer.name);
                    }
                })
                .create();
        dialog.setOnDismissListener(d -> {
            if (forgetDialog == d) {
                forgetDialog = null;
            }
        });
        forgetDialog = dialog;
        dialog.show();
    }

    /**
     * Explicit "Remember" offer after a successful, manually pinned transfer.
     * Never called automatically and never for advertisements.
     */
    private void promptRememberPeer(final String pin, final String suggestedName,
                                    final String host, final String address,
                                    final boolean receive) {
        if (isFinishing() || isDestroyed() || pin == null || !PeerPin.isHex64(pin)
                || trustedPeers == null || trustedPeers.find(pin) != null) {
            return;
        }
        dismissDialogSafely(rememberDialog);
        rememberDialog = null;
        String cleanSuggestion = TrustedPeers.friendlyName(suggestedName, null);
        final String fallbackName = cleanSuggestion != null
                ? cleanSuggestion
                : (host != null && !host.trim().isEmpty() ? host.trim() : "Paired PC");
        final EditText input = FastShareUi.input(this);
        input.setSingleLine(true);
        input.setText(fallbackName);
        input.setSelection(input.getText().length());
        input.setHint("Friendly name (e.g. Office PC)");
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        FrameLayout wrap = new FrameLayout(this);
        int pad = dp(20);
        wrap.setPadding(pad, dp(8), pad, 0);
        wrap.addView(input, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        String addressNote = address == null || address.isEmpty()
                ? "Only the fingerprint is saved; enter the address when sending."
                : "The address " + address + " is saved too.";
        final String saveAddress = address == null ? "" : address;
        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(receive ? "Remember this sender?" : "Remember this PC?")
                .setMessage("Save this device's pinned fingerprint on this phone? " + addressNote)
                .setView(wrap)
                .setNegativeButton("Not now",
                        (d, w) -> status("Not remembered — the fingerprint was not saved."))
                .setPositiveButton("Remember", null)
                .create();
        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    String raw = input.getText() == null ? "" : input.getText().toString();
                    String friendly = TrustedPeers.friendlyName(raw, fallbackName);
                    TrustedPeers.Peer saved = trustedPeers.remember(pin, friendly, saveAddress,
                            System.currentTimeMillis());
                    if (saved == null) {
                        input.setError("Enter a shorter name");
                        return;
                    }
                    dialog.dismiss();
                    refreshDeviceUi();
                    status("Remembered " + saved.name + " — pick it from the saved devices next time.");
                    toast("Remembered " + saved.name);
                    log("remembered paired device " + saved.name);
                }));
        dialog.setOnDismissListener(d -> {
            if (rememberDialog == d) {
                rememberDialog = null;
            }
        });
        rememberDialog = dialog;
        dialog.show();
    }

    private void setMode(int mode, boolean userAction) {
        if (mode != MODE_SEND && mode != MODE_RECEIVE) {
            return;
        }
        if (mode == currentMode) {
            syncModeSelection();
            return;
        }
        if (isModeSwitchBlocked()) {
            syncModeSelection();
            if (userAction) {
                status(modeSwitchBlockedReason());
            }
            return;
        }
        if (scanning) {
            stopScan(null);
        }
        dismissConfirmDialog();
        dismissDeviceDialog();
        resetHeroForModeSwitch();
        resetPinHelper();
        // Never carry a manual fingerprint entered for one direction into the other.
        // A saved device chosen by the user stays selected because the same PC can
        // be the receiver or the sender.
        manualPinDraft = "";
        if (pinField != null) {
            pinField.setText("");
        }
        currentMode = mode;
        if (mode == MODE_SEND && successCheckView != null) {
            successCheckView.cancelAnimation();
        }
        applyModeUi(true);
        updatePreparedUi();
        updateReceivedUi();
        clearStatus();
    }

    private void toggleDetails() {
        detailsExpanded = !detailsExpanded;
        detailsChevron.setExpanded(detailsExpanded);
        detailsContent.setVisibility(detailsExpanded ? View.VISIBLE : View.GONE);
        deviceNameGroup.setVisibility(detailsExpanded && currentMode == MODE_RECEIVE
                ? View.VISIBLE : View.GONE);
        detailsHeader.setContentDescription(detailsExpanded ? "Details, expanded" : "Details, collapsed");
        if (detailsExpanded) {
            flushPendingLogs();
        }
    }

    private void pastePeerFingerprint() {
        CharSequence raw = null;
        try {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (clipboard == null) {
                rejectPaste("Clipboard is unavailable — nothing pasted.");
                return;
            }
            ClipData clip = clipboard.getPrimaryClip();
            if (clip != null && clip.getItemCount() > 0) {
                ClipData.Item item = clip.getItemAt(0);
                if (item != null) {
                    raw = item.getText();
                }
            }
        } catch (RuntimeException error) {
            rejectPaste("Clipboard could not be read — nothing pasted.");
            return;
        }
        String normalized = PeerPin.normalizeClipboard(raw);
        if (normalized == null) {
            rejectPaste("Clipboard is not a 64-character hex fingerprint — nothing pasted.");
            return;
        }
        pinField.setText(normalized);
        pinField.setSelection(normalized.length());
        setPinHelper("Fingerprint pasted.", FastShareUi.PRIMARY);
        status("Fingerprint pasted — match all 64 characters with the other device.");
        toast("Fingerprint pasted");
    }

    private void rejectPaste(String message) {
        setPinHelper(message, FastShareUi.DESTRUCTIVE);
        status(message);
        toast(message);
    }

    private void setPinHelper(String text, int color) {
        if (pinHelperView == null) {
            return;
        }
        pinHelperView.setText(text);
        UiTheme.setTextColor(pinHelperView, color);
    }

    private void resetPinHelper() {
        setPinHelper(PIN_HELPER_DEFAULT, FastShareUi.MUTED);
    }

    private CharSequence readClipboardTextOrNull() {
        try {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (clipboard == null) {
                return null;
            }
            ClipData clip = clipboard.getPrimaryClip();
            if (clip == null || clip.getItemCount() == 0) {
                return null;
            }
            ClipData.Item item = clip.getItemAt(0);
            return item == null ? null : item.getText();
        } catch (RuntimeException error) {
            return null;
        }
    }

    // ---------------------------------------------------------------------
    // Pair-flow origin guard (normal LAN vs current Offline Wi-Fi hotspot session)
    // ---------------------------------------------------------------------

    private void beginPairFlow() {
        pairingFlowOffline = isOfflineActive();
        pairingFlowSessionId = pairingFlowOffline && offlineHotspot != null
                ? offlineHotspot.sessionId() : 0;
    }

    private void clearPairFlow() {
        pairingFlowOffline = false;
        pairingFlowSessionId = 0;
    }

    private void clearPairingOfflineFields() {
        pairingOffline = false;
        pairingOfflineSessionId = 0;
        pairingOfflineLocalIp = null;
        pairingOfflinePrefix = -1;
    }

    private boolean isCurrentOfflineSession(int sessionId) {
        return offlineHotspot != null && isOfflineActive()
                && offlineHotspot.sessionId() == sessionId;
    }

    private boolean isInvitationOnOfflineSubnet(PairInvitation invitation) {
        if (invitation == null || offlineHotspot == null) {
            return false;
        }
        return OfflineWifiPolicy.isHostOnOfflineSubnet(invitation.host(),
                offlineHotspot.subnet(), offlineHotspot.localIp());
    }

    /**
     * Keeps the pairing flow on its original network. An Offline Wi-Fi flow whose
     * hotspot stopped or changed never falls back to normal LAN pairing (stale QR
     * results are rejected), and a normal flow never switches to offline mid-way.
     */
    private boolean validatePairFlowNetwork() {
        if (pairingFlowOffline) {
            if (isCurrentOfflineSession(pairingFlowSessionId)) {
                return true;
            }
            clearPairFlow();
            status("Pairing cancelled — Offline Wi-Fi stopped; nothing was paired.");
            toast("Offline Wi-Fi stopped");
            showOfflineGuideDialog("Offline Wi-Fi is no longer active",
                    "Offline Wi-Fi stopped or changed, so that QR code can no longer be used — nothing was paired. "
                            + "Start Offline Wi-Fi again and scan a fresh QR code from your PC, or use regular Wi-Fi mode.");
            return false;
        }
        if (isOfflineActive() || offlineSessionBusy()) {
            clearPairFlow();
            status("Pairing cancelled — network mode changed; nothing was paired.");
            showOfflineGuideDialog("Network changed",
                    "Offline Wi-Fi is active now, so a regular Wi-Fi QR code can't be used — nothing was paired. "
                            + "Scan a fresh QR code for this hotspot, or stop Offline Wi-Fi first.");
            return false;
        }
        return true;
    }

    private void rejectOfflineInvitationHost() {
        clearPairFlow();
        status("Pairing cancelled — that QR code isn't for this Offline Wi-Fi network; nothing was sent.");
        toast("Not an Offline Wi-Fi QR code");
        showOfflineGuideDialog("Use the Offline Wi-Fi QR code",
                "That invitation doesn't point to a PC on this phone's Offline Wi-Fi network (same private IPv4 subnet, prefix 8–30). "
                        + "On your PC, join this phone's Offline Wi-Fi hotspot, create a fresh QR code, then scan it again. Nothing was sent.");
    }

    // ---------------------------------------------------------------------
    // Easy pairing: Pair PC -> in-app QR scan (camera permission on tap only)
    // -> validate -> confirm -> joinInvitation -> explicit SAS confirm -> save
    // ---------------------------------------------------------------------

    private boolean normalWifiPairingContext() {
        return connectionMode == ConnectionMode.LAN && !isOfflineActive()
                && !offlineSessionBusy();
    }

    private boolean pairingPcWording() {
        return pairingFlowOffline || isOfflineActive() || connectionMode == ConnectionMode.USB
                || connectionMode == ConnectionMode.DIRECT || offlineSessionBusy();
    }

    private String pairingPeerWording() {
        return pairingPcWording() ? "PC" : "other device";
    }

    private boolean pairingPreflightBlocked() {
        if (pairingActive) {
            status("Pairing is already in progress.");
            return true;
        }
        if (offlineStarting()) {
            toast("Still preparing Offline Wi-Fi…");
            return true;
        }
        if (transferring || receiving || preparing || savingReceived) {
            status("Finish the current transfer before pairing.");
            toast("Finish the current transfer first");
            return true;
        }
        if (!ConnectionMode.allowsPairing(connectionMode)) {
            status(pairingPcWording()
                    ? "Switch to Wi-Fi to pair a PC — " + (ConnectionMode.isDirect(connectionMode)
                            ? "Direct mode uses saved devices only."
                            : "USB mode uses saved devices or a manual fingerprint.")
                    : "Switch to Wi-Fi to pair a device — USB mode uses saved devices or a manual fingerprint.");
            toast(pairingPcWording() ? "Switch to Wi-Fi to pair a PC" : "Switch to Wi-Fi to pair a device");
            return true;
        }
        return false;
    }

    private void onPairPcClicked() {
        if (normalWifiPairingContext()) {
            if (pairingPreflightBlocked()) {
                return;
            }
            hideSoftKeyboard();
            showPairDeviceSheet();
            return;
        }
        startPcQrScanFlow();
    }

    /** Existing PC/Offline QR scan flow; offline PC-specific wording is preserved. */
    private void startPcQrScanFlow() {
        if (pairingPreflightBlocked()) {
            return;
        }
        // Record the pairing origin once: an Offline Wi-Fi QR flow must stay offline
        // even if the hotspot stops while the scanner or dialogs are open.
        beginPairFlow();
        requestCameraForQrScan();
    }

    private void requestCameraForQrScan() {
        if (checkSelfPermission(CAMERA_PERMISSION) == PackageManager.PERMISSION_GRANTED) {
            launchPairScanner();
            return;
        }
        // Camera permission is requested only after the explicit scan action.
        try {
            requestPermissions(new String[]{CAMERA_PERMISSION}, REQUEST_CAMERA_PERMISSION);
        } catch (RuntimeException error) {
            openManualInvitationDialog(pairingPcWording()
                    ? "Camera permission could not be requested. Paste the invitation from your PC below, "
                            + "or allow Camera for FastShare in Settings and tap Pair PC again to scan."
                    : "Camera permission could not be requested. Paste the invitation below, "
                            + "or allow Camera for FastShare in Settings and try Scan QR code again.");
        }
    }

    private void dismissPairDeviceSheet() {
        Dialog dialog = pairDeviceSheetDialog;
        pairDeviceSheetDialog = null;
        dismissDialogSafely(dialog);
    }

    /** Concise normal-Wi-Fi pairing sheet: scan, show my QR, or enter invitation. */
    private void showPairDeviceSheet() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        dismissPairDeviceSheet();
        FrameLayout outer = new FrameLayout(this);
        int outerPad = dp(20);
        outer.setPadding(outerPad, outerPad, outerPad, outerPad);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(FastShareUi.dialogPanelBackground(this));
        panel.setPadding(dp(20), dp(18), dp(20), dp(16));
        panel.addView(FastShareUi.textView(this, PairDeviceUx.SHEET_TITLE, 20f,
                        FastShareUi.INK, FastShareUi.medium()),
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView howTo = FastShareUi.textView(this, PairDeviceUx.SHEET_HOW_TO, 13.5f,
                FastShareUi.MUTED, FastShareUi.sans());
        howTo.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams howLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        howLp.topMargin = dp(8);
        panel.addView(howTo, howLp);

        Button scan = FastShareUi.primaryButton(this, PairDeviceUx.SCAN_QR_LABEL);
        scan.setContentDescription(PairDeviceUx.SCAN_QR_DESCRIPTION);
        scan.setOnClickListener(v -> {
            dismissPairDeviceSheet();
            startPairScanFromSheet();
        });
        LinearLayout.LayoutParams scanLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        scanLp.topMargin = dp(14);
        panel.addView(scan, scanLp);

        Button showQr = FastShareUi.secondaryButton(this, PairDeviceUx.SHOW_QR_LABEL);
        showQr.setContentDescription(PairDeviceUx.SHOW_QR_DESCRIPTION);
        showQr.setOnClickListener(v -> {
            dismissPairDeviceSheet();
            beginHostPairingRequest();
        });
        LinearLayout.LayoutParams showLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        showLp.topMargin = dp(8);
        panel.addView(showQr, showLp);

        Button enter = FastShareUi.secondaryButton(this, PairDeviceUx.ENTER_INVITATION_LABEL);
        enter.setContentDescription(PairDeviceUx.ENTER_INVITATION_DESCRIPTION);
        enter.setOnClickListener(v -> {
            dismissPairDeviceSheet();
            if (pairingPreflightBlocked()) {
                return;
            }
            beginPairFlow();
            openManualInvitationDialog(null);
        });
        LinearLayout.LayoutParams enterLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        enterLp.topMargin = dp(8);
        panel.addView(enter, enterLp);

        Button cancel = FastShareUi.quietButton(this, PairDeviceUx.CANCEL_LABEL,
                FastShareUi.MUTED, FastShareUi.PRIMARY);
        cancel.setOnClickListener(v -> dismissPairDeviceSheet());
        LinearLayout.LayoutParams cancelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cancelLp.topMargin = dp(6);
        cancelLp.gravity = Gravity.CENTER_HORIZONTAL;
        panel.addView(cancel, cancelLp);

        outer.addView(panel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(outer);
        dialog.setCancelable(true);
        dialog.setCanceledOnTouchOutside(true);
        dialog.setOnCancelListener(d -> dismissPairDeviceSheet());
        dialog.setOnDismissListener(d -> {
            if (pairDeviceSheetDialog == d) {
                pairDeviceSheetDialog = null;
            }
        });
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT);
            window.setGravity(Gravity.CENTER);
        }
        pairDeviceSheetDialog = dialog;
        dialog.show();
    }

    private void startPairScanFromSheet() {
        if (pairingPreflightBlocked()) {
            return;
        }
        beginPairFlow();
        requestCameraForQrScan();
    }

    private void beginHostPairingRequest() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (pairingPreflightBlocked()) {
            return;
        }
        if (!normalWifiPairingContext()) {
            status("Show my QR code works on regular Wi-Fi only.");
            return;
        }
        if (scanning) {
            stopScan(null);
        }
        hideSoftKeyboard();
        requestLocalNetworkFor(PERMISSION_ACTION_HOST_PAIR, null, null, null);
    }

    /**
     * Exactly one non-VPN Wi-Fi network (NET_CAPABILITY_NOT_VPN) with one
     * concrete private IPv4/prefix. A separate VPN may also be active; this UI
     * only reads metadata and never binds the process/routes or changes VPN
     * policy. Native performs the default OS route-to-peer check before TLS.
     */
    private HostNetworkSelector.Selection currentHostWifiSelection() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(
                    CONNECTIVITY_SERVICE);
            if (cm == null) {
                return HostNetworkSelector.select(null, 0);
            }
            Network[] networks = cm.getAllNetworks();
            if (networks == null) {
                return HostNetworkSelector.select(null, 0);
            }
            int nonVpnWifiNetworks = 0;
            List<HostNetworkSelector.Address> candidates = new ArrayList<>();
            for (Network network : networks) {
                NetworkCapabilities capabilities = cm.getNetworkCapabilities(network);
                if (capabilities == null) {
                    continue;
                }
                if (!capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        || !capabilities.hasCapability(
                                NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        || capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    continue;
                }
                nonVpnWifiNetworks++;
                LinkProperties properties = cm.getLinkProperties(network);
                if (properties == null) {
                    continue;
                }
                for (LinkAddress linkAddress : properties.getLinkAddresses()) {
                    InetAddress address = linkAddress.getAddress();
                    if (address instanceof Inet4Address && !address.isLoopbackAddress()) {
                        candidates.add(new HostNetworkSelector.Address(
                                address.getHostAddress(), linkAddress.getPrefixLength()));
                    }
                }
            }
            return HostNetworkSelector.select(candidates, nonVpnWifiNetworks);
        } catch (RuntimeException error) {
            return HostNetworkSelector.select(null, 0);
        }
    }

    /** Starts the 90 s concrete-address Android host invitation on a worker thread. */
    private void beginHostInvitation() {
        if (isFinishing() || isDestroyed() || pairingActive) {
            return;
        }
        if (!normalWifiPairingContext()) {
            status("Show my QR code works on regular Wi-Fi only.");
            return;
        }
        HostNetworkSelector.Selection selection = currentHostWifiSelection();
        if (!selection.ok()) {
            status(selection.guidance);
            showPairingGuidanceDialog("Can't show QR code", selection.guidance);
            return;
        }
        if (scanning) {
            stopScan(null);
        }
        hideSoftKeyboard();
        pairingFlowOffline = false;
        pairingFlowSessionId = 0;
        pairingOffline = false;
        pairingOfflineSessionId = 0;
        pairingOfflineLocalIp = null;
        pairingOfflinePrefix = -1;
        pairingActive = true;
        hostPairingActive = true;
        pairingCancelled = false;
        pairingConfirmed = false;
        pairingCancelMessage = null;
        pairingInvitation = null;
        pairingStartedAtMs = SystemClock.elapsedRealtime();
        hostQrDeadlineMs = pairingStartedAtMs
                + HostInvitationSupport.TIMEOUT_SECONDS * 1000L;
        pairingDeadlineMs = hostQrDeadlineMs;
        final int generation = ++pairingGeneration;
        hostPairingGeneration = generation;
        synchronized (pairLock) {
            pairConfirmLatch = null;
            pairConfirmDecision = false;
        }
        showHostQrDialog(generation);
        mainHandler.removeCallbacks(hostQrCountdownTick);
        mainHandler.post(hostQrCountdownTick);
        refreshDeviceUi();
        updateFooterAction();
        updateModeTabsEnabled();
        status("Show my QR code — one-time code for this Wi-Fi, valid up to 90 s. Nothing is paired until both codes match.");
        final String localIp = selection.address.localIp;
        final int prefix = selection.address.prefixLength;
        final String displayName = sanitize(nameField == null || nameField.getText() == null
                ? defaultName() : nameField.getText().toString());
        try {
            worker.execute(() -> {
                String result;
                try {
                    result = NativeBridge.hostInvitation(localIp, prefix, identityDir,
                            displayName, HostInvitationSupport.TIMEOUT_SECONDS,
                            uri -> reportHostInvitationReady(generation, uri),
                            sas -> requestPairConfirmation(generation, sas));
                } catch (Throwable error) {
                    result = "ERR\n" + describe(error);
                }
                final String finalResult = result;
                runOnUiThread(() -> finishHostPairing(generation, finalResult));
            });
        } catch (RejectedExecutionException error) {
            finishHostPairing(generation, "ERR\n" + describe(error));
        }
    }

    /** Worker-thread callback: encode the URI straight to QR modules, never log it. */
    private void reportHostInvitationReady(final int generation, String uri) {
        PairQrCode code = null;
        try {
            code = PairQrCode.encode(uri);
        } catch (RuntimeException error) {
            code = null;
        }
        final PairQrCode encoded = code;
        runOnUiThread(() -> {
            if (generation != hostPairingGeneration) {
                return;
            }
            if (pairingCancelled) {
                // Cancellation raced the native start; cancel the now-running host loop too.
                try {
                    NativeBridge.cancelHostInvitation();
                } catch (Throwable ignored) {
                    // Native library unavailable or host already finished.
                }
                return;
            }
            if (!hostPairingActive) {
                return;
            }
            if (encoded == null) {
                cancelHostPairing("Couldn't create the one-time QR code — nothing was paired.");
                return;
            }
            if (hostQrView != null) {
                hostQrView.setCode(encoded);
            }
            if (hostQrStatusView != null) {
                setTextIfChanged(hostQrStatusView, PairDeviceUx.HOST_QR_WAITING);
            }
            if (hostQrCountdownView != null) {
                setTextIfChanged(hostQrCountdownView,
                        HostInvitationSupport.countdownLabel(
                                hostQrDeadlineMs - SystemClock.elapsedRealtime()));
            }
        });
    }

    private void showHostQrDialog(final int generation) {
        dismissHostQrDialog();
        if (isFinishing() || isDestroyed()) {
            return;
        }
        FrameLayout outer = new FrameLayout(this);
        int outerPad = dp(20);
        outer.setPadding(outerPad, outerPad, outerPad, outerPad);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(FastShareUi.dialogPanelBackground(this));
        panel.setPadding(dp(20), dp(18), dp(20), dp(16));
        panel.addView(FastShareUi.textView(this, PairDeviceUx.HOST_QR_TITLE, 20f,
                        FastShareUi.INK, FastShareUi.medium()),
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView help = FastShareUi.textView(this, PairDeviceUx.HOST_QR_HELP, 13f,
                FastShareUi.MUTED, FastShareUi.sans());
        help.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams helpLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        helpLp.topMargin = dp(8);
        panel.addView(help, helpLp);

        FrameLayout qrFrame = new FrameLayout(this);
        qrFrame.setBackground(FastShareUi.roundRect(this, FastShareUi.WHITE, 12f,
                FastShareUi.BORDER_DP, FastShareUi.RULE));
        qrFrame.setPadding(dp(8), dp(8), dp(8), dp(8));
        hostQrView = new PairQrCodeView(this);
        int qrSide = Math.min(dp(220), Math.max(dp(120),
                getResources().getDisplayMetrics().widthPixels - dp(96)));
        qrFrame.addView(hostQrView, new FrameLayout.LayoutParams(qrSide, qrSide,
                Gravity.CENTER));
        LinearLayout.LayoutParams qrLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        qrLp.topMargin = dp(10);
        panel.addView(qrFrame, qrLp);

        hostQrStatusView = FastShareUi.textView(this, PairDeviceUx.HOST_QR_PREPARING, 13f,
                FastShareUi.MUTED, FastShareUi.sans());
        hostQrStatusView.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams statusLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        statusLp.topMargin = dp(10);
        panel.addView(hostQrStatusView, statusLp);

        hostQrCountdownView = FastShareUi.textView(this,
                HostInvitationSupport.countdownLabel(
                        hostQrDeadlineMs - SystemClock.elapsedRealtime()),
                13.5f, FastShareUi.PRIMARY, FastShareUi.monoMedium());
        hostQrCountdownView.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams countLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        countLp.topMargin = dp(4);
        panel.addView(hostQrCountdownView, countLp);

        TextView secureNote = FastShareUi.textView(this, PairDeviceUx.HOST_QR_SECURE_NOTE,
                11.5f, FastShareUi.MUTED, FastShareUi.sans());
        secureNote.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams noteLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        noteLp.topMargin = dp(4);
        panel.addView(secureNote, noteLp);

        Button cancel = FastShareUi.secondaryButton(this, PairDeviceUx.CANCEL_LABEL);
        cancel.setContentDescription("Cancel showing the one-time QR code");
        cancel.setOnClickListener(v ->
                cancelHostPairing("Pairing cancelled — nothing was paired."));
        LinearLayout.LayoutParams cancelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cancelLp.topMargin = dp(12);
        panel.addView(cancel, cancelLp);

        outer.addView(panel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(outer);
        dialog.setCancelable(true);
        dialog.setCanceledOnTouchOutside(false);
        dialog.setOnCancelListener(d ->
                cancelHostPairing("Pairing cancelled — nothing was paired."));
        dialog.setOnDismissListener(d -> {
            if (hostQrDialog == d) {
                hostQrDialog = null;
                hostQrView = null;
                hostQrStatusView = null;
                hostQrCountdownView = null;
            }
        });
        Window window = dialog.getWindow();
        if (window != null) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT);
            window.setGravity(Gravity.CENTER);
        }
        hostQrDialog = dialog;
        dialog.show();
    }

    private void dismissHostQrDialog() {
        Dialog dialog = hostQrDialog;
        hostQrDialog = null;
        hostQrView = null;
        hostQrStatusView = null;
        hostQrCountdownView = null;
        dismissDialogSafely(dialog);
    }

    /** Cancels only the active host invitation; the worker returns and finishes cleanup. */
    private void cancelHostPairing(String message) {
        if (!hostPairingActive) {
            return;
        }
        mainHandler.removeCallbacks(hostQrCountdownTick);
        mainHandler.removeCallbacks(pairConfirmTimeout);
        mainHandler.removeCallbacks(pairingBudgetTick);
        boolean alreadyCancelled = pairingCancelled;
        pairingCancelled = true;
        if (message != null) {
            pairingCancelMessage = message;
        }
        resolvePairConfirmation(false);
        dismissHostQrDialog();
        dismissPairingDialog();
        try {
            NativeBridge.cancelHostInvitation();
        } catch (Throwable ignored) {
            // Native library unavailable or host already finished.
        }
        if (!alreadyCancelled && message != null) {
            status(message);
            toast(message);
        }
    }

    /** Saves a hosted Android peer only after a validated OK result from native. */
    private void finishHostPairing(int generation, String result) {
        if (isDestroyed() || generation != hostPairingGeneration) {
            return;
        }
        mainHandler.removeCallbacks(hostQrCountdownTick);
        mainHandler.removeCallbacks(pairConfirmTimeout);
        mainHandler.removeCallbacks(pairingBudgetTick);
        boolean wasCancelled = pairingCancelled;
        String cancelMessage = pairingCancelMessage;
        pairingCancelMessage = null;
        hostPairingActive = false;
        pairingActive = false;
        pairingCancelled = false;
        pairingConfirmed = false;
        pairingInvitation = null;
        synchronized (pairLock) {
            pairConfirmLatch = null;
        }
        dismissHostQrDialog();
        dismissPairingDialog();
        refreshDeviceUi();
        updateFooterAction();
        updateModeTabsEnabled();
        if (wasCancelled) {
            status(cancelMessage != null ? cancelMessage
                    : "Pairing cancelled — nothing was paired.");
            return;
        }
        HostInvitationSupport.Result parsed = HostInvitationSupport.parse(result);
        if (!parsed.ok) {
            String guidance = HostInvitationSupport.guidanceForError(parsed.error);
            status(guidance);
            log("host pairing failed: " + parsed.error);
            showPairingGuidanceDialog("Pairing didn't complete", guidance);
            return;
        }
        String address = HostInvitationSupport.savedAddress(parsed.host);
        TrustedPeers.Peer saved = trustedPeers == null ? null
                : trustedPeers.remember(parsed.pin, parsed.displayName, address,
                        System.currentTimeMillis());
        if (saved == null) {
            status("Pairing failed — the paired device could not be saved.");
            toast("Pairing failed");
            return;
        }
        selectPeerInternal(saved, false);
        refreshDeviceUi();
        updateFooterAction();
        updateModeTabsEnabled();
        status("Paired with " + saved.name + " — ready to use on this Wi-Fi.");
        toast("Paired with " + saved.name);
        log("paired with saved device " + saved.name);
    }

    /** Direct manual pairing path from Advanced; never asks for camera permission. */
    private void openManualInvitationFromAdvanced() {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        if (pairingActive) {
            status("Pairing is already in progress.");
            return;
        }
        if (offlineStarting()) {
            toast("Still preparing Offline Wi-Fi…");
            status("Wait for Offline Wi-Fi preparation to finish before pairing.");
            return;
        }
        if (transferring || receiving || preparing || savingReceived) {
            status("Finish the current transfer before pairing.");
            toast("Finish the current transfer first");
            return;
        }
        if (!ConnectionMode.allowsPairing(connectionMode)) {
            status(pairingPcWording()
                    ? "Switch to Wi-Fi to pair a PC — " + (ConnectionMode.isDirect(connectionMode)
                            ? "Direct mode uses saved devices only."
                            : "USB mode uses saved devices or a manual fingerprint.")
                    : "Switch to Wi-Fi to pair a device — USB mode uses saved devices or a manual fingerprint.");
            toast(pairingPcWording() ? "Switch to Wi-Fi to pair a PC" : "Switch to Wi-Fi to pair a device");
            return;
        }
        hideSoftKeyboard();
        beginPairFlow();
        openManualInvitationDialog(null);
    }

    private void launchPairScanner() {
        if (scanning) {
            stopScan(null);
        }
        try {
            Intent intent = new Intent(this, PairScanActivity.class);
            startActivityForResult(intent, REQUEST_PAIR_SCAN);
            status(PairDeviceUx.scanStatus(pairingPcWording()));
        } catch (RuntimeException error) {
            log("pair scanner unavailable: " + describe(error));
            openManualInvitationDialog(pairingPcWording()
                    ? "The in-app camera scanner is unavailable here. Paste the invitation from your PC below, "
                            + "or check Camera access in Settings and tap Pair PC again to scan."
                    : "The in-app camera scanner is unavailable here. Paste the invitation below, "
                            + "or check Camera access in Settings and try Scan QR code again.");
        }
    }

    /** Validates a scanned or pasted invitation and shows the confirmation before any network call. */
    private void handleInvitationText(String text, String source) {
        if (text == null || text.trim().isEmpty()) {
            status("Pairing cancelled — no invitation text was found.");
            toast("No invitation text found");
            return;
        }
        if (!validatePairFlowNetwork()) {
            return;
        }
        final PairInvitation invitation;
        try {
            invitation = PairInvitation.parse(text);
        } catch (PairInvitation.InvalidInvitationException error) {
            String message = "Not a valid FastShare pairing invitation — " + error.getMessage() + ".";
            status(message);
            toast("Not a valid pairing invitation");
            log("pairing invitation rejected: " + error.getMessage());
            openManualInvitationDialog("That was not a valid FastShare pairing invitation ("
                    + error.getMessage() + "). Paste the invitation from "
                    + (pairingPcWording() ? "your PC" : "the other device") + " instead.");
            return;
        }
        if (invitation.isExpired(System.currentTimeMillis() / 1000L)) {
            status("This pairing invitation has expired — create a new QR code on "
                    + (pairingPcWording() ? "your PC." : "the other device."));
            toast("Invitation expired");
            openManualInvitationDialog("That invitation has expired. Create a new QR code on "
                    + (pairingPcWording() ? "your PC" : "the other device")
                    + " and paste the new invitation.");
            return;
        }
        if (pairingFlowOffline && !isInvitationOnOfflineSubnet(invitation)) {
            rejectOfflineInvitationHost();
            return;
        }
        showInvitationConfirmDialog(invitation);
    }

    private void setInvitationError(String message, int color) {
        if (invitationErrorView == null) {
            return;
        }
        invitationErrorView.setText(message);
        UiTheme.setTextColor(invitationErrorView, color);
    }

    /** Manual paste fallback for the Windows ftx://pair invitation. */
    private void openManualInvitationDialog(String note) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        dismissDialogSafely(manualInvitationDialog);
        manualInvitationDialog = null;

        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(20);
        box.setPadding(pad, dp(8), pad, dp(4));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.addView(FastShareUi.fieldLabel(this, pairingPcWording()
                        ? "Invitation from your PC" : "Invitation from the other device"),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button paste = FastShareUi.quietButton(this, "Paste",
                FastShareUi.PRIMARY, FastShareUi.PRIMARY_PRESSED);
        paste.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        paste.setContentDescription("Paste invitation from clipboard");
        header.addView(paste, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        box.addView(header);

        invitationField = FastShareUi.input(this);
        invitationField.setTypeface(FastShareUi.mono());
        invitationField.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        invitationField.setSingleLine(false);
        invitationField.setMaxLines(5);
        invitationField.setHorizontallyScrolling(false);
        invitationField.setGravity(Gravity.TOP | Gravity.START);
        invitationField.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
                | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        invitationField.setHint("ftx://pair?v=1&…");
        invitationField.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        LinearLayout.LayoutParams fieldLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        fieldLp.topMargin = dp(6);
        box.addView(invitationField, fieldLp);

        invitationErrorView = FastShareUi.helper(this,
                note == null
                        ? (pairingPcWording()
                                ? "Paste the full invitation text from FastShare on your PC. Nothing is sent until you confirm."
                                : "Paste the full invitation text from FastShare on the other device. Nothing is sent until you confirm.")
                        : note);
        invitationErrorView.setLineSpacing(dp(1), 1.08f);
        LinearLayout.LayoutParams errorLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        errorLp.topMargin = dp(6);
        box.addView(invitationErrorView, errorLp);

        paste.setOnClickListener(v -> {
            CharSequence raw = readClipboardTextOrNull();
            if (raw == null || raw.toString().trim().isEmpty()) {
                setInvitationError("Clipboard has no invitation text — nothing pasted.", FastShareUi.DESTRUCTIVE);
                return;
            }
            invitationField.setText(raw.toString().trim());
            invitationField.setSelection(invitationField.getText().length());
            setInvitationError("Pasted — review it, then tap Continue.", FastShareUi.PRIMARY);
        });

        final AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Pair with invitation")
                .setView(box)
                .setNegativeButton("Cancel", (d, w) -> {
                        clearPairFlow();
                        status("Pairing cancelled — nothing was paired.");
                    })
                .setPositiveButton("Continue", null)
                .create();
        dialog.setOnShowListener(d -> dialog.getButton(AlertDialog.BUTTON_POSITIVE)
                .setOnClickListener(v -> {
                    String text = invitationField.getText() == null
                            ? "" : invitationField.getText().toString();
                    if (text.trim().isEmpty()) {
                        setInvitationError(pairingPcWording()
                                        ? "Paste or type the ftx://pair invitation from your PC."
                                        : "Paste or type the ftx://pair invitation from the other device.",
                                FastShareUi.DESTRUCTIVE);
                        return;
                    }
                    PairInvitation parsed;
                    try {
                        parsed = PairInvitation.parse(text);
                    } catch (PairInvitation.InvalidInvitationException error) {
                        setInvitationError("Not a valid FastShare pairing invitation — "
                                + error.getMessage() + ".", FastShareUi.DESTRUCTIVE);
                        return;
                    }
                    if (parsed.isExpired(System.currentTimeMillis() / 1000L)) {
                        setInvitationError(pairingPcWording()
                                        ? "This invitation has expired. Create a new QR code on your PC."
                                        : "This invitation has expired. Create a new QR code on the other device.",
                                FastShareUi.DESTRUCTIVE);
                        return;
                    }
                    if (!validatePairFlowNetwork()) {
                        dialog.dismiss();
                        return;
                    }
                    if (pairingFlowOffline && !isInvitationOnOfflineSubnet(parsed)) {
                        dialog.dismiss();
                        rejectOfflineInvitationHost();
                        return;
                    }
                    dialog.dismiss();
                    showInvitationConfirmDialog(parsed);
                }));
        dialog.setOnDismissListener(d -> {
            if (manualInvitationDialog == d) {
                manualInvitationDialog = null;
                invitationField = null;
                invitationErrorView = null;
            }
        });
        dialog.setOnCancelListener(d -> clearPairFlow());
        manualInvitationDialog = dialog;
        dialog.show();
    }

    /** Confirmation with the inviter's name, address and fingerprint before any network call. */
    private void showInvitationConfirmDialog(final PairInvitation invitation) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        long nowSeconds = System.currentTimeMillis() / 1000L;
        if (invitation.isExpired(nowSeconds)) {
            status("This pairing invitation has expired — create a new QR code on "
                    + (pairingPcWording() ? "your PC." : "the other device."));
            toast("Invitation expired");
            return;
        }
        long remaining = Math.max(1L, invitation.expiresAtSeconds() - nowSeconds);
        String when = new SimpleDateFormat("HH:mm:ss", Locale.US)
                .format(new Date(invitation.expiresAtSeconds() * 1000L));
        String message = (pairingPcWording() ? "PC: " : "Device: ") + invitation.name() + "\n"
                + "Address: " + invitation.displayAddress() + "\n"
                + (pairingFlowOffline ? "Network: Offline Wi-Fi hotspot (this session only)\n" : "")
                + "Fingerprint:\n" + groupFingerprint(invitation.fingerprintHex()) + "\n"
                + "Invitation expires at " + when + " (in about " + remaining + " s).\n\n"
                + "Nothing has been sent yet. Join only if you just created this invitation on "
                + (pairingPcWording() ? "your own PC." : "your own other device.")
                + " Both devices will show a short pairing code that you must confirm on each screen before anything is saved.";
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Pair with " + invitation.name() + "?")
                .setMessage(message)
                .setNegativeButton("Cancel", (d, w) -> {
                        clearPairFlow();
                        status("Pairing cancelled — nothing was sent.");
                    })
                .setPositiveButton("Join & pair", (d, w) -> beginPairing(invitation))
                .setOnCancelListener(d -> {
                    clearPairFlow();
                    status("Pairing cancelled — nothing was sent.");
                })
                .create();
        dialog.setCanceledOnTouchOutside(false);
        dialog.setOnDismissListener(d -> {
            if (invitationConfirmDialog == d) {
                invitationConfirmDialog = null;
            }
        });
        invitationConfirmDialog = dialog;
        dialog.show();
        status("Review the invitation — nothing has been sent yet");
    }

    private void beginPairing(PairInvitation invitation) {
        if (pairingActive) {
            toast("Pairing is already in progress");
            return;
        }
        if (transferring || receiving || preparing || savingReceived) {
            status("Finish the current transfer before pairing.");
            toast("Finish the current transfer first");
            return;
        }
        if (!ConnectionMode.allowsPairing(connectionMode)) {
            status(pairingPcWording()
                    ? "Switch to Wi-Fi to pair a PC."
                    : "Switch to Wi-Fi to pair a device.");
            toast(pairingPcWording() ? "Switch to Wi-Fi to pair a PC" : "Switch to Wi-Fi to pair a device");
            return;
        }
        if (invitation.isExpired(System.currentTimeMillis() / 1000L)) {
            status("This pairing invitation has expired — create a new QR code on "
                    + (pairingPcWording() ? "your PC." : "the other device."));
            toast("Invitation expired");
            return;
        }
        if (!validatePairFlowNetwork()) {
            return;
        }
        if (pairingFlowOffline && !isInvitationOnOfflineSubnet(invitation)) {
            rejectOfflineInvitationHost();
            return;
        }
        dismissDeviceDialog();
        if (!requestLocalNetworkFor(PERMISSION_ACTION_PAIR, invitation, null, null)) {
            return; // waiting for the permission result, which resumes pairing on grant
        }
        // USB mode never reaches here (pairing is LAN-only); a non-SDK-37 device dispatches directly.
    }

    private void showPairingDialog(final PairInvitation invitation) {
        showPairingDialog("Pairing with " + invitation.name(),
                "Connecting to " + invitation.displayAddress() + "…");
    }

    private void showPairingDialog(String titleText, String initialState) {
        dismissPairingDialog();
        if (isFinishing() || isDestroyed()) {
            return;
        }
        FrameLayout outer = new FrameLayout(this);
        int outerPad = dp(20);
        outer.setPadding(outerPad, outerPad, outerPad, outerPad);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(FastShareUi.dialogPanelBackground(this));
        panel.setPadding(dp(20), dp(20), dp(20), dp(16));

        pairingDialogTitle = FastShareUi.textView(this, titleText, 20f,
                FastShareUi.INK, FastShareUi.medium());
        pairingDialogTitle.setSingleLine(true);
        pairingDialogTitle.setEllipsize(TextUtils.TruncateAt.END);
        panel.addView(pairingDialogTitle, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        pairingDialogState = FastShareUi.textView(this, initialState, 14f,
                FastShareUi.MUTED, FastShareUi.sans());
        pairingDialogState.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams stateLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        stateLp.topMargin = dp(8);
        panel.addView(pairingDialogState, stateLp);

        pairingSasCaption = FastShareUi.fieldLabel(this, "Pairing code — compare both screens");
        pairingSasCaption.setVisibility(View.GONE);
        LinearLayout.LayoutParams captionLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        captionLp.topMargin = dp(14);
        panel.addView(pairingSasCaption, captionLp);

        pairingSasView = FastShareUi.textView(this, "", 26f,
                FastShareUi.INK, FastShareUi.monoMedium());
        pairingSasView.setGravity(Gravity.CENTER);
        pairingSasView.setLetterSpacing(0.08f);
        pairingSasView.setBackground(FastShareUi.fingerprintBlockBackground(this));
        pairingSasView.setPadding(dp(12), dp(16), dp(12), dp(16));
        pairingSasView.setVisibility(View.GONE);
        LinearLayout.LayoutParams sasLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        sasLp.topMargin = dp(6);
        panel.addView(pairingSasView, sasLp);

        pairingBudgetView = FastShareUi.helper(this, "");
        UiTheme.setTextColor(pairingBudgetView, FastShareUi.PRIMARY);
        pairingBudgetView.setGravity(Gravity.CENTER_HORIZONTAL);
        pairingBudgetView.setVisibility(View.GONE);
        LinearLayout.LayoutParams budgetLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        budgetLp.topMargin = dp(8);
        panel.addView(pairingBudgetView, budgetLp);

        pairingConfirmButton = FastShareUi.primaryButton(this, "Codes match — confirm");
        pairingConfirmButton.setContentDescription(
                "Confirm that both devices show the same pairing code");
        pairingConfirmButton.setVisibility(View.GONE);
        pairingConfirmButton.setOnClickListener(v -> confirmPairingSas());
        LinearLayout.LayoutParams confirmLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        confirmLp.topMargin = dp(14);
        panel.addView(pairingConfirmButton, confirmLp);

        pairingCancelButton = FastShareUi.secondaryButton(this, "Cancel pairing");
        pairingCancelButton.setContentDescription("Cancel pairing");
        pairingCancelButton.setOnClickListener(v ->
                cancelPairing("Pairing cancelled — nothing was paired."));
        LinearLayout.LayoutParams cancelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cancelLp.topMargin = dp(8);
        panel.addView(pairingCancelButton, cancelLp);

        outer.addView(panel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(outer);
        dialog.setCanceledOnTouchOutside(false);
        dialog.setCancelable(true);
        dialog.setOnCancelListener(d ->
                cancelPairing("Pairing cancelled — nothing was paired."));
        dialog.setOnDismissListener(d -> {
            if (pairingDialog == d) {
                pairingDialog = null;
            }
        });
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT);
            window.setGravity(Gravity.CENTER);
        }
        pairingDialog = dialog;
        dialog.show();
    }

    private void dismissPairingDialog() {
        Dialog dialog = pairingDialog;
        pairingDialog = null;
        pairingDialogTitle = null;
        pairingDialogState = null;
        pairingSasCaption = null;
        pairingSasView = null;
        pairingBudgetView = null;
        pairingConfirmButton = null;
        pairingCancelButton = null;
        mainHandler.removeCallbacks(pairingBudgetTick);
        dismissDialogSafely(dialog);
    }

    private void startPairing(final PairInvitation invitation) {
        if (pairingActive || isFinishing() || isDestroyed()) {
            return;
        }
        if (!validatePairFlowNetwork()) {
            return;
        }
        final boolean offlinePairing = pairingFlowOffline;
        if (offlinePairing && !isInvitationOnOfflineSubnet(invitation)) {
            rejectOfflineInvitationHost();
            return;
        }
        // Capture the hotspot session once. An offline-origin flow calls only the
        // offline JNI entry and never falls back to the normal joinInvitation.
        final int offlineSession = offlinePairing && offlineHotspot != null
                ? offlineHotspot.sessionId() : 0;
        final String offlineLocalIp = offlinePairing && offlineHotspot != null
                ? offlineHotspot.localIp() : null;
        final int offlinePrefix = offlinePairing && offlineHotspot != null
                ? offlineHotspot.prefixLength() : -1;
        if (offlinePairing && (offlineLocalIp == null || offlinePrefix < 0
                || !isCurrentOfflineSession(offlineSession))) {
            rejectOfflineInvitationHost();
            return;
        }
        pairingOffline = offlinePairing;
        pairingOfflineSessionId = offlineSession;
        pairingOfflineLocalIp = offlineLocalIp;
        pairingOfflinePrefix = offlinePrefix;
        pairingActive = true;
        pairingCancelled = false;
        pairingConfirmed = false;
        pairingCancelMessage = null;
        pairingStartedAtMs = SystemClock.elapsedRealtime();
        pairingDeadlineMs = pairingStartedAtMs + PAIR_TOTAL_BUDGET_MS;
        pairingInvitation = invitation;
        hideSoftKeyboard();
        final int generation = ++pairingGeneration;
        synchronized (pairLock) {
            pairConfirmLatch = null;
            pairConfirmDecision = false;
        }
        showPairingDialog(invitation);
        refreshDeviceUi();
        updateFooterAction();
        updateModeTabsEnabled();
        status("Pairing with " + invitation.name()
                + (offlinePairing ? " on Offline Wi-Fi" : "") + " — waiting for "
                + (offlinePairing ? "the PC" : "the other device") + " to accept…");
        final String deviceName = sanitize(nameField == null || nameField.getText() == null
                ? defaultName() : nameField.getText().toString());
        try {
            worker.execute(() -> {
                String result;
                try {
                    if (offlinePairing) {
                        // Hotspot pairing only: joinInvitationOffline validates localIp/prefix
                        // and keeps the invitation host inside the same private subnet.
                        result = NativeBridge.joinInvitationOffline(offlineLocalIp, offlinePrefix,
                                invitation.rawUri(), identityDir, deviceName,
                                sas -> requestPairConfirmation(generation, sas));
                    } else {
                        result = NativeBridge.joinInvitation(invitation.rawUri(), identityDir,
                                deviceName, sas -> requestPairConfirmation(generation, sas));
                    }
                } catch (Throwable error) {
                    result = "ERR\n" + describe(error);
                }
                final String finalResult = result;
                runOnUiThread(() -> finishPairing(generation, finalResult));
            });
        } catch (RejectedExecutionException error) {
            pairingActive = false;
            pairingInvitation = null;
            clearPairingOfflineFields();
            clearPairFlow();
            dismissPairingDialog();
            refreshDeviceUi();
            updateFooterAction();
            updateModeTabsEnabled();
            log("ERR\n" + describe(error));
            status("Pairing failed — could not start pairing.");
        }
    }

    /**
     * Invoked synchronously by NativeBridge.joinInvitation on the worker thread.
     * Blocks on a latch until the user explicitly confirms or cancels on screen,
     * the comparison window times out, or the activity is destroyed.
     */
    private boolean requestPairConfirmation(final int generation, final String sas) {
        if (pairingCancelled || !pairingActive || generation != pairingGeneration
                || isFinishing() || isDestroyed() || sas == null) {
            return false;
        }
        final String code = sas.trim();
        if (code.isEmpty() || code.length() > 40) {
            return false;
        }
        // Stay inside the native pairing budget: 30 s for joinInvitation, 90 s
        // for the bounded hostInvitation. The native deadline cannot advance
        // while this callback is waiting.
        final long totalBudgetMs = hostPairingActive
                ? HostInvitationSupport.TIMEOUT_SECONDS * 1000L : PAIR_TOTAL_BUDGET_MS;
        long elapsed = SystemClock.elapsedRealtime() - pairingStartedAtMs;
        long budget = Math.min(PAIR_CONFIRM_TIMEOUT_MS, totalBudgetMs - elapsed);
        if (budget <= 0L) {
            runOnUiThread(() -> {
                cancelPairing(PAIR_TIMEOUT_MESSAGE);
                showPairingGuidanceDialog("Pairing timed out", pairingTimeoutGuidance());
            });
            return false;
        }
        final CountDownLatch latch = new CountDownLatch(1);
        synchronized (pairLock) {
            pairConfirmLatch = latch;
            pairConfirmDecision = false;
        }
        runOnUiThread(() -> {
            if (hostPairingActive && pairingDialog == null && !pairingCancelled
                    && generation == pairingGeneration && !isFinishing() && !isDestroyed()) {
                // Host side has finished the QR step; switch to the explicit SAS check.
                dismissHostQrDialog();
                showPairingDialog("Pairing with another Android",
                        "Scan complete — compare the matching code on both devices…");
            }
            if (pairingCancelled || !pairingActive || generation != pairingGeneration
                    || isFinishing() || isDestroyed() || pairingDialog == null) {
                resolvePairConfirmation(false);
                return;
            }
            long remaining = totalBudgetMs
                    - (SystemClock.elapsedRealtime() - pairingStartedAtMs);
            if (remaining <= 0L) {
                cancelPairing(PAIR_TIMEOUT_MESSAGE);
                resolvePairConfirmation(false);
                showPairingGuidanceDialog("Pairing timed out", pairingTimeoutGuidance());
                return;
            }
            showPairingSas(generation, code, Math.min(remaining, PAIR_CONFIRM_TIMEOUT_MS));
        });
        boolean interrupted = false;
        try {
            latch.await(budget, TimeUnit.MILLISECONDS);
        } catch (InterruptedException error) {
            interrupted = true;
        }
        boolean decision;
        synchronized (pairLock) {
            decision = pairConfirmDecision;
            if (pairConfirmLatch == latch) {
                pairConfirmLatch = null;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
        return !interrupted && decision && !pairingCancelled && pairingActive
                && generation == pairingGeneration;
    }

    private String pairingTimeoutGuidance() {
        return hostPairingActive
                ? HostInvitationSupport.guidanceForError("pairing timed out")
                : PairingResult.guidanceForError("pairing timed out", pairingPcWording());
    }

    private void resolvePairConfirmation(boolean decision) {
        synchronized (pairLock) {
            pairConfirmDecision = decision;
            if (pairConfirmLatch != null) {
                pairConfirmLatch.countDown();
                pairConfirmLatch = null;
            }
        }
    }

    private void showPairingSas(int generation, String sas, long budgetMs) {
        if (pairingDialog == null || pairingSasView == null || pairingConfirmButton == null
                || pairingDialogState == null || pairingSasCaption == null
                || generation != pairingGeneration || pairingCancelled || pairingConfirmed) {
            resolvePairConfirmation(false);
            return;
        }
        pairingSasView.setText(sas);
        pairingSasView.setContentDescription("Pairing code " + sas);
        pairingSasView.setVisibility(View.VISIBLE);
        pairingSasCaption.setVisibility(View.VISIBLE);
        pairingConfirmButton.setVisibility(View.VISIBLE);
        pairingConfirmButton.setEnabled(true);
        pairingDialogState.setText(
                "Compare both screens. Confirm only if the code shown on "
                        + (pairingPcWording() ? "your PC" : "the other device")
                        + " is exactly the same.");
        UiTheme.setTextColor(pairingDialogState, FastShareUi.INK);
        pairingDeadlineMs = SystemClock.elapsedRealtime() + Math.max(1L, budgetMs);
        if (pairingBudgetView != null) {
            pairingBudgetView.setVisibility(View.VISIBLE);
        }
        mainHandler.removeCallbacks(pairConfirmTimeout);
        mainHandler.removeCallbacks(pairingBudgetTick);
        mainHandler.postDelayed(pairConfirmTimeout, Math.max(1L, budgetMs));
        pairingBudgetTick.run();
    }

    private final Runnable pairingBudgetTick = new Runnable() {
        @Override
        public void run() {
            if (!pairingActive || pairingCancelled || pairingConfirmed
                    || pairingBudgetView == null) {
                return;
            }
            long remainingMs = pairingDeadlineMs - SystemClock.elapsedRealtime();
            if (remainingMs <= 0L) {
                return; // pairConfirmTimeout resolves the expiry explicitly
            }
            long seconds = (remainingMs + 999L) / 1000L;
            setTextIfChanged(pairingBudgetView,
                    "Confirm within " + seconds + " s — after that nothing is paired.");
            mainHandler.postDelayed(this, 1000L);
        }
    };

    private final Runnable pairConfirmTimeout = () -> {
        if (pairingActive && !pairingCancelled && !pairingConfirmed
                && pairingSasView != null && pairingSasView.getVisibility() == View.VISIBLE) {
            String guidance = pairingTimeoutGuidance();
            cancelPairing(PAIR_TIMEOUT_MESSAGE);
            showPairingGuidanceDialog("Pairing timed out", guidance);
        }
    };

    private void confirmPairingSas() {
        if (!pairingActive || pairingCancelled || pairingConfirmed || pairingSasView == null
                || pairingSasView.getVisibility() != View.VISIBLE) {
            return;
        }
        pairingConfirmed = true;
        mainHandler.removeCallbacks(pairConfirmTimeout);
        mainHandler.removeCallbacks(pairingBudgetTick);
        if (pairingBudgetView != null) {
            setTextIfChanged(pairingBudgetView, "Finishing pairing with "
                    + (pairingPcWording() ? "your PC…" : "the other device…"));
        }
        if (pairingDialog != null) {
            pairingDialog.setCancelable(false);
        }
        if (pairingConfirmButton != null) {
            pairingConfirmButton.setEnabled(false);
            pairingConfirmButton.setVisibility(View.GONE);
        }
        if (pairingCancelButton != null) {
            pairingCancelButton.setEnabled(false);
            pairingCancelButton.setVisibility(View.GONE);
        }
        if (pairingSasCaption != null) {
            pairingSasCaption.setVisibility(View.GONE);
        }
        if (pairingSasView != null) {
            pairingSasView.setVisibility(View.GONE);
        }
        if (pairingDialogState != null) {
            pairingDialogState.setText("Code confirmed on this device. Finishing pairing with "
                    + (pairingPcWording() ? "the PC…" : "the other device…"));
        }
        resolvePairConfirmation(true);
    }

    private void cancelPairing(String statusMessage) {
        if (!pairingActive) {
            return;
        }
        if (hostPairingActive) {
            cancelHostPairing(statusMessage);
            return;
        }
        mainHandler.removeCallbacks(pairConfirmTimeout);
        mainHandler.removeCallbacks(pairingBudgetTick);
        boolean alreadyCancelled = pairingCancelled;
        pairingCancelled = true;
        if (statusMessage != null) {
            pairingCancelMessage = statusMessage;
        }
        resolvePairConfirmation(false);
        dismissPairingDialog();
        if (!alreadyCancelled && statusMessage != null) {
            status(statusMessage);
            toast(statusMessage);
        }
    }

    private void finishPairing(int generation, String result) {
        if (isDestroyed() || generation != pairingGeneration) {
            return;
        }
        mainHandler.removeCallbacks(pairConfirmTimeout);
        mainHandler.removeCallbacks(pairingBudgetTick);
        boolean wasCancelled = pairingCancelled;
        String cancelMessage = pairingCancelMessage;
        pairingCancelMessage = null;
        boolean wasOffline = pairingOffline;
        boolean pcWording = pairingFlowOffline || pairingOffline;
        int offlineSession = pairingOfflineSessionId;
        clearPairingOfflineFields();
        PairInvitation invitation = pairingInvitation;
        pairingActive = false;
        pairingCancelled = false;
        pairingConfirmed = false;
        pairingInvitation = null;
        synchronized (pairLock) {
            pairConfirmLatch = null;
        }
        dismissPairingDialog();
        if (wasCancelled) {
            clearPairFlow();
            refreshDeviceUi();
            updateFooterAction();
            updateModeTabsEnabled();
            status(cancelMessage != null ? cancelMessage : "Pairing cancelled — nothing was paired.");
            return;
        }
        PairingResult parsed = PairingResult.parse(result);
        if (!parsed.ok) {
            clearPairFlow();
            refreshDeviceUi();
            updateFooterAction();
            updateModeTabsEnabled();
            // Never fail silently: map the fixed native error to guidance and show it.
            String guidance = PairingResult.guidanceForError(parsed.error, pcWording);
            status(guidance);
            log("pairing failed: " + parsed.error);
            showPairingGuidanceDialog("Pairing didn't complete", guidance);
            return;
        }
        if (invitation == null) {
            clearPairFlow();
            refreshDeviceUi();
            updateFooterAction();
            updateModeTabsEnabled();
            status("Pairing failed — the invitation was lost.");
            return;
        }
        String friendly = TrustedPeers.invitationName(invitation.name(), parsed.host, null);
        if (wasOffline) {
            // Offline-origin pairing is valid only while the SAME hotspot session is
            // still live and the result host is on its subnet. It never falls through
            // to the normal LAN save path.
            boolean sessionCurrent = offlineHotspot != null && isOfflineActive()
                    && offlineHotspot.sessionId() == offlineSession
                    && OfflineWifiPolicy.isHostOnOfflineSubnet(parsed.host,
                            offlineHotspot.subnet(), offlineHotspot.localIp());
            if (!sessionCurrent) {
                clearPairFlow();
                refreshDeviceUi();
                updateFooterAction();
                updateModeTabsEnabled();
                status("Pairing cancelled — Offline Wi-Fi changed; nothing was saved.");
                showPairingGuidanceDialog("Offline Wi-Fi changed",
                        "The Offline Wi-Fi session ended or changed before pairing finished, so nothing was saved. "
                                + "Start Offline Wi-Fi again and scan a fresh QR code from your PC.");
                return;
            }
            TrustedPeers.Peer existing = trustedPeers.find(parsed.pin);
            TrustedPeers.Peer savedPeer;
            if (existing != null) {
                // Keep the pre-existing LAN address untouched; only last-used advances.
                savedPeer = trustedPeers.touch(existing.pin, "", System.currentTimeMillis());
                if (savedPeer == null) {
                    savedPeer = existing;
                }
            } else {
                // New offline-only pairing saves no LAN address; route is session-only.
                savedPeer = trustedPeers.remember(parsed.pin, friendly, "",
                        System.currentTimeMillis());
            }
            if (savedPeer == null) {
                clearPairFlow();
                refreshDeviceUi();
                updateFooterAction();
                updateModeTabsEnabled();
                status("Pairing failed — the paired device could not be saved.");
                toast("Pairing failed");
                return;
            }
            offlineRoutes.put(savedPeer.pin, new OfflineRoute(parsed.host, invitation.port()));
            selectPeerInternal(savedPeer, false);
            clearPairFlow();
            refreshDeviceUi();
            updateFooterAction();
            updateModeTabsEnabled();
            status("Paired with " + savedPeer.name + " on this Offline Wi-Fi session — ready to use.");
            toast("Paired with " + savedPeer.name + " (Offline Wi-Fi)");
            log("paired with saved PC " + savedPeer.name + " on Offline Wi-Fi");
            return;
        }
        clearPairFlow();
        // The inviter's QR/listener port is temporary pairing-only state. Normal
        // file receive uses the standard FastShare port on the inviter's Wi-Fi address.
        String address = HostInvitationSupport.savedAddress(parsed.host);
        TrustedPeers.Peer saved = trustedPeers.remember(parsed.pin, friendly, address,
                System.currentTimeMillis());
        if (saved == null) {
            refreshDeviceUi();
            updateFooterAction();
            updateModeTabsEnabled();
            status("Pairing failed — the paired device could not be saved.");
            toast("Pairing failed");
            return;
        }
        selectPeerInternal(saved, false);
        refreshDeviceUi();
        updateFooterAction();
        updateModeTabsEnabled();
        status("Paired with " + saved.name + " — ready to use on this device.");
        toast("Paired with " + saved.name);
        log("paired with saved device " + saved.name);
    }

    /** Destroys any in-flight pairing without saving trust; never leaves a dialog window leaked. */
    private void abortPairingForDestroy() {
        pairingCancelled = true;
        pairingGeneration++;
        if (hostPairingActive) {
            hostPairingGeneration++;
            mainHandler.removeCallbacks(hostQrCountdownTick);
            try {
                NativeBridge.cancelHostInvitation();
            } catch (Throwable ignored) {
                // Native library unavailable or host already finished.
            }
            dismissHostQrDialog();
            hostPairingActive = false;
        }
        dismissPairDeviceSheet();
        pairingCancelMessage = null;
        clearPairingOfflineFields();
        clearPairFlow();
        mainHandler.removeCallbacks(pairConfirmTimeout);
        mainHandler.removeCallbacks(pairingBudgetTick);
        resolvePairConfirmation(false);
        dismissPairingDialog();
        pairingActive = false;
    }

    /** Explicit guidance dialog for pairing failures and blocked local networks. */
    private void showPairingGuidanceDialog(String title, String message) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        dismissDialogSafely(pairingGuideDialog);
        pairingGuideDialog = null;
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(title)
                .setMessage(message)
                .setPositiveButton("OK", null)
                .create();
        dialog.setOnDismissListener(d -> {
            if (pairingGuideDialog == d) {
                pairingGuideDialog = null;
            }
        });
        pairingGuideDialog = dialog;
        dialog.show();
    }

    private void showMyKeyDialog() {
        if (myKeyDialog != null && myKeyDialog.isShowing()) {
            return;
        }
        if (myKeyDialog == null) {
            FrameLayout outer = new FrameLayout(this);
            outer.setPadding(dp(20), dp(20), dp(20), dp(20));

            LinearLayout panel = new LinearLayout(this);
            panel.setOrientation(LinearLayout.VERTICAL);
            panel.setBackground(FastShareUi.dialogPanelBackground(this));
            panel.setPadding(dp(20), dp(20), dp(20), dp(18));
            myKeyPanel = panel;

            TextView title = FastShareUi.textView(this, "My key", 20f,
                    FastShareUi.INK, FastShareUi.medium());
            title.setCompoundDrawablesRelativeWithIntrinsicBounds(
                    new Glyphs.KeyGlyph(this), null, null, null);
            title.setCompoundDrawablePadding(dp(9));
            title.setGravity(Gravity.CENTER_VERTICAL);
            panel.addView(title, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

            TextView explain = FastShareUi.textView(this,
                    "Give this fingerprint to the other device.", 14f,
                    FastShareUi.MUTED, FastShareUi.sans());
            explain.setLineSpacing(dp(2), 1.08f);
            LinearLayout.LayoutParams explainLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            explainLp.topMargin = dp(8);
            panel.addView(explain, explainLp);

            identityView = FastShareUi.textView(this, "Loading local fingerprint…", 14f,
                    FastShareUi.INK, FastShareUi.mono());
            identityView.setTextIsSelectable(true);
            identityView.setLineSpacing(dp(4), 1.05f);
            identityView.setBackground(FastShareUi.fingerprintBlockBackground(this));
            identityView.setPadding(dp(14), dp(14), dp(14), dp(14));
            LinearLayout.LayoutParams keyLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            keyLp.topMargin = dp(14);
            panel.addView(identityView, keyLp);

            copyFingerprintButton = FastShareUi.primaryButton(this, "Copy fingerprint");
            copyFingerprintButton.setContentDescription("Copy local fingerprint");
            copyFingerprintButton.setEnabled(false);
            copyFingerprintButton.setOnClickListener(v -> copyLocalFingerprint());
            LinearLayout.LayoutParams copyLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            copyLp.topMargin = dp(14);
            panel.addView(copyFingerprintButton, copyLp);

            keyCopyFeedbackView = FastShareUi.textView(this, "", 12.5f,
                    FastShareUi.PRIMARY, FastShareUi.medium());
            keyCopyFeedbackView.setVisibility(View.GONE);
            LinearLayout.LayoutParams feedbackLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            feedbackLp.topMargin = dp(8);
            panel.addView(keyCopyFeedbackView, feedbackLp);

            Button closeButton = FastShareUi.secondaryButton(this, "Close");
            closeButton.setContentDescription("Close My key");
            closeButton.setOnClickListener(v -> {
                if (myKeyDialog != null) {
                    myKeyDialog.dismiss();
                }
            });
            LinearLayout.LayoutParams closeLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            closeLp.topMargin = dp(8);
            panel.addView(closeButton, closeLp);

            outer.addView(panel, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

            myKeyDialog = new Dialog(this);
            myKeyDialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
            myKeyDialog.setContentView(outer);
            myKeyDialog.setCanceledOnTouchOutside(true);
            myKeyDialog.setCancelable(true);
            myKeyDialog.setOnShowListener(d -> {
                if (myKeyDialog == null) {
                    return;
                }
                Window window = myKeyDialog.getWindow();
                if (window != null) {
                    window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,
                            WindowManager.LayoutParams.WRAP_CONTENT);
                    window.setGravity(Gravity.CENTER);
                }
            });
            myKeyDialog.setOnDismissListener(d -> {
                if (myKeyPanel != null) {
                    myKeyPanel.animate().cancel();
                    myKeyPanel.setAlpha(1f);
                    myKeyPanel.setScaleX(1f);
                    myKeyPanel.setScaleY(1f);
                }
            });
            Window window = myKeyDialog.getWindow();
            if (window != null) {
                window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
                window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,
                        WindowManager.LayoutParams.WRAP_CONTENT);
                window.setGravity(Gravity.CENTER);
            }
        }
        if (keyCopyFeedbackView != null) {
            keyCopyFeedbackView.setVisibility(View.GONE);
            keyCopyFeedbackView.setText("");
        }
        updateIdentityUi();
        if (myKeyPanel != null) {
            myKeyPanel.animate().cancel();
            if (Motion.enabled()) {
                myKeyPanel.setAlpha(0f);
                myKeyPanel.setScaleX(0.96f);
                myKeyPanel.setScaleY(0.96f);
            } else {
                myKeyPanel.setAlpha(1f);
                myKeyPanel.setScaleX(1f);
                myKeyPanel.setScaleY(1f);
            }
        }
        myKeyDialog.show();
        if (myKeyPanel != null && Motion.enabled()) {
            myKeyPanel.animate()
                    .alpha(1f)
                    .scaleX(1f)
                    .scaleY(1f)
                    .setDuration(Motion.KEY_REVEAL_MS)
                    .setInterpolator(Motion.EASE)
                    .start();
        }
    }

    private void updateIdentityUi() {
        boolean ready = PeerPin.isHex64(fingerprint);
        if (ready) {
            if (identityView != null) {
                identityView.setText(groupFingerprint(fingerprint));
                UiTheme.setTextColor(identityView, FastShareUi.INK);
                identityView.setContentDescription("Local fingerprint, 64 hexadecimal characters");
            }
            if (copyFingerprintButton != null) {
                copyFingerprintButton.setEnabled(true);
            }
        } else if (identityError != null) {
            if (identityView != null) {
                identityView.setText("Local fingerprint unavailable: " + identityError);
                UiTheme.setTextColor(identityView, FastShareUi.DESTRUCTIVE);
                identityView.setContentDescription("Local fingerprint unavailable");
            }
            if (copyFingerprintButton != null) {
                copyFingerprintButton.setEnabled(false);
            }
        } else {
            if (identityView != null) {
                identityView.setText("Loading local fingerprint…");
                UiTheme.setTextColor(identityView, FastShareUi.MUTED);
            }
            if (copyFingerprintButton != null) {
                copyFingerprintButton.setEnabled(false);
            }
        }
    }

    /** Four readable rows of four 4-hex groups; Copy still uses unspaced hex. */
    private static String groupFingerprint(String value) {
        StringBuilder grouped = new StringBuilder(4 * 20);
        for (int row = 0; row < 4; row++) {
            if (row > 0) {
                grouped.append('\n');
            }
            for (int group = 0; group < 4; group++) {
                if (group > 0) {
                    grouped.append(' ');
                }
                int start = row * 16 + group * 4;
                grouped.append(value, start, start + 4);
            }
        }
        return grouped.toString();
    }

    private void showKeyFeedback(String message, int color) {
        if (keyCopyFeedbackView == null) {
            return;
        }
        keyCopyFeedbackView.setText(message);
        UiTheme.setTextColor(keyCopyFeedbackView, color);
        keyCopyFeedbackView.setVisibility(View.VISIBLE);
    }

    private void loadIdentity() {
        worker.execute(() -> {
            String identityValue;
            String failure;
            try {
                String value = NativeBridge.identity(identityDir);
                String candidate = value == null ? "" : value.trim();
                if (validPin(candidate)) {
                    identityValue = candidate;
                    failure = null;
                } else {
                    identityValue = null;
                    failure = candidate.isEmpty()
                            ? "native engine returned an empty identity"
                            : candidate.replace("\n", " | ");
                }
            } catch (Throwable error) {
                identityValue = null;
                failure = describe(error);
            }
            final String localFingerprint = identityValue;
            final String loadFailure = failure;
            runOnUiThread(() -> {
                if (localFingerprint != null) {
                    fingerprint = localFingerprint;
                    identityError = null;
                    updateIdentityUi();
                    log("local fingerprint " + fingerprint);
                    if (harnessAllowed) {
                        runHarnessActions();
                    }
                } else {
                    fingerprint = "";
                    identityError = loadFailure;
                    updateIdentityUi();
                    log("identity error: " + loadFailure);
                    status("Identity unavailable: " + loadFailure);
                }
            });
        });
    }

    /** Explicit user action: copy only the local unspaced SPKI fingerprint, never automatically. */
    private void copyLocalFingerprint() {
        String value = fingerprint;
        if (!validPin(value)) {
            toast("Local fingerprint is not ready yet");
            status("Local fingerprint is unavailable — nothing copied.");
            showKeyFeedback("Local fingerprint is unavailable — nothing copied.", FastShareUi.DESTRUCTIVE);
            return;
        }
        try {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            if (clipboard == null) {
                toast("Clipboard is unavailable");
                status("Could not copy fingerprint — clipboard unavailable.");
                showKeyFeedback("Clipboard is unavailable.", FastShareUi.DESTRUCTIVE);
                return;
            }
            clipboard.setPrimaryClip(ClipData.newPlainText("FastShare local fingerprint", value));
            toast("Local fingerprint copied");
            status("Local fingerprint copied to clipboard.");
            showKeyFeedback("Copied to clipboard.", FastShareUi.PRIMARY);
        } catch (RuntimeException error) {
            toast("Could not copy fingerprint");
            status("Could not copy fingerprint — clipboard unavailable.");
            showKeyFeedback("Could not copy fingerprint.", FastShareUi.DESTRUCTIVE);
        }
    }

    /**
     * Harness extras are a test-only surface on an exported activity. They are
     * accepted only for the initial launch when all of these hold:
     *  - the APK is debuggable (never in release),
     *  - the launch is an explicit {@code MAIN} launch of this activity,
     *  - the device is Android 14+ (API 34+) and Android reports the launcher
     *    package as {@code com.android.shell} (ADB), a property another app
     *    cannot spoof,
     *  - the intent is not a share intent.
     */
    private boolean isHarnessInvocation(Intent intent) {
        if (intent == null) {
            return false;
        }
        if ((getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) == 0) {
            return false;
        }
        if (ShareIntentParser.isShareAction(intent)) {
            return false;
        }
        String action = intent.getAction();
        if (action != null && !Intent.ACTION_MAIN.equals(action)) {
            return false;
        }
        ComponentName component = intent.getComponent();
        if (component == null || !getPackageName().equals(component.getPackageName())) {
            return false;
        }
        // getLaunchedFromPackage() is available from API 34. On older releases
        // harness extras are simply not accepted.
        if (Build.VERSION.SDK_INT < 34) {
            return false;
        }
        return ADB_SHELL_PACKAGE.equals(getLaunchedFromPackage());
    }

    /**
     * Optional ADB extras used by the integration harness. Callers must first
     * pass {@link #isHarnessInvocation(Intent)}.
     */
    private void applyHarnessExtras(Intent intent) {
        String peer = intent.getStringExtra("peer");
        if (peer != null) {
            pinField.setText(peer.trim());
        }
        String address = intent.getStringExtra("address");
        if (address != null) {
            addressField.setText(address.trim());
        }
        String name = intent.getStringExtra("name");
        if (name != null) {
            nameField.setText(sanitize(name));
        }
        int port = intent.getIntExtra("port", 0);
        if (port > 0) {
            portField.setText(String.valueOf(port));
        }
    }

    private void runHarnessActions() {
        if (!harnessAllowed || harnessActionsStarted) {
            return;
        }
        Intent intent = getIntent();
        if (!isHarnessInvocation(intent)) {
            harnessAllowed = false;
            return;
        }
        harnessActionsStarted = true;

        String benchMode = intent.getStringExtra("benchMode");
        if (intent.getBooleanExtra("bench", false) && benchMode != null) {
            if (transferring) {
                log("harness bench ignored: a transfer is already in progress");
                return;
            }
            int port = 9482;
            try {
                port = Integer.parseInt(portField.getText().toString().trim());
            } catch (NumberFormatException ignored) {
                // Keep the default.
            }
            final int benchPort = port;
            final String mode = benchMode;
            final String pin = pinField.getText().toString().trim();
            final File dir = new File(getExternalFilesDir(null), "bench");
            if (!dir.exists() && !dir.mkdirs()) {
                log("cannot create " + dir);
                return;
            }
            worker.execute(() -> {
                startGuard();
                acquireWifiLock();
                acquireCpuLock();
                String output;
                try {
                    output = NativeBridge.bench(mode, benchPort, dir.getAbsolutePath(),
                            identityDir, journalPath, pin);
                } catch (Throwable error) {
                    output = "ERR\n" + describe(error);
                } finally {
                    releaseCpuLock();
                    releaseWifiLock();
                    stopGuard();
                }
                final String result = output;
                runOnUiThread(() -> logResult(result));
            });
            return;
        }
        if (intent.getBooleanExtra("receive", false)) {
            startReceiving();
            return;
        }
        if (intent.getBooleanExtra("advertise", false)) {
            int port = 9440;
            try {
                port = Integer.parseInt(portField.getText().toString().trim());
            } catch (NumberFormatException ignored) {
                // Keep the default.
            }
            try {
                discovery.advertise(sanitize(nameField.getText().toString()), port,
                        fingerprint.isEmpty() ? null : fingerprint, advertiseListener);
            } catch (RuntimeException error) {
                log("advertise failed: " + describe(error));
            }
        }
        if (intent.getBooleanExtra("scan", false)) {
            startScan();
        }
        String text = intent.getStringExtra("sendText");
        if (text != null) {
            startHarnessTextSend(text);
        }
    }

    /**
     * User-triggered LAN permission gate. USB mode never needs, checks or
     * requests ACCESS_LOCAL_NETWORK; LAN-mode actions request it only after the
     * user tapped the action (Scan, Start receiving, Send now, Join &amp; pair)
     * and resume automatically once granted.
     *
     * @return true when the action was dispatched synchronously, false when a
     *         permission prompt is pending.
     */
    private boolean requestLocalNetworkFor(int action, PairInvitation invitation, Target target,
                                           LocalStager.PreparedSource source) {
        if (pendingLocalNetworkAction != PERMISSION_ACTION_NONE) {
            // One permission prompt at a time; ignore repeated taps until it resolves.
            return false;
        }
        boolean needsPermission = ConnectionMode.requiresLocalNetworkPermission(connectionMode)
                && Build.VERSION.SDK_INT >= 37
                && checkSelfPermission(LOCAL_NETWORK_PERMISSION) != PackageManager.PERMISSION_GRANTED;
        if (needsPermission) {
            pendingLocalNetworkAction = action;
            pendingPairInvitation = invitation;
            pendingSendTarget = target;
            pendingSendSource = source;
            try {
                status("Local-network permission is needed for Wi-Fi transfers.");
                requestPermissions(new String[]{LOCAL_NETWORK_PERMISSION}, REQUEST_LOCAL_NETWORK);
                return false;
            } catch (RuntimeException error) {
                clearPendingLocalNetwork();
                dispatchPermissionAction(action, invitation, target, source, false);
                return false;
            }
        }
        dispatchPermissionAction(action, invitation, target, source, true);
        return true;
    }

    private void clearPendingLocalNetwork() {
        pendingLocalNetworkAction = PERMISSION_ACTION_NONE;
        pendingPairInvitation = null;
        pendingSendTarget = null;
        pendingSendSource = null;
    }

    private void dispatchPermissionAction(int action, PairInvitation invitation, Target target,
                                          LocalStager.PreparedSource source, boolean allowed) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        switch (action) {
            case PERMISSION_ACTION_SCAN:
                if (allowed) {
                    startScanInternal();
                } else {
                    status("Find nearby unavailable: local-network permission denied.");
                }
                break;
            case PERMISSION_ACTION_RECEIVE:
                if (allowed) {
                    // Regular GUI receive always uses receiveApproved with explicit Accept/Decline.
                    startGuiReceiving();
                } else {
                    toast("Local-network permission denied");
                    status("Cannot start receive: local-network permission denied.");
                }
                break;
            case PERMISSION_ANY_TRUSTED: {
                // Permission-gated one-tap Ready for files. Preserve the existing
                // local-network prompt; start only if this tap is still pending and
                // the Activity is still foreground, idle and in LAN Receive mode.
                boolean readyAllowed = allowed && readyPendingStart && readyActivityStarted
                        && !isFinishing() && !isDestroyed()
                        && !isModeSwitchBlocked() && currentMode == MODE_RECEIVE
                        && connectionMode == ConnectionMode.LAN
                        && !offlineSessionBusy() && !isOfflineActive()
                        && preparedSource == null && !preparing
                        && trustedPeers != null && trustedPeers.size() > 0;
                if (readyAllowed) {
                    startReadyForFilesSession();
                } else {
                    readyPendingStart = false;
                    if (allowed) {
                        status("Ready for files did not start. Check Wi-Fi and try again.");
                    } else {
                        status("Ready for files unavailable — local-network permission denied.");
                        toast("Local-network permission denied");
                    }
                    refreshReadyPanelUi();
                }
                break;
            }
            case PERMISSION_ACTION_NEARBY:
                if (allowed) {
                    startReceiveNearbyNow();
                } else {
                    visibleNearby = false;
                    nearbyDeadlineMs = 0L;
                    mainHandler.removeCallbacks(nearbyVisibilityTimeout);
                    refreshVisibilityPanelUi();
                    toast("Local-network permission denied");
                    status("Receive nearby unavailable — local-network permission denied.");
                }
                break;
            case PERMISSION_ACTION_SEND:
                if (source == null || target == null) {
                    break;
                }
                if (!allowed) {
                    toast("Not sent — local-network permission denied");
                    status("Not sent — local-network permission denied.");
                    break;
                }
                if (currentMode != MODE_SEND || transferring || preparedSource != source
                        || pairingActive) {
                    status("Not sent — the prepared file changed while waiting for permission.");
                    break;
                }
                if (target.savedPeer && (selectedPeer == null || !target.pin.equalsIgnoreCase(selectedPeer.pin)
                        || trustedPeers.find(target.pin) == null)) {
                    status("Trusted device changed — nothing sent.");
                    break;
                }
                startPreparedTransfer(source, target);
                break;
            case PERMISSION_ACTION_PAIR:
                if (invitation == null) {
                    break;
                }
                if (!allowed) {
                    toast("Local-network permission denied");
                    status("Pairing cancelled — local-network permission denied.");
                    showPairingGuidanceDialog("Local network is blocked",
                            "FastShare needs local-network access to reach "
                                    + (pairingPcWording() ? "your PC" : "the other device")
                                    + " on Wi-Fi. Allow “Nearby devices” or local network for FastShare in Settings, "
                                    + "turn off any VPN that blocks local devices, then try pairing again. "
                                    + "Nothing was paired.");
                    break;
                }
                if (!ConnectionMode.allowsPairing(connectionMode) || pairingActive) {
                    break;
                }
                startPairing(invitation);
                break;
            case PERMISSION_ACTION_HOST_PAIR:
                if (allowed) {
                    beginHostInvitation();
                } else {
                    status("Cannot show QR code: local-network permission denied.");
                    showPairingGuidanceDialog("Local network is blocked",
                            "FastShare needs local-network access to host pairing on Wi-Fi. "
                                    + "Allow Nearby devices or local network for FastShare in Settings and try Show my QR code again. "
                                    + "Nothing was started.");
                }
                break;
            default:
                break;
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(requestCode, permissions, results);
        if (requestCode == REQUEST_DIRECT_SIMPLE_SEND) {
            PendingDirectSend pending = pendingDirectSend;
            pendingDirectSend = null;
            if (allPermissionsGranted(results) && pending != null) {
                beginDirectSend(pending);
            } else if (!allPermissionsGranted(results)) {
                status("Not sent — Wi-Fi Direct permission denied.");
                toast("Not sent — Wi-Fi Direct permission denied");
            } else {
                status("Not sent — the Direct Send selection changed while waiting for permission.");
            }
            return;
        }
        if (requestCode == REQUEST_DIRECT_SIMPLE_RECEIVE) {
            String pin = pendingSimpleDirectReceivePin;
            pendingSimpleDirectReceivePin = null;
            if (allPermissionsGranted(results) && pin != null) {
                beginSimpleDirectReceive(pin);
            } else if (!allPermissionsGranted(results)) {
                status("Wi-Fi Direct receive did not start — permission denied.");
                toast("Wi-Fi Direct receive did not start");
            } else {
                status("Wi-Fi Direct receive did not start — the selection changed while waiting for permission.");
            }
            return;
        }
        if (requestCode == REQUEST_DIRECT_RECEIVE) {
            toast("Tap Receive via Wi-Fi Direct again to review the connection");
            return;
        }
        if (requestCode == REQUEST_DIRECT_STATION) {
            if (!pendingStation) return;
            if (!stationAllowed()) {
                pendingStation = false;
                toast("This check requires Precise location and Nearby devices on Android 13+.");
            } else if (stationResumed) {
                pendingStation = false;
                startStationCheck();
            }
            return;
        }
        boolean granted = results != null && results.length > 0
                && results[0] == PackageManager.PERMISSION_GRANTED;
        if (requestCode == REQUEST_LOCAL_NETWORK) {
            int action = pendingLocalNetworkAction;
            PairInvitation invitation = pendingPairInvitation;
            Target target = pendingSendTarget;
            LocalStager.PreparedSource source = pendingSendSource;
            clearPendingLocalNetwork();
            if (action == PERMISSION_ACTION_NONE) {
                // Stale or duplicate result: never disturb the current status line.
                return;
            }
            status(granted ? "local-network permission granted" : "local-network permission denied");
            dispatchPermissionAction(action, invitation, target, source, granted);
            return;
        }
        if (requestCode == REQUEST_NEARBY_WIFI_PERMISSION) {
            boolean request5Ghz = pendingOfflineRequest5Ghz;
            pendingOfflineRequest5Ghz = false;
            if (granted) {
                startOfflineHotspot(request5Ghz);
            } else {
                status("Offline Wi-Fi needs Nearby devices permission — nothing started.");
                showOfflineGuideDialog("Nearby devices permission needed",
                        "Android needs the Nearby devices (Wi-Fi, never used for location) permission to start Offline Wi-Fi. "
                                + "Allow Nearby devices for FastShare in Settings and tap No router? again, or use regular Wi-Fi or USB. Nothing was changed.");
            }
            return;
        }
        if (requestCode == REQUEST_CAMERA_PERMISSION) {
            if (granted) {
                launchPairScanner();
            } else {
                status("Camera permission denied — paste the invitation, or allow Camera in Settings.");
                openManualInvitationDialog(pairingPcWording()
                        ? "Camera permission was denied. You can still paste the invitation from your PC below, "
                                + "or allow Camera for FastShare in Settings and tap Pair PC again to scan the QR code."
                        : "Camera permission was denied. You can still paste the invitation below, "
                                + "or allow Camera for FastShare in Settings and tap Scan QR code again.");
            }
        }
    }

    // ---------------------------------------------------------------------
    // Share intake and local preparation
    // ---------------------------------------------------------------------

    private void selectDocuments(Intent data, boolean shared, boolean zip) {
        try {
            ArrayList<Uri> files = new ArrayList<>();
            android.content.ClipData clip = data.getClipData();
            if (shared) {
                if ((data.getFlags() & Intent.FLAG_GRANT_READ_URI_PERMISSION) == 0) {
                    throw new IllegalArgumentException();
                }
                ArrayList<Uri> streams = data.getParcelableArrayListExtra(Intent.EXTRA_STREAM);
                if (streams != null) files.addAll(streams);
            }
            if (clip != null) {
                if (clip.getItemCount() > 10000) throw new IllegalArgumentException();
                ArrayList<Uri> items = new ArrayList<>();
                for (int i = 0; i < clip.getItemCount(); i++) items.add(clip.getItemAt(i).getUri());
                if (!files.isEmpty() && !files.equals(items)) throw new IllegalArgumentException();
                files = items;
            } else if (!shared && data.getData() != null) {
                files.add(data.getData());
            }
            if (files.isEmpty() || files.size() > 10000) throw new IllegalArgumentException();
            for (Uri file : files) {
                if (file == null || !"content".equals(file.getScheme())
                        || android.text.TextUtils.isEmpty(file.getAuthority())) throw new IllegalArgumentException();
            }
            if (files.size() == 1 && !zip) prepareUri(files.get(0), shared);
            else prepareSelection(null, new LocalStager.BundleSource(files, null, null, zip), shared);
        } catch (RuntimeException invalid) {
            toast("Choose up to 10,000 readable documents");
        }
    }

    private void composeNote(String initial, boolean shared) {
        EditText editor = new EditText(this);
        editor.setMinLines(3);
        editor.setMaxLines(8);
        editor.setHint("Type or paste text");
        editor.setText(initial);
        new AlertDialog.Builder(this).setTitle("Share as Note.txt").setView(editor)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Use text", (dialog, which) -> {
                    String note = editor.getText().toString();
                    if (note.trim().isEmpty() || note.length() > 1000000) {
                        toast("Enter 1 to 1,000,000 characters");
                        return;
                    }
                    prepareSelection(null, new LocalStager.BundleSource(null, null, note), shared);
                }).show();
    }

    private void acceptShareIntent(Intent intent) {
        if (transferring || currentMode != MODE_SEND) { toast("Finish the current operation first"); return; }
        if (Intent.ACTION_SEND_MULTIPLE.equals(intent.getAction())) {
            selectDocuments(intent, true, false);
            return;
        }
        try {
            if (!intent.hasExtra(Intent.EXTRA_STREAM) && intent.hasExtra(Intent.EXTRA_TEXT)
                    && (intent.getClipData() == null || (intent.getClipData().getItemCount() == 1
                    && intent.getClipData().getItemAt(0).getUri() == null))) {
                CharSequence note = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
                if (note == null || note.length() > 1000000) { toast("Invalid text share"); return; }
                composeNote(note.toString(), true);
                return;
            }
        } catch (RuntimeException invalid) { toast("Invalid share"); return; }
        final Uri uri;
        try {
            uri = ShareIntentParser.parseSingleContentUri(intent);
        } catch (ShareIntentParser.InvalidShareException error) {
            String message = error.getMessage();
            status("Share not accepted: " + message);
            toast("Share not accepted: " + message);
            return;
        }
        if (transferring) {
            status("Transfer in progress — share again when it finishes");
            toast("Transfer in progress — share again when it finishes");
            return;
        }
        prepareUri(uri, true);
    }

    private void prepareUri(Uri uri, boolean fromShareSheet) {
        prepareSelection(uri, null, fromShareSheet);
    }

    private void prepareSelection(Uri uri, LocalStager.BundleSource bundle, boolean fromShareSheet) {
        if (currentMode != MODE_SEND || isFinishing() || isDestroyed()) return;
        if (transferring) {
            toast("A transfer is in progress");
            return;
        }
        if (uri == null && bundle == null) {
            toast("No file was selected");
            return;
        }
        dismissConfirmDialog();
        if (prepareFuture != null) {
            prepareFuture.cancel(true);
            prepareFuture = null;
        }
        final int generation = ++prepareGeneration;
        if (preparedSource != null) {
            // Deleting a multi-GB staging copy is file I/O: never do it on the UI thread.
            deletePreparedSourceInBackground(preparedSource);
            preparedSource = null;
        }
        preparing = true;
        stagingCopiedBytes = 0;
        stagingTotalBytes = -1L;
        startStagingProgress();
        updatePreparedUi();
        clearStatus();

        final Context appContext = getApplicationContext();
        try {
            prepareFuture = prepareExecutor.submit(() -> {
                try {
                    LocalStager.PreparedSource result = LocalStager.stage(
                            appContext, uri, bundle, fromShareSheet,
                            () -> generation != prepareGeneration
                                    || Thread.currentThread().isInterrupted(),
                            (copied, total) -> {
                                if (generation == prepareGeneration) {
                                    stagingCopiedBytes = copied;
                                    stagingTotalBytes = total;
                                }
                            });
                    runOnUiThread(() -> onPreparationFinished(generation, result, null));
                } catch (LocalStager.PreparationCancelledException cancelled) {
                    runOnUiThread(() -> onPreparationFinished(generation, null, null));
                } catch (Throwable error) {
                    runOnUiThread(() -> onPreparationFinished(generation, null, error));
                }
            });
        } catch (RejectedExecutionException error) {
            preparing = false;
            stopStagingProgress();
            hideProgressCard();
            updatePreparedUi();
            status("Preparation could not start — nothing sent");
        }
    }

    /** Deletes a staged copy on the preparation thread so the UI thread never blocks on file I/O. */
    private void deletePreparedSourceInBackground(final LocalStager.PreparedSource source) {
        if (source == null) {
            return;
        }
        try {
            prepareExecutor.execute(() -> LocalStager.delete(source));
        } catch (RejectedExecutionException rejected) {
            startDetachedDelete(source);
        }
    }

    private static void startDetachedDelete(final LocalStager.PreparedSource source) {
        Thread cleanup = new Thread(() -> LocalStager.delete(source), "fastshare-cleanup");
        cleanup.setDaemon(true);
        cleanup.start();
    }

    private void onPreparationFinished(int generation, LocalStager.PreparedSource result,
                                       Throwable error) {
        if (generation != prepareGeneration) {
            if (result != null) {
                deletePreparedSourceInBackground(result);
            }
            return;
        }
        prepareFuture = null;
        preparing = false;
        stopStagingProgress();
        if (!regularTransferActive) {
            hideProgressCard();
        }
        if (result != null) {
            preparedSource = result;
            updatePreparedUi();
            clearStatus();
            if (mainScroll != null) {
                mainScroll.post(() -> mainScroll.smoothScrollTo(0, 0));
            }
            return;
        }
        if (error != null) {
            String message = error instanceof LocalStager.PreparationException
                    ? error.getMessage()
                    : "The shared file could not be prepared";
            Log.w(TAG, "preparation failed: " + error.getClass().getSimpleName());
            status("Preparation failed — nothing sent: " + message);
            toast("Preparation failed: " + message);
        } else {
            status("Preparation cancelled — nothing sent");
        }
        updatePreparedUi();
    }

    private void discardPreparedSource(String message) {
        dismissConfirmDialog();
        prepareGeneration++;
        if (prepareFuture != null) {
            prepareFuture.cancel(true);
            prepareFuture = null;
        }
        boolean hadWork = preparing || preparedSource != null;
        preparing = false;
        stopStagingProgress();
        if (!regularTransferActive) {
            hideProgressCard();
        }
        if (preparedSource != null) {
            deletePreparedSourceInBackground(preparedSource);
            preparedSource = null;
        }
        updatePreparedUi();
        if (hadWork) {
            status(message);
        }
    }

    private void updatePreparedUi() {
        if (chooserTitleView == null) {
            return;
        }
        boolean send = currentMode == MODE_SEND;
        boolean work = hasPreparedWork();
        boolean selected = send && work;
        if (selected) {
            resetHeroScaleOnly();
            if (chooserIllustration.getDisplayMode() != FolderIllustrationView.MODE_SELECTED) {
                chooserIllustration.setDisplayMode(FolderIllustrationView.MODE_SELECTED);
            }
            if (transferring) {
                String sending = activeTransferName == null ? "Sending file…" : activeTransferName;
                selectedNameView.setText(sending);
                selectedNameView.setContentDescription("Sending " + sending);
                selectedMetaView.setVisibility(View.GONE);
                selectedStateView.setText(lastTransferStageNote.isEmpty()
                        ? "Sending — connecting…" : lastTransferStageNote);
                UiTheme.setTextColor(selectedStateView, FastShareUi.PRIMARY);
                changeFileButton.setEnabled(false);
                removeButton.setEnabled(false);
            } else if (preparing) {
                selectedNameView.setText("Preparing file…");
                selectedNameView.setContentDescription("Preparing file");
                selectedMetaView.setVisibility(View.GONE);
                selectedStateView.setText("Preparing selection…");
                UiTheme.setTextColor(selectedStateView, FastShareUi.PRIMARY);
                changeFileButton.setEnabled(true);
                removeButton.setEnabled(true);
            } else if (preparedSource != null) {
                LocalStager.PreparedSource source = preparedSource;
                selectedNameView.setText(source.displayName);
                selectedNameView.setContentDescription("Prepared file " + source.displayName);
                selectedMetaView.setVisibility(View.VISIBLE);
                selectedMetaView.setText(formatBytes(source.size) + " (" + source.size + " bytes)");
                selectedStateView.setText(source.documents == null ? "Prepared locally — not sent" : "Direct · no ZIP copy");
                UiTheme.setTextColor(selectedStateView, FastShareUi.PRIMARY);
                changeFileButton.setEnabled(true);
                removeButton.setEnabled(true);
            }
        } else {
            selectedNameView.setText("");
            selectedNameView.setContentDescription(null);
            changeFileButton.setEnabled(!transferring);
            removeButton.setEnabled(!transferring && work && send);
        }
        updateChooserUi();
        updateFooterAction();
        updateModeTabsEnabled();
        refreshDeviceUi();
    }

    // ---------------------------------------------------------------------
    // Explicit confirmation and transfer
    // ---------------------------------------------------------------------

    private void reviewAndConfirm() {
        if (transferring) {
            return;
        }
        if (pairingActive) {
            toast("Finish or cancel pairing first");
            return;
        }
        if (preparing) {
            toast("Still preparing locally");
            return;
        }
        final LocalStager.PreparedSource source = preparedSource;
        if (source == null) {
            toast("Choose or share a file first");
            return;
        }
        if (source.documents == null && (!source.file.isFile() || source.file.length() != source.size)) {
            discardPreparedSource("Prepared file is no longer valid — prepare it again.");
            toast("Prepared file is no longer valid");
            return;
        }
        final Target target = readTargetOrNull();
        if (target == null) {
            return;
        }
        // Never open the review over an open keyboard: controls stay fully visible.
        hideSoftKeyboard();
        dismissConfirmDialog();
        if (target.savedPeer && selectedPeer != null) {
            // Simplified saved-PC review: friendly name, sanitized file, size and
            // transport; keys/hash/address stay collapsed under Verification details.
            showSavedPeerReviewDialog(source, target, selectedPeer.name);
            return;
        }
        // Manual flow keeps the full inline verification unchanged.
        String route = target.usb
                ? "USB bridge (127.0.0.1:9440) — no Wi-Fi"
                : (target.offline ? "Offline Wi-Fi (local-only hotspot)" : "Wi-Fi / LAN");
        String receiver = target.usb
                ? ConnectionMode.usbAddress() + " via USB bridge"
                : PeerAddress.format(target.host, target.port);
        String message = "File: " + source.displayName + "\n"
                + "Size: " + source.size + " bytes\n"
                + "Local SHA-256: " + source.sha256 + "\n"
                + "Route: " + route + "\n"
                + "Receiver: " + receiver + "\n"
                + "Pinned fingerprint (entered manually, not taken from advertising):\n"
                + target.pin + "\n\n"
                + "Nothing has been sent yet. Tap Send now to transfer this file.";

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("Confirm transfer")
                .setMessage(message)
                .setNegativeButton("Cancel", (d, which) ->
                        status("Not sent — nothing was transferred."))
                .setPositiveButton("Send now", (d, which) -> onSendConfirmed(source, target))
                .setOnCancelListener(d -> status("Not sent — nothing was transferred."))
                .create();
        dialog.setCanceledOnTouchOutside(false);
        dialog.setOnDismissListener(d -> {
            if (confirmDialog == d) {
                confirmDialog = null;
            }
        });
        confirmDialog = dialog;
        dialog.show();
        status("Awaiting explicit confirmation — nothing sent yet");
    }

    /**
     * Saved-PC send review: friendly summary with explicit Send now / Cancel and
     * a collapsed "Verification details" disclosure holding the pinned key, local
     * SHA-256 and address. No key is shown unless the user expands it.
     */
    private void showSavedPeerReviewDialog(final LocalStager.PreparedSource source,
                                           final Target target, final String savedPeerName) {
        if (isFinishing() || isDestroyed()) {
            return;
        }
        FrameLayout outer = new FrameLayout(this);
        int outerPad = dp(20);
        outer.setPadding(outerPad, outerPad, outerPad, outerPad);
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setBackground(FastShareUi.dialogPanelBackground(this));
        panel.setPadding(dp(20), dp(18), dp(20), dp(16));

        TextView title = FastShareUi.textView(this, SendReview.title(savedPeerName), 20f,
                FastShareUi.INK, FastShareUi.medium());
        title.setSingleLine(true);
        title.setEllipsize(TextUtils.TruncateAt.END);
        panel.addView(title, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView summary = FastShareUi.textView(this,
                SendReview.summary(savedPeerName, source.displayName, source.size, target.usb,
                        target.offline),
                14f, FastShareUi.INK, FastShareUi.sans());
        summary.setLineSpacing(dp(2), 1.08f);
        LinearLayout.LayoutParams summaryLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        summaryLp.topMargin = dp(10);
        panel.addView(summary, summaryLp);

        final LinearLayout verifyHeader = new LinearLayout(this);
        verifyHeader.setOrientation(LinearLayout.HORIZONTAL);
        verifyHeader.setGravity(Gravity.CENTER_VERTICAL);
        verifyHeader.setBackground(FastShareUi.quietButtonBackground(this));
        verifyHeader.setMinimumHeight(dp(48));
        verifyHeader.setPadding(dp(8), dp(6), dp(8), dp(6));
        verifyHeader.setClickable(true);
        verifyHeader.setFocusable(true);
        verifyHeader.setElevation(0f);
        verifyHeader.setStateListAnimator(null);
        verifyHeader.setContentDescription("Verification details, collapsed");
        final Glyphs.ChevronGlyph chevron = new Glyphs.ChevronGlyph(this);
        TextView verifyLabel = FastShareUi.textView(this, "Verification details", 14f,
                FastShareUi.MUTED, FastShareUi.medium());
        verifyLabel.setCompoundDrawablesRelativeWithIntrinsicBounds(null, null, chevron, null);
        verifyLabel.setCompoundDrawablePadding(dp(8));
        verifyLabel.setGravity(Gravity.CENTER_VERTICAL);
        verifyHeader.addView(verifyLabel, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        LinearLayout.LayoutParams headerLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        headerLp.topMargin = dp(8);
        panel.addView(verifyHeader, headerLp);

        final TextView verifyBody = FastShareUi.textView(this,
                SendReview.verification(target.pin, source.sha256, target.host, target.port,
                        target.usb),
                12.5f, FastShareUi.INK, FastShareUi.mono());
        verifyBody.setLineSpacing(dp(3), 1.06f);
        verifyBody.setBackground(FastShareUi.fingerprintBlockBackground(this));
        verifyBody.setPadding(dp(12), dp(12), dp(12), dp(12));
        verifyBody.setTextIsSelectable(true);
        verifyBody.setVisibility(View.GONE);
        LinearLayout.LayoutParams bodyLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bodyLp.topMargin = dp(6);
        panel.addView(verifyBody, bodyLp);
        verifyHeader.setOnClickListener(v -> {
            boolean expand = verifyBody.getVisibility() != View.VISIBLE;
            verifyBody.setVisibility(expand ? View.VISIBLE : View.GONE);
            chevron.setExpanded(expand);
            verifyHeader.setContentDescription(expand
                    ? "Verification details, expanded" : "Verification details, collapsed");
        });

        Button sendButton = FastShareUi.primaryButton(this, "Send now");
        sendButton.setContentDescription("Send now to " + savedPeerName);
        sendButton.setOnClickListener(v -> {
            if (preparedSource != source || transferring) {
                toast("Prepared file changed — nothing sent");
                return;
            }
            dismissConfirmDialog();
            onSendConfirmed(source, target);
        });
        LinearLayout.LayoutParams sendLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        sendLp.topMargin = dp(14);
        panel.addView(sendButton, sendLp);

        Button cancelButton = FastShareUi.secondaryButton(this, "Cancel");
        cancelButton.setContentDescription("Cancel — nothing is sent");
        cancelButton.setOnClickListener(v -> {
            dismissConfirmDialog();
            status("Not sent — nothing was transferred.");
        });
        LinearLayout.LayoutParams cancelLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cancelLp.topMargin = dp(8);
        panel.addView(cancelButton, cancelLp);

        outer.addView(panel, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setContentView(outer);
        dialog.setCanceledOnTouchOutside(false);
        dialog.setCancelable(true);
        dialog.setOnCancelListener(d -> status("Not sent — nothing was transferred."));
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setLayout(WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT);
            window.setGravity(Gravity.CENTER);
        }
        dialog.setOnDismissListener(d -> {
            if (confirmDialog == d) {
                confirmDialog = null;
            }
        });
        confirmDialog = dialog;
        dialog.show();
        status("Review and tap Send now — nothing sent yet");
    }

    /** Hides an open keyboard and clears field focus so progress and controls stay visible. */
    private void hideSoftKeyboard() {
        View focused = getCurrentFocus();
        if (focused != null) {
            focused.clearFocus();
        }
        try {
            InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
            View tokenView = focused != null ? focused : (rootLayout != null ? rootLayout : null);
            if (imm != null && tokenView != null && tokenView.getWindowToken() != null) {
                imm.hideSoftInputFromWindow(tokenView.getWindowToken(), 0);
            }
        } catch (RuntimeException ignored) {
            // Keyboard handling must never block a transfer or dialog.
        }
    }

    /** User tapped "Send now": LAN asks for the local-network permission first; USB never does. */
    private void onSendConfirmed(LocalStager.PreparedSource source, Target target) {
        if (preparedSource != source || transferring || pairingActive) {
            toast("Prepared file changed — nothing sent");
            return;
        }
        requestLocalNetworkFor(PERMISSION_ACTION_SEND, null, target, source);
    }

    private void dismissConfirmDialog() {
        Dialog dialog = confirmDialog;
        confirmDialog = null;
        if (dialog != null) {
            try {
                dialog.dismiss();
            } catch (RuntimeException ignored) {
                // The dialog was already detached.
            }
        }
    }

    private void startPreparedTransfer(LocalStager.PreparedSource source, Target target) {
        if (target.offline) {
            LanSubnet currentSubnet = offlineHotspot == null ? null : offlineHotspot.subnet();
            String currentLocal = offlineHotspot == null ? null : offlineHotspot.localIp();
            if (!isOfflineActive() || currentSubnet == null
                    || !OfflineWifiPolicy.isHostOnOfflineSubnet(target.host, currentSubnet, currentLocal)) {
                // Lost/changed hotspot: fail closed, never fall back to LAN.
                dismissConfirmDialog();
                toast("Offline Wi-Fi changed — nothing sent");
                status("Offline Wi-Fi is no longer available for this PC — nothing was sent. Pair it again or review again.");
                updatePreparedUi();
                return;
            }
        }
        hideSoftKeyboard();
        dismissConfirmDialog();
        dismissDeviceDialog();
        preparedSource = null;
        prepareGeneration++;
        if (prepareFuture != null) {
            prepareFuture.cancel(true);
            prepareFuture = null;
        }
        preparing = false;
        transferring = true;
        activeTransferName = source.displayName;
        activeSendPin = target.pin;
        activeSendManualPin = !target.savedPeer;
        // Only a manual normal-LAN transfer offers "Remember" with an address; an
        // address from an advertisement, hotspot session or USB loopback is never persisted.
        activeSendAddress = (!target.savedPeer && !target.usb && !target.offline)
                ? PeerAddress.format(target.host, target.port) : "";
        if (target.savedPeer && selectedPeer != null) {
            // Nearby hints and Offline Wi-Fi routes stay ephemeral: only a real saved
            // LAN address is passed here, so a successful send never rewrites prefs from them.
            String persistAddress = (target.usb || target.fromNearbyHint || target.offline)
                    ? "" : PeerAddress.format(target.host, target.port);
            TrustedPeers.Peer updated = trustedPeers.touch(selectedPeer.pin, persistAddress,
                    System.currentTimeMillis());
            if (updated != null) {
                selectedPeer = updated;
            }
        }
        // The live progress card never prints the peer's address on the main surface.
        String destinationLabel;
        if (target.usb) {
            destinationLabel = "the PC over USB (" + ConnectionMode.usbAddress() + ")";
        } else if (target.offline) {
            destinationLabel = "the PC on Offline Wi-Fi";
        } else {
            destinationLabel = target.savedPeer && selectedPeer != null ? selectedPeer.name : "the PC";
        }
        startRegularTransferProgress(false, target.usb, destinationLabel);
        updatePreparedUi();
        refreshDeviceUi();
        status(target.usb
                ? "Sending over USB — live progress shown above."
                : (target.offline
                        ? "Sending over Offline Wi-Fi — live progress shown above."
                        : "Sending — live progress shown above."));
        try {
            worker.execute(() -> {
                String result = runNativeTransfer(source.documents == null ? source.file.getAbsolutePath() : null, source.documents,
                        target.host, target.port, target.pin, target.usb, target.offline);
                LocalStager.delete(source);
                String proof = NativeBridge.signedReceipt();
                runOnUiThread(() -> { currentProof = proof; finishTransfer(result); });
            });
        } catch (RejectedExecutionException error) {
            transferring = false;
            activeTransferName = null;
            activeSendManualPin = false;
            deletePreparedSourceInBackground(source);
            showProgressFailure("The transfer could not start (" + describe(error) + ").");
            updatePreparedUi();
            refreshDeviceUi();
            logResult("ERR\n" + describe(error));
        }
    }

    private void startHarnessTextSend(String text) {
        final Target target = readTargetOrNull();
        if (target == null) {
            log("harness send error: enter host:port and a valid 64-hex fingerprint");
            return;
        }
        if (transferring) {
            log("harness send error: another transfer is already in progress");
            return;
        }
        transferring = true;
        activeTransferName = "harness.txt";
        updatePreparedUi();
        status("Transferring harness.txt to " + target.host + ":" + target.port);
        final String content = text == null ? "" : text;
        try {
            worker.execute(() -> {
                File dir = new File(getCacheDir(), "outbox");
                String result;
                try {
                    if (!dir.exists() && !dir.mkdirs()) {
                        throw new IllegalStateException("cannot create harness staging directory");
                    }
                    File file = new File(dir, "harness.txt");
                    try (FileOutputStream output = new FileOutputStream(file)) {
                        output.write(content.getBytes(StandardCharsets.UTF_8));
                    }
                    result = runNativeTransfer(file.getAbsolutePath(), null,
                            target.host, target.port, target.pin, target.usb, target.offline);
                } catch (Throwable error) {
                    result = "ERR\n" + describe(error);
                } finally {
                    LocalStager.deleteTree(dir);
                }
                final String finalResult = result;
                String proof = NativeBridge.signedReceipt();
                runOnUiThread(() -> { currentProof = proof; finishTransfer(finalResult); });
            });
        } catch (RejectedExecutionException error) {
            transferring = false;
            activeTransferName = null;
            updatePreparedUi();
            logResult("ERR\n" + describe(error));
        }
    }

    /**
     * Runs the blocking native regular send on the worker thread. USB mode is
     * hard-wired to the loopback bridge (127.0.0.1:9440): no Wi-Fi lock is taken
     * and there is no fallback to any LAN address.
     */
    private String runNativeTransfer(String path, LocalStager.DocumentPlan documents, String host, int port, String pin, boolean usb,
                                     boolean offline) {
        String[] files = documents == null ? new String[]{path} : documents.names();
        if (offline) {
            // Offline Wi-Fi target: same-subnet private IPv4 only, bind the hotspot's
            // local address via sendOffline and never fall back to a LAN/other address.
            if (usb) {
                return "ERR\ninvalid offline transport";
            }
            if (!isOfflineActive() || offlineHotspot == null) {
                return "ERR\nOffline Wi-Fi is no longer active — nothing was sent.";
            }
            final String offlineLocalIp = offlineHotspot.localIp();
            final int offlinePrefix = offlineHotspot.prefixLength();
            final LanSubnet offlineSubnet = offlineHotspot.subnet();
            if (offlineLocalIp == null || offlinePrefix < 0 || offlineSubnet == null
                    || !OfflineWifiPolicy.isHostOnOfflineSubnet(host, offlineSubnet, offlineLocalIp)) {
                return "ERR\nThe PC address is not on this Offline Wi-Fi network — nothing was sent.";
            }
            startGuard();
            acquireCpuLock();
            acquireWifiLock();
            try {
                return NativeBridge.sendOfflineSelection(offlineLocalIp, offlinePrefix, host, port, pin,
                        identityDir, journalPath, files, documents);
            } catch (Throwable error) {
                return "ERR\n" + describe(error);
            } finally {
                releaseCpuLock();
                releaseWifiLock();
                stopGuard();
            }
        }
        final String targetHost = usb ? ConnectionMode.USB_HOST : host;
        final int targetPort = usb ? ConnectionMode.USB_PORT : port;
        startGuard();
        acquireCpuLock();
        if (!usb) {
            acquireWifiLock();
        }
        try {
            return NativeBridge.sendSelection(targetHost, targetPort, pin, identityDir, journalPath,
                    files, documents);
        } catch (Throwable error) {
            return "ERR\n" + describe(error);
        } finally {
            releaseCpuLock();
            if (!usb) {
                releaseWifiLock();
            }
            stopGuard();
        }
    }

    private static final java.util.regex.Pattern RECEIPT = java.util.regex.Pattern.compile(
            "^OK\\nreceipt (X25519MLKEM768|X25519|other) ([0-9a-f]{64}) ([0-9a-f]{64})\\n");

    private void completionStatus(String result, String fallback) {
        java.util.regex.Matcher receipt = RECEIPT.matcher(result);
        final String proof = currentProof;
        if (proof != null && proof.matches("[0-9a-f]{64}\\.fsreceipt")) {
            status("Verified · Tap to export signed receipt");
            statusView.setOnClickListener(v -> launchReceiptExport(proof));
            return;
        }
        if (!receipt.find()) { status(fallback); return; }
        String exchange = receipt.group(1);
        String details = result.substring(receipt.end()).trim() + "\n" + java.time.Instant.now()
                + "\nTLS 1.3 · " + exchange + "\n\nSHA-256\n" + receipt.group(2)
                + "\n\nPeer public key fingerprint\n" + receipt.group(3);
        status("Verified · " + exchange + " · Tap for receipt");
        statusView.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle("Transfer receipt").setMessage(details).setNegativeButton("Close", null)
                .setPositiveButton("Copy", (dialog, which) -> {
                    android.content.ClipboardManager clipboard = getSystemService(android.content.ClipboardManager.class);
                    clipboard.setPrimaryClip(android.content.ClipData.newPlainText("FastShare receipt", details));
                }).show());
    }

    /** Explicit receipt export for the last verified transfer; never automatic. */
    private void launchReceiptExport(String proof) {
        String safe = safeProofFileName(proof);
        if (safe == null) {
            toast("No signed receipt is available");
            return;
        }
        pendingProof = new File(new File(identityDir, "receipts"), safe);
        try {
            startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("application/octet-stream")
                    .putExtra(Intent.EXTRA_TITLE, safe), REQUEST_EXPORT_RECEIPT);
        } catch (RuntimeException unavailable) {
            pendingProof = null;
            toast("Document picker unavailable");
        }
    }

    private void finishTransfer(String result) {
        boolean wasRegular = regularTransferActive;
        boolean ok = false;
        String detail = "";
        if (result != null) {
            String[] lines = result.split("\n", -1);
            ok = lines.length > 0 && lines[0].trim().equals("OK");
            if (!ok) {
                detail = errorDetail(lines);
            }
        }
        String manualPin = activeSendPin;
        String manualAddress = activeSendAddress;
        boolean offerRemember = ok && wasRegular && activeSendManualPin && manualPin != null;
        if (wasRegular) {
            if (ok) {
                finishRegularTransferProgress();
                hideProgressCard();
            } else {
                // Failure stays visible in the panel; never shows a success state.
                showProgressFailure(detail.isEmpty() ? "The transfer did not complete." : detail);
            }
        }
        transferring = false;
        activeTransferName = null;
        activeSendManualPin = false;
        activeSendPin = null;
        activeSendAddress = null;
        updatePreparedUi();
        refreshDeviceUi();
        logResult(ok ? RECEIPT.matcher(result).replaceFirst("OK\n") : result);
        if (ok) {
            if (result.contains(" bytes, skipped)\n")) {
                status("Skipped — the receiver already has this file.");
            } else {
                completionStatus(result, "transfer complete — the receiver confirmed the file.");
            }
            if (offerRemember) {
                PeerAddress.Parsed parsed = manualAddress == null || manualAddress.isEmpty()
                        ? null : PeerAddress.parse(manualAddress);
                String suggestion = parsed == null ? "PC" : parsed.host;
                promptRememberPeer(manualPin, suggestion, suggestion,
                        manualAddress == null ? "" : manualAddress, false);
            }
        }
    }

    /**
     * Resolves the Send target without any typing when a saved PC card is
     * selected: its saved pin plus either the fresh in-memory nearby hint or the
     * last saved address. Manual Advanced fields are only consulted in manual
     * mode (no saved card selected).
     */
    private Target readTargetOrNull() {
        final boolean usb = connectionMode == ConnectionMode.USB;
        final boolean offline = !usb && isOfflineActive();
        final String host;
        final int port;
        final boolean fromHint;
        if (usb) {
            // USB mode always targets the fixed loopback bridge; no LAN fallback exists.
            host = ConnectionMode.USB_HOST;
            port = ConnectionMode.USB_PORT;
            fromHint = false;
        } else if (offline) {
            // Offline Wi-Fi never uses old LAN/saved addresses or nearby hints: the
            // PC must be paired on this hotspot (fresh QR) or entered manually on it.
            LanSubnet offlineSubnet = offlineHotspot == null ? null : offlineHotspot.subnet();
            String offlineLocalIp = offlineHotspot == null ? null : offlineHotspot.localIp();
            if (offlineSubnet == null || offlineLocalIp == null) {
                toast("Offline Wi-Fi is still starting — try again in a moment.");
                return null;
            }
            if (selectedPeer != null) {
                OfflineRoute route = offlineRoutes.get(selectedPeer.pin);
                if (route == null || !OfflineWifiPolicy.isHostOnOfflineSubnet(route.host,
                        offlineSubnet, offlineLocalIp)) {
                    toast("Pair " + selectedPeer.name
                            + " again on this Offline Wi-Fi (tap Pair PC), or open Advanced to enter its Offline Wi-Fi address.");
                    return null;
                }
                host = route.host;
                port = route.port;
                fromHint = false;
            } else {
                String manualAddress = addressField.getText() == null ? ""
                        : addressField.getText().toString().trim();
                if (manualAddress.isEmpty() && effectivePin().isEmpty()) {
                    toast("Pair the PC on this Offline Wi-Fi (tap Pair PC), or open Advanced to enter its Offline Wi-Fi address and key.");
                    return null;
                }
                PeerAddress.Parsed parsed = PeerAddress.parse(manualAddress);
                if (parsed == null) {
                    toast("Enter a valid Offline Wi-Fi host:port in Advanced (for example 192.168.43.20:9440)");
                    return null;
                }
                if (!OfflineWifiPolicy.isHostOnOfflineSubnet(parsed.host, offlineSubnet, offlineLocalIp)) {
                    toast("That address isn't on this Offline Wi-Fi network — pair the PC with a fresh QR code, or enter its Offline Wi-Fi IPv4 address in Advanced.");
                    return null;
                }
                host = parsed.host;
                port = parsed.port;
                fromHint = false;
            }
        } else if (selectedPeer != null) {
            NearbyPeers.Hint hint = freshHintFor(selectedPeer.pin);
            if (NearbyPolicy.shouldWaitForFreshHint(scanning, scanStartedAtElapsedMs, hint)) {
                // Explicit Find nearby is still refreshing: never reuse an older saved
                // address mid-scan; wait for the fresh pinned hint.
                toast("Finding " + selectedPeer.name + " nearby — wait for the fresh address.");
                status("Finding " + selectedPeer.name
                        + " nearby — wait for the fresh address before sending.");
                return null;
            }
            if (hint != null) {
                // Ephemeral hint from an explicit Find nearby for this saved full pin.
                host = hint.host;
                port = hint.port;
                fromHint = true;
            } else {
                PeerAddress.Parsed parsed = selectedPeer.address.isEmpty()
                        ? null : PeerAddress.parse(selectedPeer.address);
                if (parsed == null) {
                    toast("No saved address for " + selectedPeer.name
                            + " — tap Find nearby, or open Advanced to enter its address.");
                    return null;
                }
                host = parsed.host;
                port = parsed.port;
                fromHint = false;
            }
        } else {
            String manualAddress = addressField.getText() == null ? ""
                    : addressField.getText().toString().trim();
            if (manualAddress.isEmpty() && effectivePin().isEmpty()) {
                toast("Choose a PC under Send to, or open Advanced to enter details manually.");
                return null;
            }
            PeerAddress.Parsed parsed = PeerAddress.parse(manualAddress);
            if (parsed == null) {
                toast("Enter a valid host:port in Advanced (for example 192.168.1.20:9440)");
                return null;
            }
            host = parsed.host;
            port = parsed.port;
            fromHint = false;
        }
        String pin = effectivePin();
        if (!validPin(pin)) {
            if (selectedPeer != null) {
                toast("The saved PC has no valid key — choose it again.");
            } else if (pinField == null || pinField.getText() == null
                    || pinField.getText().toString().trim().isEmpty()) {
                if (offline) {
                    toast("Pair the PC on Offline Wi-Fi, or open Advanced to enter its key.");
                } else {
                    toast(usb
                            ? "Choose a saved PC, or open Advanced to enter its 64-character key."
                            : "Choose a PC under Send to, or open Advanced to enter its key.");
                }
            } else {
                toast("Enter the receiver's 64-character key in Advanced.");
            }
            return null;
        }
        return new Target(host, port, pin.toLowerCase(Locale.US), selectedPeer != null, usb,
                fromHint, offline);
    }

    private static final class Target {
        final String host;
        final int port;
        final String pin;
        final boolean savedPeer;
        final boolean usb;
        /** True when host/port came from an ephemeral Find nearby hint (never persisted). */
        final boolean fromNearbyHint;
        /** True when this send targets the current Offline Wi-Fi hotspot session only. */
        final boolean offline;

        Target(String host, int port, String pin, boolean savedPeer, boolean usb,
               boolean fromNearbyHint, boolean offline) {
            this.host = host;
            this.port = port;
            this.pin = pin;
            this.savedPeer = savedPeer;
            this.usb = usb;
            this.fromNearbyHint = fromNearbyHint;
            this.offline = offline;
        }
    }

    // ---------------------------------------------------------------------
    // Manual receive and bounded, user-triggered discovery
    // ---------------------------------------------------------------------

    /** Legacy ADB harness entry: keeps the auto-accepting native receiver unchanged. */
    private void startReceiving() {
        startReceivingInternal(false);
    }

    /** Regular GUI entry: every incoming offer needs explicit on-screen Accept. */
    private static final int REQUEST_DIRECT_RECEIVE = 1041;
    private static final int REQUEST_DIRECT_SIMPLE_SEND = 1042;
    private static final int REQUEST_DIRECT_SIMPLE_RECEIVE = 1043;
    private Button directReceiveButton;
    private volatile DirectReceive directReceiver;
    private volatile DirectReceive directSender;
    private PendingDirectSend pendingDirectSend;
    private String pendingSimpleDirectReceivePin;

    /** Immutable selection captured before the explicit Direct Send tap. */
    private static final class PendingDirectSend {
        final LocalStager.PreparedSource source;
        final String pin;
        final String peerName;

        PendingDirectSend(LocalStager.PreparedSource source, String pin, String peerName) {
            this.source = source;
            this.pin = pin;
            this.peerName = peerName;
        }
    }

    /**
     * Session-only picker for the diagnostic Windows group-owner join. It shows
     * discovered P2P peers by name, address and status, but only an explicit user
     * tap plus Join selected PC produces a selection. Nothing is persisted.
     */
    private final class WindowsOwnerChooser implements DirectReceive.OwnerChooser {
        private final Handler ui = new Handler(Looper.getMainLooper());
        private final List<DirectReceive.DirectPeer> peers = new ArrayList<>();
        private final List<String> labels = new ArrayList<>();
        private AlertDialog dialog;
        private ArrayAdapter<String> adapter;
        private ListView listView;
        private TextView emptyView;
        private String selectedAddress;
        private volatile String chosen;
        private volatile boolean cancelled;
        private boolean closed;
        private boolean shown;

        @Override public void onStatus(String message) { status(message); }

        @Override public void onPeers(List<DirectReceive.DirectPeer> found) {
            final List<DirectReceive.DirectPeer> copy = new ArrayList<>(found);
            ui.post(() -> applyPeers(copy));
        }

        @Override public String selectedOwner() { return chosen; }

        @Override public boolean cancelled() { return cancelled || isFinishing() || isDestroyed(); }

        @Override public void close() {
            ui.post(() -> {
                closed = true;
                if (chosen == null) cancelled = true;
                dismissDialog();
            });
        }

        private void applyPeers(List<DirectReceive.DirectPeer> found) {
            if (closed) return;
            peers.clear();
            peers.addAll(found);
            if (!shown) showDialog();
            rebuildLabels();
        }

        private void showDialog() {
            if (shown || closed || isFinishing() || isDestroyed()) return;
            shown = true;
            adapter = new ArrayAdapter<>(MainActivity.this, android.R.layout.simple_list_item_single_choice, labels);

            // AlertDialog.setMessage + setSingleChoiceItems share the same message
            // slot on Android and commonly hide the list. Put the instructions in
            // a real header above the ListView so the discovered PCs stay visible.
            LinearLayout content = new LinearLayout(MainActivity.this);
            content.setOrientation(LinearLayout.VERTICAL);
            int pad = dp(20);
            content.setPadding(pad, dp(4), pad, dp(4));
            TextView header = new TextView(MainActivity.this);
            header.setText("Start Wi-Fi Direct group-owner advertising on the exact Windows PC first. Select that PC below, then tap Join selected PC. Names can be imitated; FastShare verifies the selected P2P address and the saved TLS key. Nothing is chosen automatically.");
            header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
            content.addView(header, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

            emptyView = new TextView(MainActivity.this);
            emptyView.setText("Waiting for discovered PCs. Keep native Wi-Fi Direct group-owner advertising running on the Windows PC.");
            emptyView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
            emptyView.setPadding(0, dp(12), 0, dp(12));
            content.addView(emptyView, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

            listView = new ListView(MainActivity.this);
            listView.setChoiceMode(ListView.CHOICE_MODE_SINGLE);
            listView.setAdapter(adapter);
            listView.setOnItemClickListener((parent, view, position, id) -> {
                if (closed || position < 0 || position >= peers.size()) return;
                selectedAddress = peers.get(position).address;
                updateJoinButton();
            });
            content.addView(listView, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(220)));

            AlertDialog.Builder builder = new AlertDialog.Builder(MainActivity.this)
                    .setTitle("Select the Windows Wi-Fi Direct PC")
                    .setView(content)
                    .setNegativeButton("Cancel", (d, which) -> markCancelled());
            builder.setPositiveButton("Join selected PC", null);
            dialog = builder.create();
            dialog.setOnShowListener(d -> {
                Button join = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
                join.setOnClickListener(v -> confirmSelection());
                updateJoinButton();
            });
            dialog.setOnCancelListener(d -> markCancelled());
            try {
                dialog.show();
            } catch (RuntimeException unavailable) {
                closed = true;
                cancelled = true;
                dialog = null;
            }
        }

        private void rebuildLabels() {
            labels.clear();
            for (DirectReceive.DirectPeer peer : peers) labels.add(peer.label);
            if (adapter != null) adapter.notifyDataSetChanged();
            if (emptyView != null) emptyView.setVisibility(peers.isEmpty() ? View.VISIBLE : View.GONE);
            if (listView != null) {
                listView.setVisibility(peers.isEmpty() ? View.GONE : View.VISIBLE);
                if (selectedAddress != null && peerIndex(selectedAddress) < 0) selectedAddress = null;
                int index = selectedAddress == null ? -1 : peerIndex(selectedAddress);
                try {
                    if (index >= 0) {
                        listView.setItemChecked(index, true);
                        listView.setSelection(index);
                    } else {
                        listView.clearChoices();
                        listView.requestLayout();
                    }
                } catch (RuntimeException ignored) { }
            }
            updateJoinButton();
        }

        private int peerIndex(String address) {
            for (int i = 0; i < peers.size(); i++) {
                if (peers.get(i).address.equals(address)) return i;
            }
            return -1;
        }

        private void updateJoinButton() {
            if (dialog == null || !dialog.isShowing()) return;
            Button join = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
            if (join == null) return;
            join.setEnabled(!closed && selectedAddress != null && peerIndex(selectedAddress) >= 0);
        }

        private void confirmSelection() {
            if (closed || selectedAddress == null) return;
            int index = peerIndex(selectedAddress);
            if (index < 0) {
                selectedAddress = null;
                updateJoinButton();
                return;
            }
            chosen = peers.get(index).address;
            closed = true;
            dismissDialog();
        }

        private void markCancelled() {
            if (chosen != null) return;
            cancelled = true;
            closed = true;
            dismissDialog();
        }

        private void dismissDialog() {
            AlertDialog current = dialog;
            if (current == null) return;
            try { if (current.isShowing()) current.dismiss(); } catch (RuntimeException ignored) { }
        }
    }

    // ---------------------------------------------------------------------
    // Simple first-class Wi-Fi Direct (Android hosts the group both ways)
    // ---------------------------------------------------------------------

    /** Runtime permissions the regular Direct paths need (requested only on tap). */
    private List<String> missingDirectPermissions() {
        List<String> needed = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(NEARBY_WIFI_PERMISSION) != PackageManager.PERMISSION_GRANTED) {
                needed.add(NEARBY_WIFI_PERMISSION);
            }
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                needed.add(Manifest.permission.POST_NOTIFICATIONS);
            }
        } else {
            if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
                needed.add(Manifest.permission.ACCESS_COARSE_LOCATION);
                needed.add(Manifest.permission.ACCESS_FINE_LOCATION);
            }
        }
        if (Build.VERSION.SDK_INT >= 37
                && checkSelfPermission(LOCAL_NETWORK_PERMISSION) != PackageManager.PERMISSION_GRANTED) {
            needed.add(LOCAL_NETWORK_PERMISSION);
        }
        return needed;
    }

    /** @return true when no prompt is needed, false while a prompt is pending/failed. */
    private boolean requestDirectPermissionsIfNeeded(int requestCode) {
        List<String> needed = missingDirectPermissions();
        if (needed.isEmpty()) {
            return true;
        }
        try {
            requestPermissions(needed.toArray(new String[0]), requestCode);
            return false;
        } catch (RuntimeException unavailable) {
            status("Wi-Fi Direct permission request unavailable: " + describe(unavailable));
            return false;
        }
    }

    private static boolean allPermissionsGranted(int[] results) {
        if (results == null || results.length == 0) {
            return false;
        }
        for (int result : results) {
            if (result != PackageManager.PERMISSION_GRANTED) {
                return false;
            }
        }
        return true;
    }

    /**
     * Explicit "Send" in Direct Send mode. No review or wizard: the prepared
     * files and saved PC are revalidated, then Android hosts the P2P group and
     * sends to the joined PC on port 45000. The PC still approves the offer.
     */
    private void directSendNow() {
        if (transferring) {
            return;
        }
        if (pairingActive) {
            toast("Finish or cancel pairing first");
            return;
        }
        if (preparing) {
            toast("Still preparing locally");
            return;
        }
        if (currentMode != MODE_SEND || connectionMode != ConnectionMode.DIRECT) {
            return;
        }
        if (Build.VERSION.SDK_INT < 35) {
            toast("Wi-Fi Direct requires Android 15 or later");
            status("Wi-Fi Direct requires Android 15 or later — nothing sent. Use Wi-Fi or USB.");
            return;
        }
        if (offlineSessionBusy() || isOfflineActive()) {
            toast("Stop Offline Wi-Fi before using Wi-Fi Direct");
            return;
        }
        final LocalStager.PreparedSource source = preparedSource;
        if (source == null) {
            toast("Choose or share a file first");
            return;
        }
        if (source.documents == null && (!source.file.isFile() || source.file.length() != source.size)) {
            discardPreparedSource("Prepared file is no longer valid — prepare it again.");
            toast("Prepared file is no longer valid");
            return;
        }
        if (selectedPeer == null || trustedPeers == null || !validPin(selectedPeer.pin)) {
            toast("Choose a saved PC under Send to first");
            status("Wi-Fi Direct sends only to a saved PC — pair the PC over Wi-Fi first.");
            return;
        }
        TrustedPeers.Peer peer = trustedPeers.find(selectedPeer.pin);
        if (peer == null || !validPin(peer.pin)) {
            refreshDeviceUi();
            toast("The saved PC changed — choose it again");
            return;
        }
        hideSoftKeyboard();
        pendingDirectSend = new PendingDirectSend(source, peer.pin, peer.name);
        if (!requestDirectPermissionsIfNeeded(REQUEST_DIRECT_SIMPLE_SEND)) {
            return;
        }
        PendingDirectSend pending = pendingDirectSend;
        pendingDirectSend = null;
        beginDirectSend(pending);
    }

    /** Starts the worker after the explicit Send tap (and any permission prompt). */
    private void beginDirectSend(final PendingDirectSend pending) {
        if (pending == null) {
            return;
        }
        if (transferring || pairingActive || preparing) {
            status("Not sent — another operation is in progress.");
            toast("Not sent — another operation is in progress");
            return;
        }
        if (currentMode != MODE_SEND || connectionMode != ConnectionMode.DIRECT) {
            status("Not sent — Direct Send is no longer selected.");
            return;
        }
        if (preparedSource != pending.source) {
            status("Not sent — the prepared file changed.");
            return;
        }
        TrustedPeers.Peer peer = trustedPeers == null ? null : trustedPeers.find(pending.pin);
        if (selectedPeer == null || !pending.pin.equalsIgnoreCase(selectedPeer.pin) || peer == null
                || !validPin(peer.pin)) {
            status("Saved PC changed — nothing sent.");
            toast("Saved PC changed — nothing sent");
            return;
        }
        final LocalStager.PreparedSource source = pending.source;
        hideSoftKeyboard();
        dismissConfirmDialog();
        dismissDeviceDialog();
        preparedSource = null;
        prepareGeneration++;
        if (prepareFuture != null) {
            prepareFuture.cancel(true);
            prepareFuture = null;
        }
        preparing = false;
        transferring = true;
        activeTransferName = source.displayName;
        activeSendPin = peer.pin;
        activeSendManualPin = false;
        activeSendAddress = "";
        // Direct never persists a LAN or Direct address for the saved PC.
        if (selectedPeer != null && selectedPeer.pin.equalsIgnoreCase(peer.pin)) {
            TrustedPeers.Peer updated = trustedPeers.touch(selectedPeer.pin, "", System.currentTimeMillis());
            if (updated != null) {
                selectedPeer = updated;
            }
        }
        startRegularTransferProgress(false, false, peer.name + " over Wi-Fi Direct");
        updatePreparedUi();
        refreshDeviceUi();
        status("Wi-Fi Direct — creating the group and waiting for " + peer.name + "…");
        try {
            worker.execute(() -> {
                String result = runDirectSend(source, peer.pin, peer.name);
                LocalStager.delete(source);
                String proof = NativeBridge.signedReceipt();
                runOnUiThread(() -> {
                    currentProof = proof;
                    finishTransfer(result);
                });
            });
        } catch (RejectedExecutionException error) {
            transferring = false;
            activeTransferName = null;
            activeSendManualPin = false;
            activeSendPin = null;
            activeSendAddress = null;
            deletePreparedSourceInBackground(source);
            showProgressFailure("The transfer could not start (" + describe(error) + ").");
            updatePreparedUi();
            refreshDeviceUi();
            logResult("ERR\n" + describe(error));
        }
    }

    /**
     * Worker: DirectReceive owner lifecycle (creates the group, guards the
     * original Wi-Fi/VPN/routes, monitors one joined client and its route),
     * then a bounded send to the verified joined PC on port 45000. There is no
     * LAN or USB fallback and no manual address is ever consulted.
     */
    private String runDirectSend(final LocalStager.PreparedSource source, final String pin,
                                 final String peerName) {
        final String[] files = source.documents == null
                ? new String[]{source.file.getAbsolutePath()} : source.documents.names();
        final DirectReceive direct = DirectReceive.simpleSender(this);
        directSender = direct;
        startGuard();
        acquireCpuLock();
        acquireWifiLock();
        try {
            for (int i = 0; i < 50 && !direct.stopped() && !TransferGuardService.LIFECYCLE.active(); i++) {
                Thread.sleep(100);
            }
            if (!TransferGuardService.LIFECYCLE.active() || direct.stopped()) {
                throw new IOException("Background transfer service unavailable or stopped");
            }
            direct.open();
            runOnUiThread(() -> {
                if (directSender == direct && !direct.stopped()) {
                    status("Waiting for " + peerName + ". Choose Receive → Wi-Fi Direct on the PC.");
                }
            });
            final String remote = direct.awaitVerifiedPeer(DirectReceive.SEND_PEER_TIMEOUT_MS);
            if (remote == null) {
                String reason = direct.failure();
                if (reason == null || reason.isEmpty()) {
                    reason = direct.stopped() ? "Wi-Fi Direct stopped. Nothing was sent."
                            : "Timed out waiting for " + peerName + " to join the Wi-Fi Direct group. On the PC, start Receive over Wi-Fi Direct, then tap Send again. Nothing was sent.";
                }
                return "ERR\n" + reason;
            }
            runOnUiThread(() -> {
                if (directSender == direct && !direct.stopped()) {
                    status("Connecting to " + peerName + "… Accept the file on the PC.");
                }
            });
            return sendDirectWithListenerRetry(direct, remote, pin, source, files);
        } catch (Throwable error) {
            return "ERR\n" + describe(error);
        } finally {
            if (directSender == direct) {
                directSender = null;
            }
            try {
                direct.close();
            } catch (RuntimeException ignored) {
                // DirectReceive records unverified cleanup in failure().
            }
            releaseCpuLock();
            releaseWifiLock();
            stopGuard();
        }
    }

    /**
     * Connects to the joined Windows PC's pinned offline TLS receiver on port
     * 45000. The PC may still be binding its listener right after joining, so
     * only a pre-TLS TCP connect failure is retried inside a short bounded
     * budget while the verified peer and OS route stay current. Once TLS
     * authenticated, hashing/payload progress exists or any other failure
     * occurs, the native result is final: no retry after TLS, offer, approval
     * or transfer and no LAN/USB fallback.
     */
    private String sendDirectWithListenerRetry(DirectReceive direct, String remote, String pin,
                                               LocalStager.PreparedSource source, String[] files)
            throws InterruptedException {
        final long deadline = SystemClock.elapsedRealtime()
                + DirectSendPolicy.LISTENER_STARTUP_BUDGET_MS;
        while (true) {
            if (direct.stopped() || direct.failure() != null) {
                return "ERR\n" + (direct.failure() != null ? direct.failure() : "Wi-Fi Direct stopped");
            }
            if (!remote.equals(direct.verifiedPeerForSend())) {
                return "ERR\nDirect peer verification was lost before connecting. Nothing was sent.";
            }
            String result = NativeBridge.sendOfflineSelection(direct.address, direct.prefix, remote,
                    DirectReceive.PORT, pin, identityDir, journalPath, files, source.documents);
            if (DirectSendPolicy.isSuccess(result)) {
                return result;
            }
            long[] prep = NativeBridge.preparation();
            long[] progress = NativeBridge.progress();
            boolean authenticated = prep != null && prep.length > 0 && prep[0] == 1;
            long preparedBytes = prep != null && prep.length >= 2 ? prep[1] : 0L;
            long progressBytes = progress != null && progress.length > 0 ? progress[0] : 0L;
            boolean stopped = direct.stopped() || direct.failure() != null;
            long now = SystemClock.elapsedRealtime();
            if (!DirectSendPolicy.shouldRetryConnect(result, authenticated, progressBytes,
                    preparedBytes, stopped, now, deadline)) {
                return result;
            }
            long left = deadline - now;
            if (left <= 0L) {
                return result;
            }
            Thread.sleep(Math.min(DirectSendPolicy.RETRY_DELAY_MS, left));
        }
    }

    /**
     * "Start receiving" in Direct Receive mode: simple owner receive from the
     * selected saved PC with one normal manifest and explicit Accept. No
     * diagnostic dialog is shown; the old dialog stays under Direct options.
     */
    private void startSimpleDirectReceive() {
        if (receiving || transferring || preparing || pairingActive || offlineSessionBusy()) {
            return;
        }
        if (currentMode != MODE_RECEIVE || connectionMode != ConnectionMode.DIRECT) {
            return;
        }
        if (Build.VERSION.SDK_INT < 35) {
            toast("Wi-Fi Direct requires Android 15 or later");
            status("Wi-Fi Direct requires Android 15 or later — nothing started.");
            return;
        }
        if (selectedPeer == null || trustedPeers == null || !validPin(selectedPeer.pin)
                || trustedPeers.find(selectedPeer.pin) == null) {
            toast("Select the saved PC under Receive from first");
            status("Wi-Fi Direct receives only from a saved PC — pair the PC over Wi-Fi first.");
            return;
        }
        final String pin = selectedPeer.pin;
        pendingSimpleDirectReceivePin = pin;
        if (!requestDirectPermissionsIfNeeded(REQUEST_DIRECT_SIMPLE_RECEIVE)) {
            return;
        }
        pendingSimpleDirectReceivePin = null;
        beginSimpleDirectReceive(pin);
    }

    private void beginSimpleDirectReceive(String pin) {
        if (receiving || isModeSwitchBlocked()) {
            return;
        }
        if (currentMode != MODE_RECEIVE || connectionMode != ConnectionMode.DIRECT || !validPin(pin)) {
            return;
        }
        if (selectedPeer == null || !pin.equalsIgnoreCase(selectedPeer.pin)
                || trustedPeers == null || trustedPeers.find(pin) == null) {
            status("Saved PC changed — Direct receive did not start.");
            return;
        }
        startReceivingInternal(true, false, DirectReceive.simpleOwner(this));
    }

    private void reviewDirectReceive() {
        if (isModeSwitchBlocked() || currentMode != MODE_RECEIVE
                || (connectionMode != ConnectionMode.LAN && connectionMode != ConnectionMode.DIRECT)) return;
        if (selectedPeer == null || !validPin(selectedPeer.pin)) {
            toast("Select the saved PC under Receive from first");
            return;
        }
        List<String> needed = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(NEARBY_WIFI_PERMISSION) != PackageManager.PERMISSION_GRANTED)
                needed.add(NEARBY_WIFI_PERMISSION);
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
                needed.add(Manifest.permission.POST_NOTIFICATIONS);
        } else if (checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) != PackageManager.PERMISSION_GRANTED) {
            needed.add(Manifest.permission.ACCESS_COARSE_LOCATION);
            needed.add(Manifest.permission.ACCESS_FINE_LOCATION);
        }
        if (Build.VERSION.SDK_INT >= 37 && checkSelfPermission(LOCAL_NETWORK_PERMISSION) != PackageManager.PERMISSION_GRANTED)
            needed.add(LOCAL_NETWORK_PERMISSION);
        if (!needed.isEmpty()) {
            requestPermissions(needed.toArray(new String[0]), REQUEST_DIRECT_RECEIVE);
            return;
        }
        String pin = selectedPeer.pin;
        android.widget.CheckBox fiveOnly = new android.widget.CheckBox(this);
        fiveOnly.setText("Require 5 GHz for this transfer");
        fiveOnly.setMinHeight(dp(48));
        android.widget.CheckBox sameChannel = new android.widget.CheckBox(this);
        sameChannel.setText("Require current 5 GHz Wi-Fi channel");
        sameChannel.setMinHeight(dp(48));
        sameChannel.setEnabled(false);
        android.widget.CheckBox directFrequency = new android.widget.CheckBox(this);
        directFrequency.setText(DirectReceive.diagnosticOwnerFrequencyLabel());
        directFrequency.setMinHeight(dp(48));
        directFrequency.setChecked(false);
        directFrequency.setEnabled(false);
        android.widget.CheckBox joinWindows = new android.widget.CheckBox(this);
        joinWindows.setText("Diagnostic: join a Windows PC acting as Wi-Fi Direct group owner");
        joinWindows.setMinHeight(dp(48));
        android.widget.CheckBox twoFiles = new android.widget.CheckBox(this);
        twoFiles.setText("Receive two files on one connection");
        twoFiles.setMinHeight(dp(48));
        twoFiles.setChecked(false);
        fiveOnly.setOnCheckedChangeListener((button, checked) -> {
            boolean ownerOptions = checked && !joinWindows.isChecked();
            sameChannel.setEnabled(ownerOptions);
            directFrequency.setEnabled(ownerOptions);
            if (!checked || joinWindows.isChecked()) {
                sameChannel.setChecked(false);
                directFrequency.setChecked(false);
            }
        });
        sameChannel.setOnCheckedChangeListener((button, checked) -> {
            if (checked) directFrequency.setChecked(false);
        });
        directFrequency.setOnCheckedChangeListener((button, checked) -> {
            if (checked) sameChannel.setChecked(false);
        });
        android.widget.CheckBox timing = new android.widget.CheckBox(this);
        timing.setText("Log local transfer timings");
        timing.setMinHeight(dp(48));
        LinearLayout options = new LinearLayout(this);
        options.setOrientation(LinearLayout.VERTICAL);
        options.addView(fiveOnly);
        options.addView(sameChannel);
        options.addView(directFrequency);
        options.addView(joinWindows);
        options.addView(twoFiles);
        options.addView(timing);
        android.widget.CheckBox osBuffers = new android.widget.CheckBox(this);
        osBuffers.setText("Use system TCP buffers for this test");
        osBuffers.setMinHeight(dp(48));
        osBuffers.setChecked(true);
        osBuffers.setVisibility(View.GONE);
        timing.setOnCheckedChangeListener((button, checked) -> {
            osBuffers.setVisibility(checked ? View.VISIBLE : View.GONE);
            if (!checked) osBuffers.setChecked(true);
        });
        options.addView(osBuffers);
        ScrollView optionsScroll = new ScrollView(this);
        optionsScroll.setFillViewport(true);
        optionsScroll.addView(options, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        float density = getResources().getDisplayMetrics().density;
        int screenHeightDp = Math.round(getResources().getDisplayMetrics().heightPixels / density);
        // Seven 48 dp option rows (six visible by default including the new
        // two-file checkbox, plus system buffers when timing is enabled).
        int optionsHeight = dp(Math.min(7 * 48, Math.max(144, screenHeightDp * 3 / 5)));
        FrameLayout optionsWrap = new FrameLayout(this);
        optionsWrap.addView(optionsScroll, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, optionsHeight));
        AlertDialog receiveDialog = new AlertDialog.Builder(this).setTitle("Receive via Wi-Fi Direct?")
                .setView(optionsWrap)
                .setMessage(directReceiveDialogMessage(selectedPeer.name, false))
                .setNegativeButton("Cancel", null)
                .setNeutralButton("Remove idle group", (dialog, which) ->
                    new AlertDialog.Builder(this).setTitle("Remove empty Wi-Fi Direct group?")
                        .setMessage("Only continue if this phone still hosts an unused group from your previous transfer. This also ends an empty group created by another app.")
                        .setNegativeButton("Cancel", null)
                        .setPositiveButton("Remove group", (confirm, action) -> {
                            if (isModeSwitchBlocked()) return;
                            DirectReceive cleanup = new DirectReceive(this);
                            worker.execute(() -> {
                                try {
                                    cleanup.removeEmptyOwnerGroup();
                                    runOnUiThread(() -> status("Empty Wi-Fi Direct group removed."));
                                } catch (Exception e) {
                                    runOnUiThread(() -> status("Cannot remove group: " + describe(e)));
                                }
                            });
                        }).show())
                .setPositiveButton("Start receiving", (dialog, which) -> {
                    if (!isModeSwitchBlocked() && currentMode == MODE_RECEIVE
                            && (connectionMode == ConnectionMode.LAN || connectionMode == ConnectionMode.DIRECT)
                            && selectedPeer != null && pin.equals(selectedPeer.pin) && pin.equals(effectivePin())) {
                        if (joinWindows.isChecked() && !DirectReceive.locationModeEnabled(MainActivity.this)) {
                            toast("Turn on Location Mode to discover Wi-Fi Direct peers");
                            status("Wi-Fi Direct client diagnostic needs Location Mode on. FastShare will not change it.");
                            return;
                        }
                        DirectReceive.OwnerChooser chooser = joinWindows.isChecked() ? new WindowsOwnerChooser() : null;
                        DirectReceive direct = joinWindows.isChecked()
                                ? new DirectReceive(this, fiveOnly.isChecked(), false, timing.isChecked(), osBuffers.isChecked(), false, chooser, twoFiles.isChecked())
                                : new DirectReceive(this, fiveOnly.isChecked(), sameChannel.isChecked(), timing.isChecked(), osBuffers.isChecked(), directFrequency.isChecked(), null, twoFiles.isChecked());
                        startReceivingInternal(true, false, direct);
                    }
                }).create();
        joinWindows.setOnCheckedChangeListener((button, checked) -> {
            if (checked) {
                sameChannel.setChecked(false);
                directFrequency.setChecked(false);
                sameChannel.setEnabled(false);
                directFrequency.setEnabled(false);
            } else {
                boolean ownerOptions = fiveOnly.isChecked();
                sameChannel.setEnabled(ownerOptions);
                directFrequency.setEnabled(ownerOptions);
            }
            receiveDialog.setMessage(directReceiveDialogMessage(selectedPeer.name, checked));
        });
        receiveDialog.show();
    }

    static String directReceiveDialogMessage(String senderName, boolean windowsHosting) {
        String steps = windowsHosting
                ? "1) Start PC group-owner advertising (not hotspot). 2) Start receiving, pick exact PC, join. 3) Pair only that PC if asked; accept verified offer."
                : "1) Start receiving, select this phone in Windows Send via Wi-Fi Direct. 2) Pair only that PC if asked. 3) Accept verified offer.";
        return senderName + ": 1 file, 100 GB max. " + steps
                + " Guard: Wi-Fi/VPN/routes/mobile 1h; mobile logged, cellular stops; no probes/hotspot/network changes; stop anytime.";
    }
    private void startGuiReceiving() {
        startReceivingInternal(true);
    }

    private void startReceivingInternal(boolean requireApproval) {
        startReceivingInternal(requireApproval, false);
    }

    private void startReceivingInternal(boolean requireApproval, boolean anyTrusted) {
        startReceivingInternal(requireApproval, anyTrusted, null);
    }

    private void startReceivingInternal(boolean requireApproval, boolean anyTrusted, DirectReceive direct) {
        startReceivingInternal(requireApproval, anyTrusted, direct, false, false);
    }

    /**
     * @param keepReceivedResults true only when Ready for files rearms after a
     *        verified delivery: keep the last verified result, receipt and export
     *        actions instead of clearing them for the new attempt.
     * @param automaticRearm true only for that automatic rearm; it keeps the
     *        completion/receipt status line and may run while a previous copy
     *        export is still being written.
     */
    private void startReceivingInternal(boolean requireApproval, boolean anyTrusted, DirectReceive direct,
                                        boolean keepReceivedResults, boolean automaticRearm) {
        if (direct != null && (!requireApproval || anyTrusted
                || (connectionMode != ConnectionMode.LAN && connectionMode != ConnectionMode.DIRECT)
                || isOfflineActive() || selectedPeer == null)) return;
        if (receiving) {
            return;
        }
        if (offlineStarting()) {
            toast("Still preparing Offline Wi-Fi…");
            status("Cannot start receive: Offline Wi-Fi is still starting.");
            return;
        }
        if (pairingActive) {
            toast("Finish or cancel pairing first");
            status("Cannot start receive: finish or cancel pairing first.");
            return;
        }
        if (savingReceived && !automaticRearm) {
            toast("Wait for the current save to finish");
            status("Wait for the copy save to finish before starting a new receive.");
            return;
        }
        if (scanning) {
            stopScan(null);
        }
        final boolean usb = connectionMode == ConnectionMode.USB;
        final boolean offline = !usb && isOfflineActive();
        if (offline && (offlineHotspot == null || offlineHotspot.localIp() == null
                || offlineHotspot.prefixLength() < 0 || offlineHotspot.subnet() == null)) {
            toast("Offline Wi-Fi is still starting — try again in a moment.");
            status("Cannot start receive: Offline Wi-Fi isn't ready yet.");
            return;
        }
        List<String> pins = new ArrayList<>();
        if (anyTrusted) {
            if (offline || usb || !requireApproval || !visibleNearby) return;
            for (TrustedPeers.Peer peer : trustedPeers.all()) {
                if (!validPin(peer.pin)) return;
                pins.add(peer.pin);
            }
            if (pins.isEmpty()) return;
        }
        String pin = anyTrusted ? String.join(",", pins) : effectivePin();
        if (!anyTrusted && !validPin(pin)) {
            boolean pcWord = pairingPcWording();
            String word = pcWord ? "PC" : "device";
            boolean manualEmpty = selectedPeer == null && (pinField == null
                    || pinField.getText() == null || pinField.getText().toString().trim().isEmpty());
            if (selectedPeer != null) {
                toast("The saved " + word + " has no valid key — choose it again.");
                status("Cannot start receive: the saved " + word + " has no valid key.");
            } else if (manualEmpty) {
                toast(usb
                        ? "Choose a saved PC, or open Advanced to enter the sender's key."
                        : "Choose a device under Receive from, or open Advanced to enter its key.");
                status(usb
                        ? "Cannot start receive: choose a saved PC, or open Advanced."
                        : "Cannot start receive: choose a device under Receive from, or open Advanced.");
            } else {
                toast("Enter the sender's 64-character key in Advanced.");
                status("Cannot start receive: enter the sender’s 64-character key.");
            }
            return;
        }
        int port;
        if (direct != null) {
            port = DirectReceive.PORT;
        } else if (usb) {
            // USB receive is fixed to the loopback bridge port; the LAN port field is hidden.
            port = ConnectionMode.USB_PORT;
        } else {
            try {
                port = Integer.parseInt(portField.getText().toString().trim());
            } catch (NumberFormatException error) {
                toast("Invalid port");
                status("Cannot start receive: invalid port.");
                return;
            }
            if (port < 1 || port > 65535) {
                toast("Invalid port — use 1 to 65535");
                status("Cannot start receive: port must be between 1 and 65535.");
                return;
            }
        }
        String name = sanitize(nameField.getText().toString());
        File appStorage = getExternalFilesDir(null);
        if (appStorage == null) {
            toast("App-specific storage is unavailable");
            status("Cannot start receive: app-specific storage is unavailable.");
            return;
        }
        final File outDir = new File(appStorage, "received");
        if (!outDir.exists() && !outDir.mkdirs()) {
            toast("Cannot create the received-files folder");
            status("Cannot start receive: could not create the received-files folder.");
            return;
        }
        if (!outDir.isDirectory()) {
            toast("The received-files folder is unavailable");
            status("Cannot start receive: the received-files folder is not usable.");
            return;
        }
        final TrustedPeers.Peer chosenPeer = anyTrusted ? null : selectedPeer;
        listeningToTrusted = anyTrusted;
        receiving = true;
        stoppingReceive = false;
        activeReceivePreservesResults = keepReceivedResults;
        activeReceiveUsb = usb;
        activeReceiveManualPin = !anyTrusted && chosenPeer == null;
        activeReceivePin = pin.toLowerCase(Locale.US);
        activeReceivePort = port;
        activeReceiveName = name;
        offerActive = requireApproval;
        offerCancelled = false;
        offerResolved = false;
        offerDialogActive = false;
        offerOutcomeMessage = null;
        firstDirectProof = null;
        directFirstReceiptAtMs = 0L;
        final int offerGen = ++offerGeneration;
        synchronized (offerLock) {
            offerLatch = null;
            offerDecision = false;
        }
        if (chosenPeer != null) {
            TrustedPeers.Peer updated = trustedPeers.touch(chosenPeer.pin, "",
                    System.currentTimeMillis());
            if (updated != null) {
                selectedPeer = updated;
            }
        }
        hideSoftKeyboard();
        // Offline Wi-Fi hosting disables nearby search and visibility entirely: no
        // discovery advertising (Windows offline mode disables advertise/multicast too).
        // Otherwise the regular GUI LAN receiver registers _fastshare._tcp only for the
        // explicit bounded "Receive nearby" one-tap session; USB never advertises; the
        // legacy ADB harness receive path keeps its original advertise behaviour.
        final boolean advertiseOnLan = direct == null && !offline && ConnectionMode.shouldAdvertise(
                connectionMode, requireApproval, visibleNearby);
        activeReceiveAdvertised = advertiseOnLan;
        directReceiver = direct;
        activeReceiveOffline = offline;
        final String offlineLocalIp = offline ? offlineHotspot.localIp() : null;
        final int offlinePrefix = offline ? offlineHotspot.prefixLength() : -1;
        // Rearming after a verified Ready delivery keeps the last verified result,
        // its receipt and its export actions; ordinary starts keep clearing as before.
        if (!keepReceivedResults) {
            clearReceivedResults("");
        }
        startRegularTransferProgress(true, usb, "port " + port);
        refreshDeviceUi();
        updateFooterAction();
        updateModeTabsEnabled();
        if (direct != null) {
            status(direct.isWindowsClient()
                    ? "Checking original Wi-Fi, VPN and routes before scanning for the Windows PC..."
                    : "Preparing Wi-Fi Direct. Wait for the group before connecting from Windows.");
        } else if (usb) {
            status("USB receiver started — live progress shown above.");
        } else if (offline) {
            status("Offline Wi-Fi receiver started — live progress shown above.");
        } else if (advertiseOnLan && requireApproval && visibleNearby) {
            if (automaticRearm) {
                // Keep the verified result's completion status and receipt export tap.
            } else if (readySession.isArmed()) {
                // The Ready panel already shows the live countdown and helper;
                // no duplicate status line is added while it is armed.
                clearStatusInternal();
            } else {
                status("Receive nearby on — visible as " + name
                        + " on this Wi-Fi for up to 10 minutes. Only "
                        + (anyTrusted ? "trusted devices" : selectedPeer == null ? "your selected saved device" : selectedPeer.name)
                        + " can send; every offer asks.");
            }
            armNearbyVisibilityDeadline();
            refreshVisibilityPanelUi();
        } else if (requireApproval && !visibleNearby) {
            status("Receiver started — not visible nearby; live progress shown above.");
        } else {
            status("Receiver started — live progress shown above.");
        }
        final int receivePort = port;
        final String senderPin = pin.toLowerCase(Locale.US);
        try {
            worker.execute(() -> {
                startGuard();
                acquireCpuLock();
                if (!usb) {
                    acquireWifiLock();
                }
                if (advertiseOnLan) {
                    // Only when the user tapped Receive nearby (GUI) or via the legacy
                    // harness path. Scoped to standard Wi-Fi and fail closed with guidance.
                    try {
                        discovery.advertise(name, receivePort, fingerprint, advertiseListener);
                    } catch (RuntimeException error) {
                        releaseCpuLock();
                        if (!usb) {
                            releaseWifiLock();
                        }
                        stopGuard();
                        final String reason = describeNearbyAdvertiseError(error);
                        runOnUiThread(() -> failReceiveStartForNearby(reason));
                        return;
                    }
                }
                String output;
                try {
                    if (direct != null) {
                        for (int i = 0; i < 50 && !direct.stopped()
                                && !TransferGuardService.LIFECYCLE.active(); i++) Thread.sleep(100);
                        if (!TransferGuardService.LIFECYCLE.active() || direct.stopped())
                            throw new IOException("Background transfer service unavailable or stopped");
                        direct.open();
                        runOnUiThread(() -> {
                            if (directReceiver == direct && !direct.stopped()) {
                                if (direct.isWindowsClient()) {
                                    status("Joined the selected Windows PC as Wi-Fi Direct client and verified the OS route"
                                            + (direct.frequency > 0 ? " (" + direct.frequency + " MHz)" : "")
                                            + ". Waiting for the pinned file offer from Windows; every offer still needs Accept.");
                                } else if (direct.isSimpleMode() && connectionMode == ConnectionMode.DIRECT) {
                                    status("Wi-Fi Direct group ready" + (direct.frequency > 0 ? " (" + direct.frequency + " MHz)" : "")
                                            + ". On " + (selectedPeer == null ? "the saved PC" : selectedPeer.name)
                                            + ", send to this phone. You will approve each file here.");
                                } else {
                                    status("Wi-Fi Direct group ready" + (direct.frequency > 0 ? " (" + direct.frequency + " MHz)" : "")
                                            + ". On the PC, choose Send via Wi-Fi Direct.");
                                }
                            }
                        });
                        if (direct.stopped()) throw new IOException("Direct receive stopped");
                        // The regular guarded JNI listener binds the exact local address,
                        // checks the peer subnet and requires a pinned, approved offer.
                        // The separate single-use JNI flag carries only this Direct
                        // dialog's explicit two-file opt-in into the same pinned stream.
                        NativeBridge.beginDirectTransfer(direct.osBuffers, direct.timing);
                        NativeBridge.beginDirectTwoFiles(direct.twoFiles);
                        try {
                            output = NativeBridge.receiveOffline(direct.address, direct.prefix, receivePort,
                                    outDir.getAbsolutePath(), identityDir, journalPath, senderPin,
                                    new NativeBridge.OfferConfirmation() {
                                        @Override public boolean confirm(String firstName, long count, long bytes) {
                                            return direct.canAccept(count, bytes)
                                                    && requestOfferConfirmation(offerGen, senderPin, firstName, count, bytes)
                                                    && direct.canAccept(count, bytes);
                                        }

                                        @Override public boolean firstTransferComplete(String firstProof) {
                                            return resetDirectForSecondFile(offerGen, firstProof);
                                        }
                                    });
                        } finally {
                            NativeBridge.beginDirectTwoFiles(false);
                            String stats = NativeBridge.endDirectTiming();
                            if (direct.timing) android.util.Log.i("FastShareTiming", stats);
                        }
                    } else if (offline) {
                        // Offline Wi-Fi host receive: explicit hotspot local IP/prefix via
                        // receiveOffline. Regular GUI always requires Accept/Decline via the
                        // callback; the ADB harness path keeps its legacy accept-all callback.
                        output = NativeBridge.receiveOffline(offlineLocalIp, offlinePrefix,
                                receivePort, outDir.getAbsolutePath(), identityDir, journalPath,
                                senderPin,
                                requireApproval
                                        ? (firstName, fileCount, totalBytes) -> requestOfferConfirmation(
                                                offerGen, senderPin, firstName, fileCount, totalBytes)
                                        : (firstName, fileCount, totalBytes) -> true);
                    } else if (requireApproval) {
                        // Regular GUI receiver: explicit Accept/Decline for every validated offer.
                        output = NativeBridge.receiveApproved(receivePort, outDir.getAbsolutePath(),
                                identityDir, journalPath, senderPin, usb,
                                (firstName, fileCount, totalBytes) -> requestOfferConfirmation(
                                        offerGen, anyTrusted ? NativeBridge.authenticatedPin() : senderPin, firstName, fileCount, totalBytes));
                    } else if (usb) {
                        output = NativeBridge.receiveUsb(receivePort, outDir.getAbsolutePath(),
                                identityDir, journalPath, senderPin);
                    } else {
                        output = NativeBridge.receive(receivePort, outDir.getAbsolutePath(),
                                identityDir, journalPath, senderPin);
                    }
                } catch (Throwable error) {
                    output = "ERR\n" + describe(error);
                } finally {
                    if (direct != null) direct.close();
                    releaseCpuLock();
                    if (!usb) {
                        releaseWifiLock();
                    }
                    stopGuard();
                }
                final String result = direct != null && direct.failure() != null
                        ? "ERR\n" + direct.failure() : output;
                if (advertiseOnLan) {
                    discovery.stopAdvertising();
                }
                // Parsing and filesystem verification run here, off the UI thread.
                final ReceiveVerification verification = verifyReceiveOutput(result, outDir);
                String proof = NativeBridge.signedReceipt();
                if (direct != null && direct.twoFiles) {
                    boolean complete = result != null && result.startsWith("OK\n");
                    String first = safeProofFileName(firstDirectProof);
                    String second = complete ? safeProofFileName(proof) : null;
                    long reuseMs = directFirstReceiptAtMs > 0
                            ? Math.max(0L, SystemClock.elapsedRealtime() - directFirstReceiptAtMs) : 0L;
                    Log.i("FastShareTiming", "direct_reuse=1 partial=" + (complete ? 0 : 1)
                            + " first_proof=" + (first == null ? "none" : first)
                            + " second_proof=" + (second == null ? "none" : second)
                            + " reuse_ms=" + reuseMs);
                }
                runOnUiThread(() -> {
                    directReceiver = null;
                    currentProof = proof;
                    finishReceive(result, outDir, verification);
                    if (direct != null && direct.mobileWarning() != null) toast(direct.mobileWarning());
                });
            });
        } catch (RejectedExecutionException error) {
            boolean keepPreservedResults = activeReceivePreservesResults;
            activeReceivePreservesResults = false;
            directReceiver = null;
            receiving = false;
            stoppingReceive = false;
            activeReceiveUsb = false;
            activeReceiveAdvertised = false;
            activeReceiveOffline = false;
            activeReceiveManualPin = false;
            activeReceivePin = null;
            activeReceivePort = -1;
            activeReceiveName = "";
            clearNearbySessionState();
            offerOutcomeMessage = null;
            endOfferState();
            disarmReadyStateOnly();
            if (!keepPreservedResults) {
                clearReceivedResults("");
            }
            showProgressFailure("The receiver could not start (" + describe(error) + ").");
            refreshDeviceUi();
            log("ERR\n" + describe(error));
            status("receive failed — could not start the receiver (" + describe(error) + ")");
            toast("Could not start receiving");
        }
    }

    /** Standard-Wi-Fi advertisement failed before the native listener started. */
    private void failReceiveStartForNearby(String reason) {
        boolean keepPreservedResults = activeReceivePreservesResults;
        activeReceivePreservesResults = false;
        receiving = false;
        stoppingReceive = false;
        activeReceiveUsb = false;
        activeReceiveAdvertised = false;
        activeReceiveOffline = false;
        activeReceiveManualPin = false;
        activeReceivePin = null;
        offerOutcomeMessage = null;
        endOfferState();
        finishRegularTransferProgress();
        clearNearbySessionState();
        disarmReadyStateOnly();
        mainHandler.removeCallbacks(nearbyVisibilityTimeout);
        nearbyDeadlineMs = 0L;
        if (!keepPreservedResults) {
            clearReceivedResults("");
        }
        hideProgressCard();
        refreshDeviceUi();
        updateFooterAction();
        updateModeTabsEnabled();
        status("Receive nearby unavailable — " + reason
                + ". Standard Wi-Fi is required. Tap Start receiving to listen manually.");
        toast("Receive nearby unavailable");
        log("ERR\nnearby advertise failed: " + reason);
    }

    private void stopReceiving() {
        if (!receiving || stoppingReceive) {
            return;
        }
        // Explicit stop (footer, nearby panel, ready Stop, expiry, background or
        // network change) always ends Ready for files; no automatic rearm follows.
        disarmReadyStateOnly();
        refreshReadyPanelUi();
        stoppingReceive = true;
        if (directReceiver != null) directReceiver.abort("Wi-Fi Direct stopped");
        if (offerActive && !offerCancelled) {
            // Stopping while an Accept/Decline dialog is pending declines the offer.
            declineOffer(offerGeneration, "Receiver stopped — no file was received.", null);
        }
        if (!activeReceiveUsb) {
            discovery.stopAdvertising();
        }
        disableNearbyVisibility(false, null);
        if (activeReceiveOffline) {
            // The offline receive loop is cancelled by the native offline transport stop.
            NativeBridge.stopOffline();
        }
        NativeBridge.stopReceiver();
        updateFooterAction();
        status("stopping receiver — no new file will be accepted");
    }

    // ---------------------------------------------------------------------
    // Incoming offer approval (NativeBridge.receiveApproved -> OfferConfirmation)
    // ---------------------------------------------------------------------

    /** Locally saved sender name for the pinned fingerprint; never taken from the offer. */
    private String localSenderName(String peerPin) {
        TrustedPeers.Peer saved = (trustedPeers == null || TrustedPeers.normalizePin(peerPin) == null)
                ? null : trustedPeers.find(peerPin);
        return IncomingOffer.senderLabel(saved == null ? null : saved.name);
    }

    private void resolveOfferConfirmation(boolean decision) {
        synchronized (offerLock) {
            offerDecision = decision;
            if (offerLatch != null) {
                offerLatch.countDown();
                offerLatch = null;
            }
        }
    }

    /** Clears every offer view/latch/timer; used when a receive finishes or is destroyed. */
    private void endOfferState() {
        mainHandler.removeCallbacks(offerCountdown);
        resolveOfferConfirmation(false);
        dismissOfferDialog();
        offerActive = false;
        offerCancelled = false;
        offerResolved = true;
        offerDialogActive = false;
        offerGeneration++;
        offerOutcomeMessage = null;
        synchronized (offerLock) {
            offerLatch = null;
        }
    }

    static String safeProofFileName(String value) {
        return value != null && value.matches("[0-9a-f]{64}\\.fsreceipt") ? value : null;
    }

    static boolean isPartialCompletionResult(String detail) {
        return detail != null && detail.trim().startsWith("Partial completion:");
    }

    /**
     * Reset only the receiver UI progress and offer/approval state between the
     * two explicitly opted-in Direct files. Runs synchronously on the UI thread
     * (5 s bound) so the worker cannot wait for the second offer before the
     * next independent Accept/Decline dialog is ready. Keeps the same receive
     * session, Direct group, TLS stream and offer generation.
     */
    private boolean resetDirectForSecondFile(final int generation, final String firstProof) {
        final java.util.concurrent.atomic.AtomicBoolean ready = new java.util.concurrent.atomic.AtomicBoolean(false);
        final CountDownLatch resetDone = new CountDownLatch(1);
        Runnable reset = () -> {
            try {
                if (generation != offerGeneration || !receiving || stoppingReceive
                        || isFinishing() || isDestroyed()) {
                    return;
                }
                dismissOfferDialog();
                mainHandler.removeCallbacks(offerCountdown);
                synchronized (offerLock) {
                    offerLatch = null;
                    offerDecision = false;
                }
                offerActive = true;
                offerCancelled = false;
                offerResolved = false;
                offerDialogActive = false;
                offerOutcomeMessage = null;
                firstDirectProof = safeProofFileName(firstProof);
                directFirstReceiptAtMs = SystemClock.elapsedRealtime();
                progressTracker.reset();
                lastTransferSnapshot = null;
                if (regularTransferActive) {
                    TransferProgressTracker.Snapshot waiting = progressTracker.update(
                            0L, 0L, true, 0L, 0L, true, System.nanoTime());
                    lastTransferSnapshot = waiting;
                    renderTransferSnapshot(waiting);
                }
                status("First file verified with its signed receipt - waiting for the second file...");
                ready.set(true);
            } finally {
                resetDone.countDown();
            }
        };
        if (Looper.myLooper() == Looper.getMainLooper()) {
            reset.run();
        } else {
            runOnUiThread(reset);
        }
        try {
            if (!resetDone.await(5, TimeUnit.SECONDS)) {
                return false;
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return false;
        }
        return ready.get();
    }

    /**
     * Invoked synchronously by NativeBridge.receiveApproved on the worker thread
     * after the authenticated, validated manifest offer. Blocks until the user
     * taps Accept, taps Decline/back, 30 s elapse, the receiver is stopped, or
     * the activity is destroyed. Fails closed (false) on every non-accept path.
     */
    private boolean requestOfferConfirmation(final int generation, final String peerPin,
                                             final String firstName, final long count,
                                             final long totalBytes) {
        if (!offerActive || offerCancelled || offerResolved || generation != offerGeneration
                || isFinishing() || isDestroyed()) {
            return false;
        }
        if (listeningToTrusted && (trustedPeers == null || trustedPeers.find(peerPin) == null)) return false;
        final String senderName = localSenderName(peerPin) + " · " + peerPin.substring(0, 8);
        final IncomingOffer offer = IncomingOffer.sanitize(firstName, count, totalBytes);
        final CountDownLatch latch = new CountDownLatch(1);
        synchronized (offerLock) {
            offerLatch = latch;
            offerDecision = false;
        }
        runOnUiThread(() -> {
            if (!offerActive || offerCancelled || offerResolved || generation != offerGeneration
                    || isFinishing() || isDestroyed()) {
                resolveOfferConfirmation(false);
                return;
            }
            offerDialogActive = true;
            rerenderTransferSnapshot();
            showOfferDialog(generation, senderName, offer);
        });
        boolean interrupted = false;
        try {
            latch.await(OFFER_CONFIRM_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException error) {
            interrupted = true;
        }
        boolean decision;
        synchronized (offerLock) {
            decision = offerDecision;
            if (offerLatch == latch) {
                offerLatch = null;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
        return !interrupted && decision && offerActive && !offerCancelled
                && generation == offerGeneration;
    }

    private void showOfferDialog(final int generation, String senderName, IncomingOffer offer) {
        dismissOfferDialog();
        hideSoftKeyboard();
        if (isFinishing() || isDestroyed() || !offerActive || offerCancelled
                || generation != offerGeneration) {
            resolveOfferConfirmation(false);
            return;
        }
        offerDialogGeneration = generation;
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int sidePad = dp(24);
        box.setPadding(sidePad, dp(8), sidePad, 0);
        TextView body = FastShareUi.textView(this, offer.body(senderName), 14f,
                FastShareUi.INK, FastShareUi.sans());
        body.setLineSpacing(dp(2), 1.08f);
        box.addView(body, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        offerTimeoutView = FastShareUi.helper(this, "");
        UiTheme.setTextColor(offerTimeoutView, FastShareUi.PRIMARY);
        LinearLayout.LayoutParams timeoutLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        timeoutLp.topMargin = dp(12);
        box.addView(offerTimeoutView, timeoutLp);
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(IncomingOffer.title(senderName))
                .setView(box)
                .setNegativeButton("Decline", (d, w) ->
                        declineOffer(generation, "Offer declined — no file was received.", null))
                .setPositiveButton("Accept", (d, w) -> acceptOffer(generation))
                .setOnCancelListener(d ->
                        declineOffer(generation, "Offer declined — no file was received.", null))
                .create();
        dialog.setCanceledOnTouchOutside(false);
        dialog.setOnDismissListener(d -> {
            if (offerDialog == d) {
                offerDialog = null;
                offerTimeoutView = null;
            }
        });
        offerDialog = dialog;
        offerDeadlineMs = SystemClock.elapsedRealtime() + OFFER_CONFIRM_TIMEOUT_MS;
        try {
            dialog.show();
        } catch (RuntimeException error) {
            if (offerDialog == dialog) {
                offerDialog = null;
                offerTimeoutView = null;
            }
            declineOffer(generation, "Offer could not be shown — no file was received.", null);
            return;
        }
        mainHandler.removeCallbacks(offerCountdown);
        mainHandler.post(offerCountdown);
    }

    private final Runnable offerCountdown = new Runnable() {
        @Override
        public void run() {
            if (!offerActive || offerCancelled || offerResolved || offerDialog == null) {
                return;
            }
            int generation = offerDialogGeneration;
            long remainingMs = offerDeadlineMs - SystemClock.elapsedRealtime();
            if (remainingMs <= 0L) {
                declineOffer(generation, "Offer timed out — no file was received.",
                        "Offer timed out");
                return;
            }
            long seconds = (remainingMs + 999L) / 1000L;
            setTextIfChanged(offerTimeoutView, "Declines automatically in " + seconds + " s.");
            mainHandler.postDelayed(this, 1000L);
        }
    };

    private void acceptOffer(int generation) {
        if (!offerActive || offerCancelled || offerResolved || generation != offerGeneration) {
            return;
        }
        mainHandler.removeCallbacks(offerCountdown);
        offerResolved = true;
        offerOutcomeMessage = null;
        offerDialogActive = false;
        resolveOfferConfirmation(true);
        rerenderTransferSnapshot();
        status("Offer accepted — receiving the file…");
    }

    private void declineOffer(int generation, String message, String toastMessage) {
        if (!offerActive || offerCancelled || offerResolved || generation != offerGeneration) {
            return;
        }
        offerResolved = true;
        offerCancelled = true;
        offerOutcomeMessage = message;
        offerDialogActive = false;
        mainHandler.removeCallbacks(offerCountdown);
        // A declined, cancelled or timed-out offer always ends Ready for files;
        // the worker returns immediately and the last verified result is kept.
        if (readySession.isArmed()) {
            disarmReadyStateOnly();
            mainHandler.removeCallbacks(nearbyVisibilityTimeout);
            nearbyDeadlineMs = 0L;
            refreshReadyPanelUi();
        }
        resolveOfferConfirmation(false);
        dismissOfferDialog();
        rerenderTransferSnapshot();
        if (message != null) {
            status(message);
        }
        if (toastMessage != null) {
            toast(toastMessage);
        }
    }

    private void dismissOfferDialog() {
        AlertDialog dialog = offerDialog;
        offerDialog = null;
        offerTimeoutView = null;
        mainHandler.removeCallbacks(offerCountdown);
        dismissDialogSafely(dialog);
    }

    /** Fails any pending offer closed and removes its dialog; used on destroy. */
    private void abortOfferForDestroy() {
        offerCancelled = true;
        offerResolved = true;
        offerGeneration++;
        offerOutcomeMessage = null;
        offerDialogActive = false;
        mainHandler.removeCallbacks(offerCountdown);
        resolveOfferConfirmation(false);
        dismissOfferDialog();
        offerActive = false;
    }



    /** Result of parsing and verifying a native OK receive result (computed off the UI thread). */
    private static final class ReceiveVerification {
        final List<String> logLines = new ArrayList<>();
        final List<ReceivedFiles.ExportFile> verified = new ArrayList<>();
        final List<String> unavailable = new ArrayList<>();
        String parseError;
        int skipped;
        boolean noEntries;
    }

    /**
     * Parses an OK receive result and checks each committed file on disk. Runs
     * on the worker thread; touches no UI and only java.io/java.nio APIs so a
     * multi-GB receive never blocks the main thread while finishing.
     */
    private static ReceiveVerification verifyReceiveOutput(String result, File outDir) {
        if (result == null) {
            return null;
        }
        String[] lines = result.split("\n", -1);
        if (lines.length == 0 || !lines[0].trim().equals("OK")) {
            return null;
        }
        ReceiveVerification verification = new ReceiveVerification();
        result = RECEIPT.matcher(result).replaceFirst("OK\n");
        lines = result.split("\n", -1);
        for (int index = 1; index < lines.length; index++) {
            if (index <= 10 && !lines[index].isEmpty()) {
                verification.logLines.add(lines[index]);
            }
        }
        final List<ReceivedFiles.Entry> entries;
        try {
            entries = ReceivedFiles.parseReceiveResult(result);
        } catch (ReceivedFiles.InvalidResultException error) {
            verification.parseError = error.getMessage();
            return verification;
        }
        verification.noEntries = entries.isEmpty();
        for (ReceivedFiles.Entry entry : entries) {
            if (entry.skipped) {
                verification.skipped++;
                verification.unavailable.add(entry.senderPath
                        + " was skipped by the receiver (destination already existed) and is not available to save.");
                continue;
            }
            try {
                verification.verified.add(ReceivedFiles.verifyForExport(outDir, entry));
            } catch (ReceivedFiles.UnsafeFileException error) {
                verification.unavailable.add(entry.committedPath
                        + " — not available to save: " + error.getMessage());
                verification.logLines.add("received file not offered for saving: " + error.getMessage());
            }
        }
        return verification;
    }

    private void finishReceive(String result, File outDir, ReceiveVerification verification) {
        if (isDestroyed()) {
            disarmReadyStateOnly();
            activeReceivePreservesResults = false;
            endOfferState();
            finishRegularTransferProgress();
            return;
        }
        // Captured before endOfferState() clears it: the user-facing outcome of a
        // declined / timed-out / stopped offer, if one ended this receive.
        String offerMessage = offerOutcomeMessage;
        boolean wasManual = activeReceiveManualPin;
        String manualPin = activeReceivePin;
        boolean wasTrustedReadyReceive = listeningToTrusted;
        // A rearmed Ready attempt never clears the previous verified result on a
        // decline, stop, failure or unverified outcome. Ordinary starts keep the
        // original clearing behavior.
        boolean keepPriorVerified = activeReceivePreservesResults && receivedHasVerifiedResult;
        activeReceivePreservesResults = false;
        receiving = false;
        stoppingReceive = false;
        activeReceiveUsb = false;
        activeReceiveAdvertised = false;
        activeReceiveOffline = false;
        activeReceiveManualPin = false;
        activeReceivePin = null;
        activeReceivePort = -1;
        activeReceiveName = "";
        clearNearbySessionState();
        endOfferState();
        finishRegularTransferProgress();
        refreshDeviceUi();
        if (result == null) {
            disarmReadyAfterAttempt();
            showProgressFailure("The native engine returned no result.");
            log("ERR\nempty native result");
            status("transfer failed — the native engine returned no result");
            if (!keepPriorVerified) {
                clearReceivedResults("");
            }
            updateFooterAction();
            updateModeTabsEnabled();
            return;
        }
        String[] lines = result.split("\n", -1);
        boolean ok = lines.length > 0 && lines[0].trim().equals("OK");
        if (!ok) {
            String joined = joinNonEmpty(lines, " | ");
            log(joined.isEmpty() ? "ERR\nempty native result" : joined);
            String detail = errorDetail(lines);
            // Decline, timeout, explicit stop, network failure or any other error
            // always disarms Ready for files inside the attempt itself.
            disarmReadyAfterAttempt();
            if (isPartialCompletionResult(detail)) {
                // First opted-in Direct file and its receipt remain saved; the
                // second file or its new approval failed. Show this explicitly.
                showPartialCompletion(detail);
                status(detail);
                if (!keepPriorVerified) {
                    clearReceivedResults("");
                }
            } else if (offerMessage != null) {
                // Declined, timed out, or stopped while the offer dialog was pending.
                hideProgressCard();
                status(offerMessage);
                if (!keepPriorVerified) {
                    clearReceivedResults("");
                }
            } else if (isReceiverStopped(detail)) {
                hideProgressCard();
                status("Receiver stopped — no file was received.");
                if (!keepPriorVerified) {
                    clearReceivedResults("");
                }
            } else {
                showProgressFailure(detail.isEmpty() ? "The transfer did not complete." : detail);
                status("transfer failed" + (detail.isEmpty() ? "" : " — " + detail));
                if (!keepPriorVerified) {
                    clearReceivedResults("");
                }
            }
            updateFooterAction();
            updateModeTabsEnabled();
            return;
        }
        // Authenticated success: the indeterminate "Finalizing" panel is replaced
        // by the verified result card and the success checkmark animation.
        hideProgressCard();
        if (verification == null) {
            verification = verifyReceiveOutput(result, outDir);
        }
        if (verification == null) {
            disarmReadyAfterAttempt();
            status("transfer complete — received result was not usable to save.");
            if (!keepPriorVerified) {
                clearReceivedResults("");
            }
            updateFooterAction();
            updateModeTabsEnabled();
            return;
        }
        for (String line : verification.logLines) {
            log(line);
        }
        if (verification.parseError != null) {
            disarmReadyAfterAttempt();
            log("receive result rejected for saving: " + verification.parseError);
            status("transfer complete — received result was not usable to save: " + verification.parseError);
            if (!keepPriorVerified) {
                clearReceivedResults("");
            }
            updateFooterAction();
            updateModeTabsEnabled();
            return;
        }
        List<ReceivedFiles.ExportFile> verified = verification.verified;
        List<String> unavailable = verification.unavailable;
        int skipped = verification.skipped;
        int rejected = unavailable.size() - skipped;
        if (!verified.isEmpty()) {
            // Successful approved verified delivery. Keep the signed receipt of
            // this delivery exportable even when Ready rearms immediately below.
            receivedReceiptProof = safeProofFileName(currentProof);
            receivedReceiptPinned = wasTrustedReadyReceive;
            String headline = verified.size() == 1
                    ? "Received 1 verified file — ready to save."
                    : "Received " + verified.size() + " verified files — ready to save.";
            showReceivedResults(headline, verified, unavailable);
            completionStatus(result, "transfer complete — tap Save a copy to keep the received file.");
            updateFooterAction();
            updateModeTabsEnabled();
            if (readySession.isArmed()) {
                // Same trusted LAN receiver, same original absolute deadline, every
                // offer still needs Accept; last verified result/receipt stay kept.
                rearmReadyAfterVerifiedDelivery();
            }
        } else {
            // No verified file from this attempt: never rearm; keep the previous
            // verified result when this was an automatic rearm attempt.
            disarmReadyAfterAttempt();
            if (keepPriorVerified) {
                log("no new verified file; keeping the last verified result");
                if (skipped > 0 && rejected == 0) {
                    status("No new file was saved because the destination already existed. The last verified result is still available.");
                } else if (verification.noEntries) {
                    status("The receiver reported success but did not list a saved file. The last verified result is still available.");
                } else {
                    status("No received file passed the local save check. The last verified result is still available.");
                }
            } else if (skipped > 0 && rejected == 0) {
                showReceivedResults("No new file was saved because the destination already existed.", verified, unavailable);
                status("transfer complete — no new file was saved (already existed).");
            } else if (verification.noEntries) {
                showReceivedResults("The receiver reported success but did not list a saved file.", verified, unavailable);
                status("transfer complete — no received file was listed for saving.");
            } else {
                showReceivedResults("No received file passed the local save check.", verified, unavailable);
                status("transfer complete — no received file is available to save.");
            }
            updateFooterAction();
            updateModeTabsEnabled();
        }
        if (wasManual && manualPin != null && PeerPin.isHex64(manualPin)) {
            promptRememberPeer(manualPin, "", "", "", true);
        }
    }

    private void clearReceivedResults(String headline) {
        receivedExports.clear();
        receivedUnavailable.clear();
        receivedHeadline = headline;
        receivedHasResult = false;
        receivedHasVerifiedResult = false;
        receivedReceiptProof = null;
        receivedReceiptPinned = false;
        receivedGeneration++;
        if (successCheckView != null) {
            successCheckView.reset();
        }
        updateReceivedUi();
    }

    private void showReceivedResults(String headline, List<ReceivedFiles.ExportFile> verified,
                                     List<String> unavailable) {
        receivedExports.clear();
        receivedExports.addAll(verified);
        receivedUnavailable.clear();
        receivedUnavailable.addAll(unavailable);
        receivedHeadline = headline;
        receivedHasResult = true;
        receivedHasVerifiedResult = !verified.isEmpty();
        receivedGeneration++;
        if (successCheckView != null) {
            if (receivedHasVerifiedResult) {
                successCheckView.setVisibility(View.VISIBLE);
            } else {
                successCheckView.reset();
            }
        }
        updateReceivedUi();
        if (successCheckView != null && receivedHasVerifiedResult) {
            successCheckView.play();
        }
    }

    private void updateReceivedUi() {
        updateModeTabsEnabled();
        updateChooserUi();
        updateFooterAction();
        if (receivedView == null) {
            return;
        }
        boolean send = currentMode == MODE_SEND;
        if (receivedCard != null) {
            receivedCard.setVisibility(!send && receivedHasResult ? View.VISIBLE : View.GONE);
        }
        if (successCheckView != null) {
            successCheckView.setVisibility(
                    receivedHasResult && receivedHasVerifiedResult ? View.VISIBLE : View.GONE);
        }
        if (receivedVerifiedLabel != null) {
            int verifiedVisibility = FastShareUi.colorBlindMode
                    && receivedHasResult && receivedHasVerifiedResult ? View.VISIBLE : View.GONE;
            if (receivedVerifiedLabel.getVisibility() != verifiedVisibility) {
                receivedVerifiedLabel.setVisibility(verifiedVisibility);
            }
        }
        SpannableStringBuilder builder = new SpannableStringBuilder();
        builder.append(receivedHeadline == null ? "" : receivedHeadline);
        int displayed = 0;
        for (ReceivedFiles.ExportFile export : receivedExports) {
            if (++displayed > 10) {
                builder.append("\nAnd ").append(String.valueOf(receivedExports.size() - 10)).append(" more files");
                break;
            }
            builder.append("\n");
            int nameStart = builder.length();
            builder.append(export.committedPath);
            builder.setSpan(new StyleSpan(Typeface.BOLD), nameStart, builder.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            builder.append("\n  ");
            int sizeStart = builder.length();
            builder.append(formatBytes(export.size));
            builder.setSpan(new TypefaceSpan("monospace"), sizeStart, builder.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            builder.append(" · verified by receive");
            if (!export.senderPath.equals(export.committedPath)) {
                builder.append("\n  Sent as ");
                builder.append(export.senderPath);
            }
        }
        displayed = 0;
        for (String note : receivedUnavailable) {
            if (++displayed > 10) { builder.append("\nMore files unavailable."); break; }
            builder.append("\n• ").append(note);
        }
        if (savingReceived) {
            builder.append("\nSaving a copy…");
        }
        receivedView.setText(builder);
        UiTheme.setTextColor(receivedView,
                receivedExports.isEmpty() ? FastShareUi.MUTED : FastShareUi.INK);

        if (receivedActionsBox != null) {
            receivedActionsBox.removeAllViews();
            boolean addedAbove = false;
            // Persistent receipt export for the last verified result survives ready rearm.
            String proofForCard = receivedHasVerifiedResult && receivedReceiptPinned
                    ? safeProofFileName(receivedReceiptProof) : null;
            if (proofForCard != null) {
                Button receiptButton = FastShareUi.secondaryButton(this, "Export signed receipt…");
                receiptButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
                receiptButton.setSingleLine(true);
                receiptButton.setEllipsize(TextUtils.TruncateAt.MIDDLE);
                receiptButton.setContentDescription("Export the signed receipt for the last verified transfer");
                receiptButton.setOnClickListener(v -> launchReceiptExport(receivedReceiptProof));
                LinearLayout.LayoutParams receiptLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                receiptLp.topMargin = dp(10);
                receivedActionsBox.addView(receiptButton, receiptLp);
                addedAbove = true;
            }
            if (receivedExports.size() > 1 || (receivedExports.size() == 1
                    && receivedExports.get(0).committedPath.contains("/"))) {
                Button saveAll = FastShareUi.secondaryButton(this, "Save all to folder…");
                saveAll.setEnabled(receivedExportAllowed());
                saveAll.setOnClickListener(v -> {
                    if (!receivedExportAllowed()) return;
                    pendingTreeGeneration = receivedGeneration;
                    try {
                        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
                                .addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION), REQUEST_SAVE_TREE);
                    } catch (RuntimeException unavailable) {
                        pendingTreeGeneration = -1;
                        toast("Folder picker unavailable");
                    }
                });
                LinearLayout.LayoutParams saveAllLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                saveAllLp.topMargin = addedAbove ? dp(8) : 0;
                receivedActionsBox.addView(saveAll, saveAllLp);
                addedAbove = true;
            }
            for (int index = 0; index < Math.min(10, receivedExports.size()); index++) {
                ReceivedFiles.ExportFile export = receivedExports.get(index);
                Button saveButton = FastShareUi.secondaryButton(this, receivedExports.size() == 1
                        ? "Save a copy…"
                        : "Save a copy: " + export.displayName);
                saveButton.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14.5f);
                saveButton.setSingleLine(true);
                saveButton.setEllipsize(TextUtils.TruncateAt.MIDDLE);
                saveButton.setCompoundDrawablePadding(dp(7));
                saveButton.setCompoundDrawablesRelativeWithIntrinsicBounds(
                        new Glyphs.SaveGlyph(this), null, null, null);
                saveButton.setContentDescription("Save a copy of " + export.displayName);
                saveButton.setEnabled(receivedExportAllowed());
                saveButton.setOnClickListener(v -> launchSaveCopy(export));
                LinearLayout.LayoutParams buttonLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                buttonLp.topMargin = addedAbove ? dp(8) : (index == 0 ? dp(10) : dp(8));
                receivedActionsBox.addView(saveButton, buttonLp);
                addedAbove = true;
            }
        }
        refreshDeviceUi();
    }

    /**
     * Export of the last verified result stays available while Ready for files
     * is listening again on the trusted LAN receiver. Manual or ordinary
     * receives keep the existing block until they finish.
     */
    private boolean receivedExportAllowed() {
        if (savingReceived || !receivedHasResult || receivedExports.isEmpty()) {
            return false;
        }
        if (!receiving) {
            return true;
        }
        return readySession.isArmed() && listeningToTrusted
                && connectionMode == ConnectionMode.LAN
                && !activeReceiveUsb && !activeReceiveOffline;
    }

    /**
     * Explicit user action: open Android's document picker for one file that was
     * checked from the just-completed receive result. No share intent, no
     * storage permission and no automatic copy are involved.
     */
    private void launchSaveCopy(ReceivedFiles.ExportFile target) {
        if (target == null || !receivedExports.contains(target)) {
            toast("That received file is no longer available to save");
            status("That received result is no longer current — nothing was saved.");
            return;
        }
        if (savingReceived) {
            toast("A copy is already being saved");
            return;
        }
        if (receiving && !receivedExportAllowed()) {
            toast("Wait for the current receive to finish");
            return;
        }
        try {
            ReceivedFiles.verifyForExport(target.receiveRoot, target.entry);
        } catch (ReceivedFiles.UnsafeFileException error) {
            removeUnavailableReceived(target, "not available to save: " + error.getMessage());
            toast("Received file is not available to save: " + error.getMessage());
            status("Received file is not available to save: " + error.getMessage());
            return;
        }
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/octet-stream");
        intent.putExtra(Intent.EXTRA_TITLE, target.displayName);
        intent.addFlags(Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        pendingSaveFile = target;
        try {
            startActivityForResult(intent, REQUEST_SAVE_COPY);
            status("Choose where to save the copy in the document picker.");
        } catch (RuntimeException error) {
            pendingSaveFile = null;
            toast("No document picker is available to save a copy");
            status("Save unavailable — no document picker is available.");
        }
    }

    private void removeUnavailableReceived(ReceivedFiles.ExportFile target, String note) {
        if (receivedExports.remove(target)) {
            receivedUnavailable.add(target.committedPath + " — " + note);
            receivedGeneration++;
            updateReceivedUi();
        }
    }

    private void saveTree(Uri tree, int generation) {
        if (generation != receivedGeneration || savingReceived || (receiving && !receivedExportAllowed())
                || receivedExports.isEmpty()
                || tree == null || !"content".equals(tree.getScheme())
                || !android.provider.DocumentsContract.isTreeUri(tree)) return;
        List<ReceivedFiles.ExportFile> files = new ArrayList<>(receivedExports);
        savingReceived = true;
        updateReceivedUi();
        try {
            exportExecutor.execute(() -> {
                int saved = 0;
                try {
                    ContentResolver resolver = getContentResolver();
                    Uri parent = android.provider.DocumentsContract.buildDocumentUriUsingTree(tree,
                            android.provider.DocumentsContract.getTreeDocumentId(tree));
                    java.util.Map<String,Uri> folders = new java.util.HashMap<>();
                    for (ReceivedFiles.ExportFile file : files) {
                        if (Thread.currentThread().isInterrupted()) throw new IOException("save cancelled");
                        ReceivedFiles.verifyForExport(file.receiveRoot, file.entry);
                        Uri folder = parent;
                        String prefix = "";
                        String[] parts = file.committedPath.split("/");
                        for (int i = 0; i < parts.length - 1; i++) {
                            prefix += parts[i] + "/";
                            Uri next = folders.get(prefix);
                            if (next == null) {
                                next = android.provider.DocumentsContract.createDocument(resolver, folder,
                                        android.provider.DocumentsContract.Document.MIME_TYPE_DIR, parts[i]);
                                if (next == null) throw new IOException("Folder creation failed");
                                folders.put(prefix, next);
                            }
                            folder = next;
                        }
                        Uri target = android.provider.DocumentsContract.createDocument(resolver, folder,
                                "application/octet-stream", parts[parts.length - 1]);
                        if (target == null) throw new IOException("File creation failed");
                        copyReceivedFile(file, target);
                        saved++;
                    }
                } catch (Exception failure) {
                    Log.w(TAG, "Folder export stopped: " + failure.getClass().getSimpleName());
                }
                int completed = saved;
                runOnUiThread(() -> {
                    savingReceived = false;
                    if (isDestroyed()) return;
                    updateReceivedUi();
                    if (generation == receivedGeneration) status(completed == files.size()
                            ? "Saved " + completed + " files."
                            : "Saved " + completed + " of " + files.size() + ". Check storage and remove any partial copy.");
                });
            });
        } catch (RejectedExecutionException stopped) {
            savingReceived = false;
            updateReceivedUi();
            toast("Save could not start");
        }
    }

    private void startSavingReceivedCopy(ReceivedFiles.ExportFile target, Uri destination) {
        if (savingReceived) {
            toast("A copy is already being saved");
            return;
        }
        if (receiving && !receivedExportAllowed()) {
            toast("Wait for the current receive to finish");
            return;
        }
        final int generation = receivedGeneration;
        savingReceived = true;
        updateReceivedUi();
        status("Saving a copy…");
        try {
            exportExecutor.execute(() -> {
                String error;
                try {
                    copyReceivedFile(target, destination);
                    error = null;
                } catch (ReceivedFiles.UnsafeFileException safety) {
                    error = safety.getMessage();
                } catch (SecurityException denied) {
                    error = "write access to the chosen location was denied";
                } catch (IOException io) {
                    String message = io.getMessage();
                    error = "save cancelled".equals(message)
                            ? "the copy was cancelled"
                            : "the copy could not be written; storage may be full or unavailable";
                } catch (Throwable unexpected) {
                    error = "the copy could not be written (" + describe(unexpected) + ")";
                }
                final String outcome = error;
                runOnUiThread(() -> finishSavingReceivedCopy(generation, target, outcome));
            });
        } catch (RejectedExecutionException error) {
            savingReceived = false;
            updateReceivedUi();
            toast("Save could not start");
            status("Save could not start — nothing was written.");
        }
    }

    /**
     * Copy one reverified received file to the user-chosen document URI. Runs
     * on the save executor; revalidation happens immediately before reading.
     */
    private void copyReceivedFile(ReceivedFiles.ExportFile target, Uri destination)
            throws IOException, ReceivedFiles.UnsafeFileException {
        ReceivedFiles.ExportFile verified = ReceivedFiles.verifyForExport(target.receiveRoot, target.entry);
        ContentResolver resolver = getApplicationContext().getContentResolver();
        byte[] buffer = new byte[COPY_BUFFER_BYTES];
        long copied = 0;
        try (InputStream input = new FileInputStream(verified.file);
             OutputStream output = resolver.openOutputStream(destination, "w")) {
            if (output == null) {
                throw new IOException("document provider returned no output stream");
            }
            while (true) {
                if (Thread.currentThread().isInterrupted()) {
                    throw new IOException("save cancelled");
                }
                int read = input.read(buffer);
                if (read < 0) {
                    break;
                }
                if (read == 0) {
                    continue;
                }
                if (read > verified.size - copied) {
                    throw new ReceivedFiles.UnsafeFileException("the received file changed size while copying");
                }
                output.write(buffer, 0, read);
                copied += read;
            }
            if (copied != verified.size) {
                throw new ReceivedFiles.UnsafeFileException("the received file changed size while copying");
            }
            output.flush();
        }
    }

    private void finishSavingReceivedCopy(int generation, ReceivedFiles.ExportFile target, String error) {
        savingReceived = false;
        if (isDestroyed()) {
            return;
        }
        updateReceivedUi();
        if (error == null) {
            toast("Copy saved");
            log("saved a copy of " + target.displayName + " to the chosen location");
            if (generation == receivedGeneration) {
                status("Copy saved — nothing was shared automatically.");
            }
        } else {
            toast("Save failed: " + error);
            if (generation == receivedGeneration) {
                status("Save failed: " + error);
            }
            log("save copy failed: " + error);
        }
    }

    private void toggleScan() {
        if (scanning) {
            stopScan("Search stopped — nothing was sent.");
        } else {
            startScan();
        }
    }

    /** User-triggered "Find nearby": requests ACCESS_LOCAL_NETWORK only here, only in LAN mode. */
    private void startScan() {
        if (offlineSessionBusy()) {
            if (scanning) {
                stopScan(null);
            }
            status("Find nearby is unavailable while Offline Wi-Fi is active.");
            return;
        }
        if (connectionMode != ConnectionMode.LAN) {
            if (scanning) {
                stopScan(null);
            }
            status("Find nearby works on Wi-Fi only.");
            return;
        }
        requestLocalNetworkFor(PERMISSION_ACTION_SCAN, null, null, null);
    }

    private void startScanInternal() {
        if (scanning || connectionMode != ConnectionMode.LAN || offlineSessionBusy()) {
            return;
        }
        scanning = true;
        scanStartedAtElapsedMs = SystemClock.elapsedRealtime();
        scanSeenKeys.clear();
        scanMatchedSelected = false;
        scanMatchedName = "";
        // Explicit refresh: drop stale hints seen by any earlier Find nearby so a
        // refreshed address is never mixed with an old saved/seen address.
        nearbyPeers.clear();
        lastCardSignature = "";
        updateFindNearbyUi();
        refreshDeviceUi();
        mainHandler.removeCallbacks(scanTimeout);
        mainHandler.postDelayed(scanTimeout, NearbyPolicy.SCAN_BUDGET_MS);
        status("Searching for nearby devices (up to 8 s)…");
        try {
            discovery.discover(discoveryListener);
        } catch (RuntimeException error) {
            scanning = false;
            mainHandler.removeCallbacks(scanTimeout);
            try {
                discovery.stopDiscovery();
            } catch (RuntimeException ignored) {
                // Already stopped or unavailable.
            }
            updateFindNearbyUi();
            refreshDeviceUi();
            String reason = error instanceof SecurityException
                    ? "local-network permission is required"
                    : "search could not start (" + error.getClass().getSimpleName() + ")";
            status("Find nearby unavailable: " + reason);
        }
    }

    private void stopScan(String message) {
        if (!scanning) {
            if (message != null) {
                status(message);
            }
            return;
        }
        scanning = false;
        mainHandler.removeCallbacks(scanTimeout);
        try {
            discovery.stopDiscovery();
        } catch (RuntimeException ignored) {
            // Already stopped.
        }
        updateFindNearbyUi();
        refreshDeviceUi();
        if (message != null) {
            status(message);
        }
    }

    private String buildScanTimeoutMessage() {
        return NearbyPolicy.scanTimeoutMessage(scanSeenKeys.size(), scanMatchedSelected,
                scanMatchedName, trustedPeers != null && trustedPeers.size() > 0);
    }

    /**
     * Advertisement status listener (used only by receive mode and harness).
     * Routine NSD registration/unregistration lines go to the collapsed Details
     * log only: they must never overwrite the live transfer status.
     */
    private final FastShareDiscovery.Listener advertiseListener = new FastShareDiscovery.Listener() {
        @Override
        public void onPeer(FastShareDiscovery.Peer peer) {
            // Not used by registration callbacks.
        }

        @Override
        public void onStatus(String message) {
            log("advertise: " + message);
        }

        @Override
        public void onDiscoveryFailed(final String message) {
            runOnUiThread(() -> {
                if (visibleNearby || activeReceiveAdvertised) {
                    handleNearbyAdvertiseFailure(message == null
                            ? "the nearby listener failed" : message);
                } else {
                    log("advertise failed: " + message);
                }
            });
        }
    };

    /** True while a transfer or pairing owns the primary status line. */
    private boolean transferOwnsStatus() {
        return receiving || transferring || pairingActive || regularTransferActive;
    }

    /**
     * Explicit "Find nearby" listener. A resolved advertisement is only a hint:
     * when its TXT fp is a full 64-hex match for a saved pin, the in-memory LAN
     * address/port hint for that saved card is refreshed; anything else becomes
     * an unpaired "Seen nearby" card that invites pairing. Addresses from ads
     * are never shown, logged, persisted or used to change trust.
     */
    private final FastShareDiscovery.Listener discoveryListener = new FastShareDiscovery.Listener() {
        @Override
        public void onPeer(final FastShareDiscovery.Peer peer) {
            if (!scanning || transferOwnsStatus() || offlineSessionBusy()) {
                return;
            }
            runOnUiThread(() -> {
                if (!scanning || transferOwnsStatus() || connectionMode != ConnectionMode.LAN
                        || offlineSessionBusy()) {
                    return;
                }
                String advertised = sanitizeNearbyLabel(peer.name);
                LanSubnet localSubnet = currentWifiLanSubnet();
                boolean usable = NearbyPeers.isUsableEndpoint(peer.host, peer.port, localSubnet);
                // Strict discovery-only hint: private numeric LAN IPv4 on the current
                // Wi-Fi subnet when determinable (no new permissions or routing).
                String matchedPin = nearbyPeers.observe(advertised, peer.host, peer.port,
                        peer.fingerprint, knownPinSet(), localSubnet,
                        SystemClock.elapsedRealtime());
                if (!usable) {
                    refreshDeviceUi();
                    return;
                }
                scanSeenKeys.add(matchedPin != null
                        ? "fp:" + matchedPin
                        : "ad:" + advertised + "|" + peer.host + "|" + peer.port);
                if (matchedPin != null) {
                    TrustedPeers.Peer saved = trustedPeers == null ? null : trustedPeers.find(matchedPin);
                    String savedName = saved == null ? advertised : saved.name;
                    log("nearby sighting of saved device " + savedName);
                    if (selectedPeer != null && selectedPeer.pin.equals(matchedPin)) {
                        scanMatchedSelected = true;
                        scanMatchedName = savedName;
                        if (scanning) {
                            status("Ready to send to " + savedName
                                    + " — fresh nearby address found on this Wi-Fi.");
                        }
                    } else if (scanning) {
                        status("Found " + savedName + " nearby — tap its card to send.");
                    }
                } else {
                    log("nearby unpaired device " + advertised);
                    if (scanning) {
                        status("Found " + advertised + " nearby — not paired yet.");
                    }
                }
                refreshDeviceUi();
            });
        }

        @Override
        public void onStatus(String message) {
            // Routine NSD chatter stays in the collapsed log, never the main status.
            log("scan: " + message);
        }

        @Override
        public void onDiscoveryFailed(final String message) {
            runOnUiThread(() -> {
                if (scanning) {
                    stopScan("Find nearby unavailable — " + message);
                } else {
                    log("scan: " + message);
                }
            });
        }
    };
    private void chooseFile() {
        if (currentMode != MODE_SEND) {
            return;
        }
        if (transferring) {
            toast("A transfer is in progress");
            return;
        }
        new AlertDialog.Builder(this).setTitle("What would you like to send?")
                .setItems(new String[]{"Files", "Folder · files only", "Text or link", "Files as ZIP", "Folder as ZIP"},
                        (d, index) -> {
                            if (index == 2) composeNote("", false);
                            else openDocuments(index == 1 || index == 4, index >= 3);
                        }).show();
    }

    private void openDocuments(boolean folder, boolean zip) {
        if (folder) {
            try {
                startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE)
                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION), zip ? REQUEST_ZIP_FOLDER : REQUEST_FOLDER);
            } catch (RuntimeException e) { toast("No folder picker available"); }
            return;
        }
        if (chooserIllustration != null) {
            chooserIllustration.animatePaperLift(8f, Motion.PAPER_LIFT_MS, true);
        }
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        try {
            startActivityForResult(intent, zip ? REQUEST_ZIP_FILES : REQUEST_FILE);
            settlePaperOnResume = true;
        } catch (RuntimeException error) {
            settlePaperOnResume = false;
            resetHeroScaleOnly();
            if (chooserIllustration != null) {
                chooserIllustration.animatePaperLift(0f, Motion.PAPER_SETTLE_MS, true);
            }
            toast("No document picker is available");
            status("No document picker is available to choose a file.");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_PAIR_SCAN) {
            if (resultCode == RESULT_OK && data != null) {
                // handleInvitationText validates the flow origin: a stale QR result after
                // the hotspot stopped is rejected, never treated as a normal LAN pairing.
                handleInvitationText(data.getStringExtra(PairScanActivity.EXTRA_RESULT), "scan");
            } else if (resultCode == PairScanActivity.RESULT_MANUAL) {
                openManualInvitationDialog(null);
            } else {
                clearPairFlow();
                status("Pairing cancelled — nothing was paired.");
            }
            return;
        }
        if (requestCode == REQUEST_EXPORT_RECEIPT) {
            File source = pendingProof;
            pendingProof = null;
            Uri target = data == null ? null : data.getData();
            if (source != null && resultCode == RESULT_OK && target != null && "content".equals(target.getScheme())) {
                exportExecutor.execute(() -> {
                    try (java.io.OutputStream out = getContentResolver().openOutputStream(target, "wt")) {
                        if (out == null) throw new IOException();
                        java.nio.file.Files.copy(source.toPath(), out);
                    } catch (Exception failed) { runOnUiThread(() -> toast("Receipt export failed")); return; }
                    runOnUiThread(() -> toast("Signed receipt exported"));
                });
            }
            return;
        }
        if (requestCode == REQUEST_SAVE_TREE) {
            int generation = pendingTreeGeneration;
            pendingTreeGeneration = -1;
            if (resultCode == RESULT_OK && data != null) saveTree(data.getData(), generation);
            return;
        }
        if (requestCode == REQUEST_SAVE_COPY) {
            ReceivedFiles.ExportFile target = pendingSaveFile;
            pendingSaveFile = null;
            if (resultCode != RESULT_OK || data == null) {
                if (target != null) {
                    status("Save cancelled — no copy was written.");
                }
                return;
            }
            Uri uri = data.getData();
            if (uri == null || !"content".equalsIgnoreCase(uri.getScheme())
                    || uri.getAuthority() == null || uri.getAuthority().isEmpty()) {
                toast("The chosen destination is not a writable document");
                status("Save cancelled — the document picker returned an unusable destination.");
                return;
            }
            if (target == null || !receivedExports.contains(target)) {
                toast("The received file is no longer available to save");
                status("Save cancelled — the received result is no longer current.");
                return;
            }
            startSavingReceivedCopy(target, uri);
            return;
        }
        if (resultCode != RESULT_OK || data == null) return;
        if (requestCode == REQUEST_FOLDER || requestCode == REQUEST_ZIP_FOLDER) {
            Uri tree = data.getData();
            if (tree != null && "content".equals(tree.getScheme())
                    && android.provider.DocumentsContract.isTreeUri(tree)) {
                prepareSelection(null, new LocalStager.BundleSource(null, tree, null, requestCode == REQUEST_ZIP_FOLDER), false);
            } else toast("Choose a document folder");
        } else if (requestCode == REQUEST_FILE || requestCode == REQUEST_ZIP_FILES) {
            selectDocuments(data, false, requestCode == REQUEST_ZIP_FILES);
        }
    }

    private void logResult(String result) {
        if (result == null) {
            log("ERR\nempty native result");
            status("transfer failed — the native engine returned no result");
            return;
        }
        String[] lines = result.split("\n", -1);
        boolean ok = lines.length > 0 && lines[0].trim().equals("OK");
        if (!ok) {
            String joined = joinNonEmpty(lines, " | ");
            log(joined.isEmpty() ? "ERR\nempty native result" : joined);
            String detail = errorDetail(lines);
            status("transfer failed" + (detail.isEmpty() ? "" : " — " + detail));
            return;
        }
        for (int i = 1; i < Math.min(11, lines.length); i++) {
            if (!lines[i].isEmpty()) {
                log(lines[i]);
            }
        }
        status("transfer complete");
    }

    private static String joinNonEmpty(String[] lines, String separator) {
        StringBuilder joined = new StringBuilder();
        for (String line : lines) {
            if (line == null || line.isEmpty()) {
                continue;
            }
            if (joined.length() > 0) {
                joined.append(separator);
            }
            joined.append(line);
        }
        return joined.toString();
    }

    private static String errorDetail(String[] lines) {
        StringBuilder detail = new StringBuilder();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i] == null ? "" : lines[i].trim();
            if (line.isEmpty()) {
                continue;
            }
            if (detail.length() > 0) {
                detail.append(" | ");
            }
            detail.append(line);
        }
        if (detail.length() == 0 && lines.length == 1) {
            String only = lines[0] == null ? "" : lines[0].trim();
            if (!only.isEmpty() && !"ERR".equals(only)) {
                detail.append(only);
            }
        }
        return detail.toString();
    }

    private static boolean isReceiverStopped(String detail) {
        return detail != null && detail.trim().equalsIgnoreCase("receiver stopped");
    }

    private void log(String message) {
        Log.i(TAG, message);
        runOnUiThread(() -> {
            if (logView == null) {
                return;
            }
            String time = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
            appendLogLine(time + "  " + message);
        });
    }

    /**
     * Activity log lines are buffered while Details is collapsed so background
     * discovery/advertisement chatter never triggers layout passes on the
     * visible screen during a transfer. Opening Details flushes them.
     */
    private void appendLogLine(String line) {
        if (logView == null) {
            return;
        }
        if (detailsContent != null && detailsContent.getVisibility() == View.VISIBLE) {
            logView.append(line + "\n");
            return;
        }
        if (pendingLogLines.size() >= MAX_PENDING_LOG_LINES) {
            pendingLogLines.remove(0);
        }
        pendingLogLines.add(line);
    }

    private void flushPendingLogs() {
        if (logView == null || pendingLogLines.isEmpty()) {
            return;
        }
        StringBuilder builder = new StringBuilder();
        for (String line : pendingLogLines) {
            builder.append(line).append('\n');
        }
        pendingLogLines.clear();
        logView.append(builder.toString());
    }

    private static int statusColorFor(String message) {
        if (message == null) {
            return FastShareUi.MUTED;
        }
        String lower = message.toLowerCase(Locale.US);
        if (lower.contains("fail") || lower.contains("error") || lower.contains("denied")
                || lower.contains("unavailable") || lower.contains("invalid")
                || lower.contains("cannot") || lower.contains("could not")
                || lower.contains("not accepted") || lower.contains("not available")
                || lower.contains("unusable") || lower.contains("not usable")
                || lower.contains("cancelled") || lower.contains("unsupported")
                || lower.contains("unavailable")) {
            return FastShareUi.DESTRUCTIVE;
        }
        if (lower.contains("starting") || lower.contains("stopping")
                || lower.contains("sending") || lower.contains("started")
                || lower.contains("scanning") || lower.contains("preparing")
                || lower.contains("transferring") || lower.contains("saving")
                || lower.contains("awaiting") || lower.contains("waiting")
                || lower.contains("ready")
                || lower.contains("prepared") || lower.contains("copied")
                || lower.contains("saved") || lower.contains("complete")
                || lower.contains("granted") || lower.contains("received")
                || lower.contains("paired") || lower.contains("pairing")
                || lower.contains("remembered") || lower.contains("finalizing")
                || lower.contains("usb mode") || lower.contains("selected")
                || lower.contains("renamed") || lower.contains("forgot")
                || lower.contains("send —") || lower.contains("receive —")) {
            return FastShareUi.PRIMARY;
        }
        return FastShareUi.MUTED;
    }

    private void status(String message) {
        Log.i(TAG, "status: " + message);
        runOnUiThread(() -> {
            if (message == null || message.trim().isEmpty()) {
                clearStatusInternal();
                return;
            }
            if (statusRow != null) {
                statusRow.setVisibility(View.VISIBLE);
            }
            if (statusView != null) {
                statusView.setOnClickListener(null);
                statusView.setClickable(false);
                statusView.setText(message);
            }
            lastStatusMessage = message;
            applyStatusPalette();
        });
    }

    private void clearStatus() {
        runOnUiThread(this::clearStatusInternal);
    }

    private void clearStatusInternal() {
        lastStatusMessage = "";
        if (statusView != null) {
            statusView.setText("");
            applyStatusWarning(false);
            UiTheme.setTextColor(statusView, FastShareUi.INK);
        }
        if (statusRow != null) {
            statusRow.setVisibility(View.GONE);
        }
    }

    private void toast(String message) {
        runOnUiThread(() -> Toast.makeText(this, message, Toast.LENGTH_SHORT).show());
    }

    private void acquireWifiLock() {
        // Default is WifiLockPolicy.CURRENT, which resolves to the same lock
        // mode and tag as before. Only a debug experiment window can install
        // an in-memory override (none / low-latency) while it is active.
        WifiLockPolicy policy = WifiLockPolicy.active();
        if (policy == WifiLockPolicy.NONE) {
            releaseWifiLock();
            return;
        }
        int mode = policy.resolveMode(Build.VERSION.SDK_INT);
        if (wifiLock != null && wifiLockMode != mode) {
            releaseWifiLock();
            wifiLock = null;
        }
        if (wifiLock == null) {
            WifiManager wifi = (WifiManager) getApplicationContext()
                    .getSystemService(WIFI_SERVICE);
            if (wifi == null) {
                return;
            }
            wifiLock = wifi.createWifiLock(mode, WifiLockPolicy.TAG);
            wifiLock.setReferenceCounted(false);
            wifiLockMode = mode;
        }
        if (!wifiLock.isHeld()) {
            wifiLock.acquire();
        }
    }

    private void releaseWifiLock() {
        if (wifiLock != null && wifiLock.isHeld()) {
            wifiLock.release();
        }
    }

    private void acquireCpuLock() {
        if (cpuLock == null) {
            PowerManager power = (PowerManager) getSystemService(POWER_SERVICE);
            if (power == null) {
                return;
            }
            cpuLock = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "fastshare:cpu");
            cpuLock.setReferenceCounted(false);
        }
        if (!cpuLock.isHeld()) {
            cpuLock.acquire();
        }
    }

    private void releaseCpuLock() {
        if (cpuLock != null && cpuLock.isHeld()) {
            cpuLock.release();
        }
    }

    private void startGuard() {
        try {
            Intent intent = new Intent(this, TransferGuardService.class);
            TransferGuardService.LIFECYCLE.starting();
            if (Build.VERSION.SDK_INT >= 26) {
                startForegroundService(intent);
            } else {
                startService(intent);
            }
        } catch (Throwable error) {
            TransferGuardService.LIFECYCLE.startFailed();
            log("foreground service error: " + describe(error));
        }
    }

    private void stopGuard() {
        try {
            // If the transfer failed before Android delivered onStartCommand, let
            // TransferGuardService stop itself after startForeground(); calling
            // stopService now would trip ForegroundServiceDidNotStartInTimeException.
            if (TransferGuardService.LIFECYCLE.requestStop()) {
                stopService(new Intent(this, TransferGuardService.class));
            }
        } catch (Throwable ignored) {
            // Service was not running.
        }
    }

    private static boolean validPin(String pin) {
        return PeerPin.isHex64(pin);
    }

    private static String defaultName() {
        // Friendly, generic default from public Build fields only (e.g. "FastShare OnePlus 12"
        // for CPH2581); never reads a user-set device name or any personal identifier.
        return DeviceNames.defaultDeviceName(Build.MANUFACTURER, Build.MODEL);
    }

    private static String sanitize(String name) {
        StringBuilder cleaned = new StringBuilder();
        for (char character : name.toCharArray()) {
            if (Character.isLetterOrDigit(character) || character == '-' || character == '_') {
                cleaned.append(character);
            } else if (cleaned.length() > 0 && cleaned.charAt(cleaned.length() - 1) != '-') {
                cleaned.append('-');
            }
        }
        String value = cleaned.toString();
        if (value.length() > 40) {
            value = value.substring(0, 40);
        }
        return value.isEmpty() ? "FastShare" : value;
    }

    private static String describe(Throwable error) {
        String message = error.getMessage();
        return error.getClass().getSimpleName() + (message == null ? "" : ": " + message);
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        double value = bytes;
        String[] units = {"KiB", "MiB", "GiB", "TiB"};
        int index = -1;
        do {
            value /= 1024.0;
            index++;
        } while (value >= 1024.0 && index < units.length - 1);
        return String.format(Locale.US, "%.1f %s", value, units[index]);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    @Override
    protected void onStop() {
        readyActivityStarted = false;
        dismissColorBlindPopup();
        if (transferPathView != null) {
            transferPathView.setAppActive(false);
        }
        boolean pendingReadyPermission = readyPendingStart
                && pendingLocalNetworkAction == PERMISSION_ANY_TRUSTED;
        if (readySession.isArmed() || readyPendingStart) {
            // Leaving the foreground always disarms Ready for files with no rearm.
            // An idle trusted listener stops; an already authenticated transfer may
            // finish, but advertising stops and nothing rearms afterwards.
            stopReadyForFiles(false);
        } else if (listeningToTrusted && receiving && !offerDialogActive && NativeBridge.preparation()[0] == 0) {
            stopReceiving();
        }
        if (pendingReadyPermission && pendingLocalNetworkAction == PERMISSION_ANY_TRUSTED) {
            clearPendingLocalNetwork();
        }
        if (visibleNearby || activeReceiveAdvertised) {
            // Stop nearby visibility when backgrounded; never interrupt the pinned
            // receiver or any active authentication/transfer.
            disableNearbyVisibility(true, null);
        }
        unregisterWifiBandCallback();
        dismissWifiBandDialog();
        dismissPairDeviceSheet();
        if (hostPairingActive) {
            cancelHostPairing("Pairing cancelled — app left the foreground. Nothing was paired.");
        }
        cancelWifiDirectReadinessCheck();
        if (scanning) {
            stopScan("Search stopped because the app left the foreground. Tap Find nearby to look again.");
        }
        if (!settlePaperOnResume) {
            resetHeroScaleOnly();
            if (chooserIllustration != null) {
                chooserIllustration.cancelPaperLift(true);
            }
        }
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        if (directReceiver != null) directReceiver.abort("Receiver closed");
        if (directSender != null) directSender.abort("Sender closed");
        cleanupForDestroy();
        super.onDestroy();
    }

    private void cleanupForDestroy() {
        dismissConfirmDialog();
        cancelModePillAnimation();
        cancelModeContentAnimations();
        resetHeroScaleOnly();
        if (chooserIllustration != null) {
            chooserIllustration.cancelPaperLift(true);
        }
        if (successCheckView != null) {
            successCheckView.reset();
        }
        if (myKeyPanel != null) {
            myKeyPanel.animate().cancel();
            myKeyPanel.setAlpha(1f);
            myKeyPanel.setScaleX(1f);
            myKeyPanel.setScaleY(1f);
        }
        if (myKeyDialog != null) {
            try {
                myKeyDialog.dismiss();
            } catch (RuntimeException ignored) {
                // The dialog was already detached.
            }
            myKeyDialog = null;
        }
        // Pairing and incoming offers: decline any pending confirmation, ignore late
        // results, dismiss every dialog window so nothing leaks on destroy.
        dismissColorBlindPopup();
        unregisterWifiBandCallback();
        dismissWifiBandDialog();
        abortPairingForDestroy();
        abortOfferForDestroy();
        if (transferPathView != null) {
            transferPathView.setAppActive(false);
        }
        finishRegularTransferProgress();
        stopStagingProgress();
        if (progressCard != null) {
            progressCard.animate().cancel();
            progressCard.setAlpha(1f);
            progressCard.setTranslationY(0f);
        }
        dismissDeviceDialog();
        dismissDialogSafely(manualInvitationDialog);
        manualInvitationDialog = null;
        invitationField = null;
        invitationErrorView = null;
        dismissDialogSafely(invitationConfirmDialog);
        invitationConfirmDialog = null;
        dismissDialogSafely(renameDialog);
        renameDialog = null;
        dismissDialogSafely(forgetDialog);
        forgetDialog = null;
        dismissDialogSafely(rememberDialog);
        rememberDialog = null;
        dismissDialogSafely(nearbyPairDialog);
        nearbyPairDialog = null;
        dismissDialogSafely(pairingGuideDialog);
        pairingGuideDialog = null;
        cancelWifiDirectReadinessCheck();
        // Offline Wi-Fi: release only our owned reservation, stop offline transport,
        // clear session routes and remove sensitive setup dialogs/windows.
        dismissOfflineSetupDialog();
        dismissDialogSafely(offlineConsentDialog);
        offlineConsentDialog = null;
        dismissDialogSafely(offlineGuideDialog);
        offlineGuideDialog = null;
        offlineRoutes.clear();
        pairingFlowOffline = false;
        pairingFlowSessionId = 0;
        pairingOffline = false;
        pairingOfflineLocalIp = null;
        pairingOfflinePrefix = -1;
        if (offlineHotspot != null) {
            offlineHotspot.destroy();
            offlineHotspot = null;
        }
        clearPendingLocalNetwork();
        prepareGeneration++;
        Future<?> future = prepareFuture;
        prepareFuture = null;
        if (future != null) {
            future.cancel(true);
        }
        preparing = false;
        LocalStager.PreparedSource source = preparedSource;
        preparedSource = null;
        if (source != null) {
            // Never delete a multi-GB staging copy on the UI thread.
            startDetachedDelete(source);
        }
        pendingSaveFile = null;
        pendingDirectSend = null;
        pendingSimpleDirectReceivePin = null;
        if (directSender != null) {
            directSender.abort("Sender closed");
        }
        readyActivityStarted = false;
        readyPendingStart = false;
        readySession.disarm();
        readyLanFingerprint = "";
        activeReceivePreservesResults = false;
        receivedReceiptProof = null;
        receivedReceiptPinned = false;
        receivedExports.clear();
        receivedUnavailable.clear();
        receivedGeneration++;
        exportExecutor.shutdownNow();
        mainHandler.removeCallbacks(scanTimeout);
        mainHandler.removeCallbacks(readyTickRunnable);
        mainHandler.removeCallbacks(nearbyVisibilityTimeout);
        mainHandler.removeCallbacks(progressPoll);
        mainHandler.removeCallbacks(stagingPoll);
        mainHandler.removeCallbacks(pairConfirmTimeout);
        mainHandler.removeCallbacks(pairingBudgetTick);
        mainHandler.removeCallbacks(nearbyExpiryRunnable);
        scanning = false;
        discovery.stopAdvertising();
        discovery.stopDiscovery();
        NativeBridge.stopReceiver();
        NativeBridge.stopOffline();
        stopGuard();
        prepareExecutor.shutdownNow();
        worker.shutdownNow();
    }
}
