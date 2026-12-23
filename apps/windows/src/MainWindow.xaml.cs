using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using System.Xml;
using Microsoft.Win32;

namespace FastShare.Windows
{
    public sealed class MainWindow : Window
    {
        private const string WindowXamlResource = "FastShare.MainWindow.xaml";

        private readonly Grid _root;
        private readonly EnginePaths _paths;

        private readonly Button _myKeyButton;
        private readonly Border _modePanel;
        private readonly Grid _modeTrackGrid;
        private readonly Border _modePill;
        private readonly TranslateTransform _modePillTransform;
        private readonly RadioButton _sendModeButton;
        private readonly RadioButton _receiveModeButton;
        private readonly System.Windows.Shapes.Path _sendArrowIcon;
        private readonly System.Windows.Shapes.Path _receiveArrowIcon;
        private readonly ScrollViewer _mainScroll;
        private readonly Border _chooserCard;
        private readonly ScaleTransform _chooserTileScale;
        private readonly StackPanel _chooserEmptyPanel;
        private readonly Image _emptyBackImage;
        private readonly Image _emptyPaperImage;
        private readonly Image _emptyFrontImage;
        private readonly TranslateTransform _emptyPaperTransform;
        private readonly TextBlock _emptyTitleText;
        private readonly TextBlock _emptySubtitleText;
        private readonly Button _browseEmptyButton;
        private readonly StackPanel _chooserSelectedPanel;
        private readonly Image _selectedBackImage;
        private readonly Image _selectedPaperImage;
        private readonly Image _selectedFrontImage;
        private readonly TranslateTransform _selectedPaperTransform;
        private readonly TextBlock _selectedMetaLabel;
        private readonly TextBlock _selectedBaseNameText;
        private readonly TextBlock _selectedMetaText;
        private readonly Button _changeSelectionButton;
        private readonly Button _removeSelectionButton;
        private readonly TextBlock _chooserPrivacyNote;
        private readonly TextBlock _stepOneTitleText;
        private readonly Border _zipModeBadge;
        private readonly Border _dropCue;
        private readonly StackPanel _formContent;
        private readonly TranslateTransform _formContentTransform;
        private readonly TextBlock _formHeading;
        private readonly Button _wifiBandButton;
        private readonly TextBlock _wifiBandText;
        private readonly Border _wifiBandWarning;
        private readonly TextBlock _wifiBandWarningTitle;
        private readonly TextBlock _wifiBandWarningActionText;
        private readonly Grid _wifiInfoLayer;
        private readonly Grid _wifiInfoDismissLayer;
        private readonly Border _wifiInfoPopup;
        private readonly TranslateTransform _wifiInfoPopupTransform;
        private readonly Button _wifiInfoCloseButton;
        private readonly TextBlock _wifiInfoModelText;
        private readonly TextBlock _wifiInfoActiveBandText;
        private readonly TextBlock _wifiInfoSupportedBandsText;
        private readonly TextBlock _wifiInfoP2pGoText;
        private readonly StackPanel _sendFormPanel;
        private readonly TextBox _peerIpBox;
        private readonly TextBox _sendPortBox;
        private readonly TextBox _localIpBox;
        private readonly StackPanel _receiveFormPanel;
        private readonly TextBox _listenIpBox;
        private readonly TextBox _listenPortBox;
        private readonly TextBlock _peerPinLabel;
        private readonly TextBox _pinBox;
        private readonly Button _pastePinButton;
        private readonly Border _statusIconBadge;
        private readonly System.Windows.Shapes.Path _statusGlyph;
        private readonly Canvas _successBurst;
        private readonly System.Windows.Shapes.Path _successCheckPath;
        private readonly ScaleTransform _successCheckScale;
        private readonly System.Windows.Shapes.Path _successGlint1;
        private readonly ScaleTransform _successGlint1Scale;
        private readonly System.Windows.Shapes.Path _successGlint2;
        private readonly ScaleTransform _successGlint2Scale;
        private readonly System.Windows.Shapes.Path _successGlint3;
        private readonly ScaleTransform _successGlint3Scale;
        private readonly TextBlock _statusTitle;
        private readonly TextBlock _statusDetail;
        private readonly ProgressBar _transferProgress;
        private readonly TransferScene _transferScene;
        private readonly TextBlock _transferPercentBig;
        private readonly Button _cancelButton;
        private readonly Button _primaryButton;
        private readonly Grid _keyOverlay;
        private readonly ScrollViewer _keyScroll;
        private readonly Border _keyCard;
        private readonly ScaleTransform _keyCardScale;
        private readonly Button _keyCloseButton;
        private readonly Border _keyEmptyPanel;
        private readonly TextBlock _keyErrorText;
        private readonly Button _keyLoadButton;
        private readonly Border _keyLoadedPanel;
        private readonly TextBox _keyValueBox;
        private readonly Button _keyCopyButton;
        private readonly TextBlock _keyCopyNote;
        private readonly Grid _confirmOverlay;
        private readonly ScrollViewer _confirmScroll;
        private readonly Border _confirmCard;
        private readonly ScaleTransform _confirmCardScale;
        private readonly TextBlock _confirmHeadline;
        private readonly TextBlock _confirmIntro;
        private readonly TextBlock _confirmModeValue;
        private readonly TextBlock _confirmAddressValue;
        private readonly TextBlock _confirmBehaviorValue;
        private readonly TextBlock _confirmPinValue;
        private readonly TextBlock _confirmPathLabel;
        private readonly TextBlock _confirmPathValue;
        private readonly TextBlock _confirmNotice;
        private readonly Button _confirmCancelButton;
        private readonly Button _confirmApproveButton;
        private readonly Border _confirmFriendlyPanel;
        private readonly TextBlock _confirmFriendlyKindText;
        private readonly TextBlock _confirmFriendlyPrimaryText;
        private readonly TextBlock _confirmFriendlyPathText;
        private readonly TextBlock _confirmFriendlyTransportText;
        private readonly TextBlock _confirmConsentText;
        private readonly ToggleButton _confirmDetailsToggle;
        private readonly StackPanel _confirmDetailsPanel;
        private readonly List<ScaleTransform> _pressTransforms = new List<ScaleTransform>();

        // Devices, transports, remembered-device prompt
        private readonly Grid _offerOverlay;
        private readonly ScrollViewer _offerScroll;
        private readonly Border _offerCard;
        private readonly ScaleTransform _offerCardScale;
        private readonly TextBlock _offerTitleText;
        private readonly TextBlock _offerIntroText;
        private readonly TextBlock _offerFromValue;
        private readonly TextBlock _offerFileValue;
        private readonly TextBlock _offerSizeValue;
        private readonly TextBlock _offerTimeoutText;
        private readonly Button _offerDeclineButton;
        private readonly Button _offerAcceptButton;
        private readonly Button _noRouterButton;
        private readonly Border _offlineBar;
        private readonly TextBlock _offlineBarTitle;
        private readonly TextBlock _offlineBarDetail;
        private readonly Button _offlineExitButton;
        private readonly Grid _offlineOverlay;
        private readonly ScrollViewer _offlineScroll;
        private readonly Border _offlineCard;
        private readonly ScaleTransform _offlineCardScale;
        private readonly Button _offlineCloseButton;
        private readonly TextBlock _offlineStatusText;
        private readonly Border _offlineReadyPanel;
        private readonly TextBlock _offlineReadyText;
        private readonly Button _offlineUseButton;
        private readonly StackPanel _simplePanel;
        private readonly StackPanel _advancedPanel;
        private readonly Button _advancedToggleButton;
        private readonly StackPanel _simpleSendExtras;
        private readonly TextBlock _nearbyLabel;
        private readonly ToggleButton _moreOptionsToggleButton;
        private readonly Border _moreOptionsPanel;
        private readonly CheckBox _useZip;
        private readonly StackPanel _zipOptionPanel;
        private readonly TextBlock _phoneTipTitle;
        private readonly Border _phoneTipPanel;
        private readonly Button _pairAnotherPhoneButton;
        private readonly Button _findNearbyButton;
        private readonly TextBlock _nearbyStatusText;
        private readonly StackPanel _visibilityPanel;
        private readonly CheckBox _visibleCheckBox;
        private readonly Border _receiveNearbyPanel;
        private readonly Button _receiveNearbyButton;
        private readonly TextBlock _receiveNearbyHelperText;
        private readonly TextBlock _receiveNearbyDestinationText;
        private readonly TextBlock _receiveNearbyVisibilityText;
        private readonly StackPanel _deviceCardsPanel;
        private readonly TextBlock _simpleHintText;
        private readonly Border _emptyPairPanel;
        private readonly Button _pairPhoneEmptyButton;

        private readonly Button _pairPhoneButton;
        private readonly WrapPanel _deviceChipsPanel;
        private readonly Border _transportPanel;
        private readonly RadioButton _wifiTransportButton;
        private readonly RadioButton _directTransportButton;
        private readonly RadioButton _usbTransportButton;
        private readonly StackPanel _savedDevicePanel;
        private readonly TextBlock _savedDeviceNameText;
        private readonly TextBlock _savedDeviceMetaText;
        private readonly Button _forgetDeviceButton;
        private readonly TextBox _savedDeviceAddressBox;
        private readonly StackPanel _sendWifiPanel;
        private readonly StackPanel _receiverIpField;
        private readonly StackPanel _sendUsbPanel;
        private readonly TextBox _usbSendPhonePortBox;
        private readonly StackPanel _sendDirectPanel;
        private readonly StackPanel _receiveWifiPanel;
        private readonly StackPanel _receiveUsbPanel;
        private readonly StackPanel _receiveDirectPanel;
        private readonly StackPanel _savedDeviceAddressPanel;
        private readonly TextBox _usbReceivePcPortBox;
        private readonly TextBox _usbReceivePhonePortBox;
        private readonly StackPanel _manualPinPanel;
        private readonly Border _rememberPanel;
        private readonly TextBlock _rememberTitleText;
        private readonly TextBlock _rememberDetailText;
        private readonly TextBox _rememberNameBox;
        private readonly Button _rememberNotNowButton;
        private readonly Button _rememberSaveButton;

        // Pair phone overlay
        private readonly Grid _pairOverlay;
        private readonly ScrollViewer _pairScroll;
        private readonly Border _pairCard;
        private readonly ScaleTransform _pairCardScale;
        private readonly Button _pairCloseButton;
        private readonly StackPanel _pairLocalPanel;
        private readonly TextBox _pairLocalIpBox;
        private readonly Button _pairStartButton;
        private readonly TextBlock _pairStatusText;
        private readonly Border _pairQrHost;
        private readonly Image _pairQrImage;
        private readonly TextBlock _pairQrText;
        private readonly Border _pairSasPanel;
        private readonly TextBlock _pairSasText;
        private readonly TextBlock _pairSasHint;
        private readonly Button _pairDeclineButton;
        private readonly Button _pairConfirmButton;
        private readonly TextBlock _pairErrorText;

        // Direct lab (debug-only supervised generated-file test)
        private sealed class DirectLabUi
        {
            internal Button ArmButton;
            internal Button ConfirmButton;
            internal Button DenyButton;
            internal Button AcceptButton;
            internal Button DeclineButton;
            internal Button CancelButton;
            internal TextBlock StateText;
            internal TextBlock SessionRoleText;
            internal TextBlock EvidenceText;
            internal TextBlock ConfirmDetails;
            internal TextBlock OfferText;
            internal TextBlock ProgressText;
            internal TextBlock ResultTitle;
            internal TextBlock ResultDetail;
            internal TextBlock TimingText;
            internal Border ConfirmPanel;
            internal Border OfferPanel;
            internal Border ResultPanel;
            internal StackPanel ProgressPanel;
            internal ProgressBar Progress;
            internal TextBox ReceiptBox;
            internal Button PickFileButton;
            internal Button PickFolderButton;
            internal Button ClearSelectionButton;
            internal TextBlock SelectionText;
            internal StackPanel SavePanel;
            internal Button SaveAsButton;
            internal TextBlock SaveAsText;
        }
        private readonly DirectLabUi _directLabUi;
        private DirectLabBridge _directLab;
        private long _directLabOfferToken;
        private DirectLabLocalSelection _directLabSelection;
        private string _directLabSelectionError;
        private string _directLabSavedPath;
        private string _directLabSaveMessage;
        private string _directLabSaveSessionId;

        // Test seams for the native pickers. Null uses the real Windows dialogs.
        internal Func<string[]> DirectLabFilePickerOverride { get; set; }
        internal Func<string> DirectLabFolderPickerOverride { get; set; }
        internal Func<string, string> DirectLabSavePickerOverride { get; set; }

        // Services and state
        private readonly DeviceStore _deviceStore;
        private readonly IWifiAddressSuggester _wifiSuggester;
        private readonly DispatcherTimer _progressTimer;
        private readonly PhaseProgressTracker _progress = new PhaseProgressTracker();
        private readonly object _pendingProgressGate = new object();
        private Stopwatch _transferClock;
        private readonly object _sessionStartGate = new object();
        private bool _sessionStarting;
        private TaskCompletionSource<bool> _wifiStartCompletion;
        private PendingProgress _pendingProgress;
        private int _progressDrainScheduled;
        private TransferStage _stage = TransferStage.None;
        private bool _finalizing;
        private string _lastAcceptedPeerIp;
        private string _selectedDeviceId;
        private bool _suppressTransportEvents;
        private bool _suppressAddressChange;
        private TransportKind _transport = TransportKind.Wifi;
        private RememberCandidate _rememberCandidate;
        private bool _advancedOpen;
        private bool _moreOptionsOpen;
        private AppearanceMode _appearance = AppearanceMode.Default;
        private bool _appearanceOpen;
        private bool _suppressAppearanceEvents;
        private Grid _appearanceLayer;
        private Grid _appearanceDismissLayer;
        private Border _appearancePopup;
        private TranslateTransform _appearancePopupTransform;
        private Button _appearanceButton;
        private RadioButton[] _appearanceOptions;
        private StatusKind? _lastStatusKind;
        private string _lastStatusTitle;
        private string _lastStatusDetail;
        private readonly IOfflineWifiDetector _offlineDetector;
        private bool _offlineDialogOpen;
        private bool _offlineMode;
        private OfflineWifiInfo _offlineInfo;
        // Verified in-subnet offline peer addresses learned from explicit offline QR pairing; this offline session only, never persisted.
        private readonly Dictionary<string, string> _offlinePeerAddresses = new Dictionary<string, string>(StringComparer.Ordinal);
        private bool _visibleToNearby;
        private bool _activeAdvertise;
        private bool _discovering;
        private bool _discoveryCancelled;
        private FtxSession _discoverySession;
        private readonly Dictionary<string, NearbyHint> _nearbyHints = new Dictionary<string, NearbyHint>(StringComparer.Ordinal);
        private readonly DispatcherTimer _offerTimer;
        private readonly DispatcherTimer _visibilityWatchTimer;
        private IWiFiBandDetector _wifiBandDetectorOverride;
        private IWiFiBandDetector _wifiBandDetector;
        private WiFiBandMetadata _wifiBandInfo = WiFiBandMetadata.Unknown;
        private bool _wifiBandLoaded;
        private bool _wifiInfoOpen;
        private int _wifiBandRefreshId;
        private CancellationTokenSource _directCheck;
        private CancellationTokenSource _wifiBandRefreshCts;
        private int _offerSecondsLeft;
        private bool _manualSelectionPreferred;
        private string _lastSelectedPin;
        private bool _quickReceiveActive;
        private bool _visibilityWindowActive;
        private bool _visibilityTimedOut;
        private Stopwatch _visibilityWatchClock;
        private double _visibilityWindowSeconds;
        private string _quickReceivePeerName;
        private const int NearbySearchUiTimeoutMs = 9000;
        private const double VisibilityWindowSecondsDefault = 600.0;
        private bool _offerPending;
        private bool _offerDecisionSent;
        private bool _offerDeclined;
        private bool _offerTimedOut;
        private bool _offerTaskbarFlashActive;
        private string _activePeerPin;
        private string[] _activeTrustedPins;
        private string _signedReceipt;
        private OwnedUsbMapping _usbMapping;
        private CancellationTokenSource _usbCloseCts;
        private string _usbCleanupWarning;
        private IUsbAdb _usbAdbOverride;

        private bool _pairOpen;
        private bool _pairingActive;
        private bool _pairPromptSeen;
        private bool _pairDecisionSent;
        private bool _pairUserDeclined;
        private int _pairRunId;
        private FtxSession _pairSession;

        private OperationKind _mode;
        private string _filePath;
        private bool _sendFolder;
        private string[] _extraFiles;
        private string _folderPath;
        private string _localFingerprint;
        private string _keyError;
        private bool _busy;
        private bool _identityBusy;
        private bool _cancelRequested;
        private bool _confirmOpen;
        private bool _confirmFriendly;
        private bool _suppressDetailsChange;
        private bool _keyOpen;
        private bool _closing;
        private bool _chooserHovered;
        private bool _chooserPressed;
        private bool _paperLiftHold;
        private bool? _animationsOverride;
        private TransferRequest _pendingRequest;
        private FtxSession _session;
        private FtxSession _identitySession;

        public MainWindow()
            : this(EnginePaths.ForCurrentUser())
        {
        }

        public MainWindow(EnginePaths paths)
            : this(paths, new WifiAddressSuggester())
        {
        }

        public MainWindow(EnginePaths paths, IWifiAddressSuggester wifiSuggester)
            : this(paths, wifiSuggester, null)
        {
        }

        public MainWindow(EnginePaths paths, IWifiAddressSuggester wifiSuggester, IOfflineWifiDetector offlineDetector)
        {
            if (paths == null) throw new ArgumentNullException("paths");
            if (wifiSuggester == null) throw new ArgumentNullException("wifiSuggester");
            _paths = paths;
            _wifiSuggester = wifiSuggester;
            _offlineDetector = offlineDetector ?? new OfflineWifiDetector();
            _deviceStore = new DeviceStore(paths);
            DeviceSelectionPreference selectionPreference = SelectionPreferences.Load(paths);
            _lastSelectedPin = selectionPreference.LastSelectedPin;
            _manualSelectionPreferred = selectionPreference.Manual;
            _appearance = AppearancePreferences.LoadMode(paths);
            _progressTimer = new DispatcherTimer(DispatcherPriority.Background);
            _progressTimer.Interval = TimeSpan.FromMilliseconds(200);
            _progressTimer.Tick += OnProgressTimerTick;
            _offerTimer = new DispatcherTimer(DispatcherPriority.Input);
            _offerTimer.Interval = TimeSpan.FromSeconds(1);
            _offerTimer.Tick += OnOfferTimerTick;
            _visibilityWatchTimer = new DispatcherTimer(DispatcherPriority.Background);
            _visibilityWatchTimer.Interval = TimeSpan.FromMilliseconds(250);
            _visibilityWatchTimer.Tick += OnVisibilityWatchTick;

            using (Stream stream = typeof(MainWindow).Assembly.GetManifestResourceStream(WindowXamlResource))
            {
                if (stream == null)
                {
                    throw new InvalidOperationException("The embedded FastShare interface resource is missing.");
                }
                XmlReaderSettings settings = new XmlReaderSettings();
                settings.DtdProcessing = DtdProcessing.Prohibit;
                settings.XmlResolver = null;
                using (XmlReader reader = XmlReader.Create(stream, settings))
                {
                    _root = (Grid)XamlReader.Load(reader);
                }
            }

            Title = "FastShare";
            Width = 920;
            Height = 740;
            MinWidth = 640;
            MinHeight = 420;
            FitToWorkAreaOnShow = true;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            UseLayoutRounding = true;
            SnapsToDevicePixels = true;
            Background = MakeBrush(0xF8, 0xF9, 0xF5);
            Content = _root;
            FontFamily = new FontFamily("Segoe UI Variable Text, Segoe UI");

            _myKeyButton = Find<Button>("MyKeyButton");
            _appearanceButton = Find<Button>("ColorBlindButton");
            _appearanceLayer = Find<Grid>("AppearanceLayer");
            _appearanceDismissLayer = Find<Grid>("AppearanceDismissLayer");
            _appearancePopup = Find<Border>("AppearancePopup");
            _appearancePopupTransform = Find<TranslateTransform>("AppearancePopupTransform");
            _appearanceOptions = new RadioButton[]
            {
                Find<RadioButton>("AppearanceDefaultOption"),
                Find<RadioButton>("AppearanceRedGreenOption"),
                Find<RadioButton>("AppearanceBlueYellowOption"),
                Find<RadioButton>("AppearanceHighContrastOption")
            };
            _modePanel = Find<Border>("ModePanel");
            _modeTrackGrid = Find<Grid>("ModeTrackGrid");
            _modePill = Find<Border>("ModePill");
            _modePillTransform = Find<TranslateTransform>("ModePillTransform");
            _sendModeButton = Find<RadioButton>("SendModeButton");
            _receiveModeButton = Find<RadioButton>("ReceiveModeButton");
            _sendArrowIcon = Find<System.Windows.Shapes.Path>("SendArrowIcon");
            _receiveArrowIcon = Find<System.Windows.Shapes.Path>("ReceiveArrowIcon");
            _mainScroll = Find<ScrollViewer>("MainScroll");
            _chooserCard = Find<Border>("ChooserCard");
            _chooserTileScale = Find<ScaleTransform>("ChooserTileScale");
            _chooserEmptyPanel = Find<StackPanel>("ChooserEmptyPanel");
            _emptyBackImage = Find<Image>("EmptyBackImage");
            _emptyPaperImage = Find<Image>("EmptyPaperImage");
            _emptyFrontImage = Find<Image>("EmptyFrontImage");
            _emptyPaperTransform = Find<TranslateTransform>("EmptyPaperTransform");
            _emptyTitleText = Find<TextBlock>("EmptyTitleText");
            _emptySubtitleText = Find<TextBlock>("EmptySubtitleText");
            _browseEmptyButton = Find<Button>("BrowseEmptyButton");
            _chooserSelectedPanel = Find<StackPanel>("ChooserSelectedPanel");
            _selectedBackImage = Find<Image>("SelectedBackImage");
            _selectedPaperImage = Find<Image>("SelectedPaperImage");
            _selectedFrontImage = Find<Image>("SelectedFrontImage");
            _selectedPaperTransform = Find<TranslateTransform>("SelectedPaperTransform");
            _selectedMetaLabel = Find<TextBlock>("SelectedMetaLabel");
            _selectedBaseNameText = Find<TextBlock>("SelectedBaseNameText");
            _selectedMetaText = Find<TextBlock>("SelectedMetaText");
            _changeSelectionButton = Find<Button>("ChangeSelectionButton");
            _removeSelectionButton = Find<Button>("RemoveSelectionButton");
            _chooserPrivacyNote = Find<TextBlock>("ChooserPrivacyNote");
            _stepOneTitleText = Find<TextBlock>("StepOneTitleText");
            _zipModeBadge = Find<Border>("ZipModeBadge");
            _dropCue = Find<Border>("DropCue");
            _formContent = Find<StackPanel>("FormContent");
            _formContentTransform = Find<TranslateTransform>("FormContentTransform");
            _formHeading = Find<TextBlock>("FormHeading");
            _wifiBandButton = Find<Button>("WiFiBandButton");
            _wifiBandText = Find<TextBlock>("WiFiBandText");
            _wifiBandWarning = Find<Border>("WiFiBandWarning");
            _wifiBandWarningTitle = Find<TextBlock>("WiFiBandWarningTitle");
            _wifiBandWarningActionText = Find<TextBlock>("WiFiBandWarningActionText");
            _wifiInfoLayer = Find<Grid>("WiFiInfoLayer");
            _wifiInfoDismissLayer = Find<Grid>("WiFiInfoDismissLayer");
            _wifiInfoPopup = Find<Border>("WiFiInfoPopup");
            _wifiInfoPopupTransform = Find<TranslateTransform>("WiFiInfoPopupTransform");
            _wifiInfoCloseButton = Find<Button>("WiFiInfoCloseButton");
            _wifiInfoModelText = Find<TextBlock>("WiFiInfoModelText");
            _wifiInfoActiveBandText = Find<TextBlock>("WiFiInfoActiveBandText");
            _wifiInfoSupportedBandsText = Find<TextBlock>("WiFiInfoSupportedBandsText");
            _wifiInfoP2pGoText = Find<TextBlock>("WiFiInfoP2pGoText");
            _sendFormPanel = Find<StackPanel>("SendFormPanel");
            _peerIpBox = Find<TextBox>("PeerIpBox");
            _sendPortBox = Find<TextBox>("SendPortBox");
            _localIpBox = Find<TextBox>("LocalIpBox");
            _receiveFormPanel = Find<StackPanel>("ReceiveFormPanel");
            _listenIpBox = Find<TextBox>("ListenIpBox");
            _listenPortBox = Find<TextBox>("ListenPortBox");
            _peerPinLabel = Find<TextBlock>("PeerPinLabel");
            _pinBox = Find<TextBox>("PinBox");
            _pastePinButton = Find<Button>("PastePinButton");
            _statusIconBadge = Find<Border>("StatusIconBadge");
            _statusGlyph = Find<System.Windows.Shapes.Path>("StatusGlyph");
            _successBurst = Find<Canvas>("SuccessBurst");
            _successCheckPath = Find<System.Windows.Shapes.Path>("SuccessCheckPath");
            _successCheckScale = Find<ScaleTransform>("SuccessCheckScale");
            _successGlint1 = Find<System.Windows.Shapes.Path>("SuccessGlint1");
            _successGlint1Scale = Find<ScaleTransform>("SuccessGlint1Scale");
            _successGlint2 = Find<System.Windows.Shapes.Path>("SuccessGlint2");
            _successGlint2Scale = Find<ScaleTransform>("SuccessGlint2Scale");
            _successGlint3 = Find<System.Windows.Shapes.Path>("SuccessGlint3");
            _successGlint3Scale = Find<ScaleTransform>("SuccessGlint3Scale");
            _statusTitle = Find<TextBlock>("StatusTitle");
            _statusDetail = Find<TextBlock>("StatusDetail");
            Find<Button>("ExportProof").Click += delegate {
                if (_signedReceipt == null) return;
                var picker = new Microsoft.Win32.SaveFileDialog { FileName = _signedReceipt,
                    Filter = "Signed FastShare receipt|*.fsreceipt", DefaultExt = ".fsreceipt" };
                if (picker.ShowDialog() != true) return;
                try { File.Copy(Path.Combine(_paths.IdentityDirectory, "receipts", _signedReceipt), picker.FileName, false); }
                catch (Exception) { MessageBox.Show(this, "Choose an unused filename in a writable folder."); }
            };
            Find<Button>("CopyReceipt").Click += delegate {
                try { Clipboard.SetText(_statusDetail.Text); }
                catch (System.Runtime.InteropServices.COMException) { MessageBox.Show(this, "Clipboard unavailable. Try again."); }
            };
            _transferProgress = Find<ProgressBar>("TransferProgress");
            Grid transferSceneHost = Find<Grid>("TransferSceneHost");
            _transferScene = new TransferScene();
            _transferScene.Width = 204;
            _transferScene.Height = 56;
            transferSceneHost.Children.Add(_transferScene);
            _transferPercentBig = Find<TextBlock>("TransferPercentBig");
            _cancelButton = Find<Button>("CancelButton");
            _primaryButton = Find<Button>("PrimaryButton");
            _keyOverlay = Find<Grid>("KeyOverlay");
            _keyScroll = Find<ScrollViewer>("KeyScroll");
            _keyCard = Find<Border>("KeyCard");
            _keyCardScale = Find<ScaleTransform>("KeyCardScale");
            _keyCloseButton = Find<Button>("KeyCloseButton");
            _keyEmptyPanel = Find<Border>("KeyEmptyPanel");
            _keyErrorText = Find<TextBlock>("KeyErrorText");
            _keyLoadButton = Find<Button>("KeyLoadButton");
            _keyLoadedPanel = Find<Border>("KeyLoadedPanel");
            _keyValueBox = Find<TextBox>("KeyValueBox");
            _keyCopyButton = Find<Button>("KeyCopyButton");
            _keyCopyNote = Find<TextBlock>("KeyCopyNote");
            _confirmOverlay = Find<Grid>("ConfirmOverlay");
            _confirmScroll = Find<ScrollViewer>("ConfirmScroll");
            _confirmCard = Find<Border>("ConfirmCard");
            _confirmCardScale = Find<ScaleTransform>("ConfirmCardScale");
            _confirmHeadline = Find<TextBlock>("ConfirmHeadline");
            _confirmIntro = Find<TextBlock>("ConfirmIntro");
            _confirmModeValue = Find<TextBlock>("ConfirmModeValue");
            _confirmAddressValue = Find<TextBlock>("ConfirmAddressValue");
            _confirmBehaviorValue = Find<TextBlock>("ConfirmBehaviorValue");
            _confirmPinValue = Find<TextBlock>("ConfirmPinValue");
            _confirmPathLabel = Find<TextBlock>("ConfirmPathLabel");
            _confirmPathValue = Find<TextBlock>("ConfirmPathValue");
            _confirmNotice = Find<TextBlock>("ConfirmNotice");
            _confirmCancelButton = Find<Button>("ConfirmCancelButton");
            _confirmApproveButton = Find<Button>("ConfirmApproveButton");
            _confirmFriendlyPanel = Find<Border>("ConfirmFriendlyPanel");
            _confirmFriendlyKindText = Find<TextBlock>("ConfirmFriendlyKindText");
            _confirmFriendlyPrimaryText = Find<TextBlock>("ConfirmFriendlyPrimaryText");
            _confirmFriendlyPathText = Find<TextBlock>("ConfirmFriendlyPathText");
            _confirmFriendlyTransportText = Find<TextBlock>("ConfirmFriendlyTransportText");
            _confirmConsentText = Find<TextBlock>("ConfirmConsentText");
            _confirmDetailsToggle = Find<ToggleButton>("ConfirmDetailsToggle");
            _confirmDetailsPanel = Find<StackPanel>("ConfirmDetailsPanel");

            _noRouterButton = Find<Button>("NoRouterButton");
            _offlineBar = Find<Border>("OfflineBar");
            _offlineBarTitle = Find<TextBlock>("OfflineBarTitle");
            _offlineBarDetail = Find<TextBlock>("OfflineBarDetail");
            _offlineExitButton = Find<Button>("OfflineExitButton");
            _offlineOverlay = Find<Grid>("OfflineOverlay");
            _offlineScroll = Find<ScrollViewer>("OfflineScroll");
            _offlineCard = Find<Border>("OfflineCard");
            _offlineCardScale = Find<ScaleTransform>("OfflineCardScale");
            _offlineCloseButton = Find<Button>("OfflineCloseButton");
            _offlineStatusText = Find<TextBlock>("OfflineStatusText");
            _offlineReadyPanel = Find<Border>("OfflineReadyPanel");
            _offlineReadyText = Find<TextBlock>("OfflineReadyText");
            _offlineUseButton = Find<Button>("OfflineUseButton");
            _offerOverlay = Find<Grid>("OfferOverlay");
            _offerScroll = Find<ScrollViewer>("OfferScroll");
            _offerCard = Find<Border>("OfferCard");
            _offerCardScale = Find<ScaleTransform>("OfferCardScale");
            _offerTitleText = Find<TextBlock>("OfferTitleText");
            _offerIntroText = Find<TextBlock>("OfferIntroText");
            _offerFromValue = Find<TextBlock>("OfferFromValue");
            _offerFileValue = Find<TextBlock>("OfferFileValue");
            _offerSizeValue = Find<TextBlock>("OfferSizeValue");
            _offerTimeoutText = Find<TextBlock>("OfferTimeoutText");
            _offerDeclineButton = Find<Button>("OfferDeclineButton");
            _offerAcceptButton = Find<Button>("OfferAcceptButton");
            _simplePanel = Find<StackPanel>("SimplePanel");
            _advancedPanel = Find<StackPanel>("AdvancedPanel");
            _advancedToggleButton = Find<Button>("AdvancedToggleButton");
            _simpleSendExtras = Find<StackPanel>("SimpleSendExtras");
            _nearbyLabel = Find<TextBlock>("NearbyLabel");
            _moreOptionsToggleButton = Find<ToggleButton>("MoreOptionsToggleButton");
            _moreOptionsPanel = Find<Border>("MoreOptionsPanel");
            _useZip = Find<CheckBox>("UseZip");
            _zipOptionPanel = Find<StackPanel>("ZipOptionPanel");
            _phoneTipTitle = Find<TextBlock>("PhoneTipTitleText");
            _phoneTipPanel = Find<Border>("PhoneTipPanel");
            _pairAnotherPhoneButton = Find<Button>("PairAnotherPhoneButton");
            _findNearbyButton = Find<Button>("FindNearbyButton");
            _nearbyStatusText = Find<TextBlock>("NearbyStatusText");
            _visibilityPanel = Find<StackPanel>("VisibilityPanel");
            _visibleCheckBox = Find<CheckBox>("VisibleCheckBox");
            _receiveNearbyPanel = Find<Border>("ReceiveNearbyPanel");
            _receiveNearbyButton = Find<Button>("ReceiveNearbyButton");
            _receiveNearbyHelperText = Find<TextBlock>("ReceiveNearbyHelperText");
            _receiveNearbyDestinationText = Find<TextBlock>("ReceiveNearbyDestinationText");
            _receiveNearbyVisibilityText = Find<TextBlock>("ReceiveNearbyVisibilityText");
            _deviceCardsPanel = Find<StackPanel>("DeviceCardsPanel");
            _simpleHintText = Find<TextBlock>("SimpleHintText");
            _emptyPairPanel = Find<Border>("EmptyPairPanel");
            _pairPhoneEmptyButton = Find<Button>("PairPhoneEmptyButton");
            _pairPhoneButton = Find<Button>("PairPhoneButton");
            _deviceChipsPanel = Find<WrapPanel>("DeviceChipsPanel");
            _transportPanel = Find<Border>("TransportPanel");
            _wifiTransportButton = Find<RadioButton>("WifiTransportButton");
            _directTransportButton = Find<RadioButton>("DirectTransportButton");
            _usbTransportButton = Find<RadioButton>("UsbTransportButton");
            _savedDeviceAddressPanel = Find<StackPanel>("SavedDeviceAddressPanel");
            _savedDevicePanel = Find<StackPanel>("SavedDevicePanel");
            _savedDeviceNameText = Find<TextBlock>("SavedDeviceNameText");
            _savedDeviceMetaText = Find<TextBlock>("SavedDeviceMetaText");
            _forgetDeviceButton = Find<Button>("ForgetDeviceButton");
            _savedDeviceAddressBox = Find<TextBox>("SavedDeviceAddressBox");
            _sendWifiPanel = Find<StackPanel>("SendWifiPanel");
            _receiverIpField = Find<StackPanel>("ReceiverIpField");
            _sendUsbPanel = Find<StackPanel>("SendUsbPanel");
            _sendDirectPanel = Find<StackPanel>("SendDirectPanel");
            _usbSendPhonePortBox = Find<TextBox>("UsbSendPhonePortBox");
            _receiveWifiPanel = Find<StackPanel>("ReceiveWifiPanel");
            _receiveUsbPanel = Find<StackPanel>("ReceiveUsbPanel");
            _receiveDirectPanel = Find<StackPanel>("ReceiveDirectPanel");
            _usbReceivePcPortBox = Find<TextBox>("UsbReceivePcPortBox");
            _usbReceivePhonePortBox = Find<TextBox>("UsbReceivePhonePortBox");
            _manualPinPanel = Find<StackPanel>("ManualPinPanel");
            _rememberPanel = Find<Border>("RememberPanel");
            _rememberTitleText = Find<TextBlock>("RememberTitleText");
            _rememberDetailText = Find<TextBlock>("RememberDetailText");
            _rememberNameBox = Find<TextBox>("RememberNameBox");
            _rememberNotNowButton = Find<Button>("RememberNotNowButton");
            _rememberSaveButton = Find<Button>("RememberSaveButton");
            _pairOverlay = Find<Grid>("PairOverlay");
            _pairScroll = Find<ScrollViewer>("PairScroll");
            _pairCard = Find<Border>("PairCard");
            _pairCardScale = Find<ScaleTransform>("PairCardScale");
            _pairCloseButton = Find<Button>("PairCloseButton");
            _pairLocalPanel = Find<StackPanel>("PairLocalPanel");
            _pairLocalIpBox = Find<TextBox>("PairLocalIpBox");
            _pairStartButton = Find<Button>("PairStartButton");
            _pairStatusText = Find<TextBlock>("PairStatusText");
            _pairQrHost = Find<Border>("PairQrHost");
            _pairQrImage = Find<Image>("PairQrImage");
            _pairQrText = Find<TextBlock>("PairQrText");
            _pairSasPanel = Find<Border>("PairSasPanel");
            _pairSasText = Find<TextBlock>("PairSasText");
            _pairSasHint = Find<TextBlock>("PairSasHint");
            _pairDeclineButton = Find<Button>("PairDeclineButton");
            _pairConfirmButton = Find<Button>("PairConfirmButton");
            _pairErrorText = Find<TextBlock>("PairErrorText");
            _directLabUi = new DirectLabUi
            {
                ArmButton = Find<Button>("DirectLabArmButton"),
                ConfirmButton = Find<Button>("DirectLabConfirmButton"),
                DenyButton = Find<Button>("DirectLabDenyButton"),
                AcceptButton = Find<Button>("DirectLabAcceptButton"),
                DeclineButton = Find<Button>("DirectLabDeclineButton"),
                CancelButton = Find<Button>("DirectLabCancelButton"),
                StateText = Find<TextBlock>("DirectLabStateText"),
                SessionRoleText = Find<TextBlock>("DirectLabSessionRoleText"),
                EvidenceText = Find<TextBlock>("DirectLabEvidenceText"),
                ConfirmDetails = Find<TextBlock>("DirectLabConfirmDetails"),
                OfferText = Find<TextBlock>("DirectLabOfferText"),
                ProgressText = Find<TextBlock>("DirectLabProgressText"),
                ResultTitle = Find<TextBlock>("DirectLabResultTitle"),
                ResultDetail = Find<TextBlock>("DirectLabResultDetail"),
                TimingText = Find<TextBlock>("DirectLabTimingText"),
                ConfirmPanel = Find<Border>("DirectLabConfirmPanel"),
                OfferPanel = Find<Border>("DirectLabOfferPanel"),
                ResultPanel = Find<Border>("DirectLabResultPanel"),
                ProgressPanel = Find<StackPanel>("DirectLabProgressPanel"),
                Progress = Find<ProgressBar>("DirectLabProgress"),
                ReceiptBox = Find<TextBox>("DirectLabReceiptBox"),
                PickFileButton = Find<Button>("DirectLabPickFileButton"),
                PickFolderButton = Find<Button>("DirectLabPickFolderButton"),
                ClearSelectionButton = Find<Button>("DirectLabClearSelectionButton"),
                SelectionText = Find<TextBlock>("DirectLabSelectionText"),
                SavePanel = Find<StackPanel>("DirectLabSavePanel"),
                SaveAsButton = Find<Button>("DirectLabSaveAsButton"),
                SaveAsText = Find<TextBlock>("DirectLabSaveAsText")
            };
            // A selection published by a previous process is never valid after a restart.
            DirectLabSelectionStore.Invalidate(_paths.AppDataRoot);
            _directLabUi.PickFileButton.Click += OnDirectLabPickFileClick;
            _directLabUi.PickFolderButton.Click += OnDirectLabPickFolderClick;
            _directLabUi.ClearSelectionButton.Click += OnDirectLabClearSelectionClick;
            _directLabUi.SaveAsButton.Click += OnDirectLabSaveAsClick;
            _directLabUi.ArmButton.Click += OnDirectLabArmClick;
            UpdateDirectLabSelectionUi(null);
            UpdateDirectLabSaveUi(null);
            _directLabUi.ConfirmButton.Click += delegate { if (_directLab != null) _directLab.ConfirmSession(); };
            _directLabUi.DenyButton.Click += delegate { if (_directLab != null) _directLab.DenySession(); };
            _directLabUi.AcceptButton.Click += delegate { if (_directLab != null) _directLab.AcceptOffer(_directLabOfferToken); };
            _directLabUi.DeclineButton.Click += delegate { if (_directLab != null) _directLab.DeclineOffer(_directLabOfferToken); };
            _directLabUi.CancelButton.Click += delegate { if (_directLab != null) _directLab.CancelSession(); };

            _sendModeButton.Checked += OnModeChecked;
            _receiveModeButton.Checked += OnModeChecked;
            _modeTrackGrid.SizeChanged += OnModeTrackSizeChanged;
            _myKeyButton.Click += OnMyKeyClick;
            _wifiBandButton.Click += OnWiFiBandClick;
            _wifiInfoDismissLayer.MouseLeftButtonDown += OnWiFiInfoDismissMouseDown;
            _wifiInfoCloseButton.Click += OnWiFiInfoCloseClick;
            Find<Button>("DirectSendButton").Click += OnDirectSend;
            Find<Button>("ChooseFastestButton").Click += OnChooseFastest;
            Find<Button>("DirectCheck").Click += async delegate {
                if (_closing || _busy) return;
                if (_directCheck != null) { _directCheck.Cancel(); return; }
                var button = Find<Button>("DirectCheck");
                var output = Find<TextBlock>("DirectCheckResult");
                using (var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(25)))
                {
                    _directCheck = cancel;
                    button.Content = "Cancel check";
                    output.Visibility = Visibility.Visible;
                    output.Text = "Keep FastShare in front while checking saved pairings and network stability…";
                    try
                    {
                        var result = await Task.Run(() => DirectReadiness.CheckAsync(cancel.Token));
                        if (!_closing) output.Text = result;
                    }
                    catch (OperationCanceledException) { output.Text = "Check cancelled or timed out."; }
                    catch (Exception) { output.Text = "Windows could not verify Wi-Fi Direct status."; }
                    finally { _directCheck = null; button.Content = "Check Wi-Fi Direct"; }
                }
            };
            Loaded += OnWindowLoadedWiFiBand;
            Activated += OnWindowActivatedWiFiBand;
            SizeChanged += OnWindowSizeChangedWiFiInfo;
            _pastePinButton.Click += OnPastePinClick;
            _browseEmptyButton.Click += OnBrowseEmptyClick;
            Find<Button>("BundleFolder").Click += delegate {
                if (!CanAcceptDroppedFileNow()) return;
                using (var picker = new System.Windows.Forms.FolderBrowserDialog {
                    Description = "Send all files in this folder and its subfolders, including hidden files.",
                    ShowNewFolderButton = false })
                {
                    if (picker.ShowDialog() == System.Windows.Forms.DialogResult.OK)
                        SelectFiles(new[] { picker.SelectedPath }, true);
                }
            };
            Find<Button>("BundleText").Click += delegate {
                if (!CanAcceptDroppedFileNow()) return;
                try {
                    string text = Clipboard.GetText();
                    if (string.IsNullOrWhiteSpace(text) || text.Length > 1000000) {
                        SetStatus(StatusKind.Error, "Paste text", "Copy 1 to 1,000,000 characters first.");
                        return;
                    }
                    if (MessageBox.Show(this, text.Substring(0, Math.Min(400, text.Length))
                        + (text.Length > 400 ? "…" : "") + "\n\nPrepare all " + text.Length + " characters as Note.txt?",
                        "Review clipboard text", MessageBoxButton.OKCancel) == MessageBoxResult.OK)
                        PrepareBundle(null, text);
                } catch (System.Runtime.InteropServices.COMException) {
                    SetStatus(StatusKind.Error, "Clipboard unavailable", "Try copying the text again.");
                }
            };
            _changeSelectionButton.Click += OnChangeSelectionClick;
            _removeSelectionButton.Click += OnRemoveSelectionClick;
            _primaryButton.Click += OnPrimaryClick;
            _cancelButton.Click += OnCancelClick;
            _keyCloseButton.Click += OnKeyCloseClick;
            _keyLoadButton.Click += OnKeyLoadClick;
            _keyCopyButton.Click += OnKeyCopyClick;
            _confirmCancelButton.Click += OnConfirmCancelClick;
            _confirmApproveButton.Click += OnConfirmApproveClick;
            _confirmDetailsToggle.Checked += OnConfirmDetailsChanged;
            _confirmDetailsToggle.Unchecked += OnConfirmDetailsChanged;
            _wifiTransportButton.Checked += OnTransportChecked;
            _directTransportButton.Checked += OnTransportChecked;
            _usbTransportButton.Checked += OnTransportChecked;
            _savedDeviceAddressBox.TextChanged += OnSavedDeviceAddressChanged;
            _forgetDeviceButton.Click += OnForgetDeviceClick;
            _pairPhoneButton.Click += OnPairPhoneClick;
            _pairAnotherPhoneButton.Click += OnPairPhoneClick;
            _pairCloseButton.Click += OnPairCloseClick;
            _pairStartButton.Click += OnPairStartClick;
            _pairConfirmButton.Click += OnPairConfirmClick;
            _pairDeclineButton.Click += OnPairDeclineClick;
            _rememberSaveButton.Click += OnRememberSaveClick;
            _rememberNotNowButton.Click += OnRememberNotNowClick;
            _advancedToggleButton.Click += OnAdvancedToggleClick;
            _moreOptionsToggleButton.Checked += OnMoreOptionsChanged;
            _moreOptionsToggleButton.Unchecked += OnMoreOptionsChanged;
            _useZip.Checked += OnZipOptionChanged;
            _useZip.Unchecked += OnZipOptionChanged;
            _findNearbyButton.Click += OnFindNearbyClick;
            _pairPhoneEmptyButton.Click += OnPairPhoneClick;
            _visibleCheckBox.Checked += OnVisibleToNearbyChanged;
            _visibleCheckBox.Unchecked += OnVisibleToNearbyChanged;
            _receiveNearbyButton.Click += OnReceiveNearbyClick;
            Find<Button>("QuickListen").Click += async delegate {
                if (!CanInteractWithForm() || _deviceStore.Devices.Count == 0) return;
                if (_mode != OperationKind.Receive) SelectMode(OperationKind.Receive);
                await ReceiveNearbyAsync(true);
            };
            _appearanceButton.Click += OnAppearanceButtonClick;
            _appearanceDismissLayer.MouseLeftButtonDown += OnAppearanceDismissMouseDown;
            for (int i = 0; i < _appearanceOptions.Length; i++)
            {
                _appearanceOptions[i].Checked += OnAppearanceOptionChecked;
                _appearanceOptions[i].Click += OnAppearanceOptionClick;
                _appearanceOptions[i].PreviewKeyDown += OnAppearanceOptionKeyDown;
            }
            _offerAcceptButton.Click += OnOfferAcceptClick;
            _offerDeclineButton.Click += OnOfferDeclineClick;
            _noRouterButton.Click += OnNoRouterClick;
            _offlineCloseButton.Click += OnOfflineCloseClick;
            _offlineUseButton.Click += OnOfflineUseClick;
            _offlineExitButton.Click += OnOfflineExitClick;
            PreviewKeyDown += OnPreviewKeyDown;

            _chooserCard.MouseEnter += OnChooserMouseEnter;
            _chooserCard.MouseLeave += OnChooserMouseLeave;
            _chooserCard.PreviewMouseLeftButtonDown += OnChooserPreviewMouseLeftDown;
            _chooserCard.PreviewMouseLeftButtonUp += OnChooserPreviewMouseLeftUp;
            _chooserCard.LostMouseCapture += OnChooserLostMouseCapture;
            _chooserCard.DragEnter += OnChooserDragOver;
            _chooserCard.DragOver += OnChooserDragOver;
            _chooserCard.DragLeave += OnChooserDragLeave;
            _chooserCard.Drop += OnChooserDrop;

            // The chooser tile handles its own .975 press response; modal buttons stay restrained.
            AttachPressResponse(_myKeyButton);
            AttachPressResponse(_appearanceButton);
            AttachPressResponse(_wifiBandButton);
            AttachPressResponse(_wifiInfoCloseButton);
            AttachPressResponse(_pastePinButton);
            AttachPressResponse(_primaryButton);
            AttachPressResponse(_cancelButton);
            AttachPressResponse(_keyCloseButton);
            AttachPressResponse(_keyLoadButton);
            AttachPressResponse(_keyCopyButton);
            AttachPressResponse(_confirmCancelButton);
            AttachPressResponse(_confirmApproveButton);
            AttachPressResponse(_confirmDetailsToggle);
            AttachPressResponse(_pairPhoneButton);
            AttachPressResponse(_pairAnotherPhoneButton);
            AttachPressResponse(_forgetDeviceButton);
            AttachPressResponse(_pairCloseButton);
            AttachPressResponse(_pairStartButton);
            AttachPressResponse(_pairDeclineButton);
            AttachPressResponse(_pairConfirmButton);
            AttachPressResponse(_rememberSaveButton);
            AttachPressResponse(_rememberNotNowButton);
            AttachPressResponse(_wifiTransportButton);
            AttachPressResponse(_directTransportButton);
            AttachPressResponse(_usbTransportButton);
            AttachPressResponse(_advancedToggleButton);
            AttachPressResponse(_moreOptionsToggleButton);
            AttachPressResponse(_findNearbyButton);
            AttachPressResponse(_receiveNearbyButton);
            AttachPressResponse(_pairPhoneEmptyButton);
            AttachPressResponse(_offerAcceptButton);
            AttachPressResponse(_offerDeclineButton);
            AttachPressResponse(_noRouterButton);
            AttachPressResponse(_offlineCloseButton);
            AttachPressResponse(_offlineUseButton);
            AttachPressResponse(_offlineExitButton);

            _mode = (OperationKind)(-1);
            _selectedDeviceId = ResolveInitialSelection();
            ApplyMode(OperationKind.Send, false);
            RefreshDeviceChips();
            ApplyDeviceSelection();
            ApplyTransportUi(false);
            ApplyWifiSuggestion();
            UpdateRememberUi();
            UpdatePairUi();
            UpdateOfferUi();
            UpdateSimpleVisibility();
            UpdatePrimaryAction();
            SetStatus(StatusKind.Idle, "Ready", "");
            UpdateWiFiBandUi();
            SyncAppearanceOptions();
            ApplyAppearanceUi(false);
            if (_appearance != AppearanceMode.Default)
            {
                // Re-apply once the tree is loaded so every dynamic resource listener has resolved.
                Loaded += OnWindowLoadedAppearance;
            }
        }

        private void OnWindowLoadedAppearance(object sender, RoutedEventArgs e)
        {
            Loaded -= OnWindowLoadedAppearance;
            if (_appearance != AppearanceMode.Default && !_closing) ApplyAppearanceUi(false);
        }

        public FrameworkElement RootVisual
        {
            get { return _root; }
        }

        public bool IsBusy
        {
            get { return _busy; }
        }

        public bool IsConfirmationOpen
        {
            get { return _confirmOpen; }
        }

        public bool IsKeyOpen
        {
            get { return _keyOpen; }
        }

        /// <summary>True when the current review shows the friendly saved-phone summary with collapsed connection details.</summary>
        public bool IsFriendlyConfirmation
        {
            get { return _confirmFriendly; }
        }

        public OperationKind CurrentMode
        {
            get { return _mode; }
        }

        public bool FitToWorkAreaOnShow { get; set; }

        public DeviceStore DeviceStore
        {
            get { return _deviceStore; }
        }

        public string SelectedDeviceId
        {
            get { return _selectedDeviceId; }
        }

        public bool IsPairOpen
        {
            get { return _pairOpen; }
        }

        public bool IsRememberOfferVisible
        {
            get { return _rememberPanel.Visibility == Visibility.Visible; }
        }

        public TransportKind CurrentTransport
        {
            get { return _transport; }
        }

        /// <summary>Test seams only: substitute a local helper executable (never a network peer) and a mock ADB.</summary>
        internal string EnginePathOverride { get; set; }

        /// <summary>Test seam: inject a fake native direct-command client for the debug Direct lab.</summary>
        internal IDirectNativeClient DirectLabNativeOverride { get; set; }

        /// <summary>Test seam: inject fake foreground/route evidence for the debug Direct lab.</summary>
        internal IDirectEvidenceSource DirectLabEvidenceOverride { get; set; }

        /// <summary>Test seam: shorten Direct lab timers in offline tests.</summary>
        internal DirectLabTimings DirectLabTimingsOverride { get; set; }

        internal DirectLabBridge DirectLabBridge { get { return _directLab; } }

        internal bool DirectLabArmed { get { return _directLab != null && _directLab.Armed; } }

        internal IUsbAdb UsbAdbOverride
        {
            get { return _usbAdbOverride; }
            set { _usbAdbOverride = value; }
        }

        internal double? StallThresholdOverride { get; set; }

        /// <summary>Test seam: isolate the quick-receive default folder under a temporary Downloads root.</summary>
        internal string DefaultDownloadsRootOverride { get; set; }

        /// <summary>Test seam: shorten the visibility lifetime for timeout tests (default 600 seconds = 10 minutes).</summary>
        internal double? VisibilityWindowSecondsOverride { get; set; }

        /// <summary>Test seam: shorten the hard UI cap for nearby discovery (default 9000 ms; engine search is 6 s).</summary>
        internal int? NearbyDiscoveryUiTimeoutMsOverride { get; set; }

        /// <summary>Test seam: inject trustworthy Wi-Fi band metadata without running netsh.</summary>
        internal IWiFiBandDetector WiFiBandDetectorOverride
        {
            get { return _wifiBandDetectorOverride; }
            set { _wifiBandDetectorOverride = value; }
        }

        internal WiFiBandMetadata WiFiBandInfo { get { return _wifiBandInfo; } }
        internal bool IsWiFiBandLoaded { get { return _wifiBandLoaded; } }
        internal bool IsWiFiInfoPopupOpen { get { return _wifiInfoOpen; } }
        internal bool IsReceiveNearbyActive { get { return _quickReceiveActive; } }
        internal bool IsVisibilityWindowActive { get { return _visibilityWindowActive; } }
        internal bool IsAdvertiseActive { get { return _activeAdvertise; } }
        internal double QuickReceiveSecondsRemaining
        {
            get
            {
                if (!_visibilityWindowActive || _visibilityWatchClock == null) return 0.0;
                return Math.Max(0.0, _visibilityWindowSeconds - _visibilityWatchClock.Elapsed.TotalSeconds);
            }
        }
        internal string DefaultReceiveDestination { get { return ResolveDefaultReceiveDestination(); } }

        /// <summary>Test seams: shorten the mandatory offer decision timeout and supply a subnet mask for synthetic local IPs.</summary>
        internal double? OfferDecisionSecondsOverride { get; set; }

        /// <summary>Test seams: observe or substitute the one-time offer window activate and taskbar flash without touching the desktop.</summary>
        internal int OfferWindowActivateAttempts { get; private set; }
        internal int OfferWindowFlashAttempts { get; private set; }
        internal Func<bool> OfferActivateOverride { get; set; }
        internal Func<bool> OfferFlashOverride { get; set; }

        /// <summary>Test seam: inject local NIC snapshots for Offline Wi-Fi detection (no real network is touched).</summary>
        internal IOfflineWifiDetector OfflineDetectorOverride { get; set; }
        public bool IsColorBlindMode { get { return _appearance != AppearanceMode.Default; } }
        public AppearanceMode AppearanceMode { get { return _appearance; } }
        public bool IsAppearancePopupOpen { get { return _appearanceOpen; } }
        public bool IsOfflineMode { get { return _offlineMode; } }
        public bool IsOfflineDialogOpen { get { return _offlineDialogOpen; } }
        public OfflineWifiInfo OfflineInfo { get { return _offlineInfo; } }
        public int OfflineSessionHintCount { get { return _offlinePeerAddresses.Count; } }
        internal string NearbyMaskOverride { get; set; }

        public bool AdvancedExpanded { get { return _advancedOpen; } }
        public bool IsDiscovering { get { return _discovering; } }
        public bool IsOfferOpen { get { return _offerPending; } }
        public int NearbyHintCount { get { return _nearbyHints.Count; } }

        /// <summary>Shows or hides the complete technical/manual fallback without changing any state.</summary>
        public void SetAdvancedExpanded(bool expanded)
        {
            if (_advancedOpen == expanded) return;
            _advancedOpen = expanded;
            if (expanded)
            {
                // Keep the More options shelf open: it holds the matching "Hide advanced" action and route/ZIP choices.
                RefreshDeviceChips();
                ApplyDeviceSelection();
            }
            UpdateSimpleVisibility();
            UpdatePrimaryAction();
        }

        /// <summary>
        /// Null follows the Windows reduced-motion preference (SystemParameters.ClientAreaAnimation).
        /// Tests set true/false to exercise animated and reduced-motion behavior offline.
        /// </summary>
        internal bool? AnimationsOverride
        {
            get { return _animationsOverride; }
            set { _animationsOverride = value; }
        }

        public bool AnimationsEnabled
        {
            get { return _animationsOverride ?? SystemParameters.ClientAreaAnimation; }
        }

        protected override void OnSourceInitialized(EventArgs e)
        {
            base.OnSourceInitialized(e);
            if (!FitToWorkAreaOnShow) return;
            try
            {
                // SystemParameters.WorkArea and VisualTreeHelper.GetDpi are not DPI-scaled
                // consistently this early in .NET Framework startup, so read the physical
                // monitor work area and this HWND's DPI, then convert to WPF device-independent units.
                IntPtr handle = new WindowInteropHelper(this).Handle;
                System.Drawing.Rectangle work = System.Windows.Forms.Screen.PrimaryScreen.WorkingArea;
                double scaleX = 1.0;
                double scaleY = 1.0;
                try
                {
                    uint windowDpi = GetDpiForWindow(handle);
                    if (windowDpi >= 96) scaleX = scaleY = windowDpi / 96.0;
                }
                catch (EntryPointNotFoundException)
                {
                }
                if (scaleX <= 1.0)
                {
                    try
                    {
                        using (System.Drawing.Graphics graphics = System.Drawing.Graphics.FromHwnd(handle))
                        {
                            if (graphics.DpiX >= 96 && graphics.DpiY >= 96)
                            {
                                scaleX = graphics.DpiX / 96.0;
                                scaleY = graphics.DpiY / 96.0;
                            }
                        }
                    }
                    catch (Exception)
                    {
                    }
                }
                double availableWidth = work.Width / scaleX;
                double availableHeight = work.Height / scaleY;
                if (availableWidth < 320.0 || availableHeight < 240.0) return;

                MinWidth = Math.Min(640.0, Math.Max(480.0, availableWidth - 8.0));
                MinHeight = Math.Min(420.0, Math.Max(360.0, availableHeight - 8.0));
                Width = Math.Min(920.0, Math.Max(MinWidth, availableWidth - 16.0));
                Height = Math.Min(740.0, Math.Max(MinHeight, availableHeight - 16.0));
                WindowStartupLocation = WindowStartupLocation.Manual;
                Left = work.Left / scaleX + Math.Max(0.0, (availableWidth - Width) / 2.0);
                Top = work.Top / scaleY + Math.Max(0.0, (availableHeight - Height) / 2.0);
            }
            catch (Exception)
            {
            }
        }

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern uint GetDpiForWindow(IntPtr hwnd);

        private T Find<T>(string name) where T : class
        {
            T element = _root.FindName(name) as T;
            if (element == null)
            {
                throw new InvalidOperationException("The interface element '" + name + "' is missing.");
            }
            return element;
        }

        private ThemePalette CurrentPalette { get { return ColorBlindTheme.GetPalette(_appearance); } }
        private bool IsAccessibleAppearance { get { return _appearance != AppearanceMode.Default; } }

        private static SolidColorBrush PaletteBrush(Color color)
        {
            SolidColorBrush brush = new SolidColorBrush(color);
            brush.Freeze();
            return brush;
        }

        private static SolidColorBrush MakeBrush(byte red, byte green, byte blue)
        {
            SolidColorBrush brush = new SolidColorBrush(Color.FromRgb(red, green, blue));
            brush.Freeze();
            return brush;
        }

        private bool CanInteractWithForm()
        {
            return _bundleCancel == null && !_busy && !_identityBusy && !_confirmOpen && !_keyOpen && !_pairOpen && !_discovering && !_offerPending && !_offlineDialogOpen && !_closing;
        }

        public void SelectMode(OperationKind mode)
        {
            if (!CanInteractWithForm()) return;
            if (mode == OperationKind.Receive)
            {
                if (_receiveModeButton.IsChecked != true) _receiveModeButton.IsChecked = true;
                else ApplyMode(OperationKind.Receive, false);
            }
            else
            {
                if (_sendModeButton.IsChecked != true) _sendModeButton.IsChecked = true;
                else ApplyMode(OperationKind.Send, false);
            }
            if (_mode != mode) ApplyMode(mode, false);
        }

        private void OnModeChecked(object sender, RoutedEventArgs e)
        {
            OperationKind mode = ReferenceEquals(sender, _receiveModeButton) ? OperationKind.Receive : OperationKind.Send;
            ApplyMode(mode, true);
        }

        private void ApplyMode(OperationKind mode, bool fromUser)
        {
            bool initialized = _mode != (OperationKind)(-1);
            bool changed = _mode != mode;
            if (changed)
            {
                if (_confirmOpen) DismissConfirmation();
                if (_keyOpen) CloseKey();
                CollapseMoreOptions();
                _mode = mode;
                _pendingRequest = null;
                // Manual fingerprint text is deliberately preserved across Send/Receive switches.
                ClearRememberOffer();
                RestoreSelectionForMode();
            }

            bool send = _mode == OperationKind.Send;
            _sendFormPanel.Visibility = send ? Visibility.Visible : Visibility.Collapsed;
            _receiveFormPanel.Visibility = send ? Visibility.Collapsed : Visibility.Visible;
            _formHeading.Text = send ? "Send to" : "Receive from";
            _peerPinLabel.Text = send ? "Receiver fingerprint" : "Sender fingerprint";
            _primaryButton.Content = send ? "Review send" : "Review receive";
            _chooserPrivacyNote.Text = send
                ? "Nothing leaves this PC until you press Send."
                : "Nothing is saved until you accept.";
            ApplyModeIndicatorColors();

            ApplyFolderArtwork();

            UpdateChooserState();
            ApplyTransportUi(false);
            ApplyWifiSuggestion();
            ApplyDeviceSelection();
            UpdateSimpleVisibility();
            UpdatePrimaryAction();
            UpdateReceiveNearbyUi();
            if (changed && initialized)
            {
                UpdateModePill(true);
                AnimateFormChange();
                SetStatus(StatusKind.Idle, "Ready", "");
            }
            else if (!initialized)
            {
                Motion.SetFinal(_formContent, UIElement.OpacityProperty, 1.0);
                Motion.SetFinal(_formContentTransform, TranslateTransform.YProperty, 0.0);
            }
            UpdateInteractionState();
            if (changed && initialized && fromUser && _transport == TransportKind.Direct && _mode == OperationKind.Receive)
            {
                // Explicitly switching to Receive with Wi-Fi Direct already chosen follows the same safe auto-start rule.
                _ = TryAutoStartDirectReceiveAsync();
            }
        }

        // ---- Devices, connection choice, address edits, remember prompt ----------------

        private string ResolveEnginePath()
        {
            return EnginePathOverride ?? EngineLocator.Resolve();
        }

        private static string DeviceChipMeta(DeviceProfile device)
        {
            return (device.Paired ? "Paired" : "Remembered") + " \u00b7 " + (string.IsNullOrEmpty(device.Address) ? "No address yet" : device.Address);
        }

        private RadioButton CreateDeviceChip(string deviceId, string name, string meta)
        {
            RadioButton chip = new RadioButton();
            chip.Style = _root.TryFindResource("DeviceChip") as Style;
            chip.Tag = deviceId ?? string.Empty;
            chip.ToolTip = name + " \u2014 " + meta;
            StackPanel content = new StackPanel();
            content.Orientation = Orientation.Horizontal;
            content.VerticalAlignment = VerticalAlignment.Center;
            TextBlock nameText = new TextBlock();
            nameText.Text = name;
            nameText.FontWeight = FontWeights.SemiBold;
            nameText.FontSize = 13;
            ThemePalette chipPalette = CurrentPalette;
            bool accessibleChip = IsAccessibleAppearance;
            nameText.Foreground = accessibleChip ? PaletteBrush(chipPalette.Ink) : MakeBrush(0x10, 0x1B, 0x38);
            nameText.TextTrimming = TextTrimming.CharacterEllipsis;
            nameText.VerticalAlignment = VerticalAlignment.Center;
            TextBlock metaText = new TextBlock();
            metaText.Text = meta;
            metaText.FontSize = 11.5;
            metaText.Foreground = accessibleChip ? PaletteBrush(chipPalette.Secondary) : MakeBrush(0x53, 0x63, 0x80);
            metaText.Margin = new Thickness(6, 0, 0, 0);
            metaText.TextTrimming = TextTrimming.CharacterEllipsis;
            metaText.VerticalAlignment = VerticalAlignment.Center;
            metaText.MaxWidth = 112;
            content.Children.Add(nameText);
            content.Children.Add(metaText);
            chip.Content = content;
            AutomationProperties.SetName(chip, (deviceId == null ? "Manual pin" : "Saved device " + name) + ", " + meta);
            AutomationProperties.SetAutomationId(chip, deviceId == null ? "DeviceChip_Manual" : "DeviceChip_" + deviceId);
            chip.Checked += OnDeviceChipChecked;
            return chip;
        }

        private void RefreshDeviceChips()
        {
            if (_selectedDeviceId != null && _deviceStore.Find(_selectedDeviceId) == null) _selectedDeviceId = null;
            bool previousSuppress = _suppressTransportEvents;
            _suppressTransportEvents = true;
            try
            {
                _deviceChipsPanel.Children.Clear();
                bool manualSelected = string.IsNullOrEmpty(_selectedDeviceId);
                bool markSelection = _appearance != AppearanceMode.Default;
                RadioButton manual = CreateDeviceChip(null, markSelection && manualSelected ? "\u2713 Manual pin \u00b7 selected" : "Manual pin", "Type or paste below");
                manual.GroupName = "SavedDeviceChoice";
                manual.IsChecked = string.IsNullOrEmpty(_selectedDeviceId);
                _deviceChipsPanel.Children.Add(manual);
                foreach (DeviceProfile device in _deviceStore.Devices)
                {
                    string chipName = markSelection && string.Equals(device.Id, _selectedDeviceId, StringComparison.Ordinal) ? "\u2713 " + device.Name + " \u00b7 selected" : device.Name;
                    RadioButton chip = CreateDeviceChip(device.Id, chipName, DeviceChipMeta(device));
                    chip.GroupName = "SavedDeviceChoice";
                    chip.IsChecked = string.Equals(device.Id, _selectedDeviceId, StringComparison.Ordinal);
                    _deviceChipsPanel.Children.Add(chip);
                }
            }
            finally
            {
                _suppressTransportEvents = previousSuppress;
            }
            RefreshDeviceCards();
        }

        private void UpdateDeviceChipMeta(DeviceProfile device)
        {
            foreach (UIElement child in _deviceChipsPanel.Children)
            {
                RadioButton chip = child as RadioButton;
                if (chip == null) continue;
                if (!string.Equals(chip.Tag as string, device.Id, StringComparison.Ordinal)) continue;
                StackPanel content = chip.Content as StackPanel;
                if (content == null || content.Children.Count < 2) continue;
                TextBlock meta = content.Children[1] as TextBlock;
                if (meta != null) meta.Text = DeviceChipMeta(device);
                chip.ToolTip = device.Name + " \u2014 " + DeviceChipMeta(device);
            }
        }

        private void OnDeviceChipChecked(object sender, RoutedEventArgs e)
        {
            if (_suppressTransportEvents) return;
            if (!CanInteractWithForm())
            {
                RefreshDeviceChips();
                return;
            }
            RadioButton chip = sender as RadioButton;
            if (chip == null) return;
            string id = chip.Tag as string;
            string next = string.IsNullOrEmpty(id) ? null : id;
            if (string.Equals(next, _selectedDeviceId, StringComparison.Ordinal)) return;
            _selectedDeviceId = next;
            DeviceProfile chosen = next == null ? null : _deviceStore.Find(next);
            if (chosen != null) PersistSavedSelection(chosen.Pin);
            else PersistManualSelection();
            ClearRememberOffer();
            // Fingerprint text is preserved; it only applies while Manual pin is selected.
            ApplyDeviceSelection();
            UpdateSimpleVisibility();
            SetStatus(StatusKind.Idle, "Ready", "");
        }

        /// <summary>Programmatic device selection (used after pairing, remembering, and by tests).</summary>
        public bool SelectDevice(string deviceId)
        {
            if (!CanInteractWithForm()) return false;
            string next = string.IsNullOrEmpty(deviceId) ? null : deviceId;
            DeviceProfile chosen = next == null ? null : _deviceStore.Find(next);
            if (next != null && chosen == null) return false;
            _selectedDeviceId = next;
            if (chosen != null) PersistSavedSelection(chosen.Pin);
            else PersistManualSelection();
            ClearRememberOffer();
            RefreshDeviceChips();
            ApplyDeviceSelection();
            return true;
        }

        private string ResolveInitialSelection()
        {
            if (_manualSelectionPreferred) return null;
            if (_deviceStore.Devices.Count == 1)
            {
                _lastSelectedPin = _deviceStore.Devices[0].Pin;
                return _deviceStore.Devices[0].Id;
            }
            if (!string.IsNullOrEmpty(_lastSelectedPin))
            {
                DeviceProfile savedByPin = _deviceStore.FindByPin(_lastSelectedPin);
                if (savedByPin != null) return savedByPin.Id;
            }
            return null;
        }

        /// <summary>
        /// Restores the sole saved phone, or the last explicitly selected saved phone matched by pin,
        /// when entering Send/Receive. Never replaces an active manual entry or an explicit manual choice.
        /// </summary>
        private void RestoreSelectionForMode()
        {
            if (_deviceStore.Find(_selectedDeviceId) != null) return;
            _selectedDeviceId = null;
            if (_manualSelectionPreferred) return;
            if (!string.IsNullOrWhiteSpace(_pinBox.Text)) return;
            if (_deviceStore.Devices.Count == 1)
            {
                _selectedDeviceId = _deviceStore.Devices[0].Id;
                _lastSelectedPin = _deviceStore.Devices[0].Pin;
                return;
            }
            if (!string.IsNullOrEmpty(_lastSelectedPin))
            {
                DeviceProfile savedByPin = _deviceStore.FindByPin(_lastSelectedPin);
                if (savedByPin != null) _selectedDeviceId = savedByPin.Id;
            }
        }

        private void SaveSelectionPreference()
        {
            SelectionPreferences.Save(_paths, new DeviceSelectionPreference
            {
                LastSelectedPin = _manualSelectionPreferred ? null : _lastSelectedPin,
                Manual = _manualSelectionPreferred,
                ExplicitSelection = true
            });
        }

        private void PersistSavedSelection(string pin)
        {
            _manualSelectionPreferred = false;
            _lastSelectedPin = pin ?? string.Empty;
            SaveSelectionPreference();
        }

        private void PersistManualSelection()
        {
            _manualSelectionPreferred = true;
            _lastSelectedPin = string.Empty;
            SaveSelectionPreference();
        }

        private void ApplyDeviceSelection()
        {
            DeviceProfile device = _deviceStore.Find(_selectedDeviceId);
            if (_selectedDeviceId != null && device == null) _selectedDeviceId = null;
            bool saved = device != null;
            _manualPinPanel.Visibility = (_transport == TransportKind.Direct || saved) ? Visibility.Collapsed : Visibility.Visible;
            _savedDevicePanel.Visibility = saved ? Visibility.Visible : Visibility.Collapsed;
            _suppressAddressChange = true;
            try
            {
                if (saved)
                {
                    _savedDeviceNameText.Text = device.Name;
                    NearbyHint hint = NearbyHintFor(device);
                    _savedDeviceMetaText.Text = hint != null
                        ? "Seen nearby \u00b7 using the refreshed address for Wi-Fi sends (not saved). Fingerprint saved; the manual pin stays hidden."
                        : (device.Paired ? "Paired and trusted" : "Remembered after a verified transfer") + " \u00b7 Fingerprint saved. The manual pin stays hidden.";
                    if (_offlineMode) _savedDeviceMetaText.Text = "Offline Wi-Fi \u00b7 saved fingerprint for this phone; its address is only used if it lies inside this phone network\u2019s subnet. " + _savedDeviceMetaText.Text;
                    _savedDeviceAddressBox.Text = device.Address ?? string.Empty;
                    AutomationProperties.SetName(_savedDeviceAddressBox, "Address for " + device.Name);
                }
                else
                {
                    _savedDeviceNameText.Text = string.Empty;
                    _savedDeviceMetaText.Text = string.Empty;
                    _savedDeviceAddressBox.Text = string.Empty;
                }
            }
            finally
            {
                _suppressAddressChange = false;
            }
            ApplyTransportUi(false);
            UpdateRememberUi();
            UpdatePrimaryAction();
        }

        private void OnTransportChecked(object sender, RoutedEventArgs e)
        {
            if (_suppressTransportEvents) return;
            if (!CanInteractWithForm())
            {
                ApplyTransportUi(false);
                return;
            }
            TransportKind next = ReferenceEquals(sender, _usbTransportButton) ? TransportKind.Usb
                : ReferenceEquals(sender, _directTransportButton) ? TransportKind.Direct : TransportKind.Wifi;
            if (next == _transport) return;
            if (_offlineMode && next != TransportKind.Wifi)
            {
                // Offline Wi-Fi is Wi-Fi only; never auto-switch. Put the radio back and explain.
                ApplyTransportUi(false);
                SetStatus(StatusKind.Idle, "Offline Wi-Fi", "USB and Wi-Fi Direct are not used while Offline Wi-Fi is active. Choose Exit above to leave offline mode first.");
                return;
            }
            _transport = next;
            // Choosing a transport is only a mode choice. adb / Wi-Fi Direct only run on an explicit send or receive.
            ApplyTransportUi(true);
            SetStatus(StatusKind.Idle, "Ready", "");
            if (next == TransportKind.Direct && _mode == OperationKind.Receive)
            {
                // Explicit Direct receive selection with one saved phone: auto-start only when the
                // paired OS peer is unambiguous and safe; otherwise the named Receive button waits.
                _ = TryAutoStartDirectReceiveAsync();
            }
        }

        private void ApplyTransportUi(bool fromUser)
        {
            if (_transportPanel == null) return;
            if (fromUser)
            {
                CollapseMoreOptions();
                ClearRememberOffer();
            }
            _suppressTransportEvents = true;
            try
            {
                _wifiTransportButton.IsChecked = _transport == TransportKind.Wifi;
                _directTransportButton.IsChecked = _transport == TransportKind.Direct;
                _usbTransportButton.IsChecked = _transport == TransportKind.Usb;
            }
            finally
            {
                _suppressTransportEvents = false;
            }
            bool usbSelected = _transport == TransportKind.Usb;
            bool directSelected = _transport == TransportKind.Direct;
            bool wifiSelected = _transport == TransportKind.Wifi;
            bool send = _mode == OperationKind.Send;
            bool saved = _deviceStore.Find(_selectedDeviceId) != null;
            _sendWifiPanel.Visibility = wifiSelected ? Visibility.Visible : Visibility.Collapsed;
            _sendUsbPanel.Visibility = usbSelected ? Visibility.Visible : Visibility.Collapsed;
            _sendDirectPanel.Visibility = directSelected ? Visibility.Visible : Visibility.Collapsed;
            _receiveWifiPanel.Visibility = wifiSelected ? Visibility.Visible : Visibility.Collapsed;
            _receiveUsbPanel.Visibility = usbSelected ? Visibility.Visible : Visibility.Collapsed;
            _receiveDirectPanel.Visibility = directSelected ? Visibility.Visible : Visibility.Collapsed;
            _receiverIpField.Visibility = (send && wifiSelected && !saved) ? Visibility.Visible : Visibility.Collapsed;
            if (_savedDeviceAddressPanel != null) _savedDeviceAddressPanel.Visibility = directSelected ? Visibility.Collapsed : Visibility.Visible;
            if (_manualPinPanel != null) _manualPinPanel.Visibility = directSelected ? Visibility.Collapsed : (saved ? Visibility.Collapsed : Visibility.Visible);
            if (directSelected && !send && string.IsNullOrWhiteSpace(_folderPath))
            {
                // Direct Receive saves to Downloads\FastShare by default; no folder prompt is required.
                _folderPath = ResolveDefaultReceiveDestination();
                UpdateChooserState();
            }
            _chooserPrivacyNote.Text = send
                ? "Nothing leaves this PC until you press Send."
                : "Nothing is saved until you accept.";
            if (_stepOneTitleText != null) _stepOneTitleText.Text = send ? "Choose a file" : "Choose a folder";
            _sendFormPanel.Visibility = send ? Visibility.Visible : Visibility.Collapsed;
            _receiveFormPanel.Visibility = send ? Visibility.Collapsed : Visibility.Visible;
            UpdateSimpleVisibility();
            RefreshDeviceCards();
            UpdatePrimaryAction();
        }

        // ---- Appearance: color-blind accessible mode ------------------------------------

        private void ApplyFolderArtwork()
        {
            string suffix = ColorBlindTheme.ArtworkSuffix(_appearance);
            bool send = _mode == OperationKind.Send;
            ImageSource back = _root.TryFindResource("FolderBackArt" + suffix) as ImageSource;
            ImageSource paper = _root.TryFindResource("FolderPaperArt" + suffix) as ImageSource;
            ImageSource front = _root.TryFindResource((send ? "FolderSendFrontArt" : "FolderReceiveFrontArt") + suffix) as ImageSource;
            if (back != null) { _emptyBackImage.Source = back; _selectedBackImage.Source = back; }
            if (paper != null) { _emptyPaperImage.Source = paper; _selectedPaperImage.Source = paper; }
            if (front != null) { _emptyFrontImage.Source = front; _selectedFrontImage.Source = front; }
        }

        private void ApplyModeIndicatorColors()
        {
            bool send = _mode == OperationKind.Send;
            ThemePalette palette = CurrentPalette;
            bool accessible = IsAccessibleAppearance;
            Color activeArrow = accessible ? palette.Primary : Color.FromRgb(0x26, 0x56, 0xE8);
            Color idleArrow = accessible ? palette.Secondary : Color.FromRgb(0x53, 0x63, 0x80);
            _sendArrowIcon.Stroke = PaletteBrush(send ? activeArrow : idleArrow);
            _receiveArrowIcon.Stroke = PaletteBrush(send ? idleArrow : activeArrow);
        }

        /// <summary>Keeps the popup's checked single-selection in sync without re-entering the change handler.</summary>
        private void SyncAppearanceOptions()
        {
            if (_appearanceOptions == null) return;
            _suppressAppearanceEvents = true;
            try
            {
                for (int i = 0; i < _appearanceOptions.Length; i++)
                {
                    _appearanceOptions[i].IsChecked = (int)_appearance == i;
                }
            }
            finally
            {
                _suppressAppearanceEvents = false;
            }
        }

        private AppearanceMode ModeForOption(RadioButton option)
        {
            int index = Array.IndexOf(_appearanceOptions, option);
            switch (index)
            {
                case 1: return AppearanceMode.RedGreen;
                case 2: return AppearanceMode.BlueYellow;
                case 3: return AppearanceMode.HighContrast;
                default: return AppearanceMode.Default;
            }
        }

        private void OnAppearanceButtonClick(object sender, RoutedEventArgs e)
        {
            if (_closing) return;
            if (_appearanceOpen) CloseAppearancePopup(true);
            else OpenAppearancePopup();
        }

        /// <summary>Opens the small palette popup anchored under the header contrast button.</summary>
        public void OpenAppearancePopup()
        {
            if (_closing || _appearanceOpen) return;
            _appearanceOpen = true;
            SyncAppearanceOptions();
            _appearanceLayer.Visibility = Visibility.Visible;
            _appearancePopup.Opacity = 1.0;
            Motion.SetFinal(_appearancePopupTransform, TranslateTransform.YProperty, 0.0);
            if (AnimationsEnabled && !_closing)
            {
                _appearancePopup.Opacity = 0.0;
                Motion.SetFinal(_appearancePopupTransform, TranslateTransform.YProperty, -6.0);
                Motion.AnimateTo(_appearancePopup, UIElement.OpacityProperty, 1.0, Motion.OverlayRevealMilliseconds, Motion.EaseOut, true);
                Motion.AnimateTo(_appearancePopupTransform, TranslateTransform.YProperty, 0.0, Motion.OverlayRevealMilliseconds, Motion.EaseOut, true);
            }
            UpdateInteractionState();
            Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(delegate
            {
                if (_appearanceOpen && !_closing)
                {
                    int index = (int)_appearance;
                    if (index < 0 || index >= _appearanceOptions.Length) index = 0;
                    _appearanceOptions[index].Focus();
                }
            }));
        }

        /// <summary>Closes the popup without changing the already-applied selection.</summary>
        public void CloseAppearancePopup(bool returnFocus)
        {
            if (!_appearanceOpen) return;
            _appearanceOpen = false;
            _appearanceLayer.Visibility = Visibility.Collapsed;
            _appearancePopup.Opacity = 1.0;
            Motion.SetFinal(_appearancePopupTransform, TranslateTransform.YProperty, 0.0);
            if (returnFocus && !_closing && _appearanceButton != null && _appearanceButton.IsVisible && _appearanceButton.IsEnabled)
            {
                _appearanceButton.Focus();
            }
        }

        private void OnAppearanceDismissMouseDown(object sender, MouseButtonEventArgs e)
        {
            e.Handled = true;
            CloseAppearancePopup(true);
        }

        private void OnAppearanceOptionChecked(object sender, RoutedEventArgs e)
        {
            if (_suppressAppearanceEvents) return;
            RadioButton option = sender as RadioButton;
            if (option == null) return;
            AppearanceMode next = ModeForOption(option);
            if (next == _appearance) return;
            // Keyboard navigation (arrow keys) previews/applies the palette live; a click or Enter/Space also closes.
            _appearance = next;
            AppearancePreferences.SaveMode(_paths, _appearance);
            ApplyAppearanceUi(false);
        }

        private void OnAppearanceOptionClick(object sender, RoutedEventArgs e)
        {
            RadioButton option = sender as RadioButton;
            if (option == null) return;
            AppearanceMode next = ModeForOption(option);
            if (next != _appearance)
            {
                _appearance = next;
                AppearancePreferences.SaveMode(_paths, _appearance);
                ApplyAppearanceUi(false);
            }
            CloseAppearancePopup(true);
        }

        private void OnAppearanceOptionKeyDown(object sender, KeyEventArgs e)
        {
            RadioButton option = sender as RadioButton;
            if (option == null) return;
            int index = Array.IndexOf(_appearanceOptions, option);
            if (index < 0) index = (int)_appearance;
            int count = _appearanceOptions.Length;
            int target = index;
            if (e.Key == Key.Down || e.Key == Key.Right) target = (index + 1) % count;
            else if (e.Key == Key.Up || e.Key == Key.Left) target = (index - 1 + count) % count;
            else if (e.Key == Key.Home) target = 0;
            else if (e.Key == Key.End) target = count - 1;
            else if (e.Key == Key.Enter || e.Key == Key.Space)
            {
                e.Handled = true;
                AppearanceMode chosen = ModeForOption(option);
                if (chosen != _appearance)
                {
                    _appearance = chosen;
                    AppearancePreferences.SaveMode(_paths, _appearance);
                    ApplyAppearanceUi(false);
                }
                CloseAppearancePopup(true);
                return;
            }
            else return;
            e.Handled = true;
            if (target != index || !_appearanceOptions[target].IsChecked.GetValueOrDefault())
            {
                _appearanceOptions[target].IsChecked = true;
                _appearanceOptions[target].Focus();
                Keyboard.Focus(_appearanceOptions[target]);
            }
        }

        /// <summary>Programmatic palette selection; applies live, persists only when requested, and preserves all state.</summary>
        public void SelectAppearanceMode(AppearanceMode mode)
        {
            _appearance = mode;
            AppearancePreferences.SaveMode(_paths, _appearance);
            ApplyAppearanceUi(false);
        }

        /// <summary>
        /// Applies the selected accessible palette live: dynamic theme brush resources update every control,
        /// template trigger and input in place; code-created cards/chips, artwork, arrows, status, and the
        /// transfer scene follow. Selections, inputs, Advanced state, popup state and any active transfer are kept.
        /// Motion settings and QR bitmaps are never touched.
        /// </summary>
        private void ApplyAppearanceUi(bool persist)
        {
            if (persist) AppearancePreferences.SaveMode(_paths, _appearance);
            ThemePalette palette = CurrentPalette;
            bool accessible = IsAccessibleAppearance;
            ColorBlindTheme.ApplyDynamicBrushes(_root.Resources, _appearance);
            Background = new SolidColorBrush(accessible ? palette.Canvas : Color.FromRgb(0xF8, 0xF9, 0xF5));
            SyncAppearanceOptions();
            ApplyFolderArtwork();
            RefreshDeviceChips();
            ApplyDeviceSelection();
            ApplyModeIndicatorColors();
            _transferScene.Appearance = _appearance;
            _transferScene.ReducedMotion = !AnimationsEnabled;
            if (_lastStatusKind.HasValue)
            {
                SetStatusCore(_lastStatusKind.Value, _lastStatusTitle, _lastStatusDetail, false);
            }
            UpdateInteractionState();
        }

        // ---- Simple (default) vs Advanced presentation --------------------------------

        private NearbyHint NearbyHintFor(DeviceProfile device)
        {
            if (device == null) return null;
            NearbyHint hint;
            if (_nearbyHints.TryGetValue(device.Pin, out hint)) return hint;
            return null;
        }

        private bool IsNormalWiFi
        {
            get { return _transport == TransportKind.Wifi && !_offlineMode; }
        }

        private void OnWindowLoadedWiFiBand(object sender, RoutedEventArgs e)
        {
            if (!_closing) _ = RefreshWiFiBandAsync();
        }

        private void OnWindowActivatedWiFiBand(object sender, EventArgs e)
        {
            if (!_closing) _ = RefreshWiFiBandAsync();
        }

        private void OnWindowSizeChangedWiFiInfo(object sender, SizeChangedEventArgs e)
        {
            if (_wifiInfoOpen) UpdateWiFiInfoPopupPosition();
        }

        /// <summary>
        /// Refreshes read-only Wi-Fi band metadata from the injected detector (tests) or the fixed-path
        /// read-only netsh detector (production). Coalesces overlapping startup/activation refreshes
        /// and updates only the readout/warning/popup; never blocks the dispatcher or changes Wi-Fi.
        /// </summary>
        internal async Task RefreshWiFiBandAsync()
        {
            if (_closing) return;
            int refreshId = ++_wifiBandRefreshId;
            CancellationTokenSource cts = new CancellationTokenSource();
            CancellationTokenSource previous = Interlocked.Exchange(ref _wifiBandRefreshCts, cts);
            if (previous != null)
            {
                try { previous.Cancel(); } catch (Exception) { }
            }
            IWiFiBandDetector detector = _wifiBandDetectorOverride;
            if (detector == null)
            {
                if (_wifiBandDetector == null) _wifiBandDetector = new NetshWiFiBandDetector();
                detector = _wifiBandDetector;
            }
            WiFiBandMetadata result = null;
            try
            {
                result = await detector.DetectAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception)
            {
                result = null;
            }
            if (_closing || refreshId != _wifiBandRefreshId) return;
            _wifiBandInfo = result ?? WiFiBandMetadata.Unknown;
            _wifiBandLoaded = true;
            UpdateWiFiBandUi();
        }

        private static string BuildWiFiBandWarningAction(WiFiBandMetadata info)
        {
            if (info == null) return string.Empty;
            bool has5 = info.SupportedBandsKnown && info.Supported5;
            bool has6 = info.SupportedBandsKnown && info.Supported6;
            if (!info.SupportedBandsKnown)
            {
                if (info.ActiveBand == WiFiBand.Band24)
                {
                    return "Switch to 5 GHz if your router offers it, or move closer to the router.";
                }
                return "This adapter supports only 2.4 GHz. Use a 5 or 6 GHz router and adapter for faster Wi-Fi.";
            }
            if (has6 && info.IsStrongSignal) return "Switch to 6 GHz for faster Wi-Fi.";
            if (has5) return "Switch to 5 GHz for faster Wi-Fi.";
            if (has6) return "Move closer to the router to use 6 GHz for faster Wi-Fi.";
            return "This adapter supports only 2.4 GHz. Use a 5 or 6 GHz router and adapter for faster Wi-Fi.";
        }

        /// <summary>
        /// Updates the compact header readout, the yellow 2.4 GHz / 2.4-only warning, and any open
        /// detail popup. Hidden on USB and Offline Wi-Fi. All colors are dynamic theme resources,
        /// so color-blind palettes stay readable and hue-independent (icon + text).
        /// </summary>
        private void UpdateWiFiBandUi()
        {
            if (_wifiBandButton == null || _wifiBandWarning == null) return;
            bool normalWifi = IsNormalWiFi && !_closing;
            _wifiBandButton.Visibility = normalWifi ? Visibility.Visible : Visibility.Collapsed;
            string readout = "Wi-Fi \u00b7 " + (_wifiBandLoaded ? WiFiBandMetadata.BandDisplayName(_wifiBandInfo.ActiveBand) : "Checking\u2026");
            _wifiBandText.Text = readout;
            AutomationProperties.SetName(_wifiBandButton, readout + ", Wi-Fi band details");
            _wifiBandButton.ToolTip = readout + " \u2014 open Wi-Fi adapter details";
            bool showWarning = normalWifi && _wifiBandLoaded &&
                (_wifiBandInfo.ActiveBand == WiFiBand.Band24 || _wifiBandInfo.IsVerified24Only);
            _wifiBandWarning.Visibility = showWarning ? Visibility.Visible : Visibility.Collapsed;
            _wifiBandWarningTitle.Text = "2.4 GHz \u00b7 Slower Wi-Fi";
            _wifiBandWarningActionText.Text = showWarning ? BuildWiFiBandWarningAction(_wifiBandInfo) : string.Empty;
            UpdateWiFiInfoPopupContent();
            if (!normalWifi && _wifiInfoOpen)
            {
                _wifiInfoOpen = false;
                _wifiInfoLayer.Visibility = Visibility.Collapsed;
                _wifiInfoPopup.Opacity = 1.0;
                Motion.SetFinal(_wifiInfoPopupTransform, TranslateTransform.YProperty, 0.0);
            }
        }

        private void UpdateWiFiInfoPopupContent()
        {
            if (_wifiInfoModelText == null) return;
            WiFiBandMetadata info = _wifiBandInfo ?? WiFiBandMetadata.Unknown;
            _wifiInfoModelText.Text = string.IsNullOrEmpty(info.CardModel) ? "Unknown" : info.CardModel;
            _wifiInfoActiveBandText.Text = WiFiBandMetadata.BandDisplayName(info.ActiveBand);
            _wifiInfoSupportedBandsText.Text = WiFiBandMetadata.BandListDisplay(info);
            _wifiInfoP2pGoText.Text = WiFiBandMetadata.P2pGoDisplay(info.P2pGo5GHz, info.P2pGo6GHz);
        }

        private void OnWiFiBandClick(object sender, RoutedEventArgs e)
        {
            if (_closing || !IsNormalWiFi) return;
            if (_wifiInfoOpen)
            {
                CloseWiFiInfoPopup(true);
                return;
            }
            if (_appearanceOpen) CloseAppearancePopup(false);
            OpenWiFiInfoPopup();
        }

        private void OpenWiFiInfoPopup()
        {
            if (_wifiInfoOpen || _closing || !IsNormalWiFi) return;
            _wifiInfoOpen = true;
            UpdateWiFiInfoPopupContent();
            _wifiInfoLayer.Visibility = Visibility.Visible;
            _wifiInfoPopup.Opacity = 1.0;
            Motion.SetFinal(_wifiInfoPopupTransform, TranslateTransform.YProperty, 0.0);
            UpdateWiFiInfoPopupPosition();
            if (AnimationsEnabled && !_closing)
            {
                _wifiInfoPopup.Opacity = 0.0;
                Motion.SetFinal(_wifiInfoPopupTransform, TranslateTransform.YProperty, -6.0);
                Motion.AnimateTo(_wifiInfoPopup, UIElement.OpacityProperty, 1.0, Motion.OverlayRevealMilliseconds, Motion.EaseOut, true);
                Motion.AnimateTo(_wifiInfoPopupTransform, TranslateTransform.YProperty, 0.0, Motion.OverlayRevealMilliseconds, Motion.EaseOut, true);
            }
            UpdateInteractionState();
            Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(delegate
            {
                if (_wifiInfoOpen && !_closing)
                {
                    _wifiInfoCloseButton.Focus();
                    Keyboard.Focus(_wifiInfoCloseButton);
                }
            }));
        }

        private void CloseWiFiInfoPopup(bool returnFocus)
        {
            if (!_wifiInfoOpen) return;
            _wifiInfoOpen = false;
            _wifiInfoLayer.Visibility = Visibility.Collapsed;
            _wifiInfoPopup.Opacity = 1.0;
            Motion.SetFinal(_wifiInfoPopupTransform, TranslateTransform.YProperty, 0.0);
            if (returnFocus && !_closing && _wifiBandButton != null && _wifiBandButton.IsVisible && _wifiBandButton.IsEnabled)
            {
                _wifiBandButton.Focus();
                Keyboard.Focus(_wifiBandButton);
            }
        }

        private void UpdateWiFiInfoPopupPosition()
        {
            if (_wifiInfoPopup == null) return;
            double rootWidth = _root.ActualWidth;
            double rootHeight = _root.ActualHeight;
            double popupWidth = _wifiInfoPopup.Width;
            if (double.IsNaN(popupWidth) || popupWidth <= 0) popupWidth = 340;
            double x = 12;
            double y = 60;
            if (_wifiBandButton != null && _wifiBandButton.ActualWidth > 0 && rootWidth > 0)
            {
                try
                {
                    Point anchor = _wifiBandButton.TransformToAncestor(_root).Transform(new Point(0, _wifiBandButton.ActualHeight + 6));
                    x = Math.Max(12, Math.Min(anchor.X, Math.Max(12, rootWidth - popupWidth - 12)));
                    y = Math.Max(12, anchor.Y);
                }
                catch (Exception)
                {
                }
            }
            else if (rootWidth > 0)
            {
                x = Math.Max(12, rootWidth - popupWidth - 24);
            }
            if (rootHeight > 0) y = Math.Min(y, Math.Max(12, rootHeight - 280));
            _wifiInfoPopup.Margin = new Thickness(x, y, 0, 0);
        }

        private void OnWiFiInfoDismissMouseDown(object sender, MouseButtonEventArgs e)
        {
            e.Handled = true;
            CloseWiFiInfoPopup(true);
        }

        private void OnWiFiInfoCloseClick(object sender, RoutedEventArgs e)
        {
            CloseWiFiInfoPopup(true);
        }

        private void UpdateSimpleVisibility()
        {
            if (_simplePanel == null) return;
            bool send = _mode == OperationKind.Send;
            bool usb = _transport == TransportKind.Usb;
            bool direct = _transport == TransportKind.Direct;
            _simplePanel.Visibility = _advancedOpen ? Visibility.Collapsed : Visibility.Visible;
            _advancedPanel.Visibility = _advancedOpen ? Visibility.Visible : Visibility.Collapsed;
            // In Advanced the tall technical form must not stretch the drop panel (or pull its trust note away); keep it compact and top-aligned.
            if (_chooserCard != null) _chooserCard.VerticalAlignment = _advancedOpen ? VerticalAlignment.Top : VerticalAlignment.Stretch;
            _advancedToggleButton.Content = _advancedOpen ? "Hide advanced" : "Advanced";
            // The saved-phone label row is shown whenever a phone exists; the empty state uses the Pair phone panel alone.
            _simpleSendExtras.Visibility = _deviceStore.Devices.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            if (_emptyPairPanel != null) _emptyPairPanel.MinHeight = (_deviceStore.Devices.Count == 0 && send) ? 256 : 0;
            _receiveNearbyPanel.Visibility = (!send && !usb && !direct && !_offlineMode) ? Visibility.Visible : Visibility.Collapsed;
            _visibilityPanel.Visibility = (!send && !usb && !direct && !_offlineMode) ? Visibility.Visible : Visibility.Collapsed;
            _visibleCheckBox.IsEnabled = !_offlineMode;
            _nearbyLabel.Text = (_offlineMode ? "Offline Wi-Fi" : direct ? "Saved phone" : "Saved phones") + (_nearbyHints.Count > 0 && !direct ? " \u00b7 ready nearby" : "");
            UpdatePhoneTipVisibility();
            // Compact pairing tip below the saved phone; the empty state uses the Pair phone panel instead of a second hint.
            if (_phoneTipTitle != null && _simpleHintText != null)
            {
                if (_offlineMode)
                {
                    _phoneTipTitle.Text = "Offline Wi-Fi";
                    _simpleHintText.Text = send
                        ? "On the phone\u2019s hotspot, tap Ready for files, then accept the offer."
                        : "Pick who may send on this network, then start listening. Every file still needs your Accept.";
                }
                else if (direct)
                {
                    _phoneTipTitle.Text = "Wi-Fi Direct";
                    _simpleHintText.Text = send
                        ? "On your phone, open Wi-Fi Direct receive, then accept the offer."
                        : "On your phone, choose Wi-Fi Direct send to this PC. Every file still waits for your Accept.";
                }
                else if (send)
                {
                    _phoneTipTitle.Text = "On your phone";
                    _simpleHintText.Text = "Tap Ready for files, then accept the offer.";
                }
                else
                {
                    _phoneTipTitle.Text = "On their phone";
                    _simpleHintText.Text = usb
                        ? "Keep the phone connected by USB, then send. Every file still waits for your Accept."
                        : "Tap Ready for files, then send to this PC. Every file still waits for your Accept.";
                }
            }
            UpdateMoreOptionsUi();
            UpdateReceiveNearbyUi();
            UpdateWiFiBandUi();
            UpdateOfflineUi();
        }

        private string ResolveDefaultReceiveDestination()
        {
            string downloadsRoot = DefaultDownloadsRootOverride;
            if (string.IsNullOrWhiteSpace(downloadsRoot))
            {
                string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (string.IsNullOrWhiteSpace(profile)) profile = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                downloadsRoot = Path.Combine(profile, "Downloads");
            }
            return Path.GetFullPath(Path.Combine(downloadsRoot, "FastShare"));
        }

        private string EffectiveReceiveDestination()
        {
            return string.IsNullOrWhiteSpace(_folderPath) ? ResolveDefaultReceiveDestination() : _folderPath;
        }

        private static string FormatVisibilityRemaining(double seconds)
        {
            int totalSeconds = (int)Math.Ceiling(Math.Max(0.0, seconds));
            return (totalSeconds / 60).ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" +
                (totalSeconds % 60).ToString("00", System.Globalization.CultureInfo.InvariantCulture);
        }

        /// <summary>
        /// Visible destination and plain-language visibility helper for one-tap Receive nearby.
        /// Never claims the PC is visible unless an advertised receiver is actually running.
        /// </summary>
        private void UpdateReceiveNearbyUi()
        {
            if (_receiveNearbyPanel == null || _receiveNearbyHelperText == null) return;
            DeviceProfile selected = _deviceStore.Find(_selectedDeviceId);
            string destination = EffectiveReceiveDestination();
            var shortcut = Find<Button>("QuickListen");
            // Receive-only shortcut: never shown on Send, even before a file is chosen.
            shortcut.Visibility = !_busy && _deviceStore.Devices.Count > 0 &&
                _transport == TransportKind.Wifi && !_offlineMode && _mode == OperationKind.Receive
                ? Visibility.Visible : Visibility.Collapsed;
            shortcut.Content = "Receive from any trusted device · 10 min";
            _receiveNearbyDestinationText.Text = "Saves to " + destination + ". Existing files are never overwritten.";
            _receiveNearbyDestinationText.ToolTip = destination;

            bool active = _busy && _activeAdvertise && _visibilityWindowActive && _mode == OperationKind.Receive;
            if (active)
            {
                string peer = !string.IsNullOrEmpty(_quickReceivePeerName) ? _quickReceivePeerName : (selected != null ? selected.Name : "the selected phone");
                string state;
                if (_visibilityTimedOut)
                {
                    state = "Visibility is turning off \u2014 the 10-minute nearby window ended with no sender.";
                }
                else if (_stage > TransferStage.Listening)
                {
                    state = "A phone connected. Visibility is ending with this receive; only files you Accept are saved.";
                }
                else
                {
                    state = "Visible on this Wi-Fi \u00b7 " + FormatVisibilityRemaining(QuickReceiveSecondsRemaining) +
                        " left \u00b7 only " + peer + " can send \u00b7 every file needs your Accept.";
                }
                _receiveNearbyVisibilityText.Text = state;
                _receiveNearbyVisibilityText.Visibility = Visibility.Visible;
            }
            else
            {
                _receiveNearbyVisibilityText.Text = string.Empty;
                _receiveNearbyVisibilityText.Visibility = Visibility.Collapsed;
            }

            if (_quickReceiveActive && _busy)
            {
                string peer = !string.IsNullOrEmpty(_quickReceivePeerName) ? _quickReceivePeerName : (selected != null ? selected.Name : "the selected phone");
                _receiveNearbyHelperText.Text = "Receive nearby is active: visible on this Wi-Fi for up to 10 minutes. Only " + peer + " can send; every file still needs your Accept.";
            }
            else if (selected != null)
            {
                _receiveNearbyHelperText.Text = "Visible on this Wi-Fi for up to 10 minutes. Only " + selected.Name + " can send; every file still needs your Accept.";
            }
            else if (_deviceStore.Devices.Count == 0)
            {
                _receiveNearbyHelperText.Text = "Pair phone once first. Find nearby can\u2019t see a receiver that hasn\u2019t been paired and opened. Receive nearby then makes this PC visible on Wi-Fi for up to 10 minutes: only that trusted phone can send, and every file needs Accept.";
            }
            else
            {
                _receiveNearbyHelperText.Text = "Choose your saved phone above first. Only that trusted phone can send; every file still needs your Accept.";
            }
        }

        private void UpdatePrimaryAction()
        {
            if (_primaryButton == null) return;
            bool send = _mode == OperationKind.Send;
            string text;
            string help = null;
            bool directMode = _transport == TransportKind.Direct;
            // First-class Wi-Fi Direct stays one-click even while Advanced is open (the transport
            // selector lives there); the legacy two-file/group-owner dialog has its own Advanced button.
            if ((_advancedOpen && !directMode) || _busy || _discovering)
            {
                text = send ? "Review send" : "Review receive";
            }
            else
            {
                DeviceProfile selected = _deviceStore.Find(_selectedDeviceId);
                if (send)
                {
                    if (string.IsNullOrEmpty(_filePath)) text = "Choose a file";
                    else if (selected == null) text = "Choose a phone";
                    else
                    {
                        text = "Send to " + selected.Name;
                        if (directMode)
                        {
                            help = "Joins " + selected.Name + "'s Wi-Fi Direct connection and sends the selection now. On " + selected.Name + ", accept the offer. No extra review, IP address or LAN fallback.";
                        }
                        else if (IsSimpleDirectSendContext(selected))
                        {
                            help = "Sends the selection to " + selected.Name + " now. On " + selected.Name + ", tap Ready for files, then accept. No extra review.";
                        }
                        else if (_sendFolder || _bundle != null)
                        {
                            help = "Review the folder or bundled selection before sending to " + selected.Name + ".";
                        }
                        else
                        {
                            help = "Review before sending to " + selected.Name + ".";
                        }
                    }
                }
                else
                {
                    if (directMode)
                    {
                        if (selected == null) text = "Choose a sender";
                        else
                        {
                            text = "Receive from " + selected.Name;
                            help = "Joins " + selected.Name + "'s Wi-Fi Direct connection and waits for its offer. Saves to " + EffectiveReceiveDestination() + ". Every file still needs your Accept. No IP address or LAN fallback.";
                        }
                    }
                    else if (string.IsNullOrEmpty(_folderPath)) text = "Choose a folder";
                    else if (selected == null) text = "Choose a sender";
                    else text = "Receive from " + selected.Name;
                }
            }
            _primaryButton.Content = text;
            // The visible action and its accessible name always include the recipient when one is chosen.
            AutomationProperties.SetName(_primaryButton, text);
            if (string.IsNullOrEmpty(help))
            {
                _primaryButton.SetValue(AutomationProperties.HelpTextProperty, string.Empty);
                _primaryButton.ToolTip = null;
            }
            else
            {
                AutomationProperties.SetHelpText(_primaryButton, help);
                _primaryButton.ToolTip = help;
            }
        }

        /// <summary>
        /// Shows the compact phone tip below saved phones in simple Send, and in Receive only for USB or Offline Wi-Fi
        /// (normal Wi-Fi Receive already shows the Receive nearby guidance). Hidden when no phone is saved yet.
        /// </summary>
        private void UpdatePhoneTipVisibility()
        {
            if (_phoneTipPanel == null) return;
            bool show = _deviceStore.Devices.Count > 0 && (_mode == OperationKind.Send || _transport == TransportKind.Usb || _transport == TransportKind.Direct || _offlineMode);
            _phoneTipPanel.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
            if (_pairAnotherPhoneButton != null) _pairAnotherPhoneButton.Visibility = (show && _mode == OperationKind.Send) ? Visibility.Visible : Visibility.Collapsed;
        }

        private void UpdateMoreOptionsUi()
        {
            if (_moreOptionsPanel == null || _moreOptionsToggleButton == null) return;
            bool send = _mode == OperationKind.Send;
            bool wifi = _transport == TransportKind.Wifi;
            bool sendWifi = send && wifi && !_offlineMode;
            // More options is the single door for Advanced, Offline Wi-Fi, discovery/route extras and ZIP.
            // It stays available in both modes and while Advanced is open so "Hide advanced" never disappears.
            _moreOptionsPanel.Visibility = _moreOptionsOpen ? Visibility.Visible : Visibility.Collapsed;
            _moreOptionsToggleButton.Content = _moreOptionsOpen ? "Hide options" : "More options";
            _moreOptionsToggleButton.IsEnabled = !_busy && !_identityBusy && !_confirmOpen && !_keyOpen && !_pairOpen && !_discovering && !_offerPending && !_offlineDialogOpen && !_closing;

            // Offline entry and LAN route extras only appear where they apply. The old two-file /
            // group-owner diagnostic Direct dialog stays available in Advanced only.
            _noRouterButton.Visibility = (wifi && !_offlineMode) ? Visibility.Visible : Visibility.Collapsed;
            _findNearbyButton.Visibility = sendWifi ? Visibility.Visible : Visibility.Collapsed;
            Find<Button>("ChooseFastestButton").Visibility = sendWifi ? Visibility.Visible : Visibility.Collapsed;
            Find<Button>("DirectSendButton").Visibility = (send && _advancedOpen && _transport != TransportKind.Usb && !_offlineMode) ? Visibility.Visible : Visibility.Collapsed;
            UpdateZipUi();
        }

        /// <summary>ZIP is a send-only option; once checked it also stays visible as a badge on the drop panel even if More options folds.</summary>
        private void UpdateZipUi()
        {
            if (_useZip == null || _zipModeBadge == null) return;
            bool send = _mode == OperationKind.Send;
            bool zipOn = send && _useZip.IsChecked == true;
            if (_zipOptionPanel != null) _zipOptionPanel.Visibility = send ? Visibility.Visible : Visibility.Collapsed;
            _zipModeBadge.Visibility = zipOn ? Visibility.Visible : Visibility.Collapsed;
        }

        private void OnZipOptionChanged(object sender, RoutedEventArgs e)
        {
            UpdateZipUi();
        }

        private void OnMoreOptionsChanged(object sender, RoutedEventArgs e)
        {
            if (_moreOptionsToggleButton == null) return;
            _moreOptionsOpen = _moreOptionsToggleButton.IsChecked == true;
            UpdateMoreOptionsUi();
        }

        private void CollapseMoreOptions()
        {
            if (_moreOptionsToggleButton == null) return;
            _moreOptionsOpen = false;
            if (_moreOptionsToggleButton.IsChecked == true) _moreOptionsToggleButton.IsChecked = false;
            UpdateMoreOptionsUi();
        }

        private void OnAdvancedToggleClick(object sender, RoutedEventArgs e)
        {
            if (_busy || _identityBusy || _confirmOpen || _keyOpen || _pairOpen || _discovering || _offerPending || _offlineDialogOpen || _closing) return;
            SetAdvancedExpanded(!_advancedOpen);
        }

        private void RefreshDeviceCards()
        {
            if (_deviceCardsPanel == null) return;
            bool previous = _suppressTransportEvents;
            _suppressTransportEvents = true;
            try
            {
                _deviceCardsPanel.Children.Clear();
                bool send = _mode == OperationKind.Send;
                // Promote ready-nearby phones to the top (stable order within each group).
                List<DeviceProfile> orderedDevices = _deviceStore.Devices
                    .OrderByDescending(delegate(DeviceProfile candidate) { return NearbyHintFor(candidate) != null; })
                    .ToList();
                foreach (DeviceProfile device in orderedDevices)
                {
                    RadioButton card = new RadioButton();
                    card.Style = _root.TryFindResource("PhoneCard") as Style;
                    card.GroupName = "SavedDeviceChoice";
                    card.Tag = device.Id;
                    bool selectedCard = string.Equals(device.Id, _selectedDeviceId, StringComparison.Ordinal);
                    card.IsChecked = selectedCard;
                    bool seen = NearbyHintFor(device) != null;
                    string baseLabel = seen ? "Ready nearby" : "Saved";
                    if (_offlineMode) baseLabel = "Offline Wi-Fi \u00b7 " + baseLabel;
                    // The chosen phone is always called out in words plus a checked badge, never by color alone and never as fake presence.
                    string label = selectedCard ? "Selected \u00b7 " + baseLabel : baseLabel;
                    card.ToolTip = device.Name + " \u2014 " + (seen ? "Ready nearby on this Wi-Fi. Tap to use the refreshed address for this session; it is not saved." : "Saved on this PC. Tap to select.") + (_offlineMode ? " Offline Wi-Fi is active." : string.Empty);
                    Grid layout = new Grid();
                    layout.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    layout.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    Border glyph = new Border();
                    glyph.Width = 40;
                    glyph.Height = 40;
                    glyph.CornerRadius = new CornerRadius(13);
                    ThemePalette cardPalette = CurrentPalette;
                    bool accessibleCard = IsAccessibleAppearance;
                    glyph.Background = accessibleCard
                        ? PaletteBrush(seen ? cardPalette.Primary : cardPalette.Soft)
                        : MakeBrush(seen ? (byte)0x00 : (byte)0xEA, seen ? (byte)0x6B : (byte)0xF4, seen ? (byte)0x58 : (byte)0xEF);
                    Canvas icon = new Canvas();
                    icon.Width = 18;
                    icon.Height = 20;
                    icon.HorizontalAlignment = HorizontalAlignment.Center;
                    icon.VerticalAlignment = VerticalAlignment.Center;
                    System.Windows.Shapes.Path phonePath = new System.Windows.Shapes.Path();
                    phonePath.Data = Geometry.Parse("M5,1.5 L13,1.5 C14.1,1.5 15,2.4 15,3.5 L15,16.5 C15,17.6 14.1,18.5 13,18.5 L5,18.5 C3.9,18.5 3,17.6 3,16.5 L3,3.5 C3,2.4 3.9,1.5 5,1.5 Z M7,4.5 L11,4.5 M8,16 L10,16");
                    phonePath.Stroke = accessibleCard
                        ? PaletteBrush(seen ? Colors.White : cardPalette.Primary)
                        : MakeBrush(seen ? (byte)0xD7 : (byte)0x00, seen ? (byte)0xF5 : (byte)0x6B, seen ? (byte)0x6C : (byte)0x58);
                    phonePath.StrokeThickness = 1.6;
                    phonePath.StrokeStartLineCap = PenLineCap.Round;
                    phonePath.StrokeEndLineCap = PenLineCap.Round;
                    phonePath.StrokeLineJoin = PenLineJoin.Round;
                    icon.Children.Add(phonePath);
                    glyph.Child = icon;
                    Grid.SetColumn(glyph, 0);
                    layout.Children.Add(glyph);
                    StackPanel textStack = new StackPanel();
                    textStack.Margin = new Thickness(12, 0, 0, 0);
                    textStack.VerticalAlignment = VerticalAlignment.Center;
                    Grid.SetColumn(textStack, 1);
                    TextBlock nameText = new TextBlock();
                    nameText.Text = device.Name;
                    nameText.FontSize = 15;
                    nameText.FontWeight = FontWeights.SemiBold;
                    nameText.Foreground = accessibleCard ? PaletteBrush(cardPalette.Ink) : MakeBrush(0x10, 0x1B, 0x38);
                    nameText.TextTrimming = TextTrimming.CharacterEllipsis;
                    TextBlock metaText = new TextBlock();
                    metaText.Text = label;
                    metaText.FontSize = 12;
                    metaText.FontWeight = selectedCard ? FontWeights.SemiBold : FontWeights.Normal;
                    metaText.Foreground = accessibleCard
                        ? PaletteBrush(selectedCard ? cardPalette.Primary : ((seen || _offlineMode) ? cardPalette.SuccessText : cardPalette.Secondary))
                        : (selectedCard ? MakeBrush(0x19, 0x43, 0xCC) : ((seen || _offlineMode) ? MakeBrush(0x0A, 0x7F, 0x5C) : MakeBrush(0x53, 0x63, 0x80)));
                    metaText.Margin = new Thickness(0, 2, 0, 0);
                    nameText.TextTrimming = TextTrimming.CharacterEllipsis;
                    textStack.Children.Add(nameText);
                    textStack.Children.Add(metaText);
                    layout.Children.Add(textStack);

                    int nextColumn = 2;
                    if (selectedCard)
                    {
                        // Checked badge: selection stays unmistakable in every appearance, including color-blind palettes.
                        Border checkBadge = new Border();
                        checkBadge.Width = 24;
                        checkBadge.Height = 24;
                        checkBadge.CornerRadius = new CornerRadius(12);
                        checkBadge.VerticalAlignment = VerticalAlignment.Center;
                        checkBadge.Margin = new Thickness(8, 0, 2, 0);
                        checkBadge.Background = accessibleCard ? PaletteBrush(cardPalette.Primary) : MakeBrush(0x26, 0x56, 0xE8);
                        Canvas checkCanvas = new Canvas();
                        checkCanvas.Width = 24;
                        checkCanvas.Height = 24;
                        System.Windows.Shapes.Path tick = new System.Windows.Shapes.Path();
                        tick.Data = Geometry.Parse("M6.6,12.2 L10.2,15.8 L17,8.2");
                        tick.Stroke = PaletteBrush(Colors.White);
                        tick.StrokeThickness = 2.4;
                        tick.StrokeStartLineCap = PenLineCap.Round;
                        tick.StrokeEndLineCap = PenLineCap.Round;
                        tick.StrokeLineJoin = PenLineJoin.Round;
                        checkCanvas.Children.Add(tick);
                        checkBadge.Child = checkCanvas;
                        AutomationProperties.SetAutomationId(checkBadge, "DeviceCardCheck_" + device.Id);
                        AutomationProperties.SetName(checkBadge, "Selected phone");
                        layout.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                        Grid.SetColumn(checkBadge, nextColumn);
                        layout.Children.Add(checkBadge);
                        nextColumn++;
                    }

                    // One-click named card send for the other saved phone(s) when a file is selected.
                    // The already-selected phone is sent from the single named footer button instead, never duplicated here.
                    if (IsSimpleDirectSendContext(device) && !selectedCard)
                    {
                        DeviceProfile targetDevice = device;
                        TextBlock sendLabel = new TextBlock();
                        sendLabel.Text = "Send to " + device.Name;
                        sendLabel.TextTrimming = TextTrimming.CharacterEllipsis;
                        sendLabel.MaxWidth = 132;
                        var sendNow = new Button { Content = sendLabel, Style = _root.TryFindResource("SecondaryButton") as Style,
                            Padding = new Thickness(10, 5, 10, 5), Margin = new Thickness(8, 0, 0, 0),
                            ToolTip = "Send the current selection to " + device.Name + " now. On " + device.Name + ", tap Ready for files, then accept." };
                        AutomationProperties.SetName(sendNow, "Send to " + device.Name);
                        AutomationProperties.SetAutomationId(sendNow, "CardSend_" + device.Id);
                        sendNow.Click += async delegate(object sender, RoutedEventArgs e) {
                            e.Handled = true;
                            if (!CanInteractWithForm() || _mode != OperationKind.Send || _offlineMode || _advancedOpen ||
                                _transport != TransportKind.Wifi) return;
                            DeviceProfile current = _deviceStore.Find(targetDevice.Id);
                            if (current == null || !string.Equals(current.Pin, targetDevice.Pin, StringComparison.OrdinalIgnoreCase)) return;
                            SimpleDirectSendPick pick = CaptureSimpleDirectPick(current);
                            if (pick == null) return;
                            if (!SelectDevice(current.Id)) return;
                            await RunSimpleDirectSendAsync(pick, current);
                        };
                        layout.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                        Grid.SetColumn(sendNow, nextColumn);
                        layout.Children.Add(sendNow);
                    }
                    card.Content = layout;
                    AutomationProperties.SetName(card, device.Name + (selectedCard ? ", selected" : string.Empty) + ", " + baseLabel + (send ? ", send target" : ", receive sender"));
                    AutomationProperties.SetAutomationId(card, "DeviceCard_" + device.Id);
                    card.Checked += OnDeviceCardChecked;
                    _deviceCardsPanel.Children.Add(card);
                }
                bool empty = _deviceStore.Devices.Count == 0;
                _emptyPairPanel.Visibility = empty ? Visibility.Visible : Visibility.Collapsed;
                _deviceCardsPanel.Visibility = empty ? Visibility.Collapsed : Visibility.Visible;
                // The label row and compact pairing tip sit below saved phones only; the empty state uses the Pair phone panel.
                if (_simpleSendExtras != null) _simpleSendExtras.Visibility = empty ? Visibility.Collapsed : Visibility.Visible;
                // In empty Send the Pair phone panel gently fills the card instead of leaving dead white space below it.
                if (_emptyPairPanel != null) _emptyPairPanel.MinHeight = (empty && _mode == OperationKind.Send) ? 256 : 0;
                UpdatePhoneTipVisibility();
            }
            finally
            {
                _suppressTransportEvents = previous;
            }
        }

        private void OnDeviceCardChecked(object sender, RoutedEventArgs e)
        {
            if (_suppressTransportEvents) return;
            if (!CanInteractWithForm())
            {
                RefreshDeviceCards();
                return;
            }
            RadioButton card = sender as RadioButton;
            if (card == null) return;
            string id = card.Tag as string;
            if (string.IsNullOrEmpty(id) || string.Equals(id, _selectedDeviceId, StringComparison.Ordinal)) return;
            DeviceProfile chosen = _deviceStore.Find(id);
            if (chosen == null) return;
            _selectedDeviceId = id;
            PersistSavedSelection(chosen.Pin);
            ClearRememberOffer();
            ApplyDeviceSelection();
            UpdateSimpleVisibility();
            SetStatus(StatusKind.Idle, "Ready", "");
        }

        private void OnVisibleToNearbyChanged(object sender, RoutedEventArgs e)
        {
            if (_visibleCheckBox == null) return;
            _visibleToNearby = _visibleCheckBox.IsChecked == true;
            UpdateReceiveNearbyUi();
            if (!_busy && !_discovering) SetStatus(StatusKind.Idle, "Ready", "");
        }

        private async void OnReceiveNearbyClick(object sender, RoutedEventArgs e)
        {
            await ReceiveNearbyAsync();
        }

        /// <summary>
        /// One explicit tap on Receive nearby: starts a pinned TLS listener with --confirm-offer and
        /// --advertise (FastShare-PC) on normal Wi-Fi Receive. No redundant review, no new trust,
        /// no visibility outside this receive, and every offered file still requires Accept.
        /// </summary>
        internal Task<bool> ReceiveNearbyAsync() { return ReceiveNearbyAsync(false); }

        private async Task<bool> ReceiveNearbyAsync(bool anyTrusted)
        {
            if (!CanInteractWithForm()) return false;
            if (_mode != OperationKind.Receive || _transport != TransportKind.Wifi || _offlineMode)
            {
                SetStatus(StatusKind.Idle, "Receive nearby needs normal Wi-Fi", "Switch to Receive on Wi-Fi with Offline Wi-Fi and USB off, then choose Receive nearby. Nothing was started.");
                return false;
            }
            DeviceProfile saved = anyTrusted ? _deviceStore.Devices.FirstOrDefault() : _deviceStore.Find(_selectedDeviceId);
            if (saved == null)
            {
                if (_deviceStore.Devices.Count == 0)
                {
                    SetStatus(StatusKind.Idle, "Pair phone first", "Receive nearby needs one saved trusted phone. Tap Pair phone once; Find nearby can\u2019t see a receiver that hasn\u2019t been paired and opened. Nothing was started.");
                    if (_pairPhoneEmptyButton != null && _pairPhoneEmptyButton.IsVisible)
                    {
                        _pairPhoneEmptyButton.Focus();
                        Keyboard.Focus(_pairPhoneEmptyButton);
                    }
                }
                else
                {
                    SetStatus(StatusKind.Idle, "Choose who may send", "Tap your saved phone card above first, then choose Receive nearby. Only that trusted phone can send and every file still needs your Accept. Nothing was started.");
                    if (_deviceCardsPanel != null && _deviceCardsPanel.Children.Count > 0) ((UIElement)_deviceCardsPanel.Children[0]).Focus();
                }
                return false;
            }

            string destination = EffectiveReceiveDestination();
            try
            {
                Directory.CreateDirectory(destination);
            }
            catch (Exception)
            {
                SetStatus(StatusKind.Error, "Could not prepare the save folder", "FastShare could not create " + destination + ". Choose a folder with the folder picker or check access, then try again. Nothing was started.");
                return false;
            }
            if (string.IsNullOrWhiteSpace(_folderPath))
            {
                _folderPath = destination;
                UpdateChooserState();
            }

            string localIp;
            string localError;
            if (!FastShareValidation.TryNormalizeIPv4(_listenIpBox.Text, out localIp, out localError) || !FastShareValidation.IsPrivateIPv4(localIp))
            {
                ApplyWifiSuggestion();
                if (!FastShareValidation.TryNormalizeIPv4(_listenIpBox.Text, out localIp, out localError) || !FastShareValidation.IsPrivateIPv4(localIp))
                {
                    SetStatus(StatusKind.Error, "Wi-Fi address needed", "Connect to Wi-Fi so FastShare can use this PC\u2019s private Wi-Fi IPv4 address, then choose Receive nearby. Nothing was started.");
                    UpdateReceiveNearbyUi();
                    return false;
                }
            }
            int port;
            string portError;
            if (!FastShareValidation.TryParsePort(_listenPortBox.Text, out port, out portError))
            {
                SetStatus(StatusKind.Error, "Check the listen port", "Port: " + portError + " Open Advanced to fix it, then choose Receive nearby. Nothing was started.");
                return false;
            }

            TransferRequest raw = new TransferRequest();
            raw.Kind = OperationKind.Receive;
            raw.Transport = TransportKind.Wifi;
            raw.LocalIp = localIp;
            raw.Port = port;
            raw.PeerPin = saved.Pin;
            if (anyTrusted) raw.TrustedPins = _deviceStore.Devices.Select(d => d.Pin).ToArray();
            raw.DestinationDirectory = destination;
            raw.Advertise = true; // this explicit tap is the visibility opt-in for this receive only
            raw.Offline = false;
            TransferRequest normalized;
            string error;
            if (!FastShareValidation.TryNormalizeRequest(raw, out normalized, out error))
            {
                SetStatus(StatusKind.Error, "Could not start Receive nearby", error + " Nothing was started.");
                return false;
            }

            if (!anyTrusted) PersistSavedSelection(saved.Pin);
            _quickReceiveActive = true;
            _quickReceivePeerName = anyTrusted ? "trusted devices" : saved.Name;
            _visibilityTimedOut = false;
            UpdateReceiveNearbyUi();
            UpdateInteractionState();
            try
            {
                await RunTransferAsync(normalized);
                return true;
            }
            catch (Exception)
            {
                if (!_closing) SetStatus(StatusKind.Error, "Could not finish Receive nearby", "Check the Wi-Fi address and port, then try again. No transfer is still running.");
                return false;
            }
            finally
            {
                StopVisibilityWatch();
                _quickReceiveActive = false;
                _quickReceivePeerName = null;
                if (!_closing)
                {
                    UpdateReceiveNearbyUi();
                    UpdateInteractionState();
                }
            }
        }

        private void StartVisibilityWatch()
        {
            StopVisibilityWatch();
            _visibilityWindowActive = true;
            _visibilityWindowSeconds = VisibilityWindowSecondsOverride ?? VisibilityWindowSecondsDefault;
            if (_visibilityWindowSeconds < 0.05) _visibilityWindowSeconds = 0.05;
            _visibilityWatchClock = Stopwatch.StartNew();
            _visibilityWatchTimer.Start();
        }

        private void StopVisibilityWatch()
        {
            _visibilityWatchTimer.Stop();
            _visibilityWindowActive = false;
            _visibilityWatchClock = null;
        }

        private void OnVisibilityWatchTick(object sender, EventArgs e)
        {
            if (_closing || !_busy || !_visibilityWindowActive)
            {
                if (!_busy || _closing) StopVisibilityWatch();
                return;
            }
            if (QuickReceiveSecondsRemaining > 0.0)
            {
                UpdateReceiveNearbyUi();
                return;
            }
            if (!_activeAdvertise)
            {
                StopVisibilityWatch();
                return;
            }
            // Only stop a receiver that is still waiting/listening. Once a peer has connected
            // (peer accepted, authenticated, transferring), never interrupt the transfer.
            if (_stage > TransferStage.Listening)
            {
                StopVisibilityWatch();
                UpdateReceiveNearbyUi();
                return;
            }
            _visibilityTimedOut = true;
            FtxSession session;
            lock (_sessionStartGate)
            {
                if (_cancelRequested)
                {
                    UpdateReceiveNearbyUi();
                    return;
                }
                _cancelRequested = true;
                session = _session;
            }
            UpdateInteractionState();
            UpdateReceiveNearbyUi();
            SetStatus(StatusKind.Working, "Ending Receive nearby...", "The 10-minute nearby visibility window ended with no sender. Stopping the listener and turning visibility off; nothing was received.");
            if (session != null)
            {
                try { session.Cancel(); } catch (Exception) { }
            }
        }

        private void ApplyWifiSuggestion()
        {
            if (_offlineMode) return;
            string suggested;
            string reason;
            bool ok = false;
            try { ok = _wifiSuggester.TrySuggest(out suggested, out reason); }
            catch (Exception) { ok = false; suggested = null; reason = null; }
            if (!ok || string.IsNullOrEmpty(suggested)) return;
            if (string.IsNullOrWhiteSpace(_localIpBox.Text)) _localIpBox.Text = suggested;
            if (string.IsNullOrWhiteSpace(_listenIpBox.Text)) _listenIpBox.Text = suggested;
            if (string.IsNullOrWhiteSpace(_pairLocalIpBox.Text)) _pairLocalIpBox.Text = suggested;
        }

        private void OnSavedDeviceAddressChanged(object sender, TextChangedEventArgs e)
        {
            if (_suppressAddressChange) return;
            if (string.IsNullOrEmpty(_selectedDeviceId)) return;
            DeviceProfile device = _deviceStore.Find(_selectedDeviceId);
            if (device == null) return;
            // Typing an address is an explicit manual override: any ephemeral nearby hint for this phone is dropped.
            if (_nearbyHints.Remove(device.Pin))
            {
                RefreshDeviceCards();
                UpdateSimpleVisibility();
            }
            string text = _savedDeviceAddressBox.Text ?? string.Empty;
            string target = string.Empty;
            if (text.Trim().Length > 0)
            {
                string error;
                // Invalid intermediate text never changes the saved profile.
                if (!FastShareValidation.TryNormalizeIPv4(text, out target, out error)) return;
            }
            if (string.Equals(device.Address, target, StringComparison.Ordinal)) return;
            // Only the address changes. The saved pin, name and paired state are never touched here.
            if (_deviceStore.SetAddress(device.Id, text))
            {
                _deviceStore.SaveInBackground();
                UpdateDeviceChipMeta(device);
            }
        }

        private sealed class RememberCandidate
        {
            public string Pin;
            public string Address;
            public OperationKind Kind;
            public TransportKind Transport;
            public string DefaultName;
        }

        private void ClearRememberOffer()
        {
            _rememberCandidate = null;
            if (_rememberPanel != null) _rememberPanel.Visibility = Visibility.Collapsed;
        }

        private void UpdateRememberUi()
        {
            if (_rememberPanel == null) return;
            bool show = _rememberCandidate != null;
            _rememberPanel.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
            if (!show) return;
            _rememberNameBox.Text = _rememberCandidate.DefaultName;
            _rememberDetailText.Text = string.IsNullOrEmpty(_rememberCandidate.Address)
                ? "Saves the verified fingerprint in this PC\u2019s profile so you can choose it next time. You can add an address later."
                : "Saves the verified fingerprint and " + _rememberCandidate.Address + " in this PC\u2019s profile so you can choose it next time.";
            bool idle = CanInteractWithForm();
            _rememberSaveButton.IsEnabled = idle;
            _rememberNotNowButton.IsEnabled = idle;
        }

        private void OfferRemember(TransferRequest request)
        {
            if (request == null) return;
            string address = string.Empty;
            // Offline Wi-Fi: never persist an offline peer/gateway address into devices.json via Remember.
            if (request.Transport == TransportKind.Wifi && !request.Offline && !_offlineMode)
            {
                if (request.Kind == OperationKind.Send)
                {
                    string normalized;
                    string error;
                    if (FastShareValidation.TryNormalizeIPv4(request.PeerIp, out normalized, out error)) address = normalized;
                }
                else if (!string.IsNullOrEmpty(_lastAcceptedPeerIp))
                {
                    address = _lastAcceptedPeerIp;
                }
            }
            string defaultName = string.IsNullOrEmpty(address)
                ? "Phone"
                : ((request.Kind == OperationKind.Send ? "Receiver " : "Sender ") + address);
            _rememberCandidate = new RememberCandidate
            {
                Pin = request.PeerPin,
                Address = address,
                Kind = request.Kind,
                Transport = request.Transport,
                DefaultName = defaultName
            };
            UpdateRememberUi();
        }

        private async void OnRememberSaveClick(object sender, RoutedEventArgs e)
        {
            await RememberOfferAsync();
        }

        internal async Task<bool> RememberOfferAsync()
        {
            if (!CanInteractWithForm() || _rememberCandidate == null) return false;
            RememberCandidate candidate = _rememberCandidate;
            string name = (_rememberNameBox.Text ?? string.Empty).Trim();
            if (name.Length == 0) name = candidate.DefaultName;
            DeviceProfile existing = _deviceStore.FindByPin(candidate.Pin);
            if (existing != null)
            {
                // Never overwrite an existing profile silently: select it exactly as saved.
                ClearRememberOffer();
                SelectDevice(existing.Id);
                _pinBox.Clear();
                SetStatus(StatusKind.Idle, "Already saved as " + existing.Name, "The saved fingerprint, name, and address were left unchanged.");
                return false;
            }
            DeviceProfile device = _deviceStore.RememberVerified(name, candidate.Pin, candidate.Address);
            _identityBusy = true;
            UpdateInteractionState();
            bool saved = false;
            try
            {
                saved = await Task.Run(delegate { return _deviceStore.Save(); });
            }
            finally
            {
                _identityBusy = false;
            }
            if (_closing) return false;
            ClearRememberOffer();
            SelectDevice(device.Id);
            _pinBox.Clear();
            UpdateInteractionState();
            if (saved)
            {
                SetStatus(StatusKind.Idle, "Device saved", device.Name + " is now in Devices. Choose it for Send or Receive.");
            }
            else
            {
                SetStatus(StatusKind.Error, "Device could not be saved", "FastShare could not write devices.json under LocalAppData. Check access and try again.");
            }
            return saved;
        }

        private void OnRememberNotNowClick(object sender, RoutedEventArgs e)
        {
            if (!CanInteractWithForm()) return;
            ClearRememberOffer();
            UpdateInteractionState();
        }

        private async void OnForgetDeviceClick(object sender, RoutedEventArgs e)
        {
            if (!CanInteractWithForm()) return;
            DeviceProfile device = _deviceStore.Find(_selectedDeviceId);
            if (device == null) return;
            await ForgetDeviceAsync(device);
        }

        /// <summary>
        /// Forgets a saved device. A paired device is first removed from ftx's own trust
        /// store; if that fails the local profile is kept so the UI never claims a trust
        /// entry is gone when it is not. Runs process I/O on background tasks only.
        /// </summary>
        internal async Task<bool> ForgetDeviceAsync(DeviceProfile device)
        {
            if (device == null || !CanInteractWithForm()) return false;
            _identityBusy = true;
            UpdateInteractionState();
            FtxSession session = null;
            try
            {
                if (device.Paired)
                {
                    string enginePath = ResolveEnginePath();
                    if (enginePath == null)
                    {
                        SetStatus(StatusKind.Error, "Could not remove trust entry", "ftx.exe was not found next to FastShare.exe, so the device was kept in Devices.");
                        return false;
                    }
                    FtxCommand command;
                    try
                    {
                        command = FtxCommandBuilder.BuildTrustRemove(device.Pin, _paths, enginePath);
                        await Task.Run(delegate { _paths.EnsureDirectories(); });
                    }
                    catch (Exception)
                    {
                        SetStatus(StatusKind.Error, "Could not remove trust entry", "FastShare could not prepare its per-user folder, so the device was kept in Devices.");
                        return false;
                    }
                    session = new FtxSession(command, _paths.AppDataRoot);
                    if (!session.Start())
                    {
                        SetStatus(StatusKind.Error, "Could not remove trust entry", "ftx.exe could not be started, so the device was kept in Devices. Try again.");
                        return false;
                    }
                    ProcessOutcome outcome = await session.ReadAsync(null, null);
                    if (_closing) return false;
                    if (!outcome.Started || outcome.WasCancelled || outcome.ExitCode != 0)
                    {
                        SetStatus(StatusKind.Error, "Could not remove trust entry", "The device was kept in Devices because its trust entry could not be removed. Try again.");
                        return false;
                    }
                }

                string removedName = device.Name;
                _directPeerCache.Remove(DirectPeerResolver.CacheKey(device));
                _deviceStore.Remove(device.Id);
                try
                {
                    // Timing history for every route (LAN, Android-hosted Direct, Windows-hosted Direct) follows the device,
                    // together with the legacy pooled Direct file written by earlier builds.
                    new RouteHistory(_paths.AppDataRoot, device.Pin, ShareRoute.Lan).Forget();
                    new RouteHistory(_paths.AppDataRoot, device.Pin, ShareRoute.AndroidDirect).Forget();
                    new RouteHistory(_paths.AppDataRoot, device.Pin, ShareRoute.WindowsDirect).Forget();
                    new RouteHistory(_paths.AppDataRoot, device.Pin, true).Forget();
                }
                catch (Exception) { /* History cleanup is best-effort and never blocks forgetting a device. */ }
                bool saved = await Task.Run(delegate { return _deviceStore.Save(); });
                if (_closing) return false;
                if (string.Equals(_selectedDeviceId, device.Id, StringComparison.Ordinal)) _selectedDeviceId = null;
                if (string.Equals(_lastSelectedPin, device.Pin, StringComparison.Ordinal)) _lastSelectedPin = string.Empty;
                if (_rememberCandidate != null && string.Equals(_rememberCandidate.Pin, device.Pin, StringComparison.Ordinal)) ClearRememberOffer();
                SaveSelectionPreference();
                RefreshDeviceChips();
                ApplyDeviceSelection();
                UpdateSimpleVisibility();
                _pinBox.Clear();
                if (saved)
                {
                    SetStatus(StatusKind.Idle, "Forgot " + removedName, "Removed " + removedName + " and its saved fingerprint from this PC.");
                }
                else
                {
                    SetStatus(StatusKind.Error, "Could not update devices.json", "The device was removed for this session, but its profile file could not be rewritten.");
                }
                return true;
            }
            finally
            {
                if (session != null)
                {
                    try { session.Dispose(); } catch (Exception) { }
                }
                _identityBusy = false;
                if (!_closing) UpdateInteractionState();
            }
        }

        private void OnModeTrackSizeChanged(object sender, SizeChangedEventArgs e)
        {
            UpdateModePill(false);
        }

        private void UpdateModePill(bool animate)
        {
            double trackWidth = _modeTrackGrid.ActualWidth;
            if (trackWidth <= 0.0) return;
            double half = trackWidth / 2.0;
            _modePill.Width = half;
            double targetX = _mode == OperationKind.Receive ? half : 0.0;
            if (animate && AnimationsEnabled && !_closing)
            {
                Motion.AnimateTo(_modePillTransform, TranslateTransform.XProperty, targetX, Motion.ModePillMilliseconds, Motion.EaseOut, true);
            }
            else
            {
                Motion.SetFinal(_modePillTransform, TranslateTransform.XProperty, targetX);
            }
        }

        private void AnimateFormChange()
        {
            if (!AnimationsEnabled || _closing)
            {
                Motion.SetFinal(_formContent, UIElement.OpacityProperty, 1.0);
                Motion.SetFinal(_formContentTransform, TranslateTransform.YProperty, 0.0);
                return;
            }
            Motion.AnimateFromTo(_formContent, UIElement.OpacityProperty, 0.0, 1.0, Motion.FormChangeMilliseconds, Motion.EaseOut, true);
            Motion.AnimateFromTo(_formContentTransform, TranslateTransform.YProperty, 6.0, 0.0, Motion.FormChangeMilliseconds, Motion.EaseOut, true);
        }

        private void AnimateOverlayCard(FrameworkElement card, ScaleTransform scale)
        {
            if (!AnimationsEnabled || _closing)
            {
                ResetOverlayCard(card, scale);
                return;
            }
            Motion.AnimateFromTo(card, UIElement.OpacityProperty, 0.0, 1.0, Motion.OverlayRevealMilliseconds, Motion.EaseOut, true);
            Motion.AnimateFromTo(scale, ScaleTransform.ScaleXProperty, 0.97, 1.0, Motion.OverlayRevealMilliseconds, Motion.EaseOut, true);
            Motion.AnimateFromTo(scale, ScaleTransform.ScaleYProperty, 0.97, 1.0, Motion.OverlayRevealMilliseconds, Motion.EaseOut, true);
        }

        private static void ResetOverlayCard(FrameworkElement card, ScaleTransform scale)
        {
            Motion.SetFinal(card, UIElement.OpacityProperty, 1.0);
            Motion.SetFinal(scale, ScaleTransform.ScaleXProperty, 1.0);
            Motion.SetFinal(scale, ScaleTransform.ScaleYProperty, 1.0);
        }

        // ---- Chooser motion, picker lift, and press responses ---------------------------

        private void AnimateChooserTileScale(double target, double milliseconds)
        {
            if (!AnimationsEnabled || _closing)
            {
                Motion.SetFinal(_chooserTileScale, ScaleTransform.ScaleXProperty, 1.0);
                Motion.SetFinal(_chooserTileScale, ScaleTransform.ScaleYProperty, 1.0);
                return;
            }
            Motion.AnimateTo(_chooserTileScale, ScaleTransform.ScaleXProperty, target, milliseconds, Motion.EaseOut, true);
            Motion.AnimateTo(_chooserTileScale, ScaleTransform.ScaleYProperty, target, milliseconds, Motion.EaseOut, true);
        }

        private void UpdatePaperLift(double milliseconds)
        {
            bool enabled = AnimationsEnabled && !_closing;
            double target = 0.0;
            if (enabled)
            {
                if (_chooserPressed || _paperLiftHold) target = -7.0;
                else if (_chooserHovered || _chooserCard.IsMouseOver) target = -3.0;
            }
            Motion.AnimateTo(_emptyPaperTransform, TranslateTransform.YProperty, target, milliseconds, Motion.EaseOut, enabled);
            Motion.AnimateTo(_selectedPaperTransform, TranslateTransform.YProperty, target, milliseconds, Motion.EaseOut, enabled);
        }

        internal bool BeginPickerLift()
        {
            if (!AnimationsEnabled || _closing) return false;
            _paperLiftHold = true;
            UpdatePaperLift(120.0);
            return true;
        }

        internal void EndPickerLift()
        {
            _paperLiftHold = false;
            if (_closing) return;
            AnimateChooserTileScale(1.0, 140.0);
            UpdatePaperLift(220.0);
        }

        private void OnChooserMouseEnter(object sender, MouseEventArgs e)
        {
            _chooserHovered = true;
            if (!_chooserPressed && !_paperLiftHold) UpdatePaperLift(160.0);
        }

        private void OnChooserMouseLeave(object sender, MouseEventArgs e)
        {
            _chooserHovered = false;
            if (!_chooserPressed && !_paperLiftHold) UpdatePaperLift(180.0);
        }

        private void OnChooserPreviewMouseLeftDown(object sender, MouseButtonEventArgs e)
        {
            if (!CanInteractWithForm()) return;
            _chooserPressed = true;
            if (!AnimationsEnabled) return;
            AnimateChooserTileScale(0.975, Motion.ButtonPressMilliseconds);
            UpdatePaperLift(120.0);
        }

        private void OnChooserPreviewMouseLeftUp(object sender, MouseButtonEventArgs e)
        {
            if (_chooserPressed) EndChooserPress();
        }

        private void OnChooserLostMouseCapture(object sender, MouseEventArgs e)
        {
            if (_chooserPressed) EndChooserPress();
        }

        private void EndChooserPress()
        {
            _chooserPressed = false;
            AnimateChooserTileScale(1.0, 140.0);
            if (_paperLiftHold) return;
            QueuePaperSettleAfterClick();
        }

        private void QueuePaperSettleAfterClick()
        {
            if (_closing) return;
            Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(delegate
            {
                if (!_closing && !_paperLiftHold && !_chooserPressed) UpdatePaperLift(220.0);
            }));
        }

        private void AttachPressResponse(ButtonBase button)
        {
            if (button == null) return;
            ScaleTransform scale = new ScaleTransform(1.0, 1.0);
            button.RenderTransformOrigin = new Point(0.5, 0.5);
            button.RenderTransform = scale;
            _pressTransforms.Add(scale);
            button.PreviewMouseLeftButtonDown += delegate { if (button.IsEnabled) AnimatePressScale(scale, 0.97); };
            button.PreviewMouseLeftButtonUp += delegate { AnimatePressScale(scale, 1.0); };
            button.MouseLeave += delegate { AnimatePressScale(scale, 1.0); };
            button.LostMouseCapture += delegate { AnimatePressScale(scale, 1.0); };
            button.IsEnabledChanged += delegate { if (!button.IsEnabled) AnimatePressScale(scale, 1.0); };
        }

        private void AnimatePressScale(ScaleTransform scale, double target)
        {
            if (!AnimationsEnabled || _closing)
            {
                Motion.SetFinal(scale, ScaleTransform.ScaleXProperty, 1.0);
                Motion.SetFinal(scale, ScaleTransform.ScaleYProperty, 1.0);
                return;
            }
            Motion.AnimateTo(scale, ScaleTransform.ScaleXProperty, target, Motion.ButtonPressMilliseconds, Motion.EaseOut, true);
            Motion.AnimateTo(scale, ScaleTransform.ScaleYProperty, target, Motion.ButtonPressMilliseconds, Motion.EaseOut, true);
        }

        // ---- Verified-success celebration ------------------------------------------------

        private void HideSuccessBurst()
        {
            _successBurst.Visibility = Visibility.Collapsed;
            _successCheckPath.StrokeDashArray = null;
            Motion.SetFinal(_successCheckPath, System.Windows.Shapes.Shape.StrokeDashOffsetProperty, 0.0);
            Motion.SetFinal(_successCheckScale, ScaleTransform.ScaleXProperty, 1.0);
            Motion.SetFinal(_successCheckScale, ScaleTransform.ScaleYProperty, 1.0);
            ResetGlint(_successGlint1, _successGlint1Scale);
            ResetGlint(_successGlint2, _successGlint2Scale);
            ResetGlint(_successGlint3, _successGlint3Scale);
        }

        private static void ResetGlint(System.Windows.Shapes.Path glint, ScaleTransform scale)
        {
            Motion.SetFinal(glint, UIElement.OpacityProperty, 0.0);
            Motion.SetFinal(scale, ScaleTransform.ScaleXProperty, 1.0);
            Motion.SetFinal(scale, ScaleTransform.ScaleYProperty, 1.0);
        }

        private void PlaySuccessCelebration()
        {
            HideSuccessBurst();
            _statusGlyph.Visibility = Visibility.Collapsed;
            _successBurst.Visibility = Visibility.Visible;

            _successCheckPath.StrokeDashArray = new DoubleCollection(new double[] { 9.0, 9.0 });
            Motion.SetFinal(_successCheckPath, System.Windows.Shapes.Shape.StrokeDashOffsetProperty, 0.0);
            DoubleAnimation draw = new DoubleAnimation(9.0, 0.0, new Duration(TimeSpan.FromMilliseconds(240.0)));
            draw.EasingFunction = Motion.EaseOut;
            draw.FillBehavior = FillBehavior.Stop;
            _successCheckPath.BeginAnimation(System.Windows.Shapes.Shape.StrokeDashOffsetProperty, draw);

            IEasingFunction pop = Motion.CreateBackEaseOut(0.55);
            Motion.AnimateFromTo(_successCheckScale, ScaleTransform.ScaleXProperty, 0.65, 1.0, 320.0, pop, true);
            Motion.AnimateFromTo(_successCheckScale, ScaleTransform.ScaleYProperty, 0.65, 1.0, 320.0, pop, true);

            AnimateGlint(_successGlint1, _successGlint1Scale, 0.0);
            AnimateGlint(_successGlint2, _successGlint2Scale, 35.0);
            AnimateGlint(_successGlint3, _successGlint3Scale, 70.0);
        }

        private static void AnimateGlint(System.Windows.Shapes.Path glint, ScaleTransform scale, double delayMilliseconds)
        {
            DoubleAnimationUsingKeyFrames opacity = new DoubleAnimationUsingKeyFrames();
            opacity.Duration = new Duration(TimeSpan.FromMilliseconds(280.0));
            opacity.BeginTime = TimeSpan.FromMilliseconds(delayMilliseconds);
            opacity.FillBehavior = FillBehavior.Stop;
            opacity.KeyFrames.Add(new LinearDoubleKeyFrame(0.0, KeyTime.FromTimeSpan(TimeSpan.Zero)));
            opacity.KeyFrames.Add(new LinearDoubleKeyFrame(1.0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(55.0))));
            opacity.KeyFrames.Add(new LinearDoubleKeyFrame(0.0, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(280.0))));
            glint.BeginAnimation(UIElement.OpacityProperty, opacity);
            scale.BeginAnimation(ScaleTransform.ScaleXProperty, CreateGlintScaleAnimation(delayMilliseconds));
            scale.BeginAnimation(ScaleTransform.ScaleYProperty, CreateGlintScaleAnimation(delayMilliseconds));
        }

        private static DoubleAnimationUsingKeyFrames CreateGlintScaleAnimation(double delayMilliseconds)
        {
            DoubleAnimationUsingKeyFrames scale = new DoubleAnimationUsingKeyFrames();
            scale.Duration = new Duration(TimeSpan.FromMilliseconds(280.0));
            scale.BeginTime = TimeSpan.FromMilliseconds(delayMilliseconds);
            scale.FillBehavior = FillBehavior.Stop;
            scale.KeyFrames.Add(new LinearDoubleKeyFrame(0.35, KeyTime.FromTimeSpan(TimeSpan.Zero)));
            scale.KeyFrames.Add(new LinearDoubleKeyFrame(1.15, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(100.0))));
            scale.KeyFrames.Add(new LinearDoubleKeyFrame(0.55, KeyTime.FromTimeSpan(TimeSpan.FromMilliseconds(280.0))));
            return scale;
        }

        private void CancelAnimationsForClose()
        {
            _chooserPressed = false;
            _paperLiftHold = false;
            _chooserHovered = false;
            UpdateModePill(false);
            Motion.SetFinal(_formContent, UIElement.OpacityProperty, 1.0);
            Motion.SetFinal(_formContentTransform, TranslateTransform.YProperty, 0.0);
            Motion.SetFinal(_chooserTileScale, ScaleTransform.ScaleXProperty, 1.0);
            Motion.SetFinal(_chooserTileScale, ScaleTransform.ScaleYProperty, 1.0);
            Motion.SetFinal(_emptyPaperTransform, TranslateTransform.YProperty, 0.0);
            Motion.SetFinal(_selectedPaperTransform, TranslateTransform.YProperty, 0.0);
            ResetOverlayCard(_keyCard, _keyCardScale);
            ResetOverlayCard(_confirmCard, _confirmCardScale);
            ResetOverlayCard(_pairCard, _pairCardScale);
            ResetOverlayCard(_offerCard, _offerCardScale);
            ResetOverlayCard(_offlineCard, _offlineCardScale);
            HideSuccessBurst();
            _statusGlyph.Visibility = Visibility.Visible;
            foreach (ScaleTransform scale in _pressTransforms)
            {
                Motion.SetFinal(scale, ScaleTransform.ScaleXProperty, 1.0);
                Motion.SetFinal(scale, ScaleTransform.ScaleYProperty, 1.0);
            }
        }

        private void UpdateChooserState()
        {
            UpdatePrimaryAction();
            RefreshDeviceCards();
            bool send = _mode == OperationKind.Send;
            string selectedPath = send ? _filePath : _folderPath;
            bool hasSelection = !string.IsNullOrEmpty(selectedPath);
            _chooserEmptyPanel.Visibility = hasSelection ? Visibility.Collapsed : Visibility.Visible;
            _chooserSelectedPanel.Visibility = hasSelection ? Visibility.Visible : Visibility.Collapsed;
            if (_stepOneTitleText != null) _stepOneTitleText.Text = send ? "Choose a file" : "Choose a folder";
            UpdateReceiveNearbyUi();
            // ZIP lives under More options, and its badge stays visible on the drop panel whenever it is on.
            UpdateZipUi();
            Find<StackPanel>("BundleActions").Visibility = send ? Visibility.Visible : Visibility.Collapsed;
            if (!send) _dropCue.Visibility = Visibility.Collapsed;

            if (!hasSelection)
            {
                _emptyTitleText.Text = send ? "Drop files here" : "Choose a folder";
                _emptySubtitleText.Text = send ? "Files, folders, or pasted text" : "Keep this screen open while waiting.";
                _browseEmptyButton.Content = send ? "Browse files\u2026" : "Browse folders\u2026";
                _browseEmptyButton.ToolTip = send
                    ? "Choose files. Nothing is sent until you review and confirm."
                    : "Choose an existing folder for received files.";
                return;
            }

            _selectedMetaLabel.Text = send && !_sendFolder ? "Selected file" : "Selected folder";
            _selectedBaseNameText.Text = SafeLeafName(selectedPath);
            _selectedBaseNameText.ToolTip = selectedPath;
            if (send)
            {
                string size = "Size unavailable";
                try
                {
                    FileInfo info = new FileInfo(selectedPath);
                    size = info.Exists ? EngineActions.FormatBytes(info.Length) : "File no longer available";
                }
                catch (Exception)
                {
                    size = "Size unavailable";
                }
                _selectedMetaText.Text = _sendFolder ? "Includes hidden files. Empty folders are omitted." :
                    _extraFiles != null ? (_extraFiles.Length + 1) + " files · verified individually" : size;
            }
            else
            {
                _selectedMetaText.Text = "Existing files are never overwritten.";
            }
        }

        private static string SafeLeafName(string path)
        {
            try
            {
                string trimmed = path.TrimEnd('\\', '/');
                string name = Path.GetFileName(trimmed);
                if (!string.IsNullOrEmpty(name)) return name;
                return trimmed;
            }
            catch (Exception)
            {
                return path;
            }
        }

        private void UpdateInteractionState()
        {
            bool formEnabled = !_busy && !_identityBusy && !_confirmOpen && !_keyOpen && !_pairOpen && !_discovering && !_offerPending && !_offlineDialogOpen && !_closing;
            bool running = _busy || _discovering;
            bool normalWifi = IsNormalWiFi;
            if (_wifiInfoOpen && (_closing || !normalWifi || _confirmOpen || _keyOpen || _pairOpen || _offerPending || _offlineDialogOpen || _appearanceOpen))
            {
                CloseWiFiInfoPopup(false);
            }
            _wifiInfoLayer.Visibility = _wifiInfoOpen ? Visibility.Visible : Visibility.Collapsed;
            Find<Button>("ChooseFastestButton").IsEnabled = formEnabled && _directLab == null;
            Find<Button>("DirectSendButton").IsEnabled = formEnabled;
            _wifiBandButton.IsEnabled = !_closing && normalWifi && !_confirmOpen && !_keyOpen && !_pairOpen && !_offerPending && !_offlineDialogOpen && !_appearanceOpen;
            if (_appearanceOpen && (_confirmOpen || _keyOpen || _pairOpen || _offerPending || _offlineDialogOpen || _closing))
            {
                CloseAppearancePopup(false);
            }
            _myKeyButton.IsEnabled = formEnabled;
            _appearanceButton.IsEnabled = !_closing;
            _appearanceLayer.Visibility = _appearanceOpen ? Visibility.Visible : Visibility.Collapsed;
            _modePanel.IsEnabled = formEnabled;
            _mainScroll.IsEnabled = formEnabled;
            _primaryButton.Visibility = running ? Visibility.Collapsed : Visibility.Visible;
            _primaryButton.IsEnabled = formEnabled;
            _cancelButton.Visibility = running ? Visibility.Visible : Visibility.Collapsed;
            _cancelButton.IsEnabled = (_busy && !_cancelRequested) || (_discovering && !_discoveryCancelled);
            _cancelButton.Content = _cancelRequested ? "Cancelling..." : (_discovering ? (_discoveryCancelled ? "Stopping..." : "Stop search") : "Cancel");
            _confirmOverlay.Visibility = _confirmOpen ? Visibility.Visible : Visibility.Collapsed;
            _keyOverlay.Visibility = _keyOpen ? Visibility.Visible : Visibility.Collapsed;
            _pairOverlay.Visibility = _pairOpen ? Visibility.Visible : Visibility.Collapsed;
            _offerOverlay.Visibility = _offerPending ? Visibility.Visible : Visibility.Collapsed;
            _offlineOverlay.Visibility = _offlineDialogOpen ? Visibility.Visible : Visibility.Collapsed;
            _offlineCloseButton.IsEnabled = _offlineDialogOpen && !_closing;
            _offlineUseButton.IsEnabled = _offlineDialogOpen && !_closing;
            _offlineExitButton.IsEnabled = formEnabled && _offlineMode;
            _noRouterButton.IsEnabled = formEnabled;
            _keyCloseButton.IsEnabled = _keyOpen && !_closing;
            _forgetDeviceButton.IsEnabled = formEnabled && _selectedDeviceId != null;
            _rememberSaveButton.IsEnabled = formEnabled && _rememberCandidate != null;
            _rememberNotNowButton.IsEnabled = formEnabled && _rememberCandidate != null;
            _findNearbyButton.IsEnabled = formEnabled && _transport == TransportKind.Wifi;
            UpdateMoreOptionsUi();
            _receiveNearbyButton.IsEnabled = formEnabled && _mode == OperationKind.Receive && _transport == TransportKind.Wifi && !_offlineMode;
            _advancedToggleButton.IsEnabled = !_busy && !_identityBusy && !_confirmOpen && !_keyOpen && !_pairOpen && !_discovering && !_offerPending && !_offlineDialogOpen && !_closing;
            UpdateKeyOverlayState();
            UpdatePairUi();
            UpdateOfferUi();
        }

        private void UpdateKeyOverlayState()
        {
            bool loaded = !string.IsNullOrEmpty(_localFingerprint);
            _keyEmptyPanel.Visibility = loaded ? Visibility.Collapsed : Visibility.Visible;
            _keyLoadedPanel.Visibility = loaded ? Visibility.Visible : Visibility.Collapsed;

            if (loaded)
            {
                string rows = FastShareValidation.FormatPinRows(_localFingerprint);
                if (_keyValueBox.Text != rows) _keyValueBox.Text = rows;
                _keyCopyButton.IsEnabled = _keyOpen && !_identityBusy && !_closing;
                _keyErrorText.Visibility = Visibility.Collapsed;
                _keyLoadButton.IsEnabled = false;
            }
            else
            {
                _keyLoadButton.Content = _identityBusy
                    ? "Reading fingerprint..."
                    : (!string.IsNullOrEmpty(_keyError) ? "Try again" : "Show my fingerprint");
                _keyLoadButton.IsEnabled = _keyOpen && !_identityBusy && !_closing;
                _keyErrorText.Text = _keyError ?? string.Empty;
                _keyErrorText.Visibility = string.IsNullOrEmpty(_keyError) ? Visibility.Collapsed : Visibility.Visible;
                _keyCopyButton.IsEnabled = false;
            }
        }

        private void SetStatus(StatusKind kind, string title, string detail)
        {
            SetStatusCore(kind, title, detail, true);
        }

        private void SetStatusCore(StatusKind kind, string title, string detail, bool celebrate)
        {
            ThemePalette palette = CurrentPalette;
            bool accessible = IsAccessibleAppearance;
            Color badgeColor;
            Color glyphColor;
            Color titleColor;
            string glyphData;
            switch (kind)
            {
                case StatusKind.Working:
                    badgeColor = accessible ? palette.Soft : Color.FromRgb(0xEA, 0xF0, 0xFF);
                    glyphColor = accessible ? palette.Primary : Color.FromRgb(0x26, 0x56, 0xE8);
                    titleColor = accessible ? palette.Ink : Color.FromRgb(0x10, 0x1B, 0x38);
                    glyphData = "M8,2.5 A5.5,5.5 0 1 1 2.5,8";
                    break;
                case StatusKind.Success:
                    if (accessible)
                    {
                        badgeColor = palette.SuccessBg;
                        glyphColor = palette.SuccessText;
                        titleColor = palette.SuccessText;
                    }
                    else
                    {
                        badgeColor = Color.FromRgb(0xE3, 0xF7, 0xEF);
                        glyphColor = Color.FromRgb(0x0A, 0x7F, 0x5C);
                        titleColor = Color.FromRgb(0x0A, 0x6B, 0x4B);
                    }
                    glyphData = "M3,8.5 L6.8,12 L13,4.5";
                    break;
                case StatusKind.Warning:
                case StatusKind.Error:
                    if (accessible)
                    {
                        // Accessible palettes never rely on hue alone: warnings and errors use a drawn
                        // triangle + exclamation icon alongside the error/warning text. Success keeps its check glyph.
                        badgeColor = palette.ErrorBg;
                        glyphColor = palette.ErrorText;
                        titleColor = palette.ErrorText;
                        glyphData = "M8,1.8 L14.8,13.9 L1.2,13.9 Z M8,5.8 L8,9.9 M8,11.4 L8,11.9";
                    }
                    else if (kind == StatusKind.Warning)
                    {
                        badgeColor = Color.FromRgb(0xFF, 0xF4, 0xD9);
                        glyphColor = Color.FromRgb(0x8A, 0x5A, 0x00);
                        titleColor = Color.FromRgb(0x8A, 0x5A, 0x00);
                        glyphData = "M8,3 L8,9 M8,12.4 L8,12.6";
                    }
                    else
                    {
                        badgeColor = Color.FromRgb(0xFD, 0xEC, 0xEC);
                        glyphColor = Color.FromRgb(0xC9, 0x35, 0x3B);
                        titleColor = Color.FromRgb(0xC9, 0x35, 0x3B);
                        glyphData = "M4,4 L12,12 M12,4 L4,12";
                    }
                    break;
                default:
                    if (accessible)
                    {
                        badgeColor = palette.Soft;
                        glyphColor = palette.Secondary;
                        titleColor = palette.Ink;
                    }
                    else
                    {
                        badgeColor = Color.FromRgb(0xE9, 0xEE, 0xF9);
                        glyphColor = Color.FromRgb(0x53, 0x63, 0x80);
                        titleColor = Color.FromRgb(0x10, 0x2F, 0x2A);
                    }
                    glyphData = "M3,8 L13,8";
                    break;
            }
            _lastStatusKind = kind;
            _lastStatusTitle = title;
            _lastStatusDetail = detail;
            _statusTitle.Text = title ?? string.Empty;
            _statusDetail.Text = detail ?? string.Empty;
            Find<Button>("ExportProof").Visibility = kind == StatusKind.Success && _signedReceipt != null
                ? Visibility.Visible : Visibility.Collapsed;
            Find<Button>("CopyReceipt").Visibility = kind == StatusKind.Success && _statusDetail.Text.Contains("\nSHA-256: ")
                ? Visibility.Visible : Visibility.Collapsed;
            _statusDetail.Visibility = string.IsNullOrEmpty(detail) ? Visibility.Collapsed : Visibility.Visible;
            _statusIconBadge.Background = MakeBrush(badgeColor.R, badgeColor.G, badgeColor.B);
            _statusGlyph.Stroke = MakeBrush(glyphColor.R, glyphColor.G, glyphColor.B);
            _statusGlyph.Data = Geometry.Parse(glyphData);
            _statusTitle.Foreground = MakeBrush(titleColor.R, titleColor.G, titleColor.B);
            if (kind != StatusKind.Working && _transferScene != null)
            {
                _transferScene.Hide();
                _transferPercentBig.Visibility = Visibility.Collapsed;
            }
            bool showBar = (_busy || _discovering) && kind == StatusKind.Working;
            _transferProgress.Visibility = showBar ? Visibility.Visible : Visibility.Collapsed;
            if (showBar)
            {
                // Stage renderers replace this with a determinate value from real engine counters.
                _transferProgress.IsIndeterminate = true;
                _transferProgress.Value = 0.0;
            }

            if (kind == StatusKind.Success && celebrate)
            {
                if (AnimationsEnabled && !_closing)
                {
                    PlaySuccessCelebration();
                }
                else
                {
                    HideSuccessBurst();
                    _statusGlyph.Visibility = Visibility.Visible;
                }
            }
            else
            {
                HideSuccessBurst();
                _statusGlyph.Visibility = Visibility.Visible;
            }
        }

        private static void FocusAndSelect(TextBox box)
        {
            if (box == null || !box.IsEnabled) return;
            box.Focus();
            box.SelectAll();
        }

        private void ShowInputError(string error)
        {
            bool technical = error.StartsWith("Receiver IPv4", StringComparison.Ordinal) || error.StartsWith("Local IPv4", StringComparison.Ordinal) ||
                error.StartsWith("Peer fingerprint", StringComparison.Ordinal) || error.StartsWith("Port", StringComparison.Ordinal) ||
                error.StartsWith("Phone port", StringComparison.Ordinal) || error.StartsWith("File", StringComparison.Ordinal) || error.StartsWith("Save folder", StringComparison.Ordinal);
            if (technical && !_advancedOpen && error.StartsWith("Receiver IPv4", StringComparison.Ordinal))
            {
                // A saved phone without a current address needs the Advanced address field (or Find nearby).
                SetAdvancedExpanded(true);
            }
            SetStatus(StatusKind.Error, "Check the details", error);
            bool send = _mode == OperationKind.Send;
            bool usb = _transport == TransportKind.Usb;
            if (error.StartsWith("Receiver IPv4", StringComparison.Ordinal)) FocusAndSelect(_selectedDeviceId != null ? _savedDeviceAddressBox : _peerIpBox);
            else if (error.StartsWith("Phone port", StringComparison.Ordinal)) FocusAndSelect(send ? _usbSendPhonePortBox : _usbReceivePhonePortBox);
            else if (error.StartsWith("Port", StringComparison.Ordinal)) FocusAndSelect(send ? _sendPortBox : (usb ? _usbReceivePcPortBox : _listenPortBox));
            else if (error.StartsWith("Local IPv4", StringComparison.Ordinal)) FocusAndSelect(send ? _localIpBox : _listenIpBox);
            else if (error.StartsWith("Peer fingerprint", StringComparison.Ordinal)) FocusAndSelect(_pinBox);
            else if (error.StartsWith("File", StringComparison.Ordinal) || error.StartsWith("Save folder", StringComparison.Ordinal))
            {
                if (send ? !string.IsNullOrEmpty(_filePath) : !string.IsNullOrEmpty(_folderPath)) _changeSelectionButton.Focus();
                else _browseEmptyButton.Focus();
            }
        }

        // ---- Paste action ----------------------------------------------------------------

        private void OnPastePinClick(object sender, RoutedEventArgs e)
        {
            if (!CanInteractWithForm()) return;
            string text;
            try
            {
                if (!Clipboard.ContainsText(TextDataFormat.UnicodeText))
                {
                    SetStatus(StatusKind.Error, "Clipboard has no text", "Copy a 64-character fingerprint, then choose Paste.");
                    return;
                }
                text = Clipboard.GetText(TextDataFormat.UnicodeText);
            }
            catch (Exception)
            {
                SetStatus(StatusKind.Error, "Could not read the clipboard", "Try copying the fingerprint again, then choose Paste.");
                return;
            }
            ApplyPastedFingerprint(text);
        }

        internal bool ApplyPastedFingerprint(string text)
        {
            if (!CanInteractWithForm()) return false;
            string normalized;
            string error;
            if (!FastShareValidation.TryNormalizePastedPin(text, out normalized, out error))
            {
                SetStatus(StatusKind.Error, "Clipboard is not a fingerprint", error);
                FocusAndSelect(_pinBox);
                return false;
            }
            if (_selectedDeviceId != null)
            {
                // Typing/pasting a manual fingerprint explicitly switches from a saved phone to manual entry.
                _selectedDeviceId = null;
                PersistManualSelection();
                ClearRememberOffer();
                RefreshDeviceChips();
                ApplyDeviceSelection();
                UpdateSimpleVisibility();
            }
            _pinBox.Text = FastShareValidation.FormatPinRows(normalized);
            SetStatus(StatusKind.Idle, "Fingerprint pasted", "");
            _pinBox.Focus();
            _pinBox.CaretIndex = _pinBox.Text.Length;
            return true;
        }

        // ---- Review / primary action -----------------------------------------------------

        private sealed class SimpleDirectSendPick
        {
            internal string FilePath;
            internal string[] ExtraFiles;
            internal string DeviceId;
            internal string Pin;
            internal string Name;
        }

        private bool HasUniqueSavedName(DeviceProfile device)
        {
            if (device == null) return false;
            return _deviceStore.Devices.Count(d => string.Equals(d.Name, device.Name, StringComparison.OrdinalIgnoreCase)) == 1;
        }

        /// <summary>
        /// Unambiguous simple normal-Wi-Fi Send of regular file(s) to the selected saved phone:
        /// non-folder, non-bundled, unique saved name, not Advanced/USB/Offline. Duplicate names, folders,
        /// bundles, manual pins, Advanced, USB and Offline always stay on the existing guarded paths.
        /// </summary>
        private bool IsSimpleDirectSendContext(DeviceProfile device)
        {
            if (device == null || _closing) return false;
            if (_mode != OperationKind.Send || _transport != TransportKind.Wifi || _offlineMode || _advancedOpen) return false;
            if (_sendFolder || _bundle != null) return false;
            if (string.IsNullOrEmpty(_filePath)) return false;
            if (_extraFiles != null && _extraFiles.Length == 0) return false;
            DeviceProfile current = _deviceStore.Find(device.Id);
            if (current == null || !string.Equals(current.Name, device.Name, StringComparison.Ordinal) ||
                !string.Equals(current.Pin, device.Pin, StringComparison.OrdinalIgnoreCase)) return false;
            return HasUniqueSavedName(current);
        }

        private bool HasUsableSavedLanEndpoint(DeviceProfile device)
        {
            if (device == null) return false;
            if (NearbyHintFor(device) != null) return true;
            string ip;
            string error;
            return FastShareValidation.TryNormalizeIPv4(device.Address, out ip, out error) &&
                FastShareValidation.IsPrivateIPv4(ip);
        }

        private SimpleDirectSendPick CaptureSimpleDirectPick(DeviceProfile device)
        {
            if (!CanInteractWithForm() || !IsSimpleDirectSendContext(device)) return null;
            return new SimpleDirectSendPick
            {
                FilePath = _filePath,
                ExtraFiles = _extraFiles,
                DeviceId = device.Id,
                Pin = device.Pin,
                Name = device.Name
            };
        }

        /// <summary>Re-checks the exact selection, saved phone and pin captured at the explicit click.</summary>
        private bool IsSimpleDirectPickCurrent(SimpleDirectSendPick pick)
        {
            if (pick == null || _closing) return false;
            if (_mode != OperationKind.Send || _transport != TransportKind.Wifi || _offlineMode || _advancedOpen) return false;
            if (_sendFolder || _bundle != null) return false;
            if (!string.Equals(_selectedDeviceId, pick.DeviceId, StringComparison.Ordinal)) return false;
            if (!string.Equals(_filePath, pick.FilePath, StringComparison.Ordinal)) return false;
            if (!ReferenceEquals(_extraFiles, pick.ExtraFiles)) return false;
            DeviceProfile current = _deviceStore.Find(pick.DeviceId);
            if (current == null || !string.Equals(current.Name, pick.Name, StringComparison.Ordinal) ||
                !string.Equals(current.Pin, pick.Pin, StringComparison.OrdinalIgnoreCase)) return false;
            return IsSimpleDirectSendContext(current);
        }

        private static string UnreachableReceiverDetail(DeviceProfile device)
        {
            string name = device != null ? device.Name : "the phone";
            return "Make sure this PC and " + name + " are on the same Wi-Fi. On " + name +
                ", open FastShare and tap Ready for files, then click Send to " + name +
                " again. If it still isn\u2019t found, open More options \u2192 Find nearby, or set the phone\u2019s current address in Advanced.";
        }

        /// <summary>
        /// Explicit-click simple Send: validates the captured selection, uses a fresh validated nearby hint
        /// when present, or performs ONE bounded saved-pin lookup when the saved phone has no usable address.
        /// Never retries, never discovers in the background and never changes the recipient or saved profile.
        /// </summary>
        private async Task RunSimpleDirectSendAsync(SimpleDirectSendPick pick, DeviceProfile device)
        {
            if (!IsSimpleDirectPickCurrent(pick)) return;
            if (!HasUsableSavedLanEndpoint(device))
            {
                await RunNearbyDiscoveryAsync(false);
                if (_closing || !IsSimpleDirectPickCurrent(pick)) return;
                if (NearbyHintFor(device) == null)
                {
                    string discoveryProblem = _lastStatusKind == StatusKind.Error && !string.IsNullOrEmpty(_lastStatusDetail) ? _lastStatusDetail : null;
                    string detail = UnreachableReceiverDetail(device);
                    if (!string.IsNullOrEmpty(discoveryProblem)) detail = discoveryProblem + " " + detail;
                    SetStatus(StatusKind.Error, device.Name + " isn\u2019t reachable yet", detail);
                    return;
                }
            }
            if (!IsSimpleDirectPickCurrent(pick)) return;
            PrepareRequest(pick.Pin);
        }

        private async void OnPrimaryClick(object sender, RoutedEventArgs e)
        {
            if (!CanInteractWithForm()) return;
            DeviceProfile selected = _deviceStore.Find(_selectedDeviceId);
            if (_transport == TransportKind.Direct)
            {
                if (_mode == OperationKind.Send)
                {
                    if (string.IsNullOrEmpty(_filePath)) { BrowseForFile(); return; }
                    if (selected == null)
                    {
                        SetStatus(StatusKind.Idle, "Choose a phone", _deviceStore.Devices.Count == 0
                            ? "Tap Pair phone to save your phone first, or choose Wi-Fi Direct after pairing. Nothing connects automatically."
                            : "Tap a saved phone card above, then choose Send. Nothing connects automatically.");
                        return;
                    }
                    DirectModePick pick = CaptureDirectModePick(selected);
                    if (pick != null) await StartDirectSimpleSendAsync(pick, selected);
                    return;
                }
                await StartDirectReceiveAsync(false, null);
                return;
            }
            if (_mode == OperationKind.Send && selected != null && IsSimpleDirectSendContext(selected))
            {
                SimpleDirectSendPick pick = CaptureSimpleDirectPick(selected);
                if (pick != null)
                {
                    await RunSimpleDirectSendAsync(pick, selected);
                    return;
                }
            }
            PrepareRequest(null);
        }

        private async void PrepareRequest(string directPin)
        {
            if (!CanInteractWithForm()) return;
            try
            {
                if (_offlineMode)
                {
                    // Fail closed when the selected offline local address/subnet is no longer present; never auto-switch networks.
                    string offlineReason;
                    if (!VerifyOfflineStillActive(out offlineReason))
                    {
                        SetStatus(StatusKind.Error, "Offline Wi-Fi changed", offlineReason);
                        return;
                    }
                }
                bool send = _mode == OperationKind.Send;
                bool usb = _transport == TransportKind.Usb;
                DeviceProfile saved = _deviceStore.Find(_selectedDeviceId);
                

                if (!_advancedOpen)
                {
                    // Friendly flow: Choose or drop files, tap a named saved phone, then press its named Send primary.
                    // Regular files send directly; folders, bundles, duplicates and other guarded paths still review here.
                    if (send && string.IsNullOrEmpty(_filePath)) { BrowseForFile(); return; }
                    if (!send && string.IsNullOrEmpty(_folderPath)) { BrowseForFolder(); return; }
                    if (saved == null)
                    {
                        string title = send ? "Choose a phone" : "Choose a sender";
                        string detail = _deviceStore.Devices.Count == 0
                            ? (send ? "Tap Pair phone to show a QR code, or open Advanced for a manual pin. Nothing connects automatically."
                                    : "Tap Pair phone to pair a sender first, or open Advanced for a manual pin. Nothing starts automatically.")
                            : (send ? "Tap a saved phone card above, then choose Send. Nothing connects automatically."
                                    : "Tap who is sending to you above, then choose Receive. Nothing starts automatically.");
                        SetStatus(StatusKind.Idle, title, detail);
                        if (_deviceCardsPanel.Children.Count > 0) ((UIElement)_deviceCardsPanel.Children[0]).Focus();
                        return;
                    }
                }

                NearbyHint hint = saved != null && _transport == TransportKind.Wifi && send ? NearbyHintFor(saved) : null;
                TransferRequest raw = new TransferRequest();
                raw.Kind = _mode;
                raw.Transport = _transport;
                // A saved device always contributes its stored pin; the manual box is neither read nor shown.
                raw.PeerPin = saved != null ? saved.Pin : _pinBox.Text;
                raw.FilePath = _filePath;
                raw.SendFolder = send && _sendFolder;
                raw.ExtraFiles = send ? _extraFiles : null;
                raw.DestinationDirectory = _folderPath;
                // LAN visibility is opt-in, receive-only, Wi-Fi-LAN-only; USB and Offline Wi-Fi never advertise.
                raw.Advertise = !send && _transport == TransportKind.Wifi && _visibleToNearby && !_offlineMode;
                raw.Offline = _offlineMode;
                raw.OfflinePrefix = _offlineMode && _offlineInfo != null ? _offlineInfo.PrefixLength : 0;
                int port;
                string portError;
                if (send && usb)
                {
                    int phonePort;
                    string phoneError;
                    if (!FastShareValidation.TryParsePort(_usbSendPhonePortBox.Text, out phonePort, out phoneError))
                    {
                        ShowInputError("Phone port: " + phoneError);
                        return;
                    }
                    raw.PhonePort = phonePort;
                    // The PC-side loopback port is allocated by "adb -d forward --no-rebind tcp:0 ..." at run time.
                    raw.Port = 0;
                }
                else if (!send && usb)
                {
                    if (!FastShareValidation.TryParsePort(_usbReceivePcPortBox.Text, out port, out portError))
                    {
                        ShowInputError("Port: " + portError);
                        return;
                    }
                    int phonePort;
                    string phoneError;
                    if (!FastShareValidation.TryParsePort(_usbReceivePhonePortBox.Text, out phonePort, out phoneError))
                    {
                        ShowInputError("Phone port: " + phoneError);
                        return;
                    }
                    raw.Port = port;
                    raw.PhonePort = phonePort;
                }
                else if (send)
                {
                    if (!FastShareValidation.TryParsePort(_sendPortBox.Text, out port, out portError))
                    {
                        ShowInputError("Port: " + portError);
                        return;
                    }
                    if (_offlineMode && _offlineInfo != null)
                    {
                        // Offline Wi-Fi: the local address is the verified phone-network address.
                        raw.LocalIp = _offlineInfo.LocalIp;
                        raw.Port = port;
                        if (saved != null)
                        {
                            string target = null;
                            string sessionAddress;
                            if (_offlinePeerAddresses.TryGetValue(saved.Pin, out sessionAddress) &&
                                !string.IsNullOrEmpty(sessionAddress) &&
                                FastShareValidation.IsInSubnet(sessionAddress, _offlineInfo.LocalIp, _offlineInfo.PrefixLength))
                            {
                                // Verified offline QR-pairing address for this session takes precedence over the gateway hint (and is never persisted).
                                target = sessionAddress;
                            }
                            else if (!string.IsNullOrEmpty(_offlineInfo.GatewayHint))
                            {
                                // A single unambiguous on-link gateway is only a phone address hint; the saved pin is still required.
                                target = _offlineInfo.GatewayHint;
                            }
                            else
                            {
                                string savedIp;
                                string savedIpError;
                                if (FastShareValidation.TryNormalizeIPv4(_savedDeviceAddressBox.Text, out savedIp, out savedIpError) &&
                                    FastShareValidation.IsInSubnet(savedIp, _offlineInfo.LocalIp, _offlineInfo.PrefixLength))
                                {
                                    target = savedIp;
                                }
                            }
                            if (target == null)
                            {
                                // Saved LAN addresses outside this subnet are never attempted; fresh QR pairing exchanges the current offline address.
                                SetStatus(
                                    StatusKind.Error,
                                    "Phone address needed",
                                    "This Offline Wi-Fi network (" + _offlineInfo.Describe() + ") has no single gateway hint and no saved address for " + saved.Name + " inside its subnet. Choose Pair phone and scan a fresh QR code on this active Offline Wi-Fi network so the phone shares its current address. Nothing was started and no other network was tried.");
                                return;
                            }
                            raw.PeerIp = target;
                        }
                        else
                        {
                            // Manual Advanced fallback: the typed phone address must be inside the offline subnet (validated here and by ftx.exe).
                            raw.PeerIp = _peerIpBox.Text;
                        }
                    }
                    else
                    {
                        // An explicit nearby search may refresh the target address/port for this send only (never persisted).
                        raw.PeerIp = hint != null ? hint.Ip : (saved != null ? _savedDeviceAddressBox.Text : _peerIpBox.Text);
                        raw.LocalIp = _localIpBox.Text;
                        if (hint != null)
                        {
                            raw.Port = hint.Port;
                        }
                        else
                        {
                            raw.Port = port;
                        }
                    }
                }
                else
                {
                    raw.LocalIp = _offlineMode && _offlineInfo != null ? _offlineInfo.LocalIp : _listenIpBox.Text;
                    if (!FastShareValidation.TryParsePort(_listenPortBox.Text, out port, out portError))
                    {
                        ShowInputError("Port: " + portError);
                        return;
                    }
                    raw.Port = port;
                }

                TransferRequest normalized;
                string error;
                if (!FastShareValidation.TryNormalizeRequest(raw, out normalized, out error))
                {
                    
                    ShowInputError(error);
                    return;
                }
                
                if (directPin != null)
                {
                    // Direct simple-Wi-Fi click route only: saved, explicitly named, unique, non-folder regular file(s),
                    // no bundle, not Advanced/USB/Offline. Anything else returns to the guarded review path.
                    if (!send || usb || normalized.Offline || _advancedOpen || normalized.SendFolder || _bundle != null ||
                        saved == null || !HasUniqueSavedName(saved) ||
                        !string.Equals(directPin, normalized.PeerPin, StringComparison.OrdinalIgnoreCase)) return;
                    await RunTransferAsync(normalized);
                    return;
                }
                OpenConfirmation(normalized);
            }
            catch (Exception)
            {
                SetStatus(StatusKind.Error, "Could not review this transfer", "Check the details, fingerprint, and selected item, then try again.");
            }
        }

        /// <summary>
        /// Shows the explicit review step without running anything. Confirm is a separate click.
        /// </summary>
        public void OpenConfirmation(TransferRequest normalized)
        {
            if (normalized == null) throw new ArgumentNullException("normalized");
            if (_busy || _identityBusy || _keyOpen || _pairOpen || _discovering || _offerPending || _offlineDialogOpen || _closing) return;
            ConfirmationSummary summary = FastShareValidation.BuildConfirmation(normalized);
            bool send = normalized.Kind == OperationKind.Send;
            // Friendly review only when the transfer uses the selected saved device AND the normalized pin matches it.
            // The manual Advanced flow (or any pin not matching the selected saved phone) keeps the full technical review.
            DeviceProfile saved = _selectedDeviceId == null ? null : _deviceStore.Find(_selectedDeviceId);
            bool friendly = saved != null && string.Equals(saved.Pin, normalized.PeerPin, StringComparison.Ordinal);
            _pendingRequest = normalized;
            _confirmOpen = true;
            _confirmFriendly = friendly;

            // Friendly front: real local device name, what will be sent/saved, transport, and consent.
            _confirmHeadline.Text = friendly ? (send ? "Send to " + saved.Name + "?" : "Receive from " + saved.Name + "?") : summary.Headline;
            _confirmIntro.Text = friendly
                ? (send ? "One file from this PC to " + saved.Name + ". Review it before you approve." : "One file from " + saved.Name + " to this PC. Review it before you approve.")
                : summary.Intro;
            if (friendly)
            {
                string target = send ? normalized.FilePath : normalized.DestinationDirectory;
                _confirmFriendlyKindText.Text = send ? normalized.SelectionLabel.ToUpperInvariant() : "SAVE FOLDER";
                _confirmFriendlyPrimaryText.Text = SafeLeafName(target);
                _confirmFriendlyPrimaryText.ToolTip = target;
                _confirmFriendlyPathText.Text = send ? normalized.SelectionPaths : target;
                string transport;
                if (normalized.Offline)
                {
                    transport = "Over Offline Wi-Fi \u00b7 /" + normalized.OfflinePrefix.ToString(System.Globalization.CultureInfo.InvariantCulture) + " local subnet enforced by ftx.exe, no advertisement";
                }
                else if (normalized.Transport == TransportKind.Usb)
                {
                    transport = "Over USB cable \u00b7 loopback only, no Wi-Fi fallback";
                }
                else if (send)
                {
                    transport = "Over Wi-Fi \u00b7 direct to this saved phone";
                }
                else
                {
                    transport = normalized.Advertise
                        ? "Over Wi-Fi \u00b7 visible to nearby phones for this receive"
                        : "Over Wi-Fi \u00b7 not advertised";
                }
                _confirmFriendlyTransportText.Text = transport + " \u00b7 Saved connection for " + saved.Name;
                _confirmConsentText.Text = send
                    ? "Approve only if you meant to send this file to " + saved.Name + ". Nothing connects until you approve."
                    : "Approve only if you expect a file from " + saved.Name + ". Every incoming offer still asks you to Accept or Decline." +
                      (normalized.Transport == TransportKind.Usb ? " Keep the phone connected by USB." : string.Empty);
                _confirmFriendlyPanel.Visibility = Visibility.Visible;
                _confirmDetailsToggle.Visibility = Visibility.Visible;
                _suppressDetailsChange = true;
                _confirmDetailsToggle.IsChecked = false;
                _confirmDetailsToggle.Content = "Connection details";
                _suppressDetailsChange = false;
                _confirmDetailsPanel.Visibility = Visibility.Collapsed;
            }
            else
            {
                // Manual flow: unchanged — address, behavior, full fingerprint, and path are always visible.
                _confirmFriendlyPanel.Visibility = Visibility.Collapsed;
                _confirmDetailsToggle.Visibility = Visibility.Collapsed;
                _suppressDetailsChange = true;
                _confirmDetailsToggle.IsChecked = false;
                _confirmDetailsToggle.Content = "Connection details";
                _suppressDetailsChange = false;
                _confirmDetailsPanel.Visibility = Visibility.Visible;
            }

            // Connection details (saved flow disclosure / manual flow always visible) and shared notice.
            _confirmModeValue.Text = summary.Mode;
            _confirmAddressValue.Text = summary.Address;
            _confirmBehaviorValue.Text = summary.Behavior;
            _confirmPinValue.Text = summary.PinDisplay;
            _confirmPathLabel.Text = summary.PathLabel.ToUpperInvariant();
            _confirmPathValue.Text = summary.Path;
            _confirmNotice.Text = summary.Notice;
            _confirmApproveButton.Content = summary.ApproveLabel;
            _confirmScroll.ScrollToHome();
            UpdateInteractionState();
            AnimateOverlayCard(_confirmCard, _confirmCardScale);
            Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(delegate
            {
                if (_confirmOpen && !_closing)
                {
                    _confirmCancelButton.Focus();
                    Keyboard.Focus(_confirmCancelButton);
                }
            }));
        }

        /// <summary>
        /// Collapsed "Connection details" disclosure for the friendly saved-phone review. Keyboard and
        /// screen-reader accessible (ToggleButton); expands read-only addresses and full fingerprint in place.
        /// </summary>
        private void OnConfirmDetailsChanged(object sender, RoutedEventArgs e)
        {
            if (_suppressDetailsChange || _confirmDetailsPanel == null || _confirmDetailsToggle == null) return;
            if (_confirmDetailsToggle.Visibility != Visibility.Visible) return;
            bool expanded = _confirmDetailsToggle.IsChecked == true;
            _confirmDetailsPanel.Visibility = expanded ? Visibility.Visible : Visibility.Collapsed;
            _confirmDetailsToggle.Content = expanded ? "Hide connection details" : "Connection details";
            if (expanded && _confirmOpen && !_closing)
            {
                Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(delegate
                {
                    if (_confirmOpen && !_closing && _confirmDetailsToggle.IsChecked == true) _confirmDetailsPanel.BringIntoView();
                }));
            }
        }

        /// <summary>
        /// Closes the review step without starting anything. Used by Cancel, Escape, and tests.
        /// </summary>
        public void DismissConfirmation()
        {
            if (!_confirmOpen) return;
            _confirmOpen = false;
            _confirmFriendly = false;
            _suppressDetailsChange = true;
            _confirmDetailsToggle.IsChecked = false;
            _confirmDetailsToggle.Content = "Connection details";
            _suppressDetailsChange = false;
            _confirmDetailsPanel.Visibility = Visibility.Visible;
            _pendingRequest = null;
            ResetOverlayCard(_confirmCard, _confirmCardScale);
            UpdateInteractionState();
            if (!_closing && CanInteractWithForm())
            {
                _primaryButton.Focus();
            }
        }

        private void OnConfirmCancelClick(object sender, RoutedEventArgs e)
        {
            DismissConfirmation();
        }

        private async void OnConfirmApproveClick(object sender, RoutedEventArgs e)
        {
            if (!_confirmOpen || _busy || _identityBusy || _closing) return;
            TransferRequest request = _pendingRequest;
            if (request != null && request.Offline)
            {
                // Verify the same local address and subnet are still present before approving; never auto-switch.
                string offlineReason = null;
                if (!_offlineMode || _offlineInfo == null || !VerifyOfflineStillActive(out offlineReason) ||
                    !string.Equals(request.LocalIp, _offlineInfo.LocalIp, StringComparison.Ordinal) || request.OfflinePrefix != _offlineInfo.PrefixLength)
                {
                    DismissConfirmation();
                    SetStatus(
                        StatusKind.Error,
                        "Offline Wi-Fi changed",
                        string.IsNullOrEmpty(offlineReason)
                            ? "This PC is no longer on the same offline Wi-Fi address and subnet that was reviewed. Nothing was started. For a changed phone address, choose Pair phone to scan a fresh QR code on the active Offline Wi-Fi network; otherwise reopen Offline Wi-Fi and choose Use this connection. No network was switched."
                            : offlineReason);
                    return;
                }
            }
            _confirmOpen = false;
            _pendingRequest = null;
            UpdateInteractionState();
            if (request == null)
            {
                SetStatus(StatusKind.Error, "Nothing to start", "Review the details again and confirm.");
                return;
            }
            try
            {
                await RunTransferAsync(request);
            }
            catch (Exception)
            {
                if (_closing) return;
                _busy = false;
                _cancelRequested = false;
                UpdateInteractionState();
                SetStatus(StatusKind.Error, "FastShare could not finish that action", "Check the details and try again. No transfer is still running.");
            }
        }

        private void OnPreviewKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key != Key.Escape || _closing) return;
            if (_offerPending && !_offerDecisionSent)
            {
                // Escape is an explicit decline; it never accepts and works even while the receive child is busy.
                e.Handled = true;
                ResolveOfferDecline(false);
                return;
            }
            if (_appearanceOpen)
            {
                e.Handled = true;
                CloseAppearancePopup(true);
                return;
            }
            if (_wifiInfoOpen)
            {
                e.Handled = true;
                CloseWiFiInfoPopup(true);
                return;
            }
            if (_busy) return;
            if (_confirmOpen)
            {
                e.Handled = true;
                DismissConfirmation();
            }
            else if (_keyOpen)
            {
                e.Handled = true;
                CloseKey();
            }
            else if (_pairOpen)
            {
                e.Handled = true;
                ClosePairingOverlay();
            }
            else if (_offlineDialogOpen)
            {
                e.Handled = true;
                CloseOfflineDialog();
            }
        }

        // ---- My key overlay -------------------------------------------------------------

        private void OnMyKeyClick(object sender, RoutedEventArgs e)
        {
            OpenKey();
        }

        /// <summary>
        /// Opens the local-fingerprint panel. This never runs ftx.exe by itself.
        /// </summary>
        public void OpenKey()
        {
            if (_busy || _identityBusy || _confirmOpen || _keyOpen || _pairOpen || _discovering || _offerPending || _offlineDialogOpen || _closing) return;
            _keyOpen = true;
            _keyCopyNote.Text = "Copy places all 64 characters on the clipboard without spaces or line breaks.";
            SetCopyNote(false);
            _keyScroll.ScrollToHome();
            UpdateInteractionState();
            AnimateOverlayCard(_keyCard, _keyCardScale);
            Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(delegate
            {
                if (_keyOpen && !_closing)
                {
                    _keyCloseButton.Focus();
                    Keyboard.Focus(_keyCloseButton);
                }
            }));
        }

        public void CloseKey()
        {
            if (!_keyOpen) return;
            _keyOpen = false;
            _keyError = null;
            ResetOverlayCard(_keyCard, _keyCardScale);
            UpdateInteractionState();
            if (!_closing && CanInteractWithForm())
            {
                _myKeyButton.Focus();
            }
        }

        private void OnKeyCloseClick(object sender, RoutedEventArgs e)
        {
            CloseKey();
        }

        private async void OnKeyLoadClick(object sender, RoutedEventArgs e)
        {
            if (!_keyOpen || _identityBusy || _closing) return;
            try
            {
                await ShowIdentityAsync();
            }
            catch (Exception)
            {
                if (_closing) return;
                _identityBusy = false;
                _keyError = "FastShare could not read the local fingerprint. Make sure the existing ftx.exe is available, then try again.";
                UpdateInteractionState();
            }
        }

        private async Task ShowIdentityAsync()
        {
            if (_busy || _identityBusy || _confirmOpen || _closing) return;
            _keyError = null;

            string enginePath = EngineLocator.Resolve();
            if (enginePath == null)
            {
                _keyError = "ftx.exe was not found next to FastShare.exe. Rebuild with build.ps1, then try again.";
                UpdateKeyOverlayState();
                return;
            }

            FtxCommand command;
            try
            {
                command = FtxCommandBuilder.BuildIdentity(_paths, enginePath);
                _paths.EnsureDirectories();
            }
            catch (ArgumentException exception)
            {
                _keyError = exception.Message;
                UpdateKeyOverlayState();
                return;
            }
            catch (Exception)
            {
                _keyError = "FastShare could not prepare its per-user folder under LocalAppData. Check access and try again.";
                UpdateKeyOverlayState();
                return;
            }

            _identityBusy = true;
            _identitySession = null;
            UpdateInteractionState();

            FtxSession session = null;
            try
            {
                session = new FtxSession(command, _paths.AppDataRoot);
                _identitySession = session;
                if (!session.Start())
                {
                    _keyError = "ftx.exe could not be started. Make sure the existing ftx.exe is next to FastShare.exe, then try again.";
                    return;
                }

                ProcessOutcome outcome = await session.ReadAsync(null, null);
                if (_closing) return;

                string fingerprint;
                string error;
                if (EngineActions.TryInterpretIdentityOutcome(outcome, out fingerprint, out error))
                {
                    _localFingerprint = fingerprint;
                    _keyError = null;
                    _keyCopyNote.Text = "Copy places all 64 characters on the clipboard without spaces or line breaks.";
                    SetCopyNote(false);
                }
                else
                {
                    _keyError = error;
                }
            }
            catch (Exception)
            {
                if (!_closing)
                {
                    _keyError = "FastShare could not run ftx.exe identity. Check that the existing ftx.exe is available, then try again.";
                }
            }
            finally
            {
                if (session != null)
                {
                    try { session.Dispose(); }
                    catch (Exception) { }
                }
                if (ReferenceEquals(_identitySession, session)) _identitySession = null;
                _identityBusy = false;
                if (!_closing) UpdateInteractionState();
            }
        }

        private void OnKeyCopyClick(object sender, RoutedEventArgs e)
        {
            if (!_keyOpen || _identityBusy || string.IsNullOrEmpty(_localFingerprint)) return;
            try
            {
                Clipboard.SetText(_localFingerprint);
                _keyCopyNote.Text = "Copied all 64 characters, with no spaces or line breaks.";
                SetCopyNote(false);
            }
            catch (Exception)
            {
                _keyCopyNote.Text = "Could not use the clipboard right now. Select the fingerprint text and copy it manually.";
                SetCopyNote(true);
            }
        }

        private void SetCopyNote(bool isError)
        {
            if (IsAccessibleAppearance)
            {
                ThemePalette notePalette = CurrentPalette;
                _keyCopyNote.Foreground = PaletteBrush(isError ? notePalette.ErrorText : notePalette.Secondary);
            }
            else
            {
                _keyCopyNote.Foreground = isError ? MakeBrush(0xC9, 0x35, 0x3B) : MakeBrush(0x53, 0x63, 0x80);
            }
        }

        // ---- Chooser commands ------------------------------------------------------------

        private void OnBrowseEmptyClick(object sender, RoutedEventArgs e)
        {
            BrowseForCurrentMode();
        }

        private void OnChangeSelectionClick(object sender, RoutedEventArgs e)
        {
            BrowseForCurrentMode();
        }

        private void OnRemoveSelectionClick(object sender, RoutedEventArgs e)
        {
            if (!CanInteractWithForm()) return;
            bool send = _mode == OperationKind.Send;
            if (send) { ReleaseBundle(); _filePath = null; }
            else _folderPath = null;
            UpdateChooserState();
            SetStatus(StatusKind.Idle, "Ready", "");
            _browseEmptyButton.Focus();
        }

        private void BrowseForCurrentMode()
        {
            if (!CanInteractWithForm()) return;
            if (_mode == OperationKind.Send) BrowseForFile();
            else BrowseForFolder();
        }

        private OutgoingBundle _bundle;
        private CancellationTokenSource _bundleCancel;

        private void SelectFiles(string[] paths, bool folder)
        {
            if (Find<CheckBox>("UseZip").IsChecked == true) { PrepareBundle(paths, null); return; }
            ReleaseBundle();
            _filePath = paths[0];
            _sendFolder = folder;
            if (paths.Length > 1) _extraFiles = paths.Skip(1).ToArray();
            ClearRememberOffer();
            UpdateChooserState();
            SetStatus(StatusKind.Idle, folder ? "Folder selected" : "Files selected", "No ZIP copy needed.");
        }

        private void ReleaseBundle()
        {
            _sendFolder = false;
            _extraFiles = null;
            _bundle?.Dispose();
            _bundle = null;
        }

        private async void PrepareBundle(string[] paths, string text)
        {
            if (!CanAcceptDroppedFileNow()) return;
            _bundleCancel = new CancellationTokenSource();
            var token = _bundleCancel.Token;
            _root.IsEnabled = false;
            SetStatus(StatusKind.Idle, "Preparing selection", "Nothing has been sent.");
            try
            {
                var result = await Task.Run(() => new OutgoingBundle(paths, text, token));
                if (_closing) { result.Dispose(); return; }
                ReleaseBundle();
                _bundle = result;
                _filePath = result.FilePath;
                ClearRememberOffer();
                SetStatus(StatusKind.Idle, "Selection ready", "Review before sending.");
            }
            catch (Exception)
            {
                if (!_closing) SetStatus(StatusKind.Error, "Could not prepare selection",
                    "Check storage and permissions. Avoid links, network drives and more than 10,000 entries.");
            }
            finally
            {
                _bundleCancel.Dispose();
                _bundleCancel = null;
                _root.IsEnabled = true;
                if (!_closing) UpdateChooserState();
            }
        }

        private void BrowseForFile()
        {
            bool lifting = BeginPickerLift();
            try
            {
                OpenFileDialog dialog = new OpenFileDialog();
                dialog.Title = "Choose files to send";
                dialog.CheckFileExists = true;
                dialog.CheckPathExists = true;
                dialog.Multiselect = true;
                dialog.ValidateNames = true;
                dialog.RestoreDirectory = true;
                dialog.Filter = "All files (*.*)|*.*";
                if (!string.IsNullOrEmpty(_filePath))
                {
                    try
                    {
                        string directory = Path.GetDirectoryName(_filePath);
                        if (!string.IsNullOrEmpty(directory)) dialog.InitialDirectory = directory;
                        dialog.FileName = Path.GetFileName(_filePath);
                    }
                    catch (Exception)
                    {
                    }
                }
                bool? accepted = dialog.ShowDialog(this);
                if (accepted == true && !string.IsNullOrWhiteSpace(dialog.FileName))
                {
                    if (dialog.FileNames.Length > 1) { SelectFiles(dialog.FileNames, false); return; }
                    ReleaseBundle();
                    _filePath = dialog.FileName;
                    UpdateChooserState();
                    SetStatus(StatusKind.Idle, "File selected", "");
                }
            }
            catch (Exception)
            {
                SetStatus(StatusKind.Error, "Could not open the file picker", "Choose the file again, or check that this Windows session can show dialogs.");
            }
            finally
            {
                if (lifting) EndPickerLift();
            }
        }

        // Single-file picker for the Wi-Fi Direct opt-in path. Returns only the chosen
        // path; cancellation or any picker failure returns null without starting anything.
        private string PickSingleFileForDirectSend()
        {
            bool lifting = BeginPickerLift();
            try
            {
                OpenFileDialog dialog = new OpenFileDialog();
                dialog.Title = "Choose files to send";
                dialog.CheckFileExists = true;
                dialog.CheckPathExists = true;
                dialog.Multiselect = false;
                dialog.ValidateNames = true;
                dialog.RestoreDirectory = true;
                dialog.Filter = "All files (*.*)|*.*";
                if (!string.IsNullOrEmpty(_filePath))
                {
                    try
                    {
                        string directory = Path.GetDirectoryName(_filePath);
                        if (!string.IsNullOrEmpty(directory)) dialog.InitialDirectory = directory;
                    }
                    catch (Exception)
                    {
                    }
                }
                bool? accepted = dialog.ShowDialog(this);
                if (accepted != true || string.IsNullOrWhiteSpace(dialog.FileName))
                {
                    if (!_closing) SetStatus(StatusKind.Idle, "Cancelled", "No file selected. Nothing was sent.");
                    return null;
                }
                if (dialog.FileNames == null || dialog.FileNames.Length > 1)
                {
                    SetStatus(StatusKind.Warning, "Use standard Send", "Wi-Fi Direct sends one file up to 100 GB. Use standard Send for folders or multiple files; nothing switches automatically.");
                    return null;
                }
                string chosen = dialog.FileName;
                ReleaseBundle();
                _filePath = chosen;
                ClearRememberOffer();
                UpdateChooserState();
                SetStatus(StatusKind.Idle, "File selected", "");
                return chosen;
            }
            catch (Exception)
            {
                SetStatus(StatusKind.Error, "Could not open the file picker", "Choose the file again, or check that this Windows session can show dialogs.");
                return null;
            }
            finally
            {
                if (lifting) EndPickerLift();
            }
        }

        private void BrowseForFolder()
        {
            bool lifting = BeginPickerLift();
            try
            {
                using (System.Windows.Forms.FolderBrowserDialog dialog = new System.Windows.Forms.FolderBrowserDialog())
                {
                    dialog.Description = "Choose a folder for received files";
                    dialog.ShowNewFolderButton = true;
                    if (!string.IsNullOrEmpty(_folderPath) && Directory.Exists(_folderPath))
                    {
                        dialog.SelectedPath = _folderPath;
                    }
                    IntPtr owner = new WindowInteropHelper(this).Handle;
                    System.Windows.Forms.DialogResult result = owner != IntPtr.Zero
                        ? dialog.ShowDialog(new Win32Window(owner))
                        : dialog.ShowDialog();
                    if (result == System.Windows.Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dialog.SelectedPath))
                    {
                        _folderPath = dialog.SelectedPath;
                        UpdateChooserState();
                        SetStatus(StatusKind.Idle, "Folder selected", "");
                    }
                }
            }
            catch (Exception)
            {
                SetStatus(StatusKind.Error, "Could not open the folder picker", "Choose the folder again, or check that this Windows session can show dialogs.");
            }
            finally
            {
                if (lifting) EndPickerLift();
            }
        }

        // ---- Offline Wi-Fi (phone hotspot, no router) ------------------------------------

        private IOfflineWifiDetector ActiveOfflineDetector
        {
            get { return OfflineDetectorOverride ?? _offlineDetector; }
        }

        private void UpdateOfflineUi()
        {
            if (_offlineBar == null) return;
            _offlineBar.Visibility = _offlineMode ? Visibility.Visible : Visibility.Collapsed;
            if (!_offlineMode) return;
            if (_offlineInfo == null)
            {
                _offlineBarDetail.Text = string.Empty;
                return;
            }
            _offlineBarDetail.Text = _offlineInfo.Describe()
                + (_offlineInfo.GatewayHint != null
                    ? " \u00b7 phone address hint " + _offlineInfo.GatewayHint + " (used only as a hint; the saved TLS pin is still required)"
                    : " \u00b7 no gateway hint \u2014 use Pair phone (fresh QR) on this network to exchange the phone\u2019s current address");
        }

        /// <summary>Adopts freshly detected offline NIC metadata (explicit user action or pairing retry only).</summary>
        private void AdoptOfflineInfo(OfflineWifiInfo info)
        {
            if (info == null) return;
            bool changed = _offlineInfo == null || !string.Equals(_offlineInfo.LocalIp, info.LocalIp, StringComparison.Ordinal) || _offlineInfo.PrefixLength != info.PrefixLength;
            _offlineInfo = info;
            _localIpBox.Text = info.LocalIp;
            _listenIpBox.Text = info.LocalIp;
            _pairLocalIpBox.Text = info.LocalIp;
            if (changed)
            {
                _nearbyHints.Clear();
                _offlinePeerAddresses.Clear();
                ClearRememberOffer();
            }
            RefreshDeviceChips();
            ApplyDeviceSelection();
            UpdateSimpleVisibility();
            UpdateOfflineUi();
            UpdatePrimaryAction();
        }

        /// <summary>Re-runs local .NET NIC detection and requires the same local IP and subnet as the active offline state.</summary>
        private bool VerifyOfflineStillActive(out string reason)
        {
            reason = null;
            if (!_offlineMode || _offlineInfo == null)
            {
                reason = "Offline Wi-Fi is not active. Choose No router? to check this phone network again. Nothing was started and no other network was tried.";
                return false;
            }
            OfflineWifiInfo current;
            string detectReason;
            if (!ActiveOfflineDetector.TryDetect(out current, out detectReason) || current == null)
            {
                _offlinePeerAddresses.Clear();
                reason = (string.IsNullOrEmpty(detectReason) ? "This PC is no longer on the offline Wi-Fi network." : detectReason) + " Nothing was started and no other network was tried.";
                return false;
            }
            if (!string.Equals(current.LocalIp, _offlineInfo.LocalIp, StringComparison.Ordinal) || current.PrefixLength != _offlineInfo.PrefixLength)
            {
                _offlinePeerAddresses.Clear();
                reason = "This PC\u2019s Wi-Fi address or subnet changed (was " + _offlineInfo.Describe() + ", now " + current.Describe() + "). Nothing was started. For a changed phone address, choose Pair phone to scan a fresh QR code on the active Offline Wi-Fi network; otherwise reopen Offline Wi-Fi and choose Use this connection. No network was switched.";
                return false;
            }
            return true;
        }

        private void OnNoRouterClick(object sender, RoutedEventArgs e)
        {
            if (!CanInteractWithForm()) return;
            OpenOfflineDialog();
        }

        public void OpenOfflineDialog()
        {
            if (_busy || _identityBusy || _confirmOpen || _keyOpen || _pairOpen || _discovering || _offerPending || _offlineDialogOpen || _closing) return;
            _offlineDialogOpen = true;
            _offlineStatusText.Text = string.Empty;
            _offlineStatusText.Visibility = Visibility.Collapsed;
            _offlineReadyPanel.Visibility = Visibility.Collapsed;
            // Shows current state only; detection runs solely on explicit Use this connection / pairing / approval.
            if (_offlineMode && _offlineInfo != null)
            {
                _offlineReadyText.Text = "Offline Wi-Fi is active on this PC: " + _offlineInfo.Describe() + "."
                    + (_offlineInfo.GatewayHint != null
                        ? " Single on-link gateway hint: " + _offlineInfo.GatewayHint + " (never trusted; pinned TLS still required)."
                        : " No gateway hint was reported. Choose Pair phone to scan a fresh QR code on this network so the phone shares its current address.");
                _offlineReadyPanel.Visibility = Visibility.Visible;
            }
            _offlineScroll.ScrollToHome();
            UpdateInteractionState();
            AnimateOverlayCard(_offlineCard, _offlineCardScale);
            Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(delegate
            {
                if (_offlineDialogOpen && !_closing) { _offlineUseButton.Focus(); Keyboard.Focus(_offlineUseButton); }
            }));
        }

        public void CloseOfflineDialog()
        {
            if (!_offlineDialogOpen) return;
            _offlineDialogOpen = false;
            ResetOverlayCard(_offlineCard, _offlineCardScale);
            UpdateInteractionState();
            if (!_closing && CanInteractWithForm()) _noRouterButton.Focus();
        }

        private void OnOfflineCloseClick(object sender, RoutedEventArgs e) { CloseOfflineDialog(); }

        private void OnOfflineUseClick(object sender, RoutedEventArgs e) { UseOfflineConnection(); }

        private void ShowOfflineProblem(string message)
        {
            _offlineReadyPanel.Visibility = Visibility.Collapsed;
            _offlineStatusText.Text = message ?? "Offline Wi-Fi could not be verified on this PC. Nothing was changed and no network was switched.";
            _offlineStatusText.Visibility = Visibility.Visible;
        }

        /// <summary>
        /// Explicit "Use this connection": reads local .NET NIC metadata only, requires a unique active
        /// private IPv4 Wi-Fi address with a valid /8../30 subnet, and at most one unambiguous on-link
        /// private gateway hint. Never joins or changes any network setting.
        /// </summary>
        internal bool UseOfflineConnection()
        {
            if (!_offlineDialogOpen || _closing) return false;
            if (_busy || _discovering) return false;
            OfflineWifiInfo info;
            string reason;
            if (OfflineDetectorOverride == null && _offlineDetector == null)
            {
                ShowOfflineProblem("Offline Wi-Fi detection is unavailable. Nothing was changed.");
                return false;
            }
            if (!ActiveOfflineDetector.TryDetect(out info, out reason) || info == null)
            {
                ShowOfflineProblem(reason);
                return false;
            }
            bool wasOffline = _offlineMode;
            _offlineMode = true;
            CollapseMoreOptions();
            _transport = TransportKind.Wifi;
            _offlineDialogOpen = false;
            ResetOverlayCard(_offlineCard, _offlineCardScale);
            _nearbyHints.Clear();
            if (!wasOffline) _offlinePeerAddresses.Clear();
            ClearRememberOffer();
            AdoptOfflineInfo(info);
            ApplyTransportUi(false);
            UpdateSimpleVisibility();
            UpdateInteractionState();
            SetStatus(StatusKind.Idle, "Offline Wi-Fi ready", "This PC: " + info.Describe() + (info.GatewayHint != null ? " \u00b7 single on-link gateway hint " + info.GatewayHint : " \u00b7 no gateway hint \u2014 use Pair phone (fresh QR) to exchange the phone\u2019s current address"));
            return true;
        }

        private void OnOfflineExitClick(object sender, RoutedEventArgs e) { ExitOfflineMode(); }

        /// <summary>Leaves Offline Wi-Fi mode only. No Wi-Fi, VPN, route, firewall, or profile setting is touched.</summary>
        public void ExitOfflineMode()
        {
            if (!_offlineMode) return;
            string oldIp = _offlineInfo != null ? _offlineInfo.LocalIp : null;
            _offlineMode = false;
            CollapseMoreOptions();
            _offlineInfo = null;
            _nearbyHints.Clear();
            _offlinePeerAddresses.Clear();
            ClearRememberOffer();
            if (oldIp != null)
            {
                if (string.Equals(_localIpBox.Text, oldIp, StringComparison.Ordinal)) _localIpBox.Text = string.Empty;
                if (string.Equals(_listenIpBox.Text, oldIp, StringComparison.Ordinal)) _listenIpBox.Text = string.Empty;
                if (string.Equals(_pairLocalIpBox.Text, oldIp, StringComparison.Ordinal)) _pairLocalIpBox.Text = string.Empty;
            }
            ApplyWifiSuggestion();
            ApplyTransportUi(false);
            RefreshDeviceChips();
            ApplyDeviceSelection();
            UpdateSimpleVisibility();
            UpdateOfflineUi();
            UpdatePrimaryAction();
            UpdateInteractionState();
            SetStatus(StatusKind.Idle, "Ready", "");
        }

        // ---- File drop / Explorer Send To (select only, never send) -----------------------

        /// <summary>
        /// Explorer Send To / command line entry: one argument selects that local regular file;
        /// exactly two quoted positional paths select those two files (first plus one _extraFiles entry)
        /// as a validated preselection only. Zero or three or more arguments, URLs, network shares,
        /// directories, and relative paths are ignored. It never starts a process,
        /// connection, review, or approval.
        /// </summary>
        public void ApplyStartupArguments(string[] args)
        {
            if (args == null) return;
            if (args.Length == 1) { TryAcceptDroppedFile(args[0]); return; }
            if (args.Length == 2) TryAcceptStartupPair(args[0], args[1]);
        }

        private bool TryAcceptStartupPair(string firstPath, string secondPath)
        {
            if (!CanAcceptDroppedFileNow()) return false;
            string fullFirst;
            string fullSecond;
            string error;
            if (!FastShareValidation.TryValidateDroppedLocalFile(firstPath, out fullFirst, out error)) return false;
            if (!FastShareValidation.TryValidateDroppedLocalFile(secondPath, out fullSecond, out error)) return false;
            ReleaseBundle();
            _filePath = fullFirst;
            _extraFiles = new string[] { fullSecond };
            ClearRememberOffer();
            UpdateChooserState();
            SetStatus(StatusKind.Idle, "Files selected", "");
            return true;
        }

        internal bool CanAcceptDroppedFileNow()
        {
            return _mode == OperationKind.Send && CanInteractWithForm();
        }

        /// <summary>Selects one validated local regular file as the outgoing file only. Returns false and changes nothing otherwise.</summary>
        internal bool TryAcceptDroppedFile(string path)
        {
            if (!CanAcceptDroppedFileNow()) return false;
            string fullPath;
            string error;
            if (!FastShareValidation.TryValidateDroppedLocalFile(path, out fullPath, out error)) return false;
            ReleaseBundle();
            _filePath = fullPath;
            ClearRememberOffer();
            UpdateChooserState();
            SetStatus(StatusKind.Idle, "File selected", "");
            return true;
        }

        private static string[] GetDroppedFilePaths(IDataObject data)
        {
            if (data == null) return null;
            try
            {
                if (!data.GetDataPresent(DataFormats.FileDrop)) return null;
                return data.GetData(DataFormats.FileDrop) as string[];
            }
            catch (Exception)
            {
                return null;
            }
        }

        private static bool ValidDrop(string[] paths)
        {
            if (paths == null || paths.Length == 0 || paths.Length > 10000) return false;
            string fullPath, error;
            foreach (string path in paths)
                if (!FastShareValidation.TryValidateDroppedLocalFile(path, out fullPath, out error)) return false;
            return true;
        }

        private void SetDropCue(bool visible)
        {
            if (_dropCue != null) _dropCue.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        }

        /// <summary>Evaluates a drag preview: shows the subtle drop cue only for one valid local regular file while Send is interactive.</summary>
        internal DragDropEffects EvaluateDragPreview(IDataObject data)
        {
            bool ok = CanAcceptDroppedFileNow() && ValidDrop(GetDroppedFilePaths(data));
            SetDropCue(ok);
            return ok ? DragDropEffects.Copy : DragDropEffects.None;
        }

        internal void ClearDragPreview()
        {
            SetDropCue(false);
        }

        /// <summary>Applies a drop: selects one validated local regular file only; unsafe paths, URLs, shares, folders are ignored; multiple files are bundled.</summary>
        internal bool ApplyDrop(IDataObject data)
        {
            SetDropCue(false);
            if (!CanAcceptDroppedFileNow()) return false;
            string[] paths = GetDroppedFilePaths(data);
            if (!ValidDrop(paths)) return false;
            if (paths.Length == 1) return TryAcceptDroppedFile(paths[0]);
            SelectFiles(paths, false);
            return true;
        }

        private void OnChooserDragOver(object sender, DragEventArgs e)
        {
            e.Effects = EvaluateDragPreview(e.Data);
            e.Handled = true;
        }

        private void OnChooserDragLeave(object sender, DragEventArgs e)
        {
            ClearDragPreview();
        }

        private void OnChooserDrop(object sender, DragEventArgs e)
        {
            e.Handled = true;
            ApplyDrop(e.Data);
        }

        // ---- Transfer -------------------------------------------------------------------

        // Session stages only move forward. Once the pinned TLS session is authenticated, late
        // informational lines (connected, binding, listening, accepted) never change the status.
        private enum TransferStage
        {
            None,
            Connecting,
            Listening,
            PeerAccepted,
            Authenticated,
            Checking,
            WaitingForFile,
            WaitingForReceiver,
            Transferring,
            Finalizing,
            Done
        }

        private sealed class PendingProgress
        {
            public ProgressPhase Phase;
            public long Done;
            public long Total;
            public double TimeSeconds;
        }

        private double NowSeconds()
        {
            Stopwatch clock = _transferClock;
            return clock == null ? 0.0 : clock.Elapsed.TotalSeconds;
        }

        private void OnProgressTimerTick(object sender, EventArgs e)
        {
            // UI-thread heartbeat for measured speed/ETA and stall detection. It only reads
            // in-memory counters; no process or file waits happen here.
            if (_closing || !_busy) return;
            if (_stage == TransferStage.Checking) RenderCheckingFrame();
            else if (_stage == TransferStage.Transferring) RenderTransferFrame();
        }

        private void SetWorkingFrame(string title, string detail, double barValue, bool determinate)
        {
            SetStatus(StatusKind.Working, title, detail);
            if (!_busy) return;
            _transferProgress.Visibility = Visibility.Visible;
            _transferProgress.IsIndeterminate = !determinate;
            double shownValue = 0.0;
            if (determinate)
            {
                double value = barValue;
                if (value < 0.0) value = 0.0;
                if (value > 100.0) value = 100.0;
                _transferProgress.Value = value;
                shownValue = value;
            }
            UpdateTransferVisual(determinate, shownValue);
        }

        /// <summary>
        /// Drives the bespoke transfer scene and large percentage from real stage/state only:
        /// pre-payload stages show a waiting pulse (never byte travel), transferring shows packet
        /// streaks moving PC→phone on Send / reversed on Receive, stalled pauses them, and
        /// finalizing/finish/cancel/error/decline hide the scene entirely.
        /// </summary>
        private void UpdateTransferVisual(bool determinate, double barValue)
        {
            if (_transferScene == null) return;
            bool waitingStage = _stage == TransferStage.Checking || _stage == TransferStage.WaitingForFile || _stage == TransferStage.WaitingForReceiver;
            if (_closing || !_busy || _offerDeclined || _offerTimedOut || (!waitingStage && _stage != TransferStage.Transferring))
            {
                _transferScene.Hide();
                _transferPercentBig.Visibility = Visibility.Collapsed;
                return;
            }
            _transferScene.ReducedMotion = !AnimationsEnabled;
            if (_stage == TransferStage.Transferring)
            {
                bool stalled = _progress.IsStalled(NowSeconds());
                _transferScene.SetActive(_mode == OperationKind.Receive, stalled);
                if (determinate)
                {
                    int whole = (int)Math.Floor(Math.Max(0.0, Math.Min(100.0, barValue)));
                    _transferPercentBig.Text = whole.ToString(System.Globalization.CultureInfo.InvariantCulture) + "%";
                    _transferPercentBig.Visibility = Visibility.Visible;
                }
                else
                {
                    _transferPercentBig.Visibility = Visibility.Collapsed;
                }
            }
            else
            {
                _transferScene.SetWaiting(_mode == OperationKind.Receive);
                _transferPercentBig.Visibility = Visibility.Collapsed;
            }
        }

        private void RenderCheckingFrame()
        {
            if (_closing || !_busy || _stage != TransferStage.Checking) return;
            double now = NowSeconds();
            bool stalled = _progress.IsStalled(now);
            string title = "Connected \u00b7 Checking file " + _progress.PercentText + (stalled ? " \u00b7 No updates" : "");
            SetWorkingFrame(title, _progress.CheckingStatsLine(now), _progress.Percent, true);
        }

        private void RenderTransferFrame()
        {
            if (_closing || !_busy || _stage != TransferStage.Transferring) return;
            double now = NowSeconds();
            if (_progress.IsBytesComplete)
            {
                EnterFinalizing(null);
                return;
            }
            bool stalled = _progress.IsStalled(now);
            string word = _mode == OperationKind.Send ? "Sending" : "Receiving";
            string title = "Connected \u00b7 " + word + " " + _progress.PercentText + (stalled ? " \u00b7 No updates" : "");
            SetWorkingFrame(title, _progress.TransferStatsLine(now), _progress.Percent, true);
        }

        private void ApplyProgressSample(PendingProgress item)
        {
            if (item == null) return;
            if (_stage == TransferStage.Finalizing || _stage == TransferStage.Done) return;
            if (item.Phase == ProgressPhase.Checking)
            {
                // Sender prehash only. Receiving never shows checking, and checking never reverts a transfer.
                if (_mode != OperationKind.Send) return;
                if (_stage >= TransferStage.Transferring || _stage == TransferStage.WaitingForReceiver) return;
                if (_stage != TransferStage.Checking)
                {
                    _stage = TransferStage.Checking;
                    _progress.Reset(ProgressPhase.Checking);
                }
                _progress.Observe(item.Done, item.Total, item.TimeSeconds);
                RenderCheckingFrame();
                return;
            }
            if (_stage != TransferStage.Transferring)
            {
                // First real sending/receiving byte count: reset every number so prehash counters
                // and throughput never leak into the transfer phase.
                _stage = TransferStage.Transferring;
                _progress.Reset(ProgressPhase.Transfer);
            }
            _progress.Observe(item.Done, item.Total, item.TimeSeconds);
            RenderTransferFrame();
        }

        private void EnterFinalizing(string stageDetail)
        {
            if (_finalizing && _stage == TransferStage.Finalizing) return;
            _finalizing = true;
            _stage = TransferStage.Finalizing;
            if (_transferScene != null) _transferScene.Hide();
            if (_transferPercentBig != null) _transferPercentBig.Visibility = Visibility.Collapsed;
            double value = 100.0;
            string detail = stageDetail ?? "Checking integrity and committing. Not verified yet.";
            if (_progress.HasSample && _progress.Phase == ProgressPhase.Transfer)
            {
                detail = _progress.BytesText + " \u2014 checking integrity and committing. Not verified yet.";
            }
            SetStatus(StatusKind.Working, "Finalizing...", detail);
            if (_busy)
            {
                _transferProgress.Visibility = Visibility.Visible;
                _transferProgress.IsIndeterminate = false;
                _transferProgress.Value = value;
            }
        }

        /// <summary>
        /// Called on the stdout pump thread. Informational lines are posted individually;
        /// high-rate counter lines are coalesced to the newest real sample and applied at
        /// Background dispatcher priority, at most one callback scheduled at a time.
        /// </summary>
        private void OnEngineEventFromPump(EngineEvent engineEvent)
        {
            if (engineEvent == null || _closing) return;
            if (engineEvent.Kind == EngineEventKind.Reused)
            {
                // Capture the precise stopwatch marker and discard first-file timing before the second
                // file's preparation/progress lines arrive on this same stdout pump thread.
                if (_directTiming != null && _directClock != null)
                    _directTiming.MarkReused(_directClock.Elapsed.TotalSeconds);
                lock (_pendingProgressGate) { _pendingProgress = null; }
                Dispatcher.BeginInvoke(DispatcherPriority.Normal, new Action(delegate
                {
                    if (!_closing && _busy) ApplyEngineEvent(engineEvent);
                }));
                return;
            }
            _routeObservation?.Observe(engineEvent, _transferClock.Elapsed.TotalSeconds);
            if (engineEvent.Kind == EngineEventKind.Progress || engineEvent.Kind == EngineEventKind.Preparing)
            {
                double now = NowSeconds();
                if (_directTiming != null) _directTiming.Observe(engineEvent, _directClock.Elapsed.TotalSeconds);
                ProgressPhase phase = engineEvent.Kind == EngineEventKind.Preparing ? ProgressPhase.Checking : ProgressPhase.Transfer;
                bool schedule = false;
                lock (_pendingProgressGate)
                {
                    if (_pendingProgress != null && _pendingProgress.Phase == ProgressPhase.Transfer && phase == ProgressPhase.Checking) return;
                    _pendingProgress = new PendingProgress { Phase = phase, Done = engineEvent.Bytes, Total = engineEvent.TotalBytes, TimeSeconds = now };
                    if (Interlocked.Exchange(ref _progressDrainScheduled, 1) == 0) schedule = true;
                }
                if (schedule)
                {
                    Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(DrainPendingProgress));
                }
                return;
            }
            Dispatcher.BeginInvoke(DispatcherPriority.Normal, new Action(delegate
            {
                if (!_closing && _busy) ApplyEngineEvent(engineEvent);
            }));
        }

        private void DrainPendingProgress()
        {
            // Apply at most one newest sample per low-priority turn, then yield so input,
            // rendering, and timers always interleave even while the child writes rapidly.
            PendingProgress item;
            lock (_pendingProgressGate)
            {
                item = _pendingProgress;
                _pendingProgress = null;
                Interlocked.Exchange(ref _progressDrainScheduled, 0);
            }
            if (item != null && !_closing && _busy) ApplyProgressSample(item);
            bool reschedule = false;
            lock (_pendingProgressGate)
            {
                if (_pendingProgress != null && Interlocked.Exchange(ref _progressDrainScheduled, 1) == 0) reschedule = true;
            }
            if (reschedule)
            {
                Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(DrainPendingProgress));
            }
        }

        private SendObservation _routeObservation;
        private double _directSetupSeconds;
        private ShareRoute? _directSendRoute;
        private bool _attemptUserCancelled;

        // Test seam: report whether Windows has a previously paired Wi-Fi Direct phone for Choose fastest.
        // Null queries only saved paired association records (DirectSend.Paired), never a Nearby scan or connection.
        internal Func<Task<bool>> DirectPairedAvailableOverride { get; set; }

        private async Task<bool> HasPairedDirectPhoneAsync()
        {
            Func<Task<bool>> probe = DirectPairedAvailableOverride;
            if (probe != null)
            {
                try { return await probe(); }
                catch (Exception) { return false; }
            }
            try
            {
                using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4)))
                {
                    var paired = await DirectSend.Paired(timeout.Token).ConfigureAwait(true);
                    return paired != null && paired.Length > 0;
                }
            }
            catch (Exception) { return false; }
        }

        private static string RouteDisplayName(ShareRoute route)
        {
            return route == ShareRoute.Lan ? "Local Wi-Fi" :
                route == ShareRoute.AndroidDirect ? "Android-hosted Direct" : "Windows-hosted Direct";
        }

        private static bool IsUsableScore(double value)
        {
            return !double.IsNaN(value) && !double.IsInfinity(value) && value >= 0.0;
        }

        private static void NameRouteControl(DependencyObject element, string automationId, string accessibleName)
        {
            AutomationProperties.SetAutomationId(element, automationId);
            if (!string.IsNullOrEmpty(accessibleName)) AutomationProperties.SetName(element, accessibleName);
        }

        private async void OnChooseFastest(object sender, RoutedEventArgs e)
        {
            if (!CanInteractWithForm() || !IsNormalWiFi || _mode != OperationKind.Send ||
                _directSendCancel != null || _directCheck != null || _directLab != null) return;
            var saved = _deviceStore.Find(_selectedDeviceId);
            if (saved == null)
            {
                SetStatus(StatusKind.Idle, "Choose a saved phone", "Select the phone you want to send to first.");
                return;
            }
            if (string.IsNullOrEmpty(_filePath)) { BrowseForFile(); return; }
            if (_sendFolder || (_extraFiles != null && _extraFiles.Length > 0))
            {
                // A selection with more than one file has exactly one supported Wi-Fi path.
                PrepareRequest(null);
                return;
            }
            string path = _filePath;
            try
            {
                long bytes = new FileInfo(path).Length;
                var hint = NearbyHintFor(saved);
                int port;
                string error;
                TransferRequest lanRequest = null;
                if (FastShareValidation.TryParsePort(_sendPortBox.Text, out port, out error))
                {
                    var candidate = new TransferRequest { Kind = OperationKind.Send, Transport = TransportKind.Wifi,
                        LocalIp = _localIpBox.Text, PeerIp = hint != null ? hint.Ip : _savedDeviceAddressBox.Text,
                        Port = hint != null ? hint.Port : port, PeerPin = saved.Pin, FilePath = path };
                    if (!FastShareValidation.TryNormalizeRequest(candidate, out lanRequest, out error) ||
                        lanRequest.LocalIp == lanRequest.PeerIp ||
                        !FastShareValidation.IsPrivateIPv4(lanRequest.PeerIp)) lanRequest = null;
                }
                bool directAllowed = DirectSend.ValidSize(bytes) && !_wifiBandInfo.IsVerified24Only;
                RouteEstimate lan = lanRequest == null ? null : new RouteHistory(_paths.AppDataRoot, saved.Pin, ShareRoute.Lan)
                    .Estimate(new RouteEstimate(1, _wifiBandInfo.ActiveBand == WiFiBand.Band24 ? 9 : 50, 0));
                RouteEstimate android = directAllowed ? new RouteHistory(_paths.AppDataRoot, saved.Pin, ShareRoute.AndroidDirect)
                    .Estimate(new RouteEstimate(17, 58, 0)) : null;
                // Conservative cold-start prior for the opt-in Windows-hosted role; empirical samples replace it per peer.
                RouteEstimate windows = directAllowed ? new RouteHistory(_paths.AppDataRoot, saved.Pin, ShareRoute.WindowsDirect)
                    .Estimate(new RouteEstimate(40, 35, 0)) : null;
                // Root stays a StackPanel: a scrollable body above an always-reachable footer row.
                var panel = new StackPanel { Margin = new Thickness(22, 18, 22, 18) };
                var dialog = new Window { Owner = this, Title = "Choose fastest", Width = 540,
                    SizeToContent = SizeToContent.Height, ResizeMode = ResizeMode.NoResize,
                    WindowStartupLocation = WindowStartupLocation.CenterOwner };
                dialog.Content = panel;
                double workAreaHeight = SystemParameters.WorkArea.Height;
                if (double.IsNaN(workAreaHeight) || workAreaHeight <= 0) workAreaHeight = 720.0;
                double bodyMaxHeight = Math.Max(170.0, workAreaHeight - 200.0);
                dialog.MaxHeight = Math.Max(260.0, workAreaHeight - 16.0);
                var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                    MaxHeight = bodyMaxHeight, Focusable = false };
                NameRouteControl(scroll, "ChooseFastestScroll", null);
                panel.Children.Add(scroll);
                var body = new StackPanel { Margin = new Thickness(0, 0, 10, 0) };
                scroll.Content = body;
                var heading = new TextBlock { FontSize = 20, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };
                NameRouteControl(heading, "ChooseFastestHeading", null);
                body.Children.Add(heading);
                body.Children.Add(new TextBlock { Text = saved.Name + "  ·  " + SafeLeafName(path) + "  ·  " +
                    bytes.ToString("N0") + " bytes", TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,6,0,12) });
                // Short visible labels; fuller accessible names stay on AutomationProperties.Name.
                var include = new CheckBox { Content = "Include Android-hosted Direct (Android 15+, 5 GHz)",
                    IsEnabled = directAllowed, IsChecked = directAllowed, MinHeight = 28, VerticalContentAlignment = VerticalAlignment.Center };
                NameRouteControl(include, "ChooseFastestIncludeDirect", "Include Android-hosted Wi-Fi Direct (Android 15+, 5 GHz, updated app)");
                body.Children.Add(include);
                var includeWindows = new CheckBox { Content = "Include Windows-hosted Direct (paired phone required)",
                    IsEnabled = false, IsChecked = false, MinHeight = 28, Margin = new Thickness(0,2,0,0), VerticalContentAlignment = VerticalAlignment.Center };
                NameRouteControl(includeWindows, "ChooseFastestIncludeWindowsDirect",
                    "Include Windows-hosted Wi-Fi Direct (diagnostic; requires a previously paired phone)");
                body.Children.Add(includeWindows);
                var modelFallback = new CheckBox { Content = "Model one separately confirmed fallback",
                    IsEnabled = false, IsChecked = false, MinHeight = 28, Margin = new Thickness(0,2,0,0), VerticalContentAlignment = VerticalAlignment.Center };
                NameRouteControl(modelFallback, "ChooseFastestModelFallback",
                    "Model one separately confirmed fallback (failure-adjusted score, never automatic)");
                body.Children.Add(modelFallback);
                var estimates = new StackPanel { Margin = new Thickness(0,8,0,2) };
                body.Children.Add(estimates);
                var lanLine = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,2,0,2) };
                var androidLine = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,2,0,2) };
                var windowsLine = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,2,0,2) };
                var fallbackLine = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,8,0,4) };
                NameRouteControl(lanLine, "ChooseFastestLanEstimate", null);
                NameRouteControl(androidLine, "ChooseFastestAndroidEstimate", null);
                NameRouteControl(windowsLine, "ChooseFastestWindowsEstimate", null);
                NameRouteControl(fallbackLine, "ChooseFastestFallbackInfo", null);
                estimates.Children.Add(lanLine); estimates.Children.Add(androidLine); estimates.Children.Add(windowsLine); estimates.Children.Add(fallbackLine);
                var instructions = new TextBlock { TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0,4,0,4) };
                NameRouteControl(instructions, "ChooseFastestInstructions", null);
                body.Children.Add(instructions);
                var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
                var cancel = new Button { Content = "Cancel", IsCancel = true, Padding = new Thickness(14,7,14,7) };
                var review = new Button { Padding = new Thickness(14,7,14,7), Margin = new Thickness(10,0,0,0) };
                NameRouteControl(cancel, "ChooseFastestCancelButton", "Cancel route selection");
                NameRouteControl(review, "ChooseFastestReviewButton", "Review selected route");
                row.Children.Add(cancel); row.Children.Add(review); panel.Children.Add(row);
                bool windowPairedKnown = false;
                bool windowPaired = false;
                bool recalculating = false;
                ShareRoute? chosen = null;
                Action recalculate = delegate {
                    if (recalculating) return;
                    recalculating = true;
                    try
                    {
                        double lanSeconds = lan == null ? double.PositiveInfinity : lan.Seconds(bytes);
                        double androidSeconds = android == null ? double.PositiveInfinity : android.Seconds(bytes);
                        double windowsSeconds = windows == null ? double.PositiveInfinity : windows.Seconds(bytes);
                        bool lanEligible = lan != null && IsUsableScore(lanSeconds);
                        // Direct is one file up to 100 GB and less than one hour per session.
                        bool androidEligible = android != null && directAllowed && include.IsChecked == true && androidSeconds < 3600.0;
                        bool windowsEligible = windows != null && directAllowed && windowPaired && includeWindows.IsChecked == true && windowsSeconds < 3600.0;
                        var eligible = new List<KeyValuePair<ShareRoute, RouteEstimate>>();
                        if (lanEligible) eligible.Add(new KeyValuePair<ShareRoute, RouteEstimate>(ShareRoute.Lan, lan));
                        if (androidEligible) eligible.Add(new KeyValuePair<ShareRoute, RouteEstimate>(ShareRoute.AndroidDirect, android));
                        if (windowsEligible) eligible.Add(new KeyValuePair<ShareRoute, RouteEstimate>(ShareRoute.WindowsDirect, windows));
                        // Failure-adjusted scores need at least two eligible routes and a reliable sample for EVERY eligible route.
                        bool canModel = eligible.Count >= 2;
                        if (canModel)
                        {
                            for (int i = 0; i < eligible.Count; i++)
                            {
                                if (!eligible[i].Value.ReliableSample) { canModel = false; break; }
                            }
                        }
                        if (modelFallback.IsEnabled != canModel) modelFallback.IsEnabled = canModel;
                        if (!canModel && modelFallback.IsChecked == true) modelFallback.IsChecked = false;
                        bool useModel = canModel && modelFallback.IsChecked == true;
                        ShareRoute? best = null;
                        double bestScore = double.PositiveInfinity;
                        var modelLines = new List<string>();
                        if (useModel)
                        {
                            modelLines.Add("Failure-adjusted scores = observed failure cost + one separately confirmed fallback (never automatic):");
                            for (int i = 0; i < eligible.Count; i++)
                            {
                                ShareRoute route = eligible[i].Key;
                                RouteEstimate estimate = eligible[i].Value;
                                ShareRoute? fallbackRoute = null;
                                double fallbackSeconds = double.PositiveInfinity;
                                for (int j = 0; j < eligible.Count; j++)
                                {
                                    if (j == i) continue;
                                    double other = eligible[j].Value.Seconds(bytes);
                                    if (other < fallbackSeconds) { fallbackSeconds = other; fallbackRoute = eligible[j].Key; }
                                }
                                if (!fallbackRoute.HasValue) continue;
                                double score = estimate.ExpectedSeconds(bytes, fallbackSeconds);
                                if (!IsUsableScore(score)) continue;
                                if (score < bestScore) { bestScore = score; best = route; }
                                double established = estimate.Attempts <= 0 ? 0.0 : (estimate.Attempts - estimate.Failures) / (double)estimate.Attempts;
                                double meanFailure = estimate.Failures == 0 ? 0.0 : estimate.FailureSeconds;
                                modelLines.Add(RouteDisplayName(route) + ": " + score.ToString("N1") + " s  ·  " +
                                    (established * 100.0).ToString("N0") + "% established (" + estimate.Failures + " of " + estimate.Attempts +
                                    " failed, " + meanFailure.ToString("N1") + " s average) + one fallback via " +
                                    RouteDisplayName(fallbackRoute.Value) + " (" + fallbackSeconds.ToString("N1") + " s)");
                            }
                        }
                        else
                        {
                            // Sparse or reliable data without the explicit fallback option: compare successful completion times.
                            // Order (LAN, Android-hosted, Windows-hosted) with a strict improvement makes LAN win ties.
                            for (int i = 0; i < eligible.Count; i++)
                            {
                                double score = eligible[i].Value.Seconds(bytes);
                                if (!IsUsableScore(score)) continue;
                                if (score < bestScore) { bestScore = score; best = eligible[i].Key; }
                            }
                        }
                        chosen = best;
                        string name = best.HasValue ? RouteDisplayName(best.Value) : "";
                        heading.Text = !best.HasValue ? "No eligible route" : (useModel ? "Failure-adjusted estimate: " : "Fastest estimate: ") + name;
                        lanLine.Text = "Local Wi-Fi: " + (lan == null ? "Check the phone address and port" : lan.Describe(bytes));
                        string androidText;
                        if (android == null) androidText = "Unavailable for this file or adapter";
                        else if (include.IsChecked != true) androidText = android.Describe(bytes) + " — excluded";
                        else if (!(androidSeconds < 3600.0)) androidText = "Exceeds one-hour session";
                        else androidText = android.Describe(bytes);
                        androidLine.Text = "Android-hosted Direct: " + androidText;
                        string windowsText;
                        if (windows == null) windowsText = "Unavailable for this file or adapter";
                        else
                        {
                            string windowsBase;
                            if (windows.Count == 0)
                            {
                                windowsBase = string.Format(CultureInfo.CurrentCulture, "{0:N1} s ({1:N1} s setup + {2:N1} MB/s, conservative cold-start estimate)",
                                    windows.Seconds(bytes), windows.Setup, windows.Rate);
                                if (windows.Attempts > 0)
                                    windowsBase += string.Format(CultureInfo.CurrentCulture, ", {0} attempts, {1} failed", windows.Attempts, windows.Failures);
                            }
                            else windowsBase = windows.Describe(bytes);
                            if (!windowPairedKnown) windowsText = windowsBase + " — checking saved pairing…";
                            else if (!windowPaired) windowsText = windowsBase + " — requires a previously paired phone";
                            else if (includeWindows.IsChecked != true) windowsText = windowsBase + " — excluded until you opt in";
                            else if (!(windowsSeconds < 3600.0)) windowsText = "Exceeds one-hour session";
                            else windowsText = windowsBase;
                        }
                        windowsLine.Text = "Windows-hosted Direct: " + windowsText;
                        if (useModel) fallbackLine.Text = string.Join("\n", modelLines.ToArray());
                        else if (canModel) fallbackLine.Text = "Fallback modeling is available: check the box to compare failure-adjusted scores (includes one separately confirmed fallback; never automatic).";
                        else fallbackLine.Text = "Failure modeling is off: it needs at least 30 recorded outcomes with verified evidence on every eligible route, and at least 2 eligible routes.";
                        if (!best.HasValue)
                        {
                            instructions.Text = "Check your saved phone, the file, or the selected options, or choose a route manually.";
                            review.IsEnabled = false;
                            review.Content = "Review";
                            AutomationProperties.SetName(review, "Review");
                        }
                        else
                        {
                            string next = best.Value == ShareRoute.Lan
                                ? "On the phone, start Receive nearby or Receive privately."
                                : best.Value == ShareRoute.AndroidDirect
                                    ? "On the phone, start Receive via Wi-Fi Direct. Review then lists nearby phones and sends only after you approve there."
                                    : "Review opens the Direct dialog with Windows hosting preselected only when Windows still reports a previously paired phone; choose that exact paired phone and approve there.";
                            instructions.Text = next + " Estimates assume the receiver is ready. Review before connecting. No automatic retry or fallback on another route.";
                            review.IsEnabled = true;
                            review.Content = "Review " + name;
                            AutomationProperties.SetName(review, "Review " + name);
                        }
                    }
                    finally { recalculating = false; }
                };
                include.Checked += delegate { recalculate(); };
                include.Unchecked += delegate { recalculate(); };
                includeWindows.Checked += delegate { recalculate(); };
                includeWindows.Unchecked += delegate { recalculate(); };
                modelFallback.Checked += delegate { recalculate(); };
                modelFallback.Unchecked += delegate { recalculate(); };
                review.Click += delegate { dialog.DialogResult = true; };
                bool dialogClosed = false;
                dialog.Closed += delegate { dialogClosed = true; };
                dialog.Loaded += async delegate
                {
                    // Only saved paired records are queried; no Nearby scan, no connection attempt and no timing write.
                    bool paired = await HasPairedDirectPhoneAsync();
                    if (dialogClosed) return;
                    windowPairedKnown = true;
                    windowPaired = paired && directAllowed;
                    includeWindows.IsEnabled = windowPaired;
                    if (!windowPaired && includeWindows.IsChecked == true) includeWindows.IsChecked = false;
                    recalculate();
                };
                recalculate();
                if (dialog.ShowDialog() != true || !chosen.HasValue || !CanInteractWithForm() ||
                    !IsNormalWiFi || _mode != OperationKind.Send || saved.Pin != _deviceStore.Find(_selectedDeviceId)?.Pin ||
                    _filePath != path || _sendFolder || (_extraFiles != null && _extraFiles.Length > 0)) return;
                if (new FileInfo(path).Length != bytes)
                {
                    SetStatus(StatusKind.Warning, "File size changed", "Choose fastest again to update the estimate.");
                    return;
                }
                if (chosen.Value == ShareRoute.Lan) OpenConfirmation(lanRequest);
                else await StartDirectSendAsync(chosen.Value);
            }
            catch (Exception)
            {
                SetStatus(StatusKind.Warning, "Could not estimate completion", "Check the file and saved phone, or choose a route manually.");
            }
        }

        // ---- First-class Wi-Fi Direct (Send and Receive) ---------------------------------
        // Android always hosts the P2P group in simple mode; this PC joins as client on
        // DirectSend.Port (45000), validates the link and watches it for the whole guarded
        // pinned-TLS send or receiver. No LAN address, port or fallback is ever used.

        internal sealed class DirectModePick
        {
            internal string FilePath;
            internal string[] ExtraFiles;
            internal bool SendFolder;
            internal string DeviceId;
            internal string Pin;
            internal string Name;
        }

        private DirectModePick CaptureDirectModePick(DeviceProfile device)
        {
            if (device == null || _closing || _offlineMode) return null;
            if (_mode != OperationKind.Send || _transport != TransportKind.Direct) return null;
            if (string.IsNullOrEmpty(_filePath)) return null;
            if (_extraFiles != null && _extraFiles.Length == 0) return null;
            DeviceProfile current = _deviceStore.Find(device.Id);
            if (current == null || !string.Equals(current.Name, device.Name, StringComparison.Ordinal) ||
                !string.Equals(current.Pin, device.Pin, StringComparison.OrdinalIgnoreCase)) return null;
            return new DirectModePick
            {
                FilePath = _filePath,
                ExtraFiles = _extraFiles,
                SendFolder = _sendFolder,
                DeviceId = device.Id,
                Pin = device.Pin,
                Name = device.Name
            };
        }

        private bool IsDirectModePickCurrent(DirectModePick pick)
        {
            if (pick == null || _closing || _offlineMode) return false;
            if (_mode != OperationKind.Send || _transport != TransportKind.Direct) return false;
            if (!string.Equals(_selectedDeviceId, pick.DeviceId, StringComparison.Ordinal)) return false;
            if (!string.Equals(_filePath, pick.FilePath, StringComparison.Ordinal)) return false;
            if (!ReferenceEquals(_extraFiles, pick.ExtraFiles) || _sendFolder != pick.SendFolder) return false;
            DeviceProfile current = _deviceStore.Find(pick.DeviceId);
            return current != null && string.Equals(current.Name, pick.Name, StringComparison.Ordinal) &&
                string.Equals(current.Pin, pick.Pin, StringComparison.OrdinalIgnoreCase);
        }

        private DirectReviewPeer CachedDirectPeer(DeviceProfile saved)
        {
            if (saved == null) return null;
            DirectReviewPeer peer;
            return _directPeerCache.TryGetValue(DirectPeerResolver.CacheKey(saved), out peer) ? peer : null;
        }

        private void RememberDirectPeer(DeviceProfile saved, DirectReviewPeer peer)
        {
            if (saved == null || peer == null || string.IsNullOrWhiteSpace(peer.Id)) return;
            _directPeerCache[DirectPeerResolver.CacheKey(saved)] = peer;
        }

        private async Task<DirectPeerScan> ScanDirectPeersAsync(bool pairedOnly, CancellationToken token)
        {
            if (DirectPeerScanOverride != null)
            {
                DirectPeerScan custom = await DirectPeerScanOverride(pairedOnly, token).ConfigureAwait(true);
                return custom ?? new DirectPeerScan();
            }
            if (pairedOnly)
            {
                var paired = await DirectSend.Paired(token).ConfigureAwait(true);
                return new DirectPeerScan { Paired = paired.Select(DirectReviewPeer.FromDevice).ToArray() };
            }
            Task<global::Windows.Devices.Enumeration.DeviceInformation[]> nearbyTask = DirectSend.Nearby(token);
            Task<global::Windows.Devices.Enumeration.DeviceInformation[]> pairedTask = DirectSend.Paired(token);
            await Task.WhenAll(nearbyTask, pairedTask).ConfigureAwait(true);
            return new DirectPeerScan
            {
                Nearby = nearbyTask.Result.Select(DirectReviewPeer.FromDevice).ToArray(),
                Paired = pairedTask.Result.Select(DirectReviewPeer.FromDevice).ToArray()
            };
        }

        private static async Task<bool> DelayDirectRetryAsync(int milliseconds, CancellationToken token)
        {
            try
            {
                await Task.Delay(Math.Max(1, milliseconds), token).ConfigureAwait(true);
                return true;
            }
            catch (OperationCanceledException)
            {
                return false;
            }
        }

        private Action<string> DirectLinkProgress()
        {
            return delegate(string message)
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (!_closing && _busy && _directSendCancel != null)
                        SetStatus(StatusKind.Working, "Wi-Fi Direct", message);
                }));
            };
        }

        /// <summary>
        /// Explicit, compact phone picker for first-class Direct when no single exact OS peer
        /// matches the saved phone (or when several share its name). It never guesses and has
        /// no two-file or group-owner diagnostic controls (those stay in Advanced).
        /// </summary>
        internal DirectReviewPeer ShowDirectPeerPicker(string savedName, OperationKind kind, DirectReviewPeer[] records)
        {
            if (records == null || records.Length == 0) return null;
            bool send = kind == OperationKind.Send;
            var panel = new StackPanel { Margin = new Thickness(22) };
            var dialog = new Window
            {
                Owner = this, Title = "Choose Wi-Fi Direct phone", Content = panel,
                Width = 480, SizeToContent = SizeToContent.Height,
                WindowStartupLocation = WindowStartupLocation.CenterOwner, ResizeMode = ResizeMode.NoResize
            };
            panel.Children.Add(new TextBlock
            {
                Text = (send ? "Send to " : "Receive from ") + savedName + "?", FontSize = 20,
                TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.SemiBold
            });
            panel.Children.Add(new TextBlock
            {
                Text = "Choose the exact phone to use. FastShare found no single exact match for the saved phone, so it never guesses. No LAN fallback is used.",
                Margin = new Thickness(0, 10, 0, 10), TextWrapping = TextWrapping.Wrap
            });
            var picker = new ListBox { MinHeight = 42, MaxHeight = 190, FontSize = 15, SelectedIndex = -1 };
            AutomationProperties.SetAutomationId(picker, "DirectPickerList");
            picker.ItemsSource = records.Select(d => d.Name + (d.IsPaired ? "  -  Paired" : "  -  Nearby")).ToArray();
            panel.Children.Add(picker);
            panel.Children.Add(new TextBlock
            {
                Text = "Only the phone you select is used. Windows can still ask to pair an unpaired phone. FastShare checks the access point, VPN, routes and TCP connections locally; no router or network setting is changed.",
                Margin = new Thickness(0, 12, 0, 14), TextWrapping = TextWrapping.Wrap
            });
            var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            var cancel = new Button { Content = "Cancel", IsCancel = true, Padding = new Thickness(16, 7, 16, 7) };
            AutomationProperties.SetAutomationId(cancel, "DirectPickerCancelButton");
            cancel.Click += delegate { dialog.DialogResult = false; };
            var approve = new Button
            {
                Content = send ? "Send" : "Receive", IsEnabled = false, Margin = new Thickness(10, 0, 0, 0),
                Padding = new Thickness(16, 7, 16, 7)
            };
            AutomationProperties.SetAutomationId(approve, "DirectPickerApproveButton");
            picker.SelectionChanged += delegate
            {
                approve.IsEnabled = picker.SelectedIndex >= 0 && picker.SelectedIndex < records.Length;
            };
            approve.Click += delegate { dialog.DialogResult = true; };
            row.Children.Add(cancel); row.Children.Add(approve); panel.Children.Add(row);
            if (dialog.ShowDialog() != true || picker.SelectedIndex < 0 || picker.SelectedIndex >= records.Length) return null;
            return records[picker.SelectedIndex];
        }

        /// <summary>Joins the intended phone through WinRT (or the test seam) and returns the validated link request.</summary>
        private async Task<TransferRequest> ConnectDirectPeerAsync(DirectReviewPeer peer, bool alreadyPaired, OperationKind kind,
            string pin, string destination, DirectSend link, Action<string> progress, CancellationToken token, bool pairedRecordVerified)
        {
            if (peer == null || string.IsNullOrWhiteSpace(peer.Id))
                throw new IOException("The selected phone is no longer available.");
            if (DirectConnectOverride != null)
                return await DirectConnectOverride(peer, alreadyPaired, kind, pin, destination, token).ConfigureAwait(true);
            if (peer.Device == null) throw new IOException("The selected phone is no longer available.");
            return await Task.Run(delegate
            {
                return kind == OperationKind.Send
                    ? link.ConnectDirectSendAsync(peer.Device, alreadyPaired, Dispatcher, pin, progress, token, pairedRecordVerified)
                    : link.ConnectDirectReceiveAsync(peer.Device, alreadyPaired, Dispatcher, pin, destination, progress, token, pairedRecordVerified);
            }).ConfigureAwait(true);
        }

        private async Task TryAutoStartDirectReceiveAsync()
        {
            if (!CanInteractWithForm()) return;
            if (_mode != OperationKind.Receive || _transport != TransportKind.Direct || _offlineMode || _closing) return;
            if (_directLab != null || _directSendCancel != null) return;
            if (_deviceStore.Devices.Count != 1) return;
            DeviceProfile only = _deviceStore.Devices[0];
            if (only == null || !string.Equals(_selectedDeviceId, only.Id, StringComparison.Ordinal)) return;
            await StartDirectReceiveAsync(true, null);
        }

        /// <summary>
        /// First-class Direct send: selection, saved phone, then one click. A unique exact OS
        /// peer (or the peer already approved for this saved phone in this session) is used
        /// directly; otherwise the compact explicit picker is shown. Android hosts the group;
        /// Windows joins via DirectSend, validates and watches the link, then runs the guarded
        /// pinned TLS send. Never asks for an IP address, port or diagnostic choice.
        /// </summary>
        private async Task StartDirectSimpleSendAsync(DirectModePick pick, DeviceProfile device)
        {
            if (!IsDirectModePickCurrent(pick)) return;
            string filePath = pick.FilePath;
            string[] extraFiles = pick.ExtraFiles == null ? null : (string[])pick.ExtraFiles.Clone();
            bool folder = pick.SendFolder;
            long totalBytes;
            string selectionError;
            if (!DirectSend.TryValidateDirectSelection(filePath, extraFiles, folder, out totalBytes, out selectionError))
            {
                SetStatus(StatusKind.Warning, "Check the selected files", selectionError + " Nothing was sent.");
                return;
            }
            _busy = true;
            _cancelRequested = false;
            _attemptUserCancelled = false;
            _directStopReason = null;
            _directSetupSeconds = 0;
            _directSendRoute = ShareRoute.AndroidDirect;
            _directLength = totalBytes;
            _directSecondLength = 0;
            CancellationTokenSource cancellation = new CancellationTokenSource();
            _directSendCancel = cancellation;
            CancellationToken token = cancellation.Token;
            UpdateInteractionState();
            Stopwatch setup = new Stopwatch();
            DirectSend link = null;
            bool usedCachedPeer = false;
            try
            {
                SetStatus(StatusKind.Working, "Wi-Fi Direct", "Looking for " + device.Name + "...");
                // A peer already resolved or explicitly chosen for this saved phone in this session
                // is reused directly: no repeated 8-15 s OS listing or phone-selection prompt.
                DirectReviewPeer cachedPeer = CachedDirectPeer(device);
                DirectReviewPeer peer = cachedPeer;
                usedCachedPeer = cachedPeer != null;
                if (peer == null)
                {
                    DirectPeerScan scan;
                    using (CancellationTokenSource scanLimit = CancellationTokenSource.CreateLinkedTokenSource(token))
                    {
                        scanLimit.CancelAfter(TimeSpan.FromSeconds(30));
                        try { scan = await ScanDirectPeersAsync(false, scanLimit.Token).ConfigureAwait(true); }
                        catch (OperationCanceledException) { if (token.IsCancellationRequested) throw; scan = new DirectPeerScan(); }
                        catch (Exception) { if (token.IsCancellationRequested) throw; scan = new DirectPeerScan(); }
                    }
                    token.ThrowIfCancellationRequested();
                    peer = DirectPeerResolver.Resolve(scan, null, device.Name);
                    if (peer == null)
                    {
                        List<DirectReviewPeer> listed = DirectPeerResolver.All(scan);
                        if (listed.Count == 0)
                            throw new IOException("No phone found. On " + device.Name + ", open FastShare, choose Wi-Fi Direct, then try again. No LAN fallback was attempted.");
                        peer = ShowDirectPeerPicker(device.Name, OperationKind.Send, listed.ToArray());
                        if (peer == null)
                        {
                            SetStatus(StatusKind.Idle, "Cancelled", "No file was sent.");
                            return;
                        }
                    }
                }
                RememberDirectPeer(device, peer);
                if (!IsDirectModePickCurrent(pick))
                {
                    SetStatus(StatusKind.Idle, "Cancelled", "The selection changed before Wi-Fi Direct started. Nothing was sent.");
                    return;
                }
                if (!DirectSend.TryValidateDirectSelection(filePath, extraFiles, folder, out totalBytes, out selectionError))
                    throw new IOException(selectionError + " Nothing was sent.");
                _directLength = totalBytes;
                link = DirectConnectOverride != null ? new DirectSend(false) : new DirectSend();
                setup.Start();
                SetStatus(StatusKind.Working, "Connecting via Wi-Fi Direct", "Joining " + device.Name + "'s Wi-Fi Direct connection. Accept the connection on your phone if asked. Checking the Direct adapter and route...");
                // The paired peer came from the fresh OS listing (or the session choice); WinRT still verifies
                // the device's pairing state when joining, without repeating the slow paired FindAllAsync lookup.
                TransferRequest request = await ConnectDirectPeerAsync(peer, peer.IsPaired, OperationKind.Send, device.Pin, null, link,
                    DirectConnectOverride == null ? DirectLinkProgress() : null, token, peer.IsPaired).ConfigureAwait(true);
                setup.Stop();
                token.ThrowIfCancellationRequested();
                if (_closing || _cancelRequested) return;
                request.Kind = OperationKind.Send;
                request.Transport = TransportKind.Direct;
                request.PeerPin = device.Pin;
                request.FilePath = filePath;
                request.SendFolder = folder;
                request.ExtraFiles = extraFiles;
                request.DirectReuse = false;
                TransferRequest normalized;
                string normalizeError;
                if (!FastShareValidation.TryNormalizeRequest(request, out normalized, out normalizeError))
                    throw new IOException(normalizeError + " Nothing was sent.");
                SetStatus(StatusKind.Working, "Wi-Fi Direct ready", "Direct link and OS route verified. Starting the pinned TLS send; accept the offer on " + device.Name + ".");
                _directSetupSeconds = setup.Elapsed.TotalSeconds;
                _directSend = link;
                DirectSend owned = link;
                link = null;
                try { await RunTransferAsync(normalized); }
                finally
                {
                    if (ReferenceEquals(_directSend, owned)) _directSend = null;
                    owned.Dispose();
                }
            }
            catch (OperationCanceledException)
            {
                if (!_closing) SetStatus(StatusKind.Warning, "Cancelled", "Wi-Fi Direct send was stopped before it finished. No LAN fallback was attempted.");
            }
            catch (Exception failure)
            {
                if (usedCachedPeer && !_closing && !_cancelRequested)
                    _directPeerCache.Remove(DirectPeerResolver.CacheKey(device));
                if (!_closing) SetStatus(StatusKind.Warning, _cancelRequested ? "Cancelled" : "Wi-Fi Direct stopped",
                    failure is IOException ? failure.Message : "Windows could not complete Wi-Fi Direct send. No LAN fallback was attempted.");
            }
            finally
            {
                if (link != null) { try { link.Dispose(); } catch (Exception) { } }
                if (ReferenceEquals(_directSendCancel, cancellation)) _directSendCancel = null;
                _directSend = null;
                _directSendRoute = null;
                _directSetupSeconds = 0;
                if (!_closing && _busy) FinishRun();
            }
        }

        /// <summary>
        /// First-class Direct receive: joins the Android-hosted group on port 45000 and runs the
        /// regular guarded offline receiver bound to this PC's exact Direct IP, prefix and exact
        /// phone peer IP. If the phone has not started hosting yet (Windows started Receive
        /// before the phone tapped Send), the PC waits boundedly and cancellably for the intended
        /// phone to be ready, then joins. Every offer still needs Accept/Decline.
        /// </summary>
        private async Task StartDirectReceiveAsync(bool autoStart, DirectReviewPeer initialPeer)
        {
            if (!CanInteractWithForm() || _mode != OperationKind.Receive || _transport != TransportKind.Direct || _offlineMode ||
                _directLab != null || _directSendCancel != null) return;
            DeviceProfile saved = _deviceStore.Find(_selectedDeviceId);
            if (saved == null)
            {
                if (!autoStart)
                {
                    SetStatus(StatusKind.Idle, "Choose a sender", _deviceStore.Devices.Count == 0
                        ? "Tap Pair phone to save your phone first, then choose Wi-Fi Direct. Nothing starts automatically."
                        : "Tap a saved phone card above, then choose Receive. Nothing starts automatically.");
                }
                return;
            }
            string destination = EffectiveReceiveDestination();
            try { Directory.CreateDirectory(destination); }
            catch (Exception)
            {
                if (!autoStart)
                    SetStatus(StatusKind.Error, "Could not prepare the save folder", "FastShare could not create " + destination + ". Choose a folder with the folder picker or check access, then try again. Nothing was started.");
                return;
            }
            if (!autoStart && string.IsNullOrWhiteSpace(_folderPath))
            {
                _folderPath = destination;
                UpdateChooserState();
            }
            _busy = true;
            _cancelRequested = false;
            _attemptUserCancelled = false;
            _directStopReason = null;
            _directSetupSeconds = 0;
            _directSendRoute = ShareRoute.AndroidDirect;
            CancellationTokenSource cancellation = new CancellationTokenSource();
            _directSendCancel = cancellation;
            _activePeerPin = saved.Pin;
            UpdateInteractionState();
            Stopwatch clock = Stopwatch.StartNew();
            double readySeconds = Math.Max(0.05, DirectReadyTimeoutSecondsOverride ?? DirectReadyWaitSeconds);
            int retryDelayMs = Math.Max(1, DirectReadyRetryDelayMsOverride ?? 750);
            int attemptSeconds = Math.Max(1, DirectConnectAttemptSecondsOverride ?? DirectConnectAttemptSecondsDefault);
            DirectSend link = null;
            bool autoQuiet = false;
            try
            {
                SetStatus(StatusKind.Working, "Wi-Fi Direct", "Looking for " + saved.Name + "...");
                DirectReviewPeer peer = initialPeer ?? CachedDirectPeer(saved);
                if (autoStart && peer != null && !peer.IsPaired) { autoQuiet = true; return; }
                DirectPeerScan scan = new DirectPeerScan();
                if (peer == null)
                {
                    using (CancellationTokenSource scanLimit = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token))
                    {
                        // OS paired listings can take 8-15 seconds; keep the listing bounded and cancellable.
                        scanLimit.CancelAfter(TimeSpan.FromSeconds(Math.Max(0.05, Math.Min(readySeconds, 45.0))));
                        try { scan = await ScanDirectPeersAsync(autoStart, scanLimit.Token).ConfigureAwait(true); }
                        catch (OperationCanceledException) { if (cancellation.Token.IsCancellationRequested) throw; scan = new DirectPeerScan(); }
                        catch (Exception) { if (cancellation.Token.IsCancellationRequested) throw; scan = new DirectPeerScan(); }
                    }
                    DirectReviewPeer resolved = DirectPeerResolver.Resolve(scan, null, saved.Name);
                    if (resolved != null)
                    {
                        if (autoStart && !resolved.IsPaired) { autoQuiet = true; return; }
                        peer = resolved;
                        RememberDirectPeer(saved, peer);
                    }
                }
                if (peer == null && autoStart) { autoQuiet = true; return; }
                // Explicit receive waits for the phone to appear, or shows the compact picker when
                // candidates are present but none is an unambiguous exact match.
                while (peer == null)
                {
                    cancellation.Token.ThrowIfCancellationRequested();
                    if (clock.Elapsed.TotalSeconds >= readySeconds)
                        throw new IOException("Timed out waiting for " + saved.Name + " to be ready for Wi-Fi Direct. On " + saved.Name + ", open FastShare and choose Wi-Fi Direct send to this PC, then try again. No LAN fallback was attempted.");
                    List<DirectReviewPeer> listed = DirectPeerResolver.All(scan);
                    if (listed.Count > 0)
                    {
                        DirectReviewPeer picked = ShowDirectPeerPicker(saved.Name, OperationKind.Receive, listed.ToArray());
                        if (picked == null)
                        {
                            SetStatus(StatusKind.Idle, "Cancelled", "No phone was selected. Nothing was started.");
                            return;
                        }
                        peer = picked;
                        RememberDirectPeer(saved, peer);
                        break;
                    }
                    SetStatus(StatusKind.Working, "Wi-Fi Direct", "Waiting for " + saved.Name + " to be ready. On " + saved.Name + ", open FastShare and choose Wi-Fi Direct send to this PC. This PC keeps waiting and will join automatically.");
                    int rescanDelayMs = (int)Math.Max(1.0, Math.Min(1000.0, (readySeconds - clock.Elapsed.TotalSeconds) * 1000.0));
                    if (!await DelayDirectRetryAsync(rescanDelayMs, cancellation.Token).ConfigureAwait(true))
                        throw new OperationCanceledException(cancellation.Token);
                    using (CancellationTokenSource scanLimit = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token))
                    {
                        scanLimit.CancelAfter(TimeSpan.FromSeconds(Math.Max(0.05, Math.Min(20.0, readySeconds - clock.Elapsed.TotalSeconds))));
                        try { scan = await ScanDirectPeersAsync(false, scanLimit.Token).ConfigureAwait(true); }
                        catch (OperationCanceledException) { if (cancellation.Token.IsCancellationRequested) throw; scan = new DirectPeerScan(); }
                        catch (Exception) { if (cancellation.Token.IsCancellationRequested) throw; scan = new DirectPeerScan(); }
                    }
                    DirectReviewPeer next = DirectPeerResolver.Resolve(scan, CachedDirectPeer(saved), saved.Name);
                    if (next != null)
                    {
                        peer = next;
                        RememberDirectPeer(saved, peer);
                    }
                }
                // Bounded, cancellable wait for the intended phone to become ready, then join.
                TransferRequest request = null;
                int attempt = 0;
                string lastFailure = null;
                while (request == null)
                {
                    cancellation.Token.ThrowIfCancellationRequested();
                    if (clock.Elapsed.TotalSeconds >= readySeconds)
                    {
                        throw new IOException(lastFailure != null
                            ? "Timed out waiting for " + saved.Name + " to be ready for Wi-Fi Direct (" + lastFailure + "). On " + saved.Name + ", open FastShare and choose Wi-Fi Direct send to this PC, then try again. No LAN fallback was attempted."
                            : "Timed out waiting for " + saved.Name + " to be ready for Wi-Fi Direct. On " + saved.Name + ", open FastShare and choose Wi-Fi Direct send to this PC, then try again. No LAN fallback was attempted.");
                    }
                    if (link != null) { try { link.Dispose(); } catch (Exception) { } link = null; }
                    link = DirectConnectOverride != null ? new DirectSend(false) : new DirectSend();
                    // A paired peer came from the fresh OS listing (or the session choice); the WinRT
                    // join still checks Pairing.IsPaired, and skipping the repeated list lookup avoids
                    // 8-15 s FindAllAsync delays and false "pairing gone" failures while the phone boots its group.
                    bool verifiedRecord = peer.IsPaired;
                    double remainingMs = (readySeconds - clock.Elapsed.TotalSeconds) * 1000.0;
                    int attemptLimitMs = (int)Math.Max(1.0, Math.Min(attemptSeconds * 1000.0, remainingMs));
                    using (CancellationTokenSource attemptLimit = CancellationTokenSource.CreateLinkedTokenSource(cancellation.Token))
                    {
                        attemptLimit.CancelAfter(TimeSpan.FromMilliseconds(attemptLimitMs));
                        try
                        {
                            request = await ConnectDirectPeerAsync(peer, peer.IsPaired, OperationKind.Receive, saved.Pin, destination, link,
                                DirectConnectOverride == null ? DirectLinkProgress() : null, attemptLimit.Token, verifiedRecord).ConfigureAwait(true);
                        }
                        catch (OperationCanceledException)
                        {
                            if (cancellation.Token.IsCancellationRequested) throw;
                            lastFailure = "the phone is not ready yet";
                        }
                        catch (IOException failure)
                        {
                            if (cancellation.Token.IsCancellationRequested) throw;
                            // Only an already-paired phone that is not hosting yet is retried;
                            // pairing failures or a lost pairing fail closed without another prompt.
                            if (!peer.IsPaired || !DirectPeerResolver.IsRetryableReceiveFailure(failure.Message)) throw;
                            lastFailure = failure.Message;
                        }
                    }
                    attempt++;
                    if (request != null) break;
                    SetStatus(StatusKind.Working, "Wi-Fi Direct", "Waiting for " + saved.Name + " to be ready. On " + saved.Name + ", open FastShare and choose Wi-Fi Direct send to this PC. This PC keeps waiting and will join automatically.");
                    if (!await DelayDirectRetryAsync(retryDelayMs, cancellation.Token).ConfigureAwait(true))
                        throw new OperationCanceledException(cancellation.Token);
                }
                cancellation.Token.ThrowIfCancellationRequested();
                if (_closing || _cancelRequested) return;
                request.Kind = OperationKind.Receive;
                request.Transport = TransportKind.Direct;
                request.PeerPin = saved.Pin;
                request.DestinationDirectory = destination;
                request.RequirePeerIp = true;
                TransferRequest normalized;
                string normalizeError;
                if (!FastShareValidation.TryNormalizeRequest(request, out normalized, out normalizeError))
                    throw new IOException(normalizeError + " Nothing was started.");
                _directSetupSeconds = clock.Elapsed.TotalSeconds;
                _directSend = link;
                DirectSend owned = link;
                link = null;
                try { await RunTransferAsync(normalized); }
                finally
                {
                    if (ReferenceEquals(_directSend, owned)) _directSend = null;
                    owned.Dispose();
                }
            }
            catch (OperationCanceledException)
            {
                if (!_closing) SetStatus(StatusKind.Warning, "Cancelled", "Wi-Fi Direct receive was stopped before it finished. No LAN fallback was attempted.");
            }
            catch (Exception failure)
            {
                if (!_closing) SetStatus(StatusKind.Warning, _cancelRequested ? "Cancelled" : "Wi-Fi Direct stopped",
                    failure is IOException ? failure.Message : "Windows could not complete Wi-Fi Direct receive. No LAN fallback was attempted.");
            }
            finally
            {
                if (link != null) { try { link.Dispose(); } catch (Exception) { } }
                if (ReferenceEquals(_directSendCancel, cancellation)) _directSendCancel = null;
                _directSend = null;
                _directSendRoute = null;
                _directSetupSeconds = 0;
                if (!_closing && _busy) FinishRun();
                if (autoQuiet && !_closing) SetStatus(StatusKind.Idle, "Ready", "");
            }
        }

        private CancellationTokenSource _directSendCancel;
        private DirectSend _directSend;
        private long _directLength;
        private long _directSecondLength;
        private DirectSend.Timing _directTiming;
        private Stopwatch _directClock;
        private string _directStopReason;
        private readonly Dictionary<string, DirectReviewPeer> _directPeerCache = new Dictionary<string, DirectReviewPeer>(StringComparer.Ordinal);
        private const double DirectReadyWaitSeconds = 120.0;
        private const int DirectConnectAttemptSecondsDefault = 75;

        /// <summary>Test seam: replace the OS Wi-Fi Direct endpoint listing (pairedOnly for auto-start).</summary>
        internal Func<bool, CancellationToken, Task<DirectPeerScan>> DirectPeerScanOverride { get; set; }
        /// <summary>Test seam: replace the WinRT link join for first-class Direct send/receive.</summary>
        internal Func<DirectReviewPeer, bool, OperationKind, string, string, CancellationToken, Task<TransferRequest>> DirectConnectOverride { get; set; }
        /// <summary>Test seam: shorten the bounded wait for a not-yet-ready Android host.</summary>
        internal double? DirectReadyTimeoutSecondsOverride { get; set; }
        internal int? DirectReadyRetryDelayMsOverride { get; set; }
        internal int? DirectConnectAttemptSecondsOverride { get; set; }
        internal TransportKind CurrentTransportValue { get { return _transport; } }
        internal int DirectPeerCacheCount { get { return _directPeerCache.Count; } }

        private async void OnDirectSend(object sender, RoutedEventArgs e)
        {
            await StartDirectSendAsync(null);
        }

        internal const string DirectTwoFileGuidance =
            "Two files are sent over the same authenticated Wi-Fi Direct connection. On the phone, enable \"Receive two files on one connection\" in Receive via Wi-Fi Direct before choosing this PC.";

        internal static string DirectReviewDetailsText(string firstPath, long firstLength, string secondPath, long secondLength, string pin)
        {
            string key = "TLS key " + pin.Substring(0, 12) + "\u2026";
            if (string.IsNullOrEmpty(secondPath))
                return firstPath + "\n" + firstLength.ToString("N0", CultureInfo.InvariantCulture) + " bytes \u00b7 " + key;
            return firstPath + "\n" + firstLength.ToString("N0", CultureInfo.InvariantCulture) + " bytes\n" +
                secondPath + "\n" + secondLength.ToString("N0", CultureInfo.InvariantCulture) + " bytes \u00b7 " + key;
        }

        internal sealed class DirectReviewPeer
        {
            internal string Id;
            internal string Name;
            internal bool IsPaired;
            internal bool CanPair;
            internal global::Windows.Devices.Enumeration.DeviceInformation Device;

            internal static DirectReviewPeer FromDevice(global::Windows.Devices.Enumeration.DeviceInformation device)
            {
                return new DirectReviewPeer
                {
                    Id = device.Id,
                    Name = device.Name,
                    IsPaired = device.Pairing != null && device.Pairing.IsPaired,
                    CanPair = device.Pairing != null && device.Pairing.CanPair,
                    Device = device
                };
            }
        }

        internal sealed class DirectReviewChoice
        {
            internal DirectReviewPeer Peer;
            internal bool GroupOwnerMode;
            internal bool AllowDiagnosticRepair;
        }

        /// <summary>
        /// Review and explicit consent for one Direct send. One preselected file keeps the existing
        /// single-file wording and Send/Pair and send labels; two preselected files show both full
        /// paths and sizes, same-connection guidance, and the phone setting name on the review itself.
        /// </summary>
        internal DirectReviewChoice ShowDirectReviewDialog(string savedName, string pin, string firstPath, long firstLength,
            string secondPath, long secondLength, DirectReviewPeer[] records, DirectReviewPeer[] pairedRecords, ShareRoute? recommendedRole)
        {
            bool pair = !string.IsNullOrEmpty(secondPath);
            var panel = new StackPanel { Margin = new Thickness(22) };
            var dialog = new Window { Owner = this, Title = "Send via Wi-Fi Direct", Content = panel,
                Width = 500, SizeToContent = SizeToContent.Height, WindowStartupLocation = WindowStartupLocation.CenterOwner,
                ResizeMode = ResizeMode.NoResize };
            panel.Children.Add(new TextBlock { Text = "Send to " + savedName + "?", FontSize = 21,
                TextWrapping = TextWrapping.Wrap, FontWeight = FontWeights.SemiBold });
            string detailsText = DirectReviewDetailsText(firstPath, firstLength, secondPath, secondLength, pin);
            var details = new TextBlock { Text = detailsText, Margin = new Thickness(0,12,0,6), TextWrapping = TextWrapping.Wrap };
            AutomationProperties.SetAutomationId(details, "DirectReviewDetails");
            AutomationProperties.SetName(details, detailsText);
            panel.Children.Add(details);
            if (pair)
            {
                var guidance = new TextBlock { Text = DirectTwoFileGuidance, Margin = new Thickness(0,0,0,8), TextWrapping = TextWrapping.Wrap };
                AutomationProperties.SetAutomationId(guidance, "DirectReviewTwoFileGuidance");
                AutomationProperties.SetName(guidance, DirectTwoFileGuidance);
                panel.Children.Add(guidance);
            }
            var intro = new TextBlock { Text = pair
                    ? "Steps: 1 Choose the phone below. 2 Send. 3 On the phone, enable \"Receive two files on one connection\" and accept both. Wi-Fi Direct sends two preselected files over one connection, up to 100 GB each. If Windows asks to pair, confirm the same device on both screens."
                    : "Default: on the phone tap Receive via Wi-Fi Direct, then select the matching nearby phone below. If Windows asks to pair, confirm the same device on both screens.",
                Margin = new Thickness(0,0,0,10), TextWrapping = TextWrapping.Wrap };
            panel.Children.Add(intro);
            var ownerDiagnostic = new CheckBox { Content = "Diagnostic: make this Windows PC the native Wi-Fi Direct group owner (already-paired phone only)",
                IsEnabled = pairedRecords.Length > 0, MinHeight = 28, Margin = new Thickness(0,0,0,8),
                VerticalContentAlignment = VerticalAlignment.Center };
            AutomationProperties.SetAutomationId(ownerDiagnostic, "DirectReviewOwnerOption");
            panel.Children.Add(ownerDiagnostic);
            var picker = new ListBox { MinHeight = 42, MaxHeight = 170, FontSize = 16, SelectedIndex = -1 };
            AutomationProperties.SetAutomationId(picker, "DirectReviewPeerPicker");
            panel.Children.Add(picker);
            var ownerNote = new TextBlock { Visibility = Visibility.Collapsed, TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0,8,0,0) };
            panel.Children.Add(ownerNote);
            var repairConsent = new CheckBox { Content = DirectSend.GroupOwnerRepairConsentLabel,
                IsChecked = false, IsEnabled = false, Visibility = Visibility.Collapsed,
                MinHeight = 28, Margin = new Thickness(0,8,0,0),
                VerticalContentAlignment = VerticalAlignment.Center };
            AutomationProperties.SetName(repairConsent, DirectSend.GroupOwnerRepairConsentAccessibleLabel);
            AutomationProperties.SetAutomationId(repairConsent, "DirectReviewRepairConsent");
            panel.Children.Add(repairConsent);
            panel.Children.Add(new TextBlock { Text = (pair ? "Allow one connection and send both files." : "Allow one connection and send.") + " FastShare checks the Wi-Fi access point, VPN, routes and TCP connections locally for up to one hour. No external probes or LAN fallback.",
                Margin = new Thickness(0,12,0,16), TextWrapping = TextWrapping.Wrap });
            var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right };
            var cancel = new Button { Content = "Cancel", IsCancel = true, Padding = new Thickness(16,7,16,7) };
            var approve = new Button { Content = "Send", IsEnabled = false, Margin = new Thickness(10,0,0,0), Padding = new Thickness(16,7,16,7) };
            AutomationProperties.SetAutomationId(approve, "DirectReviewApproveButton");
            bool groupOwnerMode = false;
            bool recommendOwner = recommendedRole == ShareRoute.WindowsDirect;
            var listed = records;
            bool[] listedPaired = records.Select(d => d.IsPaired).ToArray();
            Action refreshPicker = delegate {
                picker.ItemsSource = listed.Select((d, i) => d.Name + (listedPaired[i] ? "  \u00b7  Paired" : "  \u00b7  Nearby")).ToArray();
                picker.SelectedIndex = -1;
                picker.IsEnabled = listed.Length > 0;
                approve.IsEnabled = false;
                repairConsent.Visibility = groupOwnerMode ? Visibility.Visible : Visibility.Collapsed;
                repairConsent.IsEnabled = false;
                repairConsent.IsChecked = false;
                if (groupOwnerMode) {
                    intro.Text = pair
                        ? "Diagnostic Windows group owner (opt-in): 1 Choose the already-paired phone below. 2 Advertise and send. 3 On the phone, enable \"Receive two files on one connection\", join and accept both. Wi-Fi Direct sends two preselected files over one connection; legacy access-point mode and hotspots stay off."
                        : "Diagnostic Windows group owner (opt-in): 1 Choose the already-paired phone below. 2 Advertise and send. 3 On the phone, join and accept. Wi-Fi Direct sends one file up to 100 GB; legacy access-point mode and hotspots stay off.";
                    ownerNote.Visibility = Visibility.Visible;
                    ownerNote.Text = "On Android: Receive \u2192 Wi-Fi \u2192 Receive via Wi-Fi Direct, enable \"Join Windows PC as group owner (diagnostic)\""
                        + (pair ? " and \"Receive two files on one connection\"" : "") + ", start receiving, then select this exact PC. Only the exact selected paired phone is accepted; no fresh pairing of another phone, name fallback, retry or LAN fallback is used. If Windows reports that exact phone as unpaired while joining, the consent box below allows re-pairing only that phone for this session. Router, Wi-Fi, VPN and routes stay unchanged.";
                    approve.Content = listed.Length == 0 ? "No paired phone" : "Advertise and send";
                } else {
                    intro.Text = (pair
                            ? "Steps: 1 Choose the phone below. 2 Send. 3 On the phone, enable \"Receive two files on one connection\" and accept both. Wi-Fi Direct sends two preselected files over one connection, up to 100 GB each. If Windows asks to pair, confirm the same device on both screens."
                            : "Steps: 1 Choose the phone below. 2 Send. 3 On the phone, accept. Wi-Fi Direct sends one file up to 100 GB. If Windows asks to pair, confirm the same device on both screens.")
                        + (recommendOwner && pairedRecords.Length == 0 ? " Windows-hosted mode was recommended, but Windows reports no previously paired phone now; the Windows owner option stays off." : "");
                    ownerNote.Visibility = Visibility.Collapsed;
                    ownerNote.Text = "";
                    approve.Content = "Send";
                }
            };
            picker.SelectionChanged += delegate {
                int index = picker.SelectedIndex;
                bool valid = index >= 0 && index < listed.Length && (!groupOwnerMode || listedPaired[index]);
                approve.IsEnabled = valid;
                if (valid) approve.Content = groupOwnerMode ? "Advertise and send" : (listedPaired[index] ? "Send" : "Pair and send");
                if (groupOwnerMode) {
                    repairConsent.IsChecked = false;
                    repairConsent.IsEnabled = valid && listedPaired[index];
                }
            };
            ownerDiagnostic.Checked += delegate {
                groupOwnerMode = true;
                repairConsent.IsChecked = false;
                listed = pairedRecords;
                listedPaired = pairedRecords.Select(d => true).ToArray();
                refreshPicker();
            };
            ownerDiagnostic.Unchecked += delegate {
                groupOwnerMode = false;
                repairConsent.IsChecked = false;
                repairConsent.IsEnabled = false;
                repairConsent.Visibility = Visibility.Collapsed;
                listed = records;
                listedPaired = records.Select(d => d.IsPaired).ToArray();
                refreshPicker();
            };
            refreshPicker();
            // Review-only recommendation: preselect the Windows owner checkbox only when a previously
            // paired phone exists. If none is available the checkbox stays off and disabled (no silent role change).
            if (recommendOwner && pairedRecords.Length > 0) ownerDiagnostic.IsChecked = true;
            approve.Click += delegate { dialog.DialogResult = true; };
            row.Children.Add(cancel); row.Children.Add(approve); panel.Children.Add(row);
            if (dialog.ShowDialog() != true || picker.SelectedIndex < 0) return null;
            return new DirectReviewChoice
            {
                Peer = listed[picker.SelectedIndex],
                GroupOwnerMode = groupOwnerMode,
                AllowDiagnosticRepair = groupOwnerMode && repairConsent.IsChecked == true
            };
        }

        /// <summary>
        /// Runs one approved Direct send. recommendedRole is only the route that Choose fastest suggested for review:
        /// it can preselect the Windows owner checkbox when a previously paired phone exists, never forces a role,
        /// and never skips the explicit Direct dialog approval, exact-phone picker or re-pair consent.
        /// One preselected file keeps the single-file Direct flow; two preselected files share one authenticated
        /// connection, and both are validated before discovery, again after review, and again before ftx.exe starts.
        /// </summary>
        private async Task StartDirectSendAsync(ShareRoute? recommendedRole)
        {
            if (!CanInteractWithForm() || _directSendCancel != null || _directCheck != null) return;
            var saved = _deviceStore.Find(_selectedDeviceId);
            if (!(!_offlineMode && (_transport == TransportKind.Wifi || _transport == TransportKind.Direct)) ||
                _mode != OperationKind.Send || saved == null || _directLab != null) {
                SetStatus(StatusKind.Warning, "Choose a saved phone", "Use Send over Wi-Fi, select a saved FastShare phone and close any Direct diagnostic session.");
                return;
            }
            if (string.IsNullOrEmpty(_filePath)) {
                string selectedPeerId = _selectedDeviceId;
                string selectedPin = saved.Pin;
                string chosen = PickSingleFileForDirectSend();
                if (string.IsNullOrEmpty(chosen)) return;
                if (!CanInteractWithForm() || _closing || _cancelRequested || _offlineMode ||
                    (_transport != TransportKind.Wifi && _transport != TransportKind.Direct) || _mode != OperationKind.Send ||
                    _directLab != null || _directSendCancel != null || _directCheck != null) {
                    if (!_closing && !_cancelRequested)
                        SetStatus(StatusKind.Idle, "Cancelled", "No file selected. Nothing was sent.");
                    return;
                }
                var checkedPeer = _deviceStore.Find(selectedPeerId);
                if (!string.Equals(_selectedDeviceId, selectedPeerId, StringComparison.Ordinal) || checkedPeer == null ||
                    !string.Equals(checkedPeer.Pin, selectedPin, StringComparison.Ordinal)) {
                    SetStatus(StatusKind.Warning, "Choose a saved phone", "The saved phone changed. Choose it again and retry Wi-Fi Direct.");
                    return;
                }
                saved = checkedPeer;
                if (_filePath != chosen || _sendFolder || (_extraFiles != null && _extraFiles.Length > 0)) {
                    SetStatus(StatusKind.Warning, "Use standard Send", "Wi-Fi Direct sends one file or two preselected files up to 100 GB each. Use standard Send for folders or more files; nothing switches automatically.");
                    return;
                }
            }
            if (_sendFolder) {
                SetStatus(StatusKind.Warning, "Use standard Send", "Wi-Fi Direct sends one file or exactly two preselected files up to 100 GB each. Use standard Send for folders; nothing switches automatically.");
                return;
            }
            if (_extraFiles != null && _extraFiles.Length > 1) {
                SetStatus(StatusKind.Warning, "Use standard Send", "Wi-Fi Direct sends one file or exactly two preselected files up to 100 GB each. Use standard Send for more files; nothing switches automatically.");
                return;
            }
            string[] selectedFiles;
            long[] selectedLengths;
            string selectedError;
            if (!DirectSend.TryValidateDirectFiles(_filePath, _extraFiles, out selectedFiles, out selectedLengths, out selectedError)) {
                SetStatus(StatusKind.Warning, "Check the selected files", selectedError + " Nothing was sent.");
                return;
            }
            bool pair = selectedFiles.Length == 2;
            string path = selectedFiles[0];
            string secondPath = pair ? selectedFiles[1] : null;
            long firstLength = selectedLengths[0];
            long secondLength = pair ? selectedLengths[1] : 0;
            long[] reviewedLengths = selectedLengths;
            string pin = saved.Pin;
            _directLength = firstLength;
            _directSecondLength = secondLength;
            _busy = true;
            _cancelRequested = false;
            _attemptUserCancelled = false;
            _directStopReason = null;
            UpdateInteractionState();
            using (var cancellation = new CancellationTokenSource())
            {
                _directSendCancel = cancellation;
                Stopwatch setup = null;
                bool linkAttemptStarted = false;
                ShareRoute actualRoute = ShareRoute.AndroidDirect;
                try {
                    SetStatus(StatusKind.Working, "Wi-Fi Direct", "Looking for phones. Choose Receive via Wi-Fi Direct on the phone.");
                    setup = Stopwatch.StartNew();
                    var records = await DirectSend.Nearby(cancellation.Token);
                    var pairedRecords = await DirectSend.Paired(cancellation.Token);
                    setup.Stop();
                    if (_closing || _cancelRequested) return;
                    if (records.Length == 0 && pairedRecords.Length == 0)
                        throw new IOException("No phone found. Open FastShare on the phone, tap Receive via Wi-Fi Direct and try again.");
                    DirectReviewPeer[] peers = records.Select(DirectReviewPeer.FromDevice).ToArray();
                    DirectReviewPeer[] pairedPeers = pairedRecords.Select(DirectReviewPeer.FromDevice).ToArray();
                    DirectReviewChoice choice = ShowDirectReviewDialog(saved.Name, pin, path, firstLength,
                        secondPath, secondLength, peers, pairedPeers, recommendedRole);
                    if (choice == null || choice.Peer == null) {
                        SetStatus(StatusKind.Idle, "Cancelled", "No connection was made."); return;
                    }
                    DirectReviewPeer selected = choice.Peer;
                    bool paired = selected.IsPaired;
                    bool groupOwnerMode = choice.GroupOwnerMode;
                    actualRoute = groupOwnerMode ? ShareRoute.WindowsDirect : ShareRoute.AndroidDirect;
                    _directSendRoute = actualRoute;
                    if (groupOwnerMode && (!paired || !pairedPeers.Any(d => d.Id == selected.Id)))
                        throw new IOException("Windows group-owner diagnostic requires an already-paired phone. Nothing was sent.");
                    bool allowDiagnosticRepair = choice.AllowDiagnosticRepair;
                    var dispatcher = Dispatcher;
                    if (selected.Device == null)
                        throw new IOException("The selected phone is no longer available. Nothing was sent.");
                    if ((groupOwnerMode ? pairedPeers : peers).Count(d => d.Name == selected.Name) != 1)
                        throw new IOException("More than one pairing has this name. Verify the phone in Windows settings.");
                    // Revalidate both files after review and before any Wi-Fi Direct connection is opened.
                    string[] revalidated;
                    long[] revalidatedLengths;
                    string revalidateError;
                    if (!DirectSend.TryRevalidateDirectFiles(path, pair ? new string[] { secondPath } : null, reviewedLengths,
                            out revalidated, out revalidatedLengths, out revalidateError)) {
                        SetStatus(StatusKind.Warning, "Files changed", revalidateError + " Nothing was sent.");
                        return;
                    }
                    path = revalidated[0];
                    secondPath = pair ? revalidated[1] : null;
                    _directLength = revalidatedLengths[0];
                    _directSecondLength = pair ? revalidatedLengths[1] : 0;
                    cancellation.CancelAfter(TimeSpan.FromHours(1));
                    Action<string> progress = null;
                    if (groupOwnerMode) {
                        progress = delegate(string message) {
                            dispatcher.BeginInvoke(new Action(delegate {
                                if (!_closing && _directSendCancel != null)
                                    SetStatus(StatusKind.Working, "Wi-Fi Direct group owner", message);
                            }));
                        };
                        SetStatus(StatusKind.Working, "Wi-Fi Direct group owner", "Starting Windows advertising. On the phone enable Join Windows PC, start receiving, and select this PC from the discovered list.");
                    } else {
                        SetStatus(StatusKind.Working, "Connecting via Wi-Fi Direct", "Approve the connection on your phone. Checking the Direct adapter and route...");
                    }
                    setup.Start();
                    linkAttemptStarted = true;
                    using (var link = new DirectSend()) {
                        var request = await Task.Run(() => link.Connect(selected.Device, paired, dispatcher, pin, path, groupOwnerMode,
                            progress, cancellation.Token, allowDiagnosticRepair, pair ? new string[] { secondPath } : null));
                        // Only this explicit Advanced diagnostic flow may request the legacy two-file reuse.
                        request.DirectReuse = pair;
                        linkAttemptStarted = false;
                        cancellation.Token.ThrowIfCancellationRequested();
                        if (_closing || _cancelRequested) return;
                        if (groupOwnerMode)
                            SetStatus(StatusKind.Working, "Wi-Fi Direct ready", "Direct link and OS route verified. Starting the pinned TLS transfer; wait for the phone to accept the file...");
                        _directSetupSeconds = setup.Elapsed.TotalSeconds;
                        _directSend = link;
                        await RunTransferAsync(request);
                    }
                } catch (Exception error) {
                    // A real pre-TLS Direct link failure is one setup failure for the actual role chosen in the dialog.
                    // Cancellations, closing, dialog refusals, guards, validation and file errors are not counted.
                    if (!pair && linkAttemptStarted && !_closing && !_attemptUserCancelled) {
                        try { new RouteHistory(_paths.AppDataRoot, pin, actualRoute).RecordFailure(setup.Elapsed.TotalSeconds); }
                        catch (Exception) { /* Local timing history is optional. */ }
                    }
                    if (!_closing) SetStatus(StatusKind.Warning, _cancelRequested ? "Cancelled" : "Wi-Fi Direct stopped",
                        error is IOException ? error.Message : "Windows could not complete Wi-Fi Direct discovery or connection. No LAN retry.");
                } finally {
                    _directSetupSeconds = 0;
                    _directSend = null;
                    _directSendRoute = null;
                    _directSendCancel = null;
                    if (!_closing && _busy) FinishRun();
                }
            }
        }

        private async Task<OperationResult> RunDirectSendAsync(TransferRequest request, string enginePath)
        {
            var link = _directSend;
            var consent = _directSendCancel.Token;
            bool pair = request.Kind == OperationKind.Send && request.DirectReuse &&
                request.ExtraFiles != null && request.ExtraFiles.Length == 1;
            if (pair)
            {
                // Final revalidation immediately before ftx.exe can start; both files must still match the reviewed sizes.
                string[] finalFiles;
                long[] finalLengths;
                string finalError;
                if (!DirectSend.TryRevalidateDirectFiles(request.FilePath, request.ExtraFiles,
                        new long[] { _directLength, _directSecondLength }, out finalFiles, out finalLengths, out finalError))
                {
                    return new OperationResult { Kind = StatusKind.Warning, Title = "Files changed", Detail = finalError + " Nothing was sent." };
                }
                _directLength = finalLengths[0];
                _directSecondLength = finalLengths[1];
            }
            using (var watch = CancellationTokenSource.CreateLinkedTokenSource(consent)) {
                Action<string> stop = reason => {
                    link.NoteTermination(reason);
                    FtxSession running;
                    lock (_sessionStartGate) {
                        _directStopReason = reason;
                        _cancelRequested = true;
                        running = _session;
                    }
                    if (running != null) running.Cancel();
                };
                using (consent.Register(() => stop("Wi-Fi Direct stopped or expired."))) {
                    // A blocking native send must not starve the route monitor
                    // while the thread pool is growing or hashing the file.
                    var observer = Task.Factory.StartNew(() => link.Watch(watch.Token, stop),
                        CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
                    var elapsed = _directClock = Stopwatch.StartNew();
                    var timing = _directTiming = new DirectSend.Timing();
                    OperationResult result;
                    try { result = await RunWifiTransferCoreAsync(request, enginePath); }
                    finally { elapsed.Stop(); _directTiming = null; watch.Cancel(); await observer; }
                    if (_directStopReason != null) {
                        if (pair && result != null && result.Detail != null &&
                            result.Detail.IndexOf("First file verified", StringComparison.Ordinal) >= 0)
                            return new OperationResult { Kind = StatusKind.Warning, Title = result.Title,
                                Detail = result.Detail + "\nWi-Fi Direct stopped: " + _directStopReason };
                        return new OperationResult { Kind = StatusKind.Warning, Title = "Wi-Fi Direct stopped", Detail = _directStopReason };
                    }
                    if (result != null && result.Kind == StatusKind.Success) {
                        if (string.IsNullOrWhiteSpace(_signedReceipt))
                            return new OperationResult { Kind = StatusKind.Warning, Title = "Missing signed receipt", Detail = "Delivery could not be verified." };
                        if (pair) {
                            // Second file only: verified seconds from the reuse marker to completion, its own progress rate,
                            // and the marker/preparation stopwatch gaps are stored by Timing in the existing CSV.
                            double marker = timing.MarkerSeconds;
                            double secondSeconds = marker >= 0 ? Math.Max(0.0, elapsed.Elapsed.TotalSeconds - marker) : elapsed.Elapsed.TotalSeconds;
                            result.Detail += string.Format(CultureInfo.InvariantCulture,
                                "\nWi-Fi Direct: two files over one authenticated connection. Second file: {0:N0} bytes in {1:F3} s · {2:F2} MB/s from reuse marker to verified completion.",
                                _directSecondLength, secondSeconds, secondSeconds > 0 ? _directSecondLength / 1000000.0 / secondSeconds : 0.0);
                            if (timing.Rate > 0) result.Detail += string.Format(CultureInfo.InvariantCulture,
                                " Second-file data progress: {0:F2} MB/s.", timing.Rate);
                            DirectSend.Record(_directSecondLength, secondSeconds, timing);
                        } else if (request.Kind == OperationKind.Send) {
                            double seconds = elapsed.Elapsed.TotalSeconds;
                            result.Detail += string.Format(CultureInfo.InvariantCulture,
                                "\nWi-Fi Direct: {0:N0} bytes in {1:F3} s · {2:F2} MB/s including preparation, approval and verification.",
                                _directLength, seconds, _directLength / 1000000.0 / seconds);
                            if (timing.Rate > 0) result.Detail += string.Format(CultureInfo.InvariantCulture,
                                " Data progress: {0:F2} MB/s.", timing.Rate);
                            DirectSend.Record(_directLength, seconds, timing);
                        }
                    }
                    return result;
                }
            }
        }

        private async Task RunTransferAsync(TransferRequest request)
        {
            _busy = true;
            _cancelRequested = false;
            // A Direct run was reset when StartDirectSendAsync began; a LAN run starts its own attempt here.
            if (_directSend == null) _attemptUserCancelled = false;
            _session = null;
            _stage = TransferStage.Connecting;
            _finalizing = false;
            _lastAcceptedPeerIp = null;
            _usbCleanupWarning = null;
            _visibilityTimedOut = false;
            _activeAdvertise = request.Advertise;
            _activeTrustedPins = request.TrustedPins;
            _signedReceipt = null;
            _activePeerPin = request.PeerPin;
            _offerTimer.Stop();
            _offerPending = false;
            _offerDecisionSent = false;
            _offerDeclined = false;
            _offerTimedOut = false;
            _progress.StallThresholdSeconds = StallThresholdOverride ?? PhaseProgressTracker.StallAfterSeconds;
            _progress.Reset(ProgressPhase.None);
            _transferClock = Stopwatch.StartNew();
            lock (_pendingProgressGate) { _pendingProgress = null; }
            Interlocked.Exchange(ref _progressDrainScheduled, 0);
            ClearRememberOffer();
            if (request.Kind == OperationKind.Receive && request.Advertise && !request.Offline)
            {
                StartVisibilityWatch();
            }
            UpdateInteractionState();
            UpdateReceiveNearbyUi();
            _progressTimer.Start();

            bool wasManual = request.TrustedPins == null && _deviceStore.Find(_selectedDeviceId) == null;
            string enginePath = ResolveEnginePath();
            if (enginePath == null)
            {
                FinishRun();
                SetStatus(StatusKind.Error, "ftx.exe was not found", "Place the existing ftx.exe next to FastShare.exe, or rebuild with build.ps1, then try again.");
                return;
            }

            OperationResult result = null;
            try
            {
                try
                {
                    await Task.Run(delegate { _paths.EnsureDirectories(); });
                }
                catch (Exception)
                {
                    FinishRun();
                    if (_closing) return;
                    SetStatus(StatusKind.Error, "Could not prepare per-user storage", "FastShare could not create its private folder under LocalAppData. Check access and try again.");
                    return;
                }
                if (request.Transport == TransportKind.Usb)
                {
                    result = await RunUsbTransferCoreAsync(request, enginePath);
                }
                else
                {
                    // Normal single-file sends to the selected saved phone are the only attempts that train routes.
                    // Folders, multi-file selections, manual/unsaved pins, Offline Wi-Fi (non-Direct), USB and receive never count.
                    bool singleFileSend = request.Kind == OperationKind.Send && !request.SendFolder &&
                        (request.ExtraFiles == null || request.ExtraFiles.Length == 0);
                    ShareRoute? attemptRoute = null;
                    if (singleFileSend && (request.Transport == TransportKind.Wifi || request.Transport == TransportKind.Direct) &&
                        (!request.Offline || request.DirectStream) &&
                        _deviceStore.Find(_selectedDeviceId)?.Pin == request.PeerPin)
                    {
                        // The actual role chosen in the Direct dialog, never the recommendation, selects the Direct history.
                        attemptRoute = request.DirectStream ? (_directSendRoute ?? ShareRoute.AndroidDirect) : ShareRoute.Lan;
                    }
                    bool directAttempt = attemptRoute.HasValue && attemptRoute.Value != ShareRoute.Lan;
                    var observation = attemptRoute.HasValue ? new SendObservation() : null;
                    _routeObservation = observation;
                    try
                    {
                        result = _directSend != null ? await RunDirectSendAsync(request, enginePath)
                            : await RunWifiTransferCoreAsync(request, enginePath);
                    }
                    finally { _routeObservation = null; }
                    if (attemptRoute.HasValue && observation != null)
                        RecordSendAttempt(attemptRoute.Value, request.PeerPin, observation, result, directAttempt ? _directSetupSeconds : 0.0);
                }
            }
            catch (Exception)
            {
                result = new OperationResult
                {
                    Kind = StatusKind.Error,
                    Title = "FastShare could not finish that action",
                    Detail = "Check the details and try again. No transfer is still running."
                };
            }
            if (_closing) return;
            if (request.Kind == OperationKind.Receive)
            {
                // Declined or expired offers fail closed with their own honest outcome, never a partial success.
                if (_offerDeclined)
                {
                    result = new OperationResult { Kind = StatusKind.Warning, Title = "Offer declined", Detail = "You declined the incoming file offer. Receiving stopped and nothing was saved." };
                }
                else if (_offerTimedOut)
                {
                    result = new OperationResult { Kind = StatusKind.Warning, Title = "Offer expired", Detail = "No decision was made in time, so the offer was declined automatically. Nothing was saved." };
                }
            }
            FinishRun();
            if (result == null)
            {
                result = new OperationResult { Kind = StatusKind.Warning, Title = "Cancelled", Detail = "The operation did not complete." };
            }
            if (_visibilityTimedOut)
            {
                result = _quickReceiveActive
                    ? new OperationResult
                    {
                        Kind = StatusKind.Warning,
                        Title = "Receive nearby ended",
                        Detail = "Visible on Wi-Fi for up to 10 minutes. No sender connected, so the listener was stopped and visibility is off. Nothing was saved."
                    }
                    : new OperationResult
                    {
                        Kind = StatusKind.Warning,
                        Title = "Visibility ended",
                        Detail = "Visible on Wi-Fi for up to 10 minutes with no sender connected. The receiver was stopped and visibility is off. Nothing was saved."
                    };
            }
            if (!string.IsNullOrEmpty(_usbCleanupWarning))
            {
                if (result.Kind == StatusKind.Success)
                {
                    result.Kind = StatusKind.Warning;
                    result.Title = "Transfer finished; USB mapping not removed";
                    result.Detail = result.Detail + " " + _usbCleanupWarning;
                }
                else
                {
                    result.Detail = result.Detail + " " + _usbCleanupWarning;
                }
            }
            if (result.Kind == StatusKind.Success && result.Detail != null && result.Detail.Contains("\nSHA-256: "))
                result.Detail += "\nPeer public key fingerprint: " + _activePeerPin;
            AppendUnreachableReceiverGuidance(request, result);
            SetStatus(result.Kind, result.Title, result.Detail);
            if (result.Kind == StatusKind.Success && wasManual)
            {
                OfferRemember(request);
            }
        }

        /// <summary>
        /// Records exactly one real normal single-file send attempt for the exact saved peer and actual route.
        /// Only a verified signed delivery trains speed. After TLS Authenticated the route counts as established even if
        /// payload or verification later fails. Genuine pre-authentication connection failures count as failures;
        /// user cancellations, refusals, validation, file errors and engine-start errors are ignored.
        /// </summary>
        /// <summary>Adds plain-language next steps when a Wi-Fi send cannot reach the receiver.</summary>
        private void AppendUnreachableReceiverGuidance(TransferRequest request, OperationResult result)
        {
            if (request == null || result == null || request.Kind != OperationKind.Send ||
                request.Transport != TransportKind.Wifi || request.Offline) return;
            if (result.Kind != StatusKind.Error || string.IsNullOrEmpty(result.Detail)) return;
            string detail = result.Detail;
            bool unreachable = detail.IndexOf("unreachable on this network", StringComparison.OrdinalIgnoreCase) >= 0 ||
                detail.IndexOf("refused the connection", StringComparison.OrdinalIgnoreCase) >= 0 ||
                detail.IndexOf("connection timed out", StringComparison.OrdinalIgnoreCase) >= 0;
            if (!unreachable) return;
            DeviceProfile saved = _deviceStore.FindByPin(request.PeerPin);
            string guidance;
            if (saved != null)
            {
                guidance = "On " + saved.Name + ", open FastShare and tap Ready for files, then make sure it is on the same Wi-Fi as this PC and click Send to " +
                    saved.Name + " again. If the phone\u2019s address changed, open More options \u2192 Find nearby, or set the phone\u2019s current address in Advanced.";
            }
            else
            {
                guidance = "On the phone, open FastShare and tap Ready for files, then make sure it is on the same Wi-Fi as this PC and try again.";
            }
            if (detail.IndexOf(guidance, StringComparison.Ordinal) < 0) result.Detail = detail + " " + guidance;
        }

        private void RecordSendAttempt(ShareRoute route, string pin, SendObservation observation, OperationResult result, double setupSeconds)
        {
            try
            {
                if (_closing || string.IsNullOrEmpty(pin) || result == null || _transferClock == null) return;
                bool direct = route != ShareRoute.Lan;
                double elapsed = _transferClock.Elapsed.TotalSeconds;
                double directSetup = direct ? Math.Max(0.0, setupSeconds) : 0.0;
                double totalSeconds = elapsed + directSetup;
                RouteHistory history = new RouteHistory(_paths.AppDataRoot, pin, route);
                bool authenticated = observation.Authenticated;
                bool verified = result.Kind == StatusKind.Success && !string.IsNullOrWhiteSpace(_signedReceipt);
                if (verified)
                {
                    RouteEstimate sample = observation.Finish(elapsed, directSetup, true);
                    if (sample != null) history.Record(sample);
                    else history.RecordEstablished();
                    return;
                }
                if (authenticated || result.Kind == StatusKind.Success)
                {
                    history.RecordEstablished();
                    return;
                }
                if (_attemptUserCancelled) return;
                if (direct)
                {
                    // A Direct link/route monitor stop or session expiry is a real setup failure before TLS.
                    // Other Direct warnings (for example app cancellation) are not setup failures.
                    if (_directStopReason != null)
                    {
                        history.RecordFailure(totalSeconds);
                        return;
                    }
                    if (result.Kind == StatusKind.Warning) return;
                }
                else if (result.Kind != StatusKind.Error)
                {
                    return;
                }
                if (result.Kind == StatusKind.Error)
                {
                    if (result.Title == "Check the details" || result.Title == "ftx.exe could not be started" ||
                        result.Title == "Could not prepare per-user storage") return;
                    history.RecordFailure(totalSeconds);
                }
            }
            catch (Exception) { /* Local timing history is advisory and never changes the transfer outcome. */ }
        }

        private void FinishRun()
        {
            _offerTimer.Stop();
            StopOfferTaskbarFlash();
            _offerPending = false;
            _offerDecisionSent = true;
            if (_transferScene != null) _transferScene.Hide();
            if (_transferPercentBig != null) _transferPercentBig.Visibility = Visibility.Collapsed;
            StopVisibilityWatch();
            _activeAdvertise = false;
            // Visibility never sticks after a receive: the manual checkbox is turned off after every run.
            if (_mode == OperationKind.Receive && _visibleToNearby)
            {
                _visibleToNearby = false;
                if (_visibleCheckBox.IsChecked == true) _visibleCheckBox.IsChecked = false;
            }
            _busy = false;
            _cancelRequested = false;
            _session = null;
            _stage = TransferStage.Done;
            _finalizing = false;
            _progressTimer.Stop();
            lock (_pendingProgressGate) { _pendingProgress = null; }
            Interlocked.Exchange(ref _progressDrainScheduled, 0);
            UpdateInteractionState();
            UpdateReceiveNearbyUi();
        }

        private static OperationResult CancelledUsbResult()
        {
            return new OperationResult
            {
                Kind = StatusKind.Warning,
                Title = "Cancelled",
                Detail = "The USB transfer was stopped before it finished. Any owned adb mapping is being removed; no Wi-Fi fallback was attempted."
            };
        }

        private static OperationResult ErrorResult(string title, string detail)
        {
            return new OperationResult { Kind = StatusKind.Error, Title = title, Detail = detail };
        }

        private sealed class WifiStartResult
        {
            public FtxSession Session;
            public string ErrorTitle;
            public string ErrorDetail;
            public bool Cancelled;
        }

        private async Task<OperationResult> RunWifiTransferCoreAsync(TransferRequest request, string enginePath)
        {
            // Show the explicit pre-byte stage on the dispatcher BEFORE any blocking work starts.
            SetWorkingFrame(
                request.Kind == OperationKind.Send ? "Connecting..." : "Opening listener...",
                request.Kind == OperationKind.Send
                    ? "Starting ftx.exe to connect with TLS and the approved peer fingerprint."
                    : "Starting ftx.exe to open a pinned TLS listener on the selected local address.",
                0.0,
                false);

            EngineOutputParser parser = new EngineOutputParser();
            FtxSession session = null;
            TaskCompletionSource<bool> completion = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_sessionStartGate)
            {
                _wifiStartCompletion = completion;
            }
            try
            {
                // Argument building validates the selected file/folder on disk (File.Exists / GetAttributes /
                // Directory.Exists) and Process.Start is a blocking Win32 call. Both run on a worker thread,
                // never on the dispatcher, so neither validation IO nor child startup can stall UI frames.
                WifiStartResult start = await Task.Run(delegate
                {
                    FtxSession candidate = null;
                    bool stopOnWorker = false;
                    bool registered = false;
                    WifiStartResult result;
                    try
                    {
                        FtxCommand command;
                        try
                        {
                            command = request.Kind == OperationKind.Send
                                ? FtxCommandBuilder.BuildSend(request, _paths, enginePath)
                                : FtxCommandBuilder.BuildReceive(request, _paths, enginePath);
                        }
                        catch (ArgumentException exception)
                        {
                            return new WifiStartResult { ErrorTitle = "Check the details", ErrorDetail = exception.Message };
                        }

                        lock (_sessionStartGate)
                        {
                            // Cancel or close was requested before startup: never create a new process.
                            if (_closing || _cancelRequested)
                            {
                                return new WifiStartResult { Cancelled = true };
                            }
                            _sessionStarting = true;
                        }

                        // Receive children keep stdin open for the explicit offer decision ("accept" / "decline").
                        candidate = new FtxSession(command, _paths.AppDataRoot, request.Kind == OperationKind.Receive);
                        bool started = false;
                        try
                        {
                            started = candidate.Start();
                        }
                        catch (Exception)
                        {
                            started = false;
                        }

                        lock (_sessionStartGate)
                        {
                            _sessionStarting = false;
                            if (!started)
                            {
                                result = (_closing || _cancelRequested)
                                    ? new WifiStartResult { Cancelled = true }
                                    : new WifiStartResult { ErrorTitle = "ftx.exe could not be started", ErrorDetail = "Make sure the existing ftx.exe is next to FastShare.exe, then try again." };
                            }
                            else if (_closing || _cancelRequested)
                            {
                                // Cancel/close raced with Process.Start: stop the just-created child here on the worker.
                                stopOnWorker = true;
                                result = new WifiStartResult { Cancelled = true };
                            }
                            else
                            {
                                _session = candidate;
                                registered = true;
                                result = new WifiStartResult { Session = candidate };
                            }
                        }

                        if (stopOnWorker)
                        {
                            // Bounded wait on the worker thread only; the dispatcher is never blocked.
                            try { candidate.Cancel(); candidate.WaitForExit(2000); } catch (Exception) { }
                            try { candidate.Dispose(); } catch (Exception) { }
                            candidate = null;
                        }
                        return result;
                    }
                    finally
                    {
                        if (candidate != null && !registered)
                        {
                            try { candidate.Dispose(); } catch (Exception) { }
                        }
                        completion.TrySetResult(true);
                    }
                });

                bool cancelledNow;
                lock (_sessionStartGate)
                {
                    cancelledNow = _closing || _cancelRequested;
                }
                if (start.ErrorTitle != null) return ErrorResult(start.ErrorTitle, start.ErrorDetail);
                if (start.Cancelled || start.Session == null || cancelledNow)
                {
                    if (start.Session != null)
                    {
                        // Cancellation arrived between registration and this continuation: clear ownership, then
                        // stop the child and wait on a worker thread (never a blocking wait on the dispatcher).
                        lock (_sessionStartGate)
                        {
                            if (ReferenceEquals(_session, start.Session)) _session = null;
                        }
                        FtxSession raced = start.Session;
                        await Task.Run(delegate
                        {
                            try { raced.Cancel(); raced.WaitForExit(2000); } catch (Exception) { }
                            try { raced.Dispose(); } catch (Exception) { }
                        });
                    }
                    if (_closing) return null;
                    return new OperationResult
                    {
                        Kind = StatusKind.Warning,
                        Title = "Cancelled",
                        Detail = "The transfer was stopped before ftx.exe started. Nothing was sent or received."
                    };
                }

                session = start.Session;
                ProcessOutcome outcome = await session.ReadAsync(parser, OnEngineEventFromPump);
                bool directPair = request.Kind == OperationKind.Send && request.DirectReuse &&
                    request.ExtraFiles != null && request.ExtraFiles.Length == 1;
                if (directPair) {
                    long firstBytes = _directLength;
                    long secondBytes = _directSecondLength;
                    try { if (firstBytes <= 0) firstBytes = new FileInfo(request.FilePath).Length; } catch (Exception) { }
                    try { if (secondBytes <= 0) secondBytes = new FileInfo(request.ExtraFiles[0]).Length; } catch (Exception) { }
                    OperationResult pairOutcome = EngineActions.InterpretDirectPairOutcome(outcome, parser,
                        request.FilePath, request.ExtraFiles[0], firstBytes, secondBytes);
                    // Full pair success exports the second/final receipt; a verified first file remains exportable when the second fails.
                    _signedReceipt = pairOutcome.Kind == StatusKind.Success ? parser.SignedReceipt : parser.FirstSignedReceipt;
                    if (_closing) return null;
                    return pairOutcome;
                }
                _signedReceipt = parser.SignedReceipt;
                if (_closing) return null;
                return EngineActions.InterpretTransferOutcome(request.Kind, outcome, parser);
            }
            finally
            {
                lock (_sessionStartGate)
                {
                    if (ReferenceEquals(_wifiStartCompletion, completion)) _wifiStartCompletion = null;
                }
                completion.TrySetResult(true);
                if (session != null)
                {
                    lock (_sessionStartGate)
                    {
                        if (ReferenceEquals(_session, session)) _session = null;
                    }
                    try { session.Dispose(); } catch (Exception) { }
                }
            }
        }

        private async Task<OperationResult> RunUsbTransferCoreAsync(TransferRequest request, string enginePath)
        {
            IUsbAdb adb = _usbAdbOverride ?? AdbUsb.ForCurrentUser();
            OwnedUsbMapping mapping = new OwnedUsbMapping(adb);
            _usbMapping = mapping;
            CancellationTokenSource closeCts = new CancellationTokenSource();
            _usbCloseCts = closeCts;
            // Window close cancels only the in-flight adb probe/mapping call; the normal Cancel button lets the
            // current adb call finish so an owned mapping can be removed by exact port.
            CancellationToken closeToken = closeCts.Token;
            FtxSession session = null;
            try
            {
                SetWorkingFrame("Checking USB device...", "USB mode: exactly one authorized ADB phone, loopback TLS only. No Wi-Fi fallback.", 0.0, false);
                AdbOutcome devices = await adb.ListDevicesAsync(closeToken);
                if (_closing) return null;
                if (_cancelRequested) return CancelledUsbResult();
                if (devices == null || !devices.Started) return ErrorResult("USB not available", UsbAdb.DescribeAdbNotStarted() + " No Wi-Fi fallback was attempted.");
                if (devices.TimedOut) return ErrorResult("USB not ready", "adb did not respond while checking for the phone. Try again. No Wi-Fi fallback.");
                if (devices.ExitCode != 0) return ErrorResult("USB not ready", "adb could not list USB devices. Check the cable and USB-debugging authorization, then try again. No Wi-Fi fallback.");
                string serial;
                string deviceError;
                if (!UsbAdb.TryParseSingleAuthorizedDevice(devices.StandardOutput, out serial, out deviceError))
                {
                    return ErrorResult("USB not ready", deviceError + " No Wi-Fi fallback was attempted.");
                }

                if (request.Kind == OperationKind.Send)
                {
                    SetWorkingFrame("Mapping USB port...", "adb -d forward --no-rebind tcp:0 tcp:" + request.PhonePort + " over the USB cable.", 0.0, false);
                    AdbOutcome forward = await adb.ForwardAsync(request.PhonePort, closeToken);
                    int localPort = 0;
                    bool forwardOk = forward != null && forward.Started && !forward.TimedOut && forward.ExitCode == 0 &&
                        UsbAdb.TryParseForwardPort(forward.StandardOutput, out localPort);
                    // Own the mapping before honoring cancel, so the finally block always removes it.
                    if (forwardOk) mapping.Own(UsbMappingKind.Forward, localPort);
                    if (_closing) return null;
                    if (_cancelRequested) return CancelledUsbResult();
                    if (!forwardOk)
                    {
                        if (forward == null || !forward.Started) return ErrorResult("USB port mapping failed", UsbAdb.DescribeAdbNotStarted() + " Nothing was sent; no Wi-Fi fallback.");
                        if (forward.TimedOut) return ErrorResult("USB port mapping failed", "adb forward timed out. Nothing was sent; no Wi-Fi fallback.");
                        return ErrorResult("USB port mapping failed", "adb could not map a free loopback port to phone port " + request.PhonePort + ". Nothing was sent, no existing mapping was removed. No Wi-Fi fallback was tried.");
                    }

                    SetWorkingFrame("Connected to USB phone", "Loopback port " + localPort + " on this PC now reaches phone port " + request.PhonePort + ". Starting loopback pinned TLS.", 0.0, false);
                    TransferRequest effective = request.Clone();
                    effective.Port = localPort; // concrete loopback port allocated by adb forward
                    FtxCommand command;
                    try
                    {
                        command = FtxCommandBuilder.BuildSend(effective, _paths, enginePath);
                    }
                    catch (ArgumentException exception)
                    {
                        return ErrorResult("Check the details", exception.Message);
                    }
                    session = new FtxSession(command, _paths.AppDataRoot);
                    _session = session;
                    if (!session.Start())
                    {
                        return ErrorResult("ftx.exe could not be started", "Make sure the existing ftx.exe is next to FastShare.exe, then try again.");
                    }
                    EngineOutputParser parser = new EngineOutputParser();
                    ProcessOutcome outcome = await session.ReadAsync(parser, OnEngineEventFromPump);
                    _signedReceipt = parser.SignedReceipt;
                    if (_closing) return null;
                    return EngineActions.InterpretTransferOutcome(request.Kind, outcome, parser);
                }
                else
                {
                    FtxCommand command;
                    try
                    {
                        command = FtxCommandBuilder.BuildReceive(request, _paths, enginePath);
                    }
                    catch (ArgumentException exception)
                    {
                        return ErrorResult("Check the details", exception.Message);
                    }
                    // Receive children keep stdin open for the explicit offer decision ("accept" / "decline").
                    session = new FtxSession(command, _paths.AppDataRoot, true);
                    _session = session;
                    if (!session.Start())
                    {
                        return ErrorResult("ftx.exe could not be started", "Make sure the existing ftx.exe is next to FastShare.exe, then try again.");
                    }
                    EngineOutputParser parser = new EngineOutputParser();
                    TaskCompletionSource<bool> listening = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    ProcessOutcome[] outcomeBox = new ProcessOutcome[1];
                    Task readTask = Task.Run(async delegate
                    {
                        outcomeBox[0] = await session.ReadAsync(parser, delegate(EngineEvent engineEvent)
                        {
                            if (engineEvent.Kind == EngineEventKind.Listening) listening.TrySetResult(true);
                            OnEngineEventFromPump(engineEvent);
                        });
                    });
                    Task first = await Task.WhenAny(listening.Task, readTask);
                    if (first != listening.Task)
                    {
                        await readTask;
                        if (_closing) return null;
                        _signedReceipt = parser.SignedReceipt;
                        return EngineActions.InterpretTransferOutcome(request.Kind, outcomeBox[0], parser);
                    }
                    if (_closing)
                    {
                        session.Cancel();
                        try { await readTask; } catch (Exception) { }
                        return null;
                    }
                    if (_cancelRequested)
                    {
                        session.Cancel();
                        try { await readTask; } catch (Exception) { }
                        return CancelledUsbResult();
                    }

                    SetWorkingFrame("Mapping USB port...", "ftx.exe listens on 127.0.0.1:" + request.Port + ". adb -d reverse --no-rebind maps phone port " + request.PhonePort + " to it.", 0.0, false);
                    AdbOutcome reverse = await adb.ReverseAsync(request.PhonePort, request.Port, closeToken);
                    bool reverseOk = reverse != null && reverse.Started && !reverse.TimedOut && reverse.ExitCode == 0;
                    if (reverseOk) mapping.Own(UsbMappingKind.Reverse, request.PhonePort);
                    if (_closing)
                    {
                        session.Cancel();
                        try { await readTask; } catch (Exception) { }
                        return null;
                    }
                    if (_cancelRequested)
                    {
                        session.Cancel();
                        try { await readTask; } catch (Exception) { }
                        return CancelledUsbResult();
                    }
                    if (!reverseOk)
                    {
                        // Fail closed: --no-rebind means an existing phone mapping was not replaced, so it is not removed.
                        session.Cancel();
                        try { await readTask; } catch (Exception) { }
                        if (reverse == null || !reverse.Started) return ErrorResult("USB port mapping failed", UsbAdb.DescribeAdbNotStarted() + " Nothing was received; no Wi-Fi fallback.");
                        return ErrorResult("USB port mapping failed", "adb reverse could not map phone port " + request.PhonePort + " to this PC. Any existing mapping on the phone was left untouched. No Wi-Fi fallback was tried.");
                    }
                    SetWorkingFrame("Waiting for the phone over USB", "Phone port " + request.PhonePort + " now reaches 127.0.0.1:" + request.Port + ". Start sending on the phone and keep the USB cable connected.", 0.0, false);
                    await readTask;
                    if (_closing) return null;
                    _signedReceipt = parser.SignedReceipt;
                    return EngineActions.InterpretTransferOutcome(request.Kind, outcomeBox[0], parser);
                }
            }
            finally
            {
                if (session != null)
                {
                    try { session.Dispose(); } catch (Exception) { }
                    if (ReferenceEquals(_session, session)) _session = null;
                }
                // Scoped cleanup of exactly the mapping this run created; idempotent with window close.
                bool cleaned = await mapping.ReleaseAsync();
                if (ReferenceEquals(_usbMapping, mapping)) _usbMapping = null;
                if (ReferenceEquals(_usbCloseCts, closeCts)) _usbCloseCts = null;
                try { closeCts.Dispose(); } catch (Exception) { }
                if (!cleaned)
                {
                    _usbCleanupWarning = mapping.Kind == UsbMappingKind.Forward
                        ? "The USB mapping adb forward tcp:" + mapping.Port + " could not be removed; remove it manually with: adb -d forward --remove tcp:" + mapping.Port
                        : "The USB mapping adb reverse tcp:" + mapping.Port + " could not be removed; remove it manually with: adb -d reverse --remove tcp:" + mapping.Port;
                }
            }
        }

        private static bool TryExtractIpv4(string address, out string ip)
        {
            ip = null;
            if (string.IsNullOrEmpty(address)) return false;
            int colon = address.LastIndexOf(':');
            if (colon <= 0) return false;
            string host = address.Substring(0, colon);
            string normalized;
            string error;
            if (!FastShareValidation.TryNormalizeIPv4(host, out normalized, out error)) return false;
            ip = normalized;
            return true;
        }

        private void ApplyEngineEvent(EngineEvent engineEvent)
        {
            switch (engineEvent.Kind)
            {
                case EngineEventKind.Listening:
                    if (_stage >= TransferStage.Authenticated) return;
                    _stage = TransferStage.Listening;
                    if (_transport == TransportKind.Direct)
                    {
                        SetWorkingFrame("Wi-Fi Direct connected", "Waiting for the phone to send files. You can accept or decline the offer here.", 0.0, false);
                        UpdateReceiveNearbyUi();
                        break;
                    }
                    string listeningDetail;
                    if (_activeAdvertise)
                    {
                        listeningDetail = _quickReceiveActive
                            ? "Visible on this Wi-Fi as FastShare-PC for up to 10 minutes. Only " + (_quickReceivePeerName ?? "your selected phone") + " can send; every file needs your Accept. Choose Cancel to stop."
                            : "Waiting for one approved sender. Visible to nearby phones as FastShare-PC for this receive only (mDNS); choose Cancel to stop.";
                    }
                    else
                    {
                        listeningDetail = "Waiting for one approved sender. This receiver is not advertised; the sender uses your address or discovery. Choose Cancel to stop.";
                    }
                    SetWorkingFrame("Listening on " + engineEvent.Text, listeningDetail, 0.0, false);
                    UpdateReceiveNearbyUi();
                    break;
                case EngineEventKind.PeerAccepted:
                    if (_stage >= TransferStage.Authenticated) return;
                    _stage = TransferStage.PeerAccepted;
                    string acceptedIp;
                    if (TryExtractIpv4(engineEvent.Text, out acceptedIp)) _lastAcceptedPeerIp = acceptedIp;
                    SetWorkingFrame("Sender connected from " + engineEvent.Text, "Establishing pinned TLS and checking the offered file...", 0.0, false);
                    break;
                case EngineEventKind.BindingLocal:
                    if (_stage >= TransferStage.Authenticated) return;
                    _stage = TransferStage.Connecting;
                    SetWorkingFrame("Using local address " + engineEvent.Text, "Connecting with TLS and the approved peer fingerprint.", 0.0, false);
                    break;
                case EngineEventKind.Connected:
                    if (_stage >= TransferStage.Authenticated) return;
                    _stage = TransferStage.Connecting;
                    SetWorkingFrame("Connected to " + engineEvent.Text, "Establishing pinned TLS with the approved fingerprint...", 0.0, false);
                    break;
                case EngineEventKind.Authenticated:
                    if (_stage >= TransferStage.Checking) return;
                    if (_mode == OperationKind.Send)
                    {
                        _stage = TransferStage.Authenticated;
                        SetWorkingFrame("Connected \u00b7 Checking file", "Secure session established. Checking the file before sending. Not sending yet.", 0.0, false);
                    }
                    else
                    {
                        _stage = TransferStage.WaitingForFile;
                        SetWorkingFrame("Connected \u00b7 Waiting for file", "Secure session established. Waiting for the sender to check and send the file.", 0.0, false);
                    }
                    break;
                case EngineEventKind.Reused:
                    // Boundary between the verified first file and the second transfer on the same session.
                    // Reset stage and progress only; the connected monitor and consent remain active.
                    if (_mode != OperationKind.Send) return;
                    _finalizing = false;
                    _stage = TransferStage.Authenticated;
                    _progress.Reset(ProgressPhase.None);
                    lock (_pendingProgressGate) { _pendingProgress = null; }
                    if (_transferScene != null) _transferScene.Hide();
                    if (_transferPercentBig != null) _transferPercentBig.Visibility = Visibility.Collapsed;
                    SetWorkingFrame("Connected \u00b7 First file verified",
                        "First file verified and its signed receipt saved. Sending the second file over the same Wi-Fi Direct connection...", 0.0, false);
                    break;
                case EngineEventKind.Preparing:
                    ApplyProgressSample(new PendingProgress
                    {
                        Phase = ProgressPhase.Checking,
                        Done = engineEvent.Bytes,
                        Total = engineEvent.TotalBytes,
                        TimeSeconds = NowSeconds()
                    });
                    break;
                case EngineEventKind.Progress:
                    ApplyProgressSample(new PendingProgress
                    {
                        Phase = ProgressPhase.Transfer,
                        Done = engineEvent.Bytes,
                        Total = engineEvent.TotalBytes,
                        TimeSeconds = NowSeconds()
                    });
                    break;
                case EngineEventKind.WaitingForReceiver:
                    // Sender marker: prehash finished, waiting for the receiver to accept the offer before any bytes flow.
                    if (_mode != OperationKind.Send) return;
                    if (_stage >= TransferStage.Transferring) return;
                    _stage = TransferStage.WaitingForReceiver;
                    SetWorkingFrame("Connected \u00b7 Waiting for receiver", "Checking finished. Waiting for the receiver to accept the file. No transfer data is being sent yet.", 0.0, false);
                    break;
                case EngineEventKind.Offer:
                    if (_mode != OperationKind.Receive) return;
                    ShowFileOffer(engineEvent);
                    break;
                case EngineEventKind.TransferComplete:
                case EngineEventKind.FileSaved:
                case EngineEventKind.FileSkipped:
                    // Finalizing is a distinct stage: exit code 0 plus a valid completion line is required for Verified.
                    EnterFinalizing(null);
                    break;
            }
            if (_visibilityWindowActive) UpdateReceiveNearbyUi();
        }

        private void OnCancelClick(object sender, RoutedEventArgs e)
        {
            if (_discovering && !_busy)
            {
                _discoveryCancelled = true;
                FtxSession search = _discoverySession;
                UpdateInteractionState();
                SetStatus(StatusKind.Working, "Stopping nearby search...", "Ending the explicit nearby search. No device is contacted.");
                if (search != null) search.Cancel();
                return;
            }
            if (!_busy || _cancelRequested) return;
            _attemptUserCancelled = true;
            if (_transferScene != null) _transferScene.Hide();
            if (_transferPercentBig != null) _transferPercentBig.Visibility = Visibility.Collapsed;
            if (_offerPending)
            {
                // Cancel while an offer dialog is open fails closed: nothing is accepted, declined, or saved.
                _offerTimer.Stop();
                StopOfferTaskbarFlash();
                _offerPending = false;
                _offerDecisionSent = true;
                ResetOverlayCard(_offerCard, _offerCardScale);
            }
            FtxSession session;
            lock (_sessionStartGate)
            {
                // Taken under the same gate the startup worker uses, so a child cannot be started after this point.
                _cancelRequested = true;
                session = _session;
            }
            UpdateInteractionState();
            SetStatus(StatusKind.Working, "Cancelling...", _transport == TransportKind.Direct
                ? "Stopping the Wi-Fi Direct receive and closing the link. No LAN fallback is attempted."
                : "Stopping ftx.exe and waiting for it to exit. Any owned USB mapping is removed next.");
            // Cancel the Direct wait/link after the status is set: cancellation can complete the
            // flow (and set its final Cancelled/Cleanup status) before Cancel returns.
            if (_directSendCancel != null) _directSendCancel.Cancel();
            if (session != null)
            {
                session.Cancel();
            }
        }

        // ---- Incoming file offer (explicit Accept/Decline, fail closed) -------------------

        private void UpdateOfferUi()
        {
            if (_offerOverlay == null) return;
            _offerOverlay.Visibility = _offerPending ? Visibility.Visible : Visibility.Collapsed;
            if (!_offerPending) return;
            bool canDecide = !_closing && !_offerDecisionSent;
            _offerAcceptButton.IsEnabled = canDecide;
            _offerDeclineButton.IsEnabled = canDecide;
        }

        private void UpdateOfferCountdownText()
        {
            _offerTimeoutText.Text = "If you do not choose, this offer is declined automatically in " + Math.Max(0, _offerSecondsLeft) + "s. Declining, closing, or cancelling saves nothing.";
        }

        private void OnOfferTimerTick(object sender, EventArgs e)
        {
            if (!_offerPending || _offerDecisionSent || _closing)
            {
                _offerTimer.Stop();
                return;
            }
            _offerSecondsLeft--;
            if (_offerSecondsLeft <= 0) ResolveOfferDecline(true);
            else UpdateOfferCountdownText();
        }

        /// <summary>Default 60 s decision window, comfortably below the 90 s native offer deadline.</summary>
        private const double OfferDecisionSecondsDefault = 60.0;

        [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        private static extern bool FlashWindowEx(ref FLASHWINFO pwfi);

        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct FLASHWINFO
        {
            public uint cbSize;
            public IntPtr hwnd;
            public uint dwFlags;
            public uint uCount;
            public uint dwTimeout;
        }

        /// <summary>
        /// Reveals the real visible main window when a genuine offer arrives: restores it if minimized, tries Activate once,
        /// then flashes the taskbar button when Windows refuses the foreground. Never sets Topmost and never touches
        /// offscreen test windows (those hosts set ShowInTaskbar=false).
        /// </summary>
        private void RevealOfferWindow()
        {
            if (_closing || !IsVisible || !ShowInTaskbar) return;
            try
            {
                if (WindowState == WindowState.Minimized)
                {
                    WindowState = WindowState.Normal;
                }
                if (WindowState == WindowState.Minimized) return;
                OfferWindowActivateAttempts++;
                bool active;
                if (OfferActivateOverride != null)
                {
                    active = OfferActivateOverride();
                }
                else
                {
                    Activate();
                    active = IsActive;
                }
                if (!active) FlashOfferTaskbar();
            }
            catch (Exception)
            {
                // Reveal is best effort; the offer still opens and stays open even if Windows refuses activation.
                try { FlashOfferTaskbar(); } catch (Exception) { }
            }
        }

        private void FlashOfferTaskbar()
        {
            OfferWindowFlashAttempts++;
            if (OfferFlashOverride != null)
            {
                OfferFlashOverride();
                return;
            }
            IntPtr handle = new WindowInteropHelper(this).Handle;
            if (handle == IntPtr.Zero) return;
            FLASHWINFO info = new FLASHWINFO();
            info.cbSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(FLASHWINFO));
            info.hwnd = handle;
            // FLASHW_ALL | FLASHW_TIMERNOFG: flash caption and taskbar until the user brings FastShare forward.
            info.dwFlags = 0x00000003u | 0x0000000Cu;
            info.uCount = uint.MaxValue;
            info.dwTimeout = 0;
            // FlashWindowEx returns the previous caption flash state, not success; always remember we requested flashing.
            FlashWindowEx(ref info);
            _offerTaskbarFlashActive = true;
        }

        private void StopOfferTaskbarFlash()
        {
            if (!_offerTaskbarFlashActive) return;
            _offerTaskbarFlashActive = false;
            if (OfferFlashOverride != null) return;
            try
            {
                IntPtr handle = new WindowInteropHelper(this).Handle;
                if (handle == IntPtr.Zero) return;
                FLASHWINFO info = new FLASHWINFO();
                info.cbSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(FLASHWINFO));
                info.hwnd = handle;
                info.dwFlags = 0; // FLASHW_STOP
                info.uCount = 0;
                info.dwTimeout = 0;
                FlashWindowEx(ref info);
            }
            catch (Exception)
            {
            }
        }

        /// <summary>Shows the mandatory offer dialog from FTX_OFFER. Only a real offer from the running receive child reaches here.</summary>
        private void ShowFileOffer(EngineEvent engineEvent)
        {
            if (engineEvent == null || _offerPending || _offerDecisionSent || _closing || !_busy) return;
            if (engineEvent.OfferCount < 1 || string.IsNullOrEmpty(engineEvent.OfferPath)) return;
            if (_activeTrustedPins != null) {
                string actual = _activeTrustedPins.Length == 1 ? _activeTrustedPins[0] : engineEvent.AuthenticatedPin;
                if (actual == null || !_activeTrustedPins.Contains(actual, StringComparer.OrdinalIgnoreCase)
                    || _deviceStore.FindByPin(actual) == null) { _session?.Cancel(); return; }
                _activePeerPin = actual;
            }
            DeviceProfile known = string.IsNullOrEmpty(_activePeerPin) ? null : _deviceStore.FindByPin(_activePeerPin);
            string safeName = FastShareValidation.SanitizeOfferFileName(engineEvent.OfferPath);
            int count = engineEvent.OfferCount;
            long total = engineEvent.OfferTotalBytes;
            _offerPending = true;
            _offerDecisionSent = false;
            _offerSecondsLeft = Math.Max(1, (int)Math.Ceiling(OfferDecisionSecondsOverride ?? OfferDecisionSecondsDefault));
            _offerTitleText.Text = known != null ? "Accept file from " + known.Name + "?" : "Accept this file?";
            _offerIntroText.Text = known != null
                ? "This saved sender offered you a file. Nothing is saved unless you accept, and only a verified transfer counts as complete."
                : "A phone that is not saved on this PC offered you a file. Accept only if you trust it; nothing is saved unless you accept.";
            _offerFromValue.Text = known != null ? known.Name + " \u00b7 saved sender" : "Unsaved sender \u00b7 not in Devices";
            if (_activeTrustedPins != null && known != null)
                _offerFromValue.Text += " · " + _activePeerPin.Substring(0, 8);
            _offerFileValue.Text = count > 1
                ? safeName + "  (+" + (count - 1).ToString(System.Globalization.CultureInfo.InvariantCulture) + " more)"
                : safeName;
            _offerSizeValue.Text = count.ToString(System.Globalization.CultureInfo.InvariantCulture)
                + (count == 1 ? " file \u00b7 " : " files \u00b7 ")
                + EngineActions.FormatBytes(total)
                + (count > 1 ? " total" : string.Empty);
            UpdateOfferCountdownText();
            _offerScroll.ScrollToHome();
            UpdateInteractionState();
            RevealOfferWindow();
            AnimateOverlayCard(_offerCard, _offerCardScale);
            _offerTimer.Stop();
            _offerTimer.Interval = TimeSpan.FromSeconds(1);
            _offerTimer.Start();
            SetWorkingFrame("Connected \u00b7 Waiting for file", "Incoming file offer. Review it and choose Accept or Decline. Nothing is saved until you accept.", 0.0, false);
            Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(delegate
            {
                if (_offerPending && !_offerDecisionSent && !_closing)
                {
                    _offerDeclineButton.Focus();
                    Keyboard.Focus(_offerDeclineButton);
                }
            }));
        }

        private void OnOfferAcceptClick(object sender, RoutedEventArgs e)
        {
            if (!_offerPending || _offerDecisionSent || _closing) return;
            FtxSession session = _session;
            if (session == null || !session.WriteInputLine("accept"))
            {
                // The child is gone or no longer reading stdin: fail closed, accept nothing.
                _offerDecisionSent = true;
                _offerPending = false;
                _offerTimer.Stop();
                StopOfferTaskbarFlash();
                ResetOverlayCard(_offerCard, _offerCardScale);
                if (session != null) session.Cancel();
                UpdateInteractionState();
                SetStatus(StatusKind.Working, "Cancelling...", "The receive process is no longer waiting for an offer decision. Nothing was accepted.");
                return;
            }
            _offerDecisionSent = true;
            _offerPending = false;
            _offerTimer.Stop();
            StopOfferTaskbarFlash();
            ResetOverlayCard(_offerCard, _offerCardScale);
            UpdateInteractionState();
            SetWorkingFrame("Connected \u00b7 Waiting for file", "Offer accepted. Waiting for the sender to start sending the file.", 0.0, false);
        }

        private void OnOfferDeclineClick(object sender, RoutedEventArgs e)
        {
            ResolveOfferDecline(false);
        }

        private void ResolveOfferDecline(bool timedOut)
        {
            if (!_offerPending || _offerDecisionSent) return;
            _offerDecisionSent = true;
            if (timedOut) _offerTimedOut = true;
            else _offerDeclined = true;
            _offerPending = false;
            _offerTimer.Stop();
            StopOfferTaskbarFlash();
            if (_transferScene != null) _transferScene.Hide();
            if (_transferPercentBig != null) _transferPercentBig.Visibility = Visibility.Collapsed;
            ResetOverlayCard(_offerCard, _offerCardScale);
            FtxSession session = _session;
            if (session != null)
            {
                try
                {
                    // Coordinated decline then stop, called at most once: the child gets the decline and is stopped. Fail closed.
                    session.DeclineAndStop();
                }
                catch (Exception)
                {
                    // If the coordinated path throws, still stop the child directly. Nothing is accepted.
                    try { session.Cancel(); } catch (Exception) { }
                }
            }
            if (_closing) return;
            UpdateInteractionState();
            SetStatus(StatusKind.Working, timedOut ? "Expiring offer..." : "Declining offer...", "Nothing will be saved. This receive is being stopped.");
        }

        // ---- Explicit bounded nearby search (Wi-Fi only) ---------------------------------

        private void OnFindNearbyClick(object sender, RoutedEventArgs e)
        {
            if (!CanInteractWithForm() || _transport != TransportKind.Wifi) return;
            if (_offlineMode)
            {
                SetStatus(StatusKind.Idle, "Find nearby is unavailable offline", "Offline Wi-Fi does not use multicast discovery or advertising. Choose Pair phone to scan a fresh QR code on this Offline Wi-Fi network so the phone shares its current address. No network was switched.");
                return;
            }
            _ = RunNearbyDiscoveryAsync();
        }

        /// <summary>Resolves a concrete private IPv4 address for nearby discovery from existing .NET Wi-Fi metadata (no SSID/location).</summary>
        private bool TryResolveNearbyBindAddress(out string address, out string reason)
        {
            address = null;
            reason = null;
            string suggested = null;
            string suggestReason = null;
            bool suggestedOk = false;
            try { suggestedOk = _wifiSuggester.TrySuggest(out suggested, out suggestReason); }
            catch (Exception) { suggestedOk = false; suggested = null; suggestReason = null; }
            string normalized;
            string error;
            if (suggestedOk && FastShareValidation.TryNormalizeIPv4(suggested, out normalized, out error) && FastShareValidation.IsPrivateIPv4(normalized))
            {
                address = normalized;
                return true;
            }
            if (FastShareValidation.TryNormalizeIPv4(_localIpBox.Text, out normalized, out error) && FastShareValidation.IsPrivateIPv4(normalized))
            {
                address = normalized;
                return true;
            }
            reason = "Find nearby needs this PC\u2019s concrete private Wi-Fi IPv4 address (not a virtual, VPN, loopback, or public address). Connect to Wi-Fi or enter this PC\u2019s Wi-Fi address in Advanced, then try again. Nothing was searched.";
            return false;
        }

        private void ShowPairPhoneGuidanceForNearby(string title, string detail)
        {
            SetStatus(StatusKind.Idle, title, detail);
            _nearbyStatusText.Text = detail;
            _nearbyStatusText.Visibility = Visibility.Visible;
            if (_pairPhoneEmptyButton != null && _pairPhoneEmptyButton.IsVisible)
            {
                _pairPhoneEmptyButton.Focus();
                Keyboard.Focus(_pairPhoneEmptyButton);
            }
        }

        /// <summary>
        /// Explicit user action only: runs "ftx.exe discover --nearby --bind &lt;localPrivateIPv4&gt; --timeout 6"
        /// with a hard 9-second UI cap, then refreshes in-memory address hints for known saved devices matched
        /// by full 64-hex pin. Never persists hints, never edits devices.json or the trust store, and never starts a transfer.
        /// </summary>
        internal async Task RunNearbyDiscoveryAsync(bool allowAutoSelect = true)
        {
            if (_busy || _identityBusy || _discovering || _closing || _pairOpen || _confirmOpen || _keyOpen || _offerPending) return;
            if (_offlineMode)
            {
                SetStatus(StatusKind.Idle, "Find nearby is unavailable offline", "Offline Wi-Fi does not use multicast discovery or advertising. Choose Pair phone to scan a fresh QR code on this Offline Wi-Fi network so the phone shares its current address. No network was switched.");
                return;
            }
            if (_deviceStore.Devices.Count == 0)
            {
                ShowPairPhoneGuidanceForNearby("Pair phone first", "Find nearby matches saved phones only. Pair your phone once with Pair phone; Find nearby can\u2019t see a receiver that hasn\u2019t been paired and opened. Nothing was searched.");
                return;
            }
            string bindIp;
            string bindReason;
            if (!TryResolveNearbyBindAddress(out bindIp, out bindReason))
            {
                SetStatus(StatusKind.Error, "Nearby search needs Wi-Fi", bindReason);
                return;
            }
            string enginePath = ResolveEnginePath();
            if (enginePath == null)
            {
                SetStatus(StatusKind.Error, "Nearby search unavailable", "ftx.exe was not found next to FastShare.exe. Rebuild with build.ps1, then try again.");
                return;
            }
            FtxCommand command;
            try
            {
                command = FtxCommandBuilder.BuildDiscoverNearby(enginePath, bindIp);
            }
            catch (ArgumentException exception)
            {
                SetStatus(StatusKind.Error, "Nearby search unavailable", exception.Message);
                return;
            }

            // A new explicit search replaces earlier ephemeral hints. Nothing is written to disk.
            bool hadHints = _nearbyHints.Count > 0;
            _nearbyHints.Clear();
            if (hadHints)
            {
                RefreshDeviceCards();
                UpdateSimpleVisibility();
            }
            _discovering = true;
            _discoveryCancelled = false;
            _discoverySession = null;
            _nearbyStatusText.Visibility = Visibility.Collapsed;
            UpdateInteractionState();
            UpdatePrimaryAction();
            SetStatusCore(StatusKind.Working, "Looking for nearby phones...", "Searching the local Wi-Fi from " + bindIp + " for saved phones for up to 6 seconds. Nothing connects automatically.", false);
            _transferProgress.Visibility = Visibility.Visible;
            _transferProgress.IsIndeterminate = true;

            List<NearbyPeer> peers = new List<NearbyPeer>();
            FtxSession session = null;
            try
            {
                session = new FtxSession(command, _paths.AppDataRoot);
                _discoverySession = session;
                if (!session.Start())
                {
                    _discovering = false;
                    _discoverySession = null;
                    UpdateInteractionState();
                    UpdatePrimaryAction();
                    SetStatus(StatusKind.Error, "Nearby search unavailable", "ftx.exe could not be started. Make sure it is next to FastShare.exe, then try again.");
                    return;
                }
                DiscoveryOutputParser parser = new DiscoveryOutputParser();
                Task<ProcessOutcome> read = session.ReadDiscoveryAsync(parser, delegate(NearbyPeer peer)
                {
                    lock (peers)
                    {
                        if (peers.Count < 128) peers.Add(peer);
                    }
                });
                int uiTimeoutMs = NearbyDiscoveryUiTimeoutMsOverride ?? NearbySearchUiTimeoutMs;
                Task first = await Task.WhenAny(read, Task.Delay(Math.Max(50, uiTimeoutMs)));
                if (first != read)
                {
                    session.Cancel();
                    await read;
                }
                else
                {
                    await read;
                }
            }
            catch (Exception)
            {
                if (!_closing)
                {
                    _discovering = false;
                    _discoverySession = null;
                    UpdateInteractionState();
                    UpdatePrimaryAction();
                    SetStatus(StatusKind.Error, "Nearby search failed", "FastShare could not finish the nearby search. Nothing was changed.");
                }
                return;
            }
            finally
            {
                if (session != null)
                {
                    try { session.Dispose(); } catch (Exception) { }
                }
                if (ReferenceEquals(_discoverySession, session)) _discoverySession = null;
                _discovering = false;
            }
            if (_closing) return;

            UpdateInteractionState();
            UpdatePrimaryAction();
            if (_discoveryCancelled)
            {
                SetStatus(StatusKind.Idle, "Nearby search stopped", "Nothing was changed. Tap a saved phone whenever you are ready.");
                return;
            }

            // Hints are accepted only for known saved pins and only for a private IPv4 on the same subnet as the bound Wi-Fi address.
            string mask = NearbyMaskOverride;
            string detectedMask;
            if (string.IsNullOrEmpty(mask) && LocalSubnet.TryGetSubnetMask(bindIp, out detectedMask)) mask = detectedMask;
            int updated = 0;
            int ignored = 0;
            List<string> names = new List<string>();
            List<string> matchedPins = new List<string>();
            lock (peers)
            {
                foreach (NearbyPeer peer in peers)
                {
                    DeviceProfile known = _deviceStore.FindByPin(peer.Pin);
                    if (known == null) continue; // unknown fingerprints are never turned into devices or trusted
                    string reason;
                    if (!NearbyHintRules.TryValidate(bindIp, mask, peer, out reason))
                    {
                        ignored++;
                        continue;
                    }
                    if (!_nearbyHints.ContainsKey(peer.Pin)) { updated++; matchedPins.Add(peer.Pin); }
                    else { updated++; matchedPins.Add(peer.Pin); }
                    _nearbyHints[peer.Pin] = new NearbyHint(peer.Pin, peer.Ip, peer.Port);
                    if (!names.Contains(known.Name)) names.Add(known.Name);
                }
            }

            bool autoSelected = false;
            DeviceProfile ready = updated > 0 ? _deviceStore.FindByPin(matchedPins[matchedPins.Count - 1]) : null;
            bool singleReady = names.Count == 1 && ready != null && string.Equals(ready.Name, names[0], StringComparison.Ordinal);
            if (allowAutoSelect && singleReady && !_manualSelectionPreferred && string.IsNullOrWhiteSpace(_pinBox.Text) && CanInteractWithForm())
            {
                // Select the refreshed endpoint for the one ready phone; the hint stays in memory only.
                autoSelected = SelectDevice(ready.Id);
            }
            else
            {
                RefreshDeviceCards();
                ApplyDeviceSelection();
            }
            UpdateSimpleVisibility();
            UpdatePrimaryAction();
            UpdateReceiveNearbyUi();
            string message;
            if (updated > 0)
            {
                if (names.Count == 1)
                {
                    message = names[0] + " is ready nearby. " + (autoSelected ? "It is selected for Send with the refreshed endpoint; " : "Choose it for Send with the refreshed endpoint; ") +
                        "the address is used only for this session and is never saved.";
                }
                else
                {
                    message = "Ready nearby: " + string.Join(", ", names.ToArray()) + ". Choose a phone to send with its refreshed endpoint; refreshed addresses are used only for this session and are never saved.";
                }
            }
            else
            {
                message = "No saved phones were seen nearby" + (ignored > 0 ? " (some results were ignored because they were not on this PC\u2019s private Wi-Fi subnet)." : ".") +
                    " Make sure the phone\u2019s FastShare Receive nearby is open on the same Wi-Fi, or Pair phone once if it has never been paired.";
            }
            _nearbyStatusText.Text = message;
            _nearbyStatusText.Visibility = Visibility.Visible;
            SetStatus(StatusKind.Idle, "Nearby search finished", message);
        }

        // ---- Pair phone ------------------------------------------------------------------

        private void OnPairPhoneClick(object sender, RoutedEventArgs e)
        {
            if (!CanInteractWithForm()) return;
            OpenPairing();
        }

        /// <summary>
        /// Opens the pairing panel. Nothing runs until this explicit action; if an unambiguous
        /// active Wi-Fi IPv4 address is known, "ftx.exe pair invite" starts immediately.
        /// </summary>
        public void OpenPairing()
        {
            if (_busy || _identityBusy || _confirmOpen || _keyOpen || _pairOpen || _discovering || _offerPending || _offlineDialogOpen || _closing) return;
            _pairOpen = true;
            _pairingActive = false;
            _pairPromptSeen = false;
            _pairDecisionSent = false;
            _pairUserDeclined = false;
            _pairRunId++;
            _pairQrHost.Visibility = Visibility.Collapsed;
            _pairQrText.Text = string.Empty;
            _pairQrImage.Source = null;
            _pairSasText.Text = string.Empty;
            _pairSasPanel.Visibility = Visibility.Collapsed;
            _pairErrorText.Text = string.Empty;
            _pairErrorText.Visibility = Visibility.Collapsed;
            _pairStatusText.Text = string.Empty;
            _pairStatusText.Visibility = Visibility.Collapsed;

            // .NET-only suggestion; opens no socket and sends no packet.
            // Offline Wi-Fi: re-run local NIC detection now (after the user manually joined the phone network) and
            // adopt the freshly detected address/subnet for this explicit pairing attempt; fail closed if none.
            string suggested = null;
            string reason = null;
            bool hasSuggestion = false;
            string offlinePairProblem = null;
            if (_offlineMode)
            {
                OfflineWifiInfo detected;
                string detectReason;
                bool ok = false;
                try { ok = ActiveOfflineDetector.TryDetect(out detected, out detectReason); }
                catch (Exception) { ok = false; detected = null; detectReason = null; }
                if (ok && detected != null)
                {
                    AdoptOfflineInfo(detected);
                    _pairLocalIpBox.Text = detected.LocalIp;
                    hasSuggestion = true;
                    suggested = detected.LocalIp;
                }
                else
                {
                    offlinePairProblem = string.IsNullOrEmpty(detectReason) ? "Offline Wi-Fi could not be verified on this PC." : detectReason;
                }
            }
            else
            {
                try { hasSuggestion = _wifiSuggester.TrySuggest(out suggested, out reason); }
                catch (Exception) { hasSuggestion = false; suggested = null; }
                if (hasSuggestion && !string.IsNullOrEmpty(suggested)) _pairLocalIpBox.Text = suggested;
            }

            _pairScroll.ScrollToHome();
            UpdateInteractionState();
            AnimateOverlayCard(_pairCard, _pairCardScale);

            if (offlinePairProblem != null)
            {
                ShowPairError("Offline Wi-Fi changed", offlinePairProblem + " Reconnect to your phone\u2019s network in Windows Wi-Fi, or exit and reopen Offline Wi-Fi. Pairing was not started and no network was switched.");
                return;
            }
            string normalizedIp;
            string ipError;
            if (FastShareValidation.TryNormalizeIPv4(_pairLocalIpBox.Text, out normalizedIp, out ipError))
            {
                _pairLocalIpBox.Text = normalizedIp;
                _ = StartPairingAsync(normalizedIp);
            }
            else
            {
                _pairStatusText.Text = "Enter this PC\u2019s Wi-Fi IPv4 address to show a pairing code.";
                _pairStatusText.Visibility = Visibility.Visible;
                UpdatePairUi();
                Dispatcher.BeginInvoke(DispatcherPriority.Input, new Action(delegate
                {
                    if (_pairOpen && !_pairingActive && !_closing) FocusAndSelect(_pairLocalIpBox);
                }));
            }
        }

        private void OnPairStartClick(object sender, RoutedEventArgs e)
        {
            if (!_pairOpen || _pairingActive || _closing) return;
            string ip;
            string error;
            if (!FastShareValidation.TryNormalizeIPv4(_pairLocalIpBox.Text, out ip, out error))
            {
                ShowPairError("Check the pairing address", "Local IPv4: " + error);
                FocusAndSelect(_pairLocalIpBox);
                return;
            }
            _pairLocalIpBox.Text = ip;
            _ = StartPairingAsync(ip);
        }

        internal async Task<bool> StartPairingAsync(string localIp)
        {
            if (!_pairOpen || _pairingActive || _closing) return false;
            string ip;
            string ipError;
            if (!FastShareValidation.TryNormalizeIPv4(localIp, out ip, out ipError))
            {
                ShowPairError("Check the pairing address", "Local IPv4: " + ipError);
                return false;
            }
            if (_offlineMode)
            {
                // Retry local detection at the moment pairing actually starts; adopt only a fresh, valid single Wi-Fi address/subnet.
                OfflineWifiInfo detected;
                string detectReason;
                bool detectedOk = false;
                try { detectedOk = ActiveOfflineDetector.TryDetect(out detected, out detectReason); }
                catch (Exception) { detectedOk = false; detected = null; detectReason = null; }
                if (!detectedOk || detected == null)
                {
                    ShowPairError("Offline Wi-Fi changed", (string.IsNullOrEmpty(detectReason) ? "Offline Wi-Fi could not be verified on this PC." : detectReason) + " Pairing was not started and no network was switched.");
                    return false;
                }
                AdoptOfflineInfo(detected);
                ip = detected.LocalIp;
                _pairLocalIpBox.Text = detected.LocalIp;
            }
            string enginePath = ResolveEnginePath();
            if (enginePath == null)
            {
                ShowPairError("Pairing could not start", "ftx.exe was not found next to FastShare.exe. Rebuild with build.ps1, then try again.");
                return false;
            }
            FtxCommand command;
            try
            {
                command = FtxCommandBuilder.BuildPairInvite(ip, _paths, enginePath);
            }
            catch (ArgumentException exception)
            {
                ShowPairError("Check the pairing address", exception.Message);
                return false;
            }
            try
            {
                await Task.Run(delegate { _paths.EnsureDirectories(); });
            }
            catch (Exception)
            {
                ShowPairError("Could not prepare per-user storage", "FastShare could not create its private folder under LocalAppData. Check access and try again.");
                return false;
            }
            if (_closing || !_pairOpen) return false;

            int runId = ++_pairRunId;
            _pairingActive = true;
            _pairUserDeclined = false;
            _pairDecisionSent = false;
            _pairPromptSeen = false;
            _pairErrorText.Visibility = Visibility.Collapsed;
            _pairErrorText.Text = string.Empty;
            _pairSasPanel.Visibility = Visibility.Collapsed;
            _pairSasText.Text = string.Empty;
            _pairQrHost.Visibility = Visibility.Collapsed;
            _pairQrText.Text = string.Empty;
            _pairQrImage.Source = null;
            _pairStatusText.Text = "Starting pairing...";
            _pairStatusText.Visibility = Visibility.Visible;
            UpdatePairUi();

            // leaveInputOpen: the SAS answer is written to the child's stdin ("y" or "n").
            FtxSession session = new FtxSession(command, _paths.AppDataRoot, true);
            _pairSession = session;
            if (!session.Start())
            {
                _pairSession = null;
                _pairingActive = false;
                try { session.Dispose(); } catch (Exception) { }
                ShowPairError("Pairing could not start", "ftx.exe could not be started. Make sure it is next to FastShare.exe, then try again.");
                return false;
            }

            PairingOutputParser parser = new PairingOutputParser();
            try
            {
                ProcessOutcome outcome = await session.ReadPairingAsync(parser, delegate(PairingEvent pairEvent)
                {
                    if (_closing || runId != _pairRunId) return;
                    Dispatcher.BeginInvoke(DispatcherPriority.Normal, new Action(delegate
                    {
                        if (_closing || runId != _pairRunId || !_pairOpen) return;
                        ApplyPairingEvent(pairEvent, parser);
                    }));
                });
                if (_closing || runId != _pairRunId) return false;
                bool declined = _pairUserDeclined;
                OperationResult result = PairingOutcomeInterpreter.Interpret(outcome, parser, declined);
                _pairingActive = false;
                _pairSession = null;
                if (result.Kind == StatusKind.Success)
                {
                    string name = PairingOutputParser.SanitizeName(parser.PeerName);
                    string peerAddress = parser.PeerIp;
                    if (_offlineMode)
                    {
                        // Offline QR pairing exchanges addresses on the active phone network. The verified in-subnet
                        // offline peer address is held in memory by pin for this offline session only; devices.json is
                        // never given an offline address (an existing home LAN address is preserved and a new device
                        // gets an empty address). Only the pin/name/paired state are saved.
                        bool inOfflineSubnet = !string.IsNullOrEmpty(peerAddress) && _offlineInfo != null &&
                            FastShareValidation.IsInSubnet(peerAddress, _offlineInfo.LocalIp, _offlineInfo.PrefixLength);
                        if (inOfflineSubnet) _offlinePeerAddresses[parser.PeerPin] = peerAddress;
                        else _offlinePeerAddresses.Remove(parser.PeerPin);
                        peerAddress = string.Empty;
                    }
                    DeviceProfile device = _deviceStore.SavePairedPeer(name, parser.PeerPin, peerAddress);
                    bool saved = false;
                    try
                    {
                        saved = await Task.Run(delegate { return _deviceStore.Save(); });
                    }
                    catch (Exception)
                    {
                        saved = false;
                    }
                    if (_closing || runId != _pairRunId) return false;
                    ClosePairingOverlay();
                    _selectedDeviceId = device.Id;
                    PersistSavedSelection(device.Pin);
                    _pinBox.Clear();
                    RefreshDeviceChips();
                    ApplyDeviceSelection();
                    UpdateSimpleVisibility();
                    UpdateInteractionState();
                    if (saved)
                    {
                        string addressNote = string.IsNullOrEmpty(device.Address) ? string.Empty : " and address " + device.Address;
                        string pairedDetail = _offlineMode
                            ? "Saved to Devices with its fingerprint. The phone\u2019s offline address is kept only for this offline session and is never written to devices.json. Choose it to send or receive."
                            : "Saved to Devices with its fingerprint" + addressNote + ". Choose it to send or receive.";
                        SetStatusCore(StatusKind.Success, "Paired with " + device.Name, pairedDetail, false);
                    }
                    else
                    {
                        SetStatus(StatusKind.Error, "Paired, but the device could not be saved", "The phone is trusted for this session, but FastShare could not write devices.json under LocalAppData. Check access and pair again.");
                    }
                    return true;
                }

                // Expired, declined, or failed: keep the panel open with a curated explanation; nothing was saved.
                _pairSasPanel.Visibility = Visibility.Collapsed;
                _pairStatusText.Text = string.IsNullOrEmpty(result.Title) ? "Pairing did not complete" : result.Title;
                _pairStatusText.Visibility = Visibility.Visible;
                _pairErrorText.Text = result.Detail;
                _pairErrorText.Visibility = Visibility.Visible;
                UpdatePairUi();
                return false;
            }
            catch (Exception)
            {
                if (runId == _pairRunId && !_closing)
                {
                    _pairingActive = false;
                    _pairSession = null;
                    ShowPairError("Pairing did not complete", "FastShare could not finish pairing. Nothing was saved. Choose Try again.");
                }
                return false;
            }
            finally
            {
                try { session.Dispose(); } catch (Exception) { }
                if (ReferenceEquals(_pairSession, session)) _pairSession = null;
                if (!_closing && runId == _pairRunId)
                {
                    _pairingActive = false;
                    UpdatePairUi();
                }
            }
        }

        /// <summary>
        /// Converts the CLI's Unicode half-block QR into an opaque exact black/white module bitmap.
        /// Each module becomes an integral block of device pixels (nearest neighbor, no anti-aliasing);
        /// the hidden PairQrText still mirrors the raw CLI lines for tests.
        /// </summary>
        private void ShowPairQrBitmap(string[] lines)
        {
            QrModuleMatrix matrix = QrBlockBitmap.DecodeLines(lines);
            if (matrix == null)
            {
                _pairQrImage.Source = null;
                return;
            }
            double displayDpi = 96.0;
            try
            {
                DpiScale scale = VisualTreeHelper.GetDpi(this);
                if (scale.DpiScaleX > 0.0 && scale.DpiScaleY > 0.0) displayDpi = 96.0 * scale.DpiScaleX;
            }
            catch (Exception)
            {
                displayDpi = 96.0;
            }
            int modulePixels = QrBlockBitmap.ModulePixelsForDpi(displayDpi);
            _pairQrImage.Stretch = Stretch.None;
            _pairQrImage.Source = QrBlockBitmap.Render(matrix, modulePixels, displayDpi);
        }

        private void ApplyPairingEvent(PairingEvent pairEvent, PairingOutputParser parser)
        {
            if (pairEvent == null) return;
            switch (pairEvent.Kind)
            {
                case PairingEventKind.Invitation:
                    _pairStatusText.Text = "Waiting for your phone. Scan this code with FastShare on your phone.";
                    _pairStatusText.Visibility = Visibility.Visible;
                    break;
                case PairingEventKind.InvitationInvalid:
                    _pairSasPanel.Visibility = Visibility.Collapsed;
                    ShowPairError("Pairing did not start", "ftx.exe returned pairing data this app could not read. Nothing was saved; choose Try again.");
                    return;
                case PairingEventKind.QrUpdated:
                    if (parser.QrLines.Count > 0)
                    {
                        string[] lines = new string[parser.QrLines.Count];
                        for (int i = 0; i < lines.Length; i++) lines[i] = parser.QrLines[i];
                        _pairQrText.Text = string.Join("\n", lines);
                        ShowPairQrBitmap(lines);
                        _pairQrHost.Visibility = Visibility.Visible;
                    }
                    break;
                case PairingEventKind.Waiting:
                    if (parser.WaitingSeconds > 0)
                    {
                        _pairStatusText.Text = "Waiting up to " + parser.WaitingSeconds + "s for your phone. Scan the code with FastShare.";
                    }
                    else
                    {
                        _pairStatusText.Text = "Waiting for your phone. Scan the code with FastShare.";
                    }
                    _pairStatusText.Visibility = Visibility.Visible;
                    break;
                case PairingEventKind.IncomingPeer:
                    _pairStatusText.Text = string.IsNullOrEmpty(pairEvent.Text)
                        ? "Phone connected. Checking the pairing code..."
                        : "Phone connected from " + pairEvent.Text + ". Checking the pairing code...";
                    _pairStatusText.Visibility = Visibility.Visible;
                    break;
                case PairingEventKind.Sas:
                    _pairSasText.Text = pairEvent.Text ?? string.Empty;
                    _pairSasPanel.Visibility = Visibility.Visible;
                    _pairStatusText.Text = "Compare this code with your phone. Confirm only if both screens show exactly the same code.";
                    _pairStatusText.Visibility = Visibility.Visible;
                    break;
                case PairingEventKind.Prompt:
                    _pairPromptSeen = true;
                    break;
                case PairingEventKind.Paired:
                    _pairStatusText.Text = "Paired with " + (pairEvent.Text ?? "phone") + ". Saving to Devices...";
                    _pairStatusText.Visibility = Visibility.Visible;
                    break;
            }
            UpdatePairUi();
        }

        private void UpdatePairUi()
        {
            if (_pairOverlay == null) return;
            _pairOverlay.Visibility = _pairOpen ? Visibility.Visible : Visibility.Collapsed;
            if (!_pairOpen) return;
            _pairCloseButton.Content = _pairingActive ? "Cancel" : "Close";
            _pairCloseButton.IsEnabled = !_closing;
            _pairLocalPanel.Visibility = _pairingActive ? Visibility.Collapsed : Visibility.Visible;
            _pairStartButton.Content = string.IsNullOrEmpty(_pairErrorText.Text) ? "Show pairing code" : "Try again";
            _pairStartButton.IsEnabled = !_pairingActive && !_closing;
            _pairStatusText.Visibility = string.IsNullOrEmpty(_pairStatusText.Text) ? Visibility.Collapsed : Visibility.Visible;
            bool canDecide = _pairingActive && _pairSasPanel.Visibility == Visibility.Visible &&
                _pairPromptSeen && !_pairDecisionSent && !_closing && !string.IsNullOrEmpty(_pairSasText.Text);
            _pairConfirmButton.IsEnabled = canDecide;
            _pairDeclineButton.IsEnabled = canDecide;
        }

        private void ShowPairError(string title, string detail)
        {
            _pairStatusText.Text = title;
            _pairStatusText.Visibility = Visibility.Visible;
            _pairErrorText.Text = detail;
            _pairErrorText.Visibility = Visibility.Visible;
            _pairSasPanel.Visibility = Visibility.Collapsed;
            UpdatePairUi();
        }

        private void OnPairConfirmClick(object sender, RoutedEventArgs e)
        {
            if (!_pairOpen || !_pairingActive || _pairDecisionSent || !_pairPromptSeen || string.IsNullOrEmpty(_pairSasText.Text)) return;
            FtxSession session = _pairSession;
            if (session == null) return;
            // Answer the engine's own [y/N] question on stdin. --yes is never used.
            if (!session.WriteInputLine("y"))
            {
                ShowPairError("Pairing did not complete", "The pairing process is no longer waiting for confirmation. Choose Try again.");
                return;
            }
            _pairDecisionSent = true;
            _pairStatusText.Text = "Code confirmed on this PC. Finishing pairing...";
            _pairStatusText.Visibility = Visibility.Visible;
            UpdatePairUi();
        }

        private void OnPairDeclineClick(object sender, RoutedEventArgs e)
        {
            if (!_pairOpen || !_pairingActive || _pairDecisionSent) return;
            FtxSession session = _pairSession;
            if (session == null) return;
            _pairDecisionSent = true;
            _pairUserDeclined = true;
            session.WriteInputLine("n");
            _pairStatusText.Text = "Declined on this PC. Stopping pairing...";
            _pairStatusText.Visibility = Visibility.Visible;
            UpdatePairUi();
        }

        private void OnPairCloseClick(object sender, RoutedEventArgs e)
        {
            ClosePairingOverlay();
        }

        /// <summary>Closes the pairing panel and stops any owned pairing child. Nothing is saved.</summary>
        public void ClosePairingOverlay()
        {
            if (!_pairOpen) return;
            _pairRunId++;
            FtxSession session = _pairSession;
            _pairSession = null;
            _pairingActive = false;
            _pairOpen = false;
            _pairPromptSeen = false;
            _pairDecisionSent = false;
            _pairUserDeclined = false;
            ResetOverlayCard(_pairCard, _pairCardScale);
            if (session != null)
            {
                try { session.Cancel(); } catch (Exception) { }
                try { session.Dispose(); } catch (Exception) { }
            }
            _pairQrText.Text = string.Empty;
            _pairQrImage.Source = null;
            _pairSasText.Text = string.Empty;
            UpdateInteractionState();
            if (!_closing && CanInteractWithForm()) _pairPhoneButton.Focus();
        }

        // ---- Direct lab (debug-only supervised generated/selected test) ---------------------

        private bool CanPickDirectLabSelection()
        {
            return !_closing && _directLab == null;
        }

        private void OnDirectLabPickFileClick(object sender, RoutedEventArgs e)
        {
            if (!CanPickDirectLabSelection()) return;
            string[] picked = null;
            try
            {
                Func<string[]> picker = DirectLabFilePickerOverride;
                if (picker != null)
                {
                    picked = picker();
                }
                else
                {
                    OpenFileDialog dialog = new OpenFileDialog();
                    dialog.Title = "Choose a file for a selected Direct lab send";
                    dialog.CheckFileExists = true;
                    dialog.CheckPathExists = true;
                    dialog.Multiselect = true;
                    dialog.ValidateNames = true;
                    dialog.RestoreDirectory = true;
                    dialog.Filter = "All files (*.*)|*.*";
                    picked = dialog.ShowDialog(this) == true ? dialog.FileNames : null;
                }
            }
            catch (Exception)
            {
                _directLabSelectionError = "file_picker_failed";
                UpdateDirectLabSelectionUi(null);
                return;
            }
            if (picked == null || picked.Length == 0) return;
            ApplyDirectLabSelection(picked);
        }

        private void OnDirectLabPickFolderClick(object sender, RoutedEventArgs e)
        {
            if (!CanPickDirectLabSelection()) return;
            string picked = null;
            try
            {
                Func<string> picker = DirectLabFolderPickerOverride;
                if (picker != null)
                {
                    picked = picker();
                }
                else
                {
                    using (System.Windows.Forms.FolderBrowserDialog dialog = new System.Windows.Forms.FolderBrowserDialog())
                    {
                        dialog.Description = "Choose a folder to pack into a bounded ZIP snapshot for a selected Direct lab send";
                        dialog.ShowNewFolderButton = false;
                        IntPtr owner = new WindowInteropHelper(this).Handle;
                        System.Windows.Forms.DialogResult result = owner != IntPtr.Zero
                            ? dialog.ShowDialog(new Win32Window(owner))
                            : dialog.ShowDialog();
                        if (result == System.Windows.Forms.DialogResult.OK) picked = dialog.SelectedPath;
                    }
                }
            }
            catch (Exception)
            {
                _directLabSelectionError = "folder_picker_failed";
                UpdateDirectLabSelectionUi(null);
                return;
            }
            if (string.IsNullOrWhiteSpace(picked)) return;
            ApplyDirectLabSelection(new string[] { picked });
        }

        private void OnDirectLabClearSelectionClick(object sender, RoutedEventArgs e)
        {
            if (!CanPickDirectLabSelection()) return;
            DirectLabSelectionStore.Invalidate(_paths.AppDataRoot);
            _directLabSelection = null;
            _directLabSelectionError = null;
            _directLabSavedPath = null;
            _directLabSaveMessage = null;
            _directLabSaveSessionId = null;
            UpdateDirectLabSelectionUi(null);
        }

        // Stages a private snapshot with the original basename and hash, then publishes
        // selection.json atomically. Only called for an explicit local user selection.
        internal void ApplyDirectLabSelection(string[] paths)
        {
            // The local selection is fixed from arming until disarming; nothing changes while armed.
            if (!CanPickDirectLabSelection()) return;
            DirectLabLocalSelection selection;
            string error;
            bool staged = DirectLabSelectionStore.TryStage(_paths.AppDataRoot, paths, out selection, out error);
            if (staged && !DirectLabSelectionStore.TryPublish(_paths.AppDataRoot, selection, out error))
            {
                staged = false;
                selection = null;
            }
            if (!staged)
            {
                // A failed selection never leaves a reusable selection.json or snapshot.
                DirectLabSelectionStore.Invalidate(_paths.AppDataRoot);
                _directLabSelection = null;
                _directLabSelectionError = error ?? "selection_failed";
                _directLabSavedPath = null;
                _directLabSaveMessage = null;
                _directLabSaveSessionId = null;
                UpdateDirectLabSelectionUi(null);
                return;
            }
            _directLabSelection = selection;
            _directLabSelectionError = null;
            _directLabSavedPath = null;
            _directLabSaveMessage = null;
            _directLabSaveSessionId = null;
            UpdateDirectLabSelectionUi(null);
        }

        private void UpdateDirectLabSelectionUi(DirectLabSnapshot s)
        {
            DirectLabUi ui = _directLabUi;
            if (ui == null) return;
            if (s != null && s.LocalSelectionConsumed && _directLabSelection != null)
            {
                // The bridge consumed the published selection when it accepted the selected send.
                _directLabSelection = null;
            }
            bool canPick = CanPickDirectLabSelection();
            ui.PickFileButton.IsEnabled = canPick;
            ui.PickFolderButton.IsEnabled = canPick;
            ui.ClearSelectionButton.IsEnabled = canPick && _directLabSelection != null;
            if (_directLabSelection != null)
            {
                DirectLabLocalSelection sel = _directLabSelection;
                ui.SelectionText.Text = "Local snapshot ready: " + sel.Name + " \u00B7 "
                    + sel.Bytes.ToString("N0", CultureInfo.InvariantCulture) + " bytes \u00B7 SHA-256 " + sel.Sha256
                    + ". Published atomically in direct-bridge\\selection.json without paths; the first matching send session consumes it once.";
            }
            else if (s != null && s.LocalSelectionConsumed)
            {
                ui.SelectionText.Text = "Local selection used by this session: " + s.SelectionName + " \u00B7 "
                    + s.Bytes.ToString("N0", CultureInfo.InvariantCulture) + " bytes \u00B7 SHA-256 " + s.SelectionSha256
                    + ". It was consumed once and cannot be reused; choose a new local file after disarming.";
            }
            else if (!string.IsNullOrEmpty(_directLabSelectionError))
            {
                ui.SelectionText.Text = "No local file selected. The last selection was rejected (" + _directLabSelectionError + "); nothing was published.";
            }
            else
            {
                ui.SelectionText.Text = "No local file selected. Choose one file (or a folder / several files for a bounded ZIP) before arming to allow a selected send.";
            }
        }

        private void UpdateDirectLabSaveUi(DirectLabSnapshot s)
        {
            DirectLabUi ui = _directLabUi;
            if (ui == null) return;
            bool verifiedReceive = s != null && s.Armed && s.Phase == DirectLabPhase.Verified && s.Verified && s.Selected && !s.Send;
            ui.SavePanel.Visibility = verifiedReceive ? Visibility.Visible : Visibility.Collapsed;
            if (!verifiedReceive)
            {
                ui.SaveAsText.Visibility = Visibility.Collapsed;
                ui.SaveAsText.Text = string.Empty;
                return;
            }
            bool closeAcknowledged = s.CloseAcknowledged;
            ui.SaveAsButton.IsEnabled = closeAcknowledged;
            ui.SaveAsButton.Content = "Save As\u2026";
            ui.SaveAsText.Visibility = Visibility.Visible;
            if (!closeAcknowledged)
            {
                // The verified private receipt is not offered for saving until the supervisor
                // has completed cleanup and the matching close request was acknowledged "ok".
                ui.SaveAsText.Text = "Wait for supervisor cleanup and the successful close acknowledgement (status ok) before choosing Save As. The verified private receipt stays in the app; no save dialog opens yet.";
                return;
            }
            bool sameSession = _directLabSaveSessionId == s.SessionId;
            if (sameSession && !string.IsNullOrEmpty(_directLabSavedPath))
            {
                ui.SaveAsText.Text = "Saved a verified copy to " + _directLabSavedPath + ". The private receipt remains in the app's direct-files folder.";
            }
            else if (sameSession && !string.IsNullOrEmpty(_directLabSaveMessage))
            {
                ui.SaveAsText.Text = _directLabSaveMessage;
            }
            else
            {
                ui.SaveAsText.Text = "Close acknowledged. Verified file: " + s.SelectionName + ". Once the supervisor confirms cleanup, choose Save As to keep a copy.";
            }
        }

        private void OnDirectLabSaveAsClick(object sender, RoutedEventArgs e)
        {
            DirectLabBridge bridge = _directLab;
            if (_closing || bridge == null) return;
            DirectLabSnapshot s = bridge.Snapshot;
            if (!s.Armed || s.Phase != DirectLabPhase.Verified || !s.Verified || !s.Selected || s.Send) return;
            // Saving is gated until supervisor cleanup completed with a successful close acknowledgement.
            if (!s.CloseAcknowledged) return;
            _directLabSaveSessionId = s.SessionId;
            _directLabSavedPath = null;
            _directLabSaveMessage = null;
            string privatePath = !string.IsNullOrEmpty(s.ArtifactPath) && !string.IsNullOrEmpty(s.SelectionName)
                ? Path.Combine(s.ArtifactPath, s.SelectionName) : null;
            string verifyError = null;
            if (privatePath == null || !DirectLabSelectionStore.TryVerifyVerifiedReceipt(privatePath, s.SelectionName, s.Bytes, s.SelectionSha256, out verifyError))
            {
                _directLabSaveMessage = "Cannot save: the private receipt did not verify (" + (verifyError ?? "missing") + ").";
                ApplyDirectLabSnapshot(s);
                return;
            }
            string destination = null;
            try
            {
                Func<string, string> picker = DirectLabSavePickerOverride;
                if (picker != null)
                {
                    destination = picker(s.SelectionName);
                }
                else
                {
                    SaveFileDialog dialog = new SaveFileDialog();
                    dialog.Title = "Save verified Direct lab file";
                    dialog.FileName = s.SelectionName;
                    dialog.Filter = "All files (*.*)|*.*";
                    dialog.AddExtension = false;
                    dialog.OverwritePrompt = true;
                    dialog.RestoreDirectory = true;
                    destination = dialog.ShowDialog(this) == true ? dialog.FileName : null;
                }
            }
            catch (Exception)
            {
                _directLabSaveMessage = "Save failed: the save dialog could not open. The private receipt was kept.";
                ApplyDirectLabSnapshot(s);
                return;
            }
            if (string.IsNullOrWhiteSpace(destination))
            {
                _directLabSaveMessage = "Save cancelled. The verified private receipt remains in the app.";
                ApplyDirectLabSnapshot(s);
                return;
            }
            string saveError;
            if (DirectLabSelectionStore.TrySaveVerifiedCopy(privatePath, destination, s.SelectionName, s.Bytes, s.SelectionSha256, out saveError))
            {
                _directLabSavedPath = destination;
                _directLabSaveMessage = null;
            }
            else
            {
                _directLabSaveMessage = "Save failed (" + (saveError ?? "copy_failed") + "). The verified private receipt was kept.";
            }
            ApplyDirectLabSnapshot(s);
        }

        private void OnDirectLabArmClick(object sender, RoutedEventArgs e)
        {
            if (_closing) return;
            if (_directLab != null)
            {
                DisarmDirectLab();
                return;
            }
            IDirectNativeClient native = DirectLabNativeOverride ?? new EngineDirectNativeClient();
            IDirectEvidenceSource evidence = DirectLabEvidenceOverride ?? new NativeDirectEvidenceSource();
            DirectLabBridge bridge = null;
            bridge = new DirectLabBridge(_paths, native, evidence, DirectLabTimingsOverride ?? new DirectLabTimings(),
                delegate(DirectLabSnapshot snapshot) { OnDirectLabChanged(bridge, snapshot); });
            string error;
            if (!bridge.TryArm(out error))
            {
                try { bridge.Dispose(); } catch (Exception) { }
                _directLabUi.ArmButton.Content = "Arm Direct lab";
                _directLabUi.StateText.Text = "Direct lab could not prepare its bridge folder. Nothing was started.";
                return;
            }
            _directLab = bridge;
            ApplyDirectLabSnapshot(bridge.Snapshot);
        }

        private void DisarmDirectLab()
        {
            DirectLabBridge bridge = _directLab;
            _directLab = null;
            if (bridge != null)
            {
                try { bridge.Dispose(); } catch (Exception) { }
            }
            _directLabOfferToken = 0;
            DirectLabUi ui = _directLabUi;
            if (ui == null) return;
            ui.ArmButton.Content = "Arm Direct lab";
            ui.StateText.Text = "Not armed. Nothing is listening or running.";
            ui.SessionRoleText.Text = string.Empty;
            ui.SessionRoleText.Visibility = Visibility.Collapsed;
            ui.EvidenceText.Visibility = Visibility.Collapsed;
            ui.ConfirmPanel.Visibility = Visibility.Collapsed;
            ui.OfferPanel.Visibility = Visibility.Collapsed;
            ui.ProgressPanel.Visibility = Visibility.Collapsed;
            ui.CancelButton.Visibility = Visibility.Collapsed;
            ui.ResultPanel.Visibility = Visibility.Collapsed;
            ui.TimingText.Text = string.Empty;
            ui.TimingText.Visibility = Visibility.Collapsed;
            ui.SavePanel.Visibility = Visibility.Collapsed;
            ui.SaveAsText.Text = string.Empty;
            ui.SaveAsText.Visibility = Visibility.Collapsed;
            _directLabSavedPath = null;
            _directLabSaveMessage = null;
            _directLabSaveSessionId = null;
            UpdateDirectLabSelectionUi(null);
        }

        private void OnDirectLabChanged(DirectLabBridge source, DirectLabSnapshot snapshot)
        {
            if (snapshot == null || _closing || !ReferenceEquals(_directLab, source)) return;
            if (Dispatcher.CheckAccess())
            {
                ApplyDirectLabSnapshot(snapshot);
                return;
            }
            try
            {
                Dispatcher.BeginInvoke(new Action(delegate
                {
                    if (!_closing && ReferenceEquals(_directLab, source)) ApplyDirectLabSnapshot(snapshot);
                }));
            }
            catch (Exception)
            {
            }
        }

        private static string DirectLabRoleText(DirectLabSnapshot s)
        {
            return s.Send ? "Windows sends" : "Windows receives";
        }

        private static string DescribeDirectLabPhase(DirectLabSnapshot s)
        {
            string role = DirectLabRoleText(s);
            switch (s.Phase)
            {
                case DirectLabPhase.Armed:
                    return "Armed. Waiting for a supervisor open request in LocalAppData\\FastShare\\direct-bridge.";
                case DirectLabPhase.AwaitingConfirmation:
                    return "Session proposed. Review the approved session role and connection details below, then confirm or deny.";
                case DirectLabPhase.Confirmed:
                    return "Session confirmed. Approved role: " + role + " \u2014 waiting for the supervisor to start the Direct connection. Pin: " + s.LocalPin;
                case DirectLabPhase.Starting:
                    return "Approved role: " + role + " \u2014 " + (s.Selected ? "starting the locally selected-file Direct transfer\u2026" : "starting the generated-file Direct test\u2026");
                case DirectLabPhase.Listening:
                    return "Approved role: " + role + " \u2014 Direct connection starting; " + (s.Selected ? "listening for the " + s.SelectionName + " offer\u2026" : "listening for the direct-test.bin offer\u2026");
                case DirectLabPhase.OfferPending:
                    return "Approved role: " + role + " \u2014 " + (s.Selected ? "incoming " + s.SelectionName + " needs your approval below." : "incoming direct-test.bin needs your approval below.");
                case DirectLabPhase.Accepted:
                    return "Approved role: " + role + " \u2014 offer accepted; waiting for progress\u2026";
                case DirectLabPhase.Transferring:
                    return "Approved role: " + role + " \u2014 " + (s.Selected ? "transferring " + s.SelectionName + "\u2026" : "transferring direct-test.bin\u2026");
                case DirectLabPhase.Declining:
                    return "Approved role: " + role + " \u2014 declining the offer\u2026";
                case DirectLabPhase.Verified:
                    return s.Selected
                        ? "Verified. Approved role: " + role + ". " + s.SelectionName + " matched the bound SHA-256 and native receipt."
                        : "Verified. Approved role: " + role + ". The generated test file matched the native SHA-256 and receipt.";
                case DirectLabPhase.Declined:
                    return "The test was declined or denied. Nothing was transferred.";
                case DirectLabPhase.Cancelled:
                    return "The test was cancelled. Nothing else is running.";
                case DirectLabPhase.Error:
                    {
                        string text = "Stopped: " + (s.StatusResult ?? string.Empty);
                        if (!string.IsNullOrEmpty(s.ErrorDetail) && (s.StatusResult == null || s.StatusResult.IndexOf(s.ErrorDetail, StringComparison.Ordinal) < 0))
                            text += " (" + s.ErrorDetail + ")";
                        return text;
                    }
                case DirectLabPhase.Closed:
                    return "Session closed.";
                default:
                    return "Not armed. Nothing is listening or running.";
            }
        }

        private static string DescribeDirectLabSessionRole(DirectLabSnapshot s)
        {
            string connection;
            switch (s.Phase)
            {
                case DirectLabPhase.AwaitingConfirmation:
                    connection = "not connected yet; approval required";
                    break;
                case DirectLabPhase.Confirmed:
                    connection = "approved; waiting for supervisor start";
                    break;
                case DirectLabPhase.Starting:
                    connection = "approved; starting";
                    break;
                case DirectLabPhase.Listening:
                    connection = "approved; listening for the approved peer";
                    break;
                case DirectLabPhase.OfferPending:
                    connection = "approved; peer connected, offer awaiting your approval";
                    break;
                case DirectLabPhase.Accepted:
                    connection = "approved; peer connected, offer accepted";
                    break;
                case DirectLabPhase.Transferring:
                    connection = "approved; connected, transfer in progress";
                    break;
                case DirectLabPhase.Declining:
                    connection = "approved; connected, declining offer";
                    break;
                case DirectLabPhase.Verified:
                    connection = "approved; connected transfer verified and closed";
                    break;
                case DirectLabPhase.Declined:
                    connection = "approved; offer declined, not connected";
                    break;
                case DirectLabPhase.Cancelled:
                    connection = "not connected; cancelled";
                    break;
                case DirectLabPhase.Error:
                    connection = "not connected; stopped";
                    break;
                case DirectLabPhase.Closed:
                    connection = "closed";
                    break;
                default:
                    connection = "not connected";
                    break;
            }
            return "Session role: " + DirectLabRoleText(s) + " (" + (s.Send ? "send" : "receive") + ") \u00B7 Connection: " + connection;
        }

        private void ApplyDirectLabSnapshot(DirectLabSnapshot s)
        {
            DirectLabUi ui = _directLabUi;
            if (ui == null || s == null) return;
            ui.ArmButton.Content = s.Armed ? "Disarm Direct lab" : "Arm Direct lab";
            ui.StateText.Text = DescribeDirectLabPhase(s);
            bool showSessionRole = s.Armed && s.HasSession;
            ui.SessionRoleText.Visibility = showSessionRole ? Visibility.Visible : Visibility.Collapsed;
            if (showSessionRole) ui.SessionRoleText.Text = DescribeDirectLabSessionRole(s);
            else ui.SessionRoleText.Text = string.Empty;
            ui.EvidenceText.Visibility = s.Armed ? Visibility.Visible : Visibility.Collapsed;
            UpdateDirectLabSelectionUi(s);
            if (s.Armed)
            {
                string evidence;
                if (s.Phase == DirectLabPhase.Armed || s.Phase == DirectLabPhase.Disarmed)
                    evidence = "Evidence: waiting for a session. The unforced Direct route to the exact active Wi-Fi Direct adapter is required before start and during; the background worker publishes its live heartbeat.";
                else
                    evidence = "Evidence: " + (s.EvidenceHealthy ? "healthy" : (s.EvidenceReason ?? "unknown")) + " \u00B7 age "
                        + s.EvidenceAgeMs.ToString(CultureInfo.InvariantCulture) + " ms";
                if (s.IgnoredCount > 0 && !string.IsNullOrEmpty(s.LastIgnored))
                    evidence += " \u00B7 ignored requests: " + s.IgnoredCount.ToString(CultureInfo.InvariantCulture) + " (" + s.LastIgnored + ")";
                ui.EvidenceText.Text = evidence;
            }

            string displayName = s.Selected ? (s.SelectionName ?? string.Empty) : DirectLabGeneratedFile.FileName;
            bool awaiting = s.Armed && s.Phase == DirectLabPhase.AwaitingConfirmation;
            ui.ConfirmPanel.Visibility = awaiting ? Visibility.Visible : Visibility.Collapsed;
            if (awaiting)
            {
                ui.ConfirmDetails.Text = "Session: " + s.SessionId
                    + "\nRole: " + (s.Send ? "Send " + displayName + " (Windows sends this file)" : "Receive " + displayName + " (Windows receives this file)")
                    + " (" + s.Bytes.ToString("N0", CultureInfo.InvariantCulture) + " bytes)"
                    + "\nApproval: not approved yet; confirm below before the supervisor may start."
                    + (s.Selected ? "\nSHA-256: " + s.SelectionSha256 : string.Empty)
                    + "\nRoute: " + s.LocalIp + " \u2192 " + s.PeerIp + " : " + s.Port.ToString(CultureInfo.InvariantCulture)
                    + "\nLocal pin: " + s.LocalPin
                    + (s.Selected
                        ? "\nOnly this locally selected file is used. Its name, size and SHA-256 are bound to the session. No network settings are changed."
                        : "\nOnly this generated file is used. No network settings are changed.");
            }

            bool offer = s.Armed && s.Phase == DirectLabPhase.OfferPending && s.OfferToken != 0;
            ui.OfferPanel.Visibility = offer ? Visibility.Visible : Visibility.Collapsed;
            if (offer)
            {
                _directLabOfferToken = s.OfferToken;
                ui.OfferText.Text = "File: " + DirectLabText.SanitizeForDisplay(s.OfferName, 120) + " \u00B7 "
                    + s.OfferBytes.ToString("N0", CultureInfo.InvariantCulture)
                    + " bytes" + (s.Selected ? " \u00B7 bound SHA-256 " + s.SelectionSha256 : string.Empty)
                    + ". Nothing is accepted until you choose Accept file.";
            }
            else
            {
                _directLabOfferToken = 0;
            }

            bool active = s.Armed && s.HasSession && !s.IsTerminal && s.Phase != DirectLabPhase.Armed && s.Phase != DirectLabPhase.Disarmed;
            bool startedPhase = s.Phase == DirectLabPhase.Starting || s.Phase == DirectLabPhase.Listening
                || s.Phase == DirectLabPhase.OfferPending || s.Phase == DirectLabPhase.Accepted
                || s.Phase == DirectLabPhase.Transferring || s.Phase == DirectLabPhase.Declining;
            ui.ProgressPanel.Visibility = active && startedPhase ? Visibility.Visible : Visibility.Collapsed;
            if (active && startedPhase)
            {
                long total = Math.Max(1L, s.Bytes);
                long done = Math.Max(0, Math.Min(s.ProgressDone, s.Bytes));
                ui.Progress.Maximum = total;
                ui.Progress.Value = done;
                double percent = s.Bytes > 0 ? (100.0 * done / s.Bytes) : 0.0;
                ui.ProgressText.Text = done.ToString("N0", CultureInfo.InvariantCulture) + " / "
                    + s.Bytes.ToString("N0", CultureInfo.InvariantCulture) + " bytes ("
                    + percent.ToString("0", CultureInfo.InvariantCulture) + "%) \u00B7 "
                    + (s.Send ? "Sending " : "Receiving ") + displayName;
            }
            ui.CancelButton.Visibility = active ? Visibility.Visible : Visibility.Collapsed;

            bool terminal = s.Armed && s.HasSession && s.IsTerminal;
            ui.ResultPanel.Visibility = terminal ? Visibility.Visible : Visibility.Collapsed;
            if (terminal)
            {
                if (s.Phase == DirectLabPhase.Verified)
                {
                    ui.ResultTitle.Text = "Verified";
                    double seconds = s.ElapsedNs / 1000000000.0;
                    ui.ResultDetail.Text = (s.Selected ? displayName + " \u00B7 " : string.Empty)
                        + s.ResultBytes.ToString("N0", CultureInfo.InvariantCulture) + " bytes \u00B7 "
                        + seconds.ToString("0.000", CultureInfo.InvariantCulture) + " s \u00B7 SHA-256 " + s.Sha256 + " \u00B7 "
                        + (s.Send ? "sent" : "received") + " and independently verified.";
                    ui.ReceiptBox.Text = s.ReceiptText ?? string.Empty;
                    ui.ReceiptBox.Visibility = Visibility.Visible;
                    if (s.TimingAvailable)
                    {
                        ui.TimingText.Text = "Short test: payload rate "
                            + DirectLabTiming.FormatMegabytesPerSecond(s.TimingPayloadMBps) + " MB/s (approval to durable write, "
                            + DirectLabTiming.FormatMilliseconds(s.TimingPayloadNs) + " ms) \u00B7 verified rate "
                            + DirectLabTiming.FormatMegabytesPerSecond(s.TimingVerifiedMBps) + " MB/s (approval to verification, "
                            + DirectLabTiming.FormatMilliseconds(s.TimingVerifiedNs) + " ms). Sustained speed remains unmeasured.";
                        ui.TimingText.Visibility = Visibility.Visible;
                    }
                    else
                    {
                        ui.TimingText.Text = string.Empty;
                        ui.TimingText.Visibility = Visibility.Collapsed;
                    }
                }
                else
                {
                    if (s.Phase == DirectLabPhase.Declined) ui.ResultTitle.Text = "Declined";
                    else if (s.Phase == DirectLabPhase.Cancelled) ui.ResultTitle.Text = "Cancelled";
                    else if (s.Phase == DirectLabPhase.Closed) ui.ResultTitle.Text = "Closed";
                    else ui.ResultTitle.Text = "Not verified";
                    string detail = s.StatusResult ?? string.Empty;
                    if (!string.IsNullOrEmpty(s.ErrorDetail) && detail.IndexOf(s.ErrorDetail, StringComparison.Ordinal) < 0)
                        detail += " (" + s.ErrorDetail + ")";
                    if (!string.IsNullOrEmpty(s.NativeError)) detail += " \u00B7 " + s.NativeError;
                    if (!string.IsNullOrEmpty(s.NativeCloseError)) detail += " \u00B7 close: " + s.NativeCloseError;
                    ui.ResultDetail.Text = detail + " \u00B7 Nothing else was started or sent.";
                    ui.ReceiptBox.Text = string.Empty;
                    ui.ReceiptBox.Visibility = Visibility.Collapsed;
                    ui.TimingText.Text = string.Empty;
                    ui.TimingText.Visibility = Visibility.Collapsed;
                }
            }
            UpdateDirectLabSaveUi(s);
        }

        protected override void OnClosing(CancelEventArgs e)
        {
            _attemptUserCancelled = true;
            if (_directCheck != null) _directCheck.Cancel();
            if (_directSendCancel != null) _directSendCancel.Cancel();
            bool startInFlight;
            Task startCompletion = null;
            lock (_sessionStartGate)
            {
                _closing = true;
                startInFlight = _sessionStarting;
                if (startInFlight && _wifiStartCompletion != null) startCompletion = _wifiStartCompletion.Task;
            }
            DirectLabBridge directLab = _directLab;
            _directLab = null;
            if (directLab != null)
            {
                // Bounded: cancels and closes any active Direct lab session, then stops the worker.
                try { directLab.Dispose(); } catch (Exception) { }
            }
            // Leaving the app invalidates any staged local selection; a restart never reuses one.
            _directLabSelection = null;
            try { DirectLabSelectionStore.Invalidate(_paths.AppDataRoot); } catch (Exception) { }
            if (startInFlight && startCompletion != null)
            {
                // The worker owns the just-started child when close races with Process.Start; give it a bounded
                // moment to register (so we cancel it below) or stop it itself before we continue closing.
                try { startCompletion.Wait(2500); } catch (Exception) { }
            }
            _offlineDialogOpen = false;
            _wifiBandRefreshId++;
            CancellationTokenSource wifiCts = _wifiBandRefreshCts;
            if (wifiCts != null)
            {
                try { wifiCts.Cancel(); } catch (Exception) { }
            }
            CloseWiFiInfoPopup(false);
            _offerTimer.Stop();
            StopOfferTaskbarFlash();
            _offerPending = false;
            _offerDecisionSent = true;
            FtxSession discovery = _discoverySession;
            _discoverySession = null;
            _discovering = false;
            if (discovery != null)
            {
                try { discovery.Cancel(); discovery.WaitForExit(2000); } catch (Exception) { }
                try { discovery.Dispose(); } catch (Exception) { }
            }
            _confirmOpen = false;
            _keyOpen = false;
            _pairOpen = false;
            _pendingRequest = null;
            _progressTimer.Stop();
            _pairRunId++;
            CancelAnimationsForClose();
            CancellationTokenSource usbCts = _usbCloseCts;
            if (usbCts != null)
            {
                try { usbCts.Cancel(); } catch (Exception) { }
            }
            FtxSession transfer = _session;
            if (transfer != null)
            {
                try
                {
                    transfer.Cancel();
                    transfer.WaitForExit(4000);
                }
                catch (Exception)
                {
                }
            }
            FtxSession pair = _pairSession;
            _pairSession = null;
            _pairingActive = false;
            if (pair != null)
            {
                try
                {
                    pair.Cancel();
                    pair.WaitForExit(2000);
                }
                catch (Exception)
                {
                }
                try { pair.Dispose(); } catch (Exception) { }
            }
            // Bounded synchronous cleanup of exactly the mapping this app owns, if a USB transfer was active.
            OwnedUsbMapping mapping = _usbMapping;
            _usbMapping = null;
            if (mapping != null)
            {
                try { mapping.ReleaseSync(6000); } catch (Exception) { }
            }
            FtxSession identity = _identitySession;
            if (identity != null)
            {
                try
                {
                    identity.Cancel();
                    identity.WaitForExit(2000);
                }
                catch (Exception)
                {
                }
            }
            _bundleCancel?.Cancel();
            ReleaseBundle();
            base.OnClosing(e);
        }

        private sealed class Win32Window : System.Windows.Forms.IWin32Window
        {
            public Win32Window(IntPtr handle)
            {
                Handle = handle;
            }

            public IntPtr Handle { get; private set; }
        }
    }
}
