using System;
using System.Collections.Generic;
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
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace FastShare.Windows.Tests
{
    internal static class FeatureWpfTests
    {
        private const string Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        private const string Pin2 = "fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321";
        private static Application _application;

        public static void Register(TestSuite suite)
        {
            suite.Add("WPF progress: send shows Checking file, Connected Sending with reset numbers, Finalizing, then Verified and never reverts", ProgressSendFlow);
            suite.Add("WPF progress: receive shows Connected Waiting for file, Connected Receiving, Finalizing, Verified; remember saves the accepted peer IP", ProgressReceiveFlow);
            suite.Add("WPF progress: stall replaces speed/ETA, recovery clears stale speed, and the dispatcher heartbeat keeps ticking", ProgressStallAndHeartbeat);
            suite.Add("WPF responsiveness: a rapid progress burst is coalesced while the dispatcher heartbeat keeps ticking", ProgressBurstCoalesced);
            suite.Add("WPF progress state machine: late informational lines, duplicate auth and late preparing never revert Connected Sending or Finalizing", ProgressStateMachineDirect);
            suite.Add("WPF pairing: Pair phone runs pair invite without --yes, shows QR and SAS, confirms on stdin, saves profile + trust, and selects the device in both modes", PairingSuccessFlow);
            suite.Add("WPF pairing: decline, timeout, cancel, and 640x420 reachability keep the overlay safe and save nothing", PairingDeclineTimeoutCancel);
            suite.Add("WPF devices: select in both modes, edit address without touching the pin, manual pin stays collapsed, Forget removes trust", DevicesSelectEditForget);
            suite.Add("WPF remember: offered only after a verified manual transfer; saves or selects existing without overwriting its pin or name", RememberOfferFlow);
            suite.Add("WPF USB: explicit selection does not touch adb; send uses forward + loopback TLS and removes the exact mapping; receive uses reverse after listening", UsbSendAndReceiveFlows);
            suite.Add("WPF USB: conflicts, missing or multiple devices, listener failure and cancel fail closed with scoped cleanup", UsbFailClosedAndCleanup);
            suite.Add("WPF Wi-Fi suggestion and layout: real suggestion fills empty fields only, saved/USB forms stay compact and reachable", WifiSuggestionAndLayout);
            suite.Add("WPF simple default: named phone cards replace technical inputs; Choose a file then Send to; Receive from picker; empty state shows Pair phone QR entry; nothing auto-connects", SimpleDefaultFlow);
            suite.Add("WPF Send polish: two numbered aligned steps, clear Drop files here heading with accurate trust note, concise On your phone tip below saved phone, checked Selected card, More options shelf holding Advanced/No router/Find/route/ZIP, ZIP badge never hidden, Receive-only shortcut", SendPolishFlow);
            suite.Add("WPF Choose fastest: LAN/Android/opt-in Windows-hosted estimates, Windows starts unchecked, sparse data keeps success ranking, opting in never connects", ChooseFastestRoutesFlow);
            suite.Add("WPF everyday LAN send: named Send to <phone> primary sends directly for one/multiple files to a sole or explicitly chosen saved phone; folders, duplicate names, manual/advanced/USB/offline stay guarded; missing address does one bounded lookup; named card send; no auto-send; unreachable guidance", SimpleEverydaySendFlow);
            suite.Add("WPF Direct two-file reuse: startup/drop two-path preselection, review shows both paths, sizes, same-connection and Receive two files guidance with unchanged labels; second-stage timing reset, second-only CSV, first verified shown on second failure", DirectTwoFileReuseFlow);
            suite.Add("WPF nearby search: explicit bounded discover refreshes Seen nearby hints for known private same-subnet pins only, used for one send and never persisted", NearbySearchFlow);
            suite.Add("WPF receive consent: visibility opt-in advertises only Wi-Fi receive; FTX_OFFER shows saved sender + sanitized bounded details; Accept/Decline/timeout fail closed", ReceiveConsentFlow);
            suite.Add("WPF incoming offer: direct Root overlay is visible and hit-testable at 920x740 and 640x420, Accept/Decline stay pinned outside scrolling details, long names wrap without clipping, 60s countdown, Escape declines, and renders offer-preview.png", IncomingOfferPresentationFlow);
            suite.Add("WPF incoming offer reveal: offscreen tests untouched, minimized real window restores, one Activate attempt, taskbar flash only when activation fails, never Topmost", IncomingOfferWindowRevealFlow);
            suite.Add("WPF drop and launch polish: dropping or launching with one local file selects only, unsafe inputs ignored, locks respected, subtle cue and hint", DropAndLaunchFlow);
            suite.Add("WPF friendly review: saved phone name front and center with file/destination, transport, consent; connection details collapsed and keyboard accessible; manual review unchanged", FriendlyReviewFlow);
            suite.Add("WPF Offline Wi-Fi: quiet No router? entry, guided tutorial, explicit Use this connection detection, active state + Exit, no auto scanning or advertising, USB blocked", OfflineDialogAndStateFlow);
            suite.Add("WPF Offline Wi-Fi transfers: gateway pinned hint, no saved LAN address use, verification before review and approval, no gateway fresh QR pairing, pairing detection retry, offline receive without advertise", OfflineTransferFlow);
            suite.Add("WPF transfer scene + design previews: bounded motion states (waiting pulse, moving payload packets, stall pause, direction, reduced motion, stop) and real offscreen previews for Send, Receive, sending, receiving", TransferSceneAndPreviewsFlow);
            suite.Add("WPF Color-blind mode: header-only 44px contrast icon button left of My key opens anchored single-select popup (Default / Red-green / Blue-yellow / High contrast) with check mark, keyboard navigation, Escape/outside dismiss, tap applies and closes; persisted appearance-only choice; distinct live palettes, shapes/check/Verified and warning triangle retain state and active transfer; QR unchanged; popup preview", ColorBlindModeFlow);
            suite.Add("WPF Receive nearby: one-tap pinned --confirm-offer listener with --advertise --name FastShare-PC, clear 10-minute Wi-Fi/trusted-phone/Accept helper, default Downloads\\FastShare destination with rename-only collisions, visibility timeout only while listening and never during authenticated transfer, visibility always off after, explicit Pair phone guidance with no saved phone", ReceiveNearbyFlow);
            suite.Add("WPF saved-phone restore + remembered persistence: sole saved phone selected at startup and both modes, explicit last saved pin restored, manual entry preserved across mode switches and restart, remembered peers persist after verified send and receive without startup engine activity", SavedPhoneRestoreAndPersistenceFlow);
            suite.Add("WPF Wi-Fi band readout: compact Wi-Fi · 5 GHz header readout on normal Wi-Fi Send/Receive, accessible detail popup (model, active band, driver bands, P2P GO 5/6 GHz), yellow 2.4 GHz warning with triangle and 6-if-strong-else-5 suggestion, verified 2.4-only, dynamic color modes, startup/activation refresh, trustworthy netsh parsing with no netsh execution in tests", WiFiBandFlow);
        }

        private static void SendPolishFlow()
        {
            using (TempDir temp = new TempDir("wpf-send-polish"))
            {
                string file = Path.Combine(temp.Path, "holiday-photo.jpg");
                File.WriteAllBytes(file, new byte[4096]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        // Default 920x740 Send: two aligned steps, balanced cards, no extra scrolling, concise tip, no Receive shortcut.
                        ScrollViewer scroll = Ui<ScrollViewer>(window, "MainScroll");
                        Check.True(scroll.ScrollableWidth < 1.0 && scroll.ScrollableHeight < 1.0, "default Send fits 920x740 without scrolling; h=" + scroll.ScrollableHeight);
                        Check.False(Ui<Button>(window, "QuickListen").IsVisible, "Receive shortcut is absent from Send even with a saved phone");
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "PhoneTipPanel").Visibility, "phone tip is visible below the saved phone");
                        Check.Equal("On your phone", Ui<TextBlock>(window, "PhoneTipTitleText").Text, "phone tip title");
                        Check.Equal("Tap Ready for files, then accept the offer.", Ui<TextBlock>(window, "SimpleHintText").Text, "concise phone tip copy");
                        Check.True(Ui<Button>(window, "PairAnotherPhoneButton").IsVisible, "quiet Pair another phone entry available when a phone is already saved");
                        RadioButton pixelCard = FindSimpleCard(window, pixel.Id);
                        Check.Equal("Selected \u00b7 Saved", FindMetaText(pixelCard), "sole saved phone is clearly marked Selected");
                        Check.Contains("selected", AutomationProperties.GetName(pixelCard), "accessible card name announces selection");
                        Border badge = FindCardCheckBadge(pixelCard, pixel.Id);
                        Check.True(badge != null && badge.IsVisible && badge.ActualWidth >= 20.0, "selected check badge is visibly rendered");
                        Border chooserCard = Ui<Border>(window, "ChooserCard");
                        Border formCard = Ui<Border>(window, "FormCard");
                        Check.True(chooserCard.ActualHeight >= 350.0 && Math.Abs(chooserCard.ActualHeight - formCard.ActualHeight) < 1.0, "both cards share one balanced height; left=" + chooserCard.ActualHeight + " right=" + formCard.ActualHeight);
                        Rect stepOne = BoundsIn(Ui<Border>(window, "StepOneBadge"), window.RootVisual);
                        Rect stepTwo = BoundsIn(Ui<Border>(window, "StepTwoBadge"), window.RootVisual);
                        Check.True(Math.Abs(stepOne.Top - stepTwo.Top) < 1.0, "numbered step circles align; step1=" + stepOne.Top + " step2=" + stepTwo.Top);
                        Check.Equal("Drop files here", Ui<TextBlock>(window, "EmptyTitleText").Text, "clear drop heading");
                        Check.Equal("Browse files\u2026", Ui<Button>(window, "BrowseEmptyButton").Content as string, "browse action");
                        Check.Equal("Folder", Ui<Button>(window, "BundleFolder").Content as string, "Folder stays as a secondary action");
                        Check.Equal("Paste text", Ui<Button>(window, "BundleText").Content as string, "Paste text stays as a secondary action");
                        Check.False(Ui<TextBlock>(window, "ChooserPrivacyNote").Text.IndexOf("confirm", StringComparison.OrdinalIgnoreCase) >= 0, "trust note never promises a repeated confirm");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "ZipModeBadge").Visibility, "ZIP badge hidden until ZIP is chosen");
                        Check.False(File.Exists(capture.Path), "idle polish view starts no child");

                        // More options is the single door: Advanced, No router?, Find nearby, Choose fastest, Direct and ZIP.
                        ToggleButton more = Ui<ToggleButton>(window, "MoreOptionsToggleButton");
                        Check.False(Ui<Button>(window, "AdvancedToggleButton").IsVisible || Ui<Button>(window, "NoRouterButton").IsVisible || Ui<CheckBox>(window, "UseZip").IsVisible || Ui<Button>(window, "FindNearbyButton").IsVisible, "advanced, offline, route and ZIP options start folded");
                        OpenMoreOptions(window);
                        Check.False(Ui<Button>(window, "DirectSendButton").IsVisible, "legacy two-file/diagnostic Direct dialog stays Advanced-only");
                        Check.Equal("Hide options", more.Content as string, "open label");
                        foreach (string name in new string[] { "AdvancedToggleButton", "NoRouterButton", "FindNearbyButton", "ChooseFastestButton", "UseZip" })
                        {
                            Check.True(Ui<FrameworkElement>(window, name).IsVisible, name + " is available under More options before choosing a file");
                        }
                        Check.Equal("Advanced", Ui<Button>(window, "AdvancedToggleButton").Content as string, "Advanced entry label");
                        Check.Equal("No router?", Ui<Button>(window, "NoRouterButton").Content as string, "Offline Wi-Fi entry label");
                        Check.True(Ui<TextBlock>(window, "NearbyLabel").IsVisible, "saved phones label visible");

                        // ZIP lives under More options, works before choosing a file, and its checked state never becomes hidden.
                        CheckBox zip = Ui<CheckBox>(window, "UseZip");
                        zip.IsChecked = true;
                        Pump(window);
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "ZipModeBadge").Visibility, "ZIP badge appears as soon as ZIP is checked");
                        Check.Equal("ZIP copy will be prepared", Ui<TextBlock>(window, "ZipModeBadgeText").Text, "ZIP badge explains the active state");
                        CollapseMoreOptions(window);
                        Check.Equal("More options", more.Content as string, "options collapse again");
                        Check.False(zip.IsVisible, "ZIP checkbox is folded away");
                        Check.True(zip.IsChecked == true, "ZIP preference stays checked");
                        Check.True(Ui<Border>(window, "ZipModeBadge").IsVisible, "ZIP badge keeps the checked state visible while More options is folded");
                        OpenMoreOptions(window);
                        zip.IsChecked = false;
                        Pump(window);
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "ZipModeBadge").Visibility, "ZIP badge clears when unchecked");
                        CollapseMoreOptions(window);
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "ZipModeBadge").Visibility, "folded ZIP stays unmarked when off");
                        Check.False(File.Exists(capture.Path), "ZIP option interactions start no child");

                        // Advanced opens from the shelf and Hide advanced stays visible in that same open shelf.
                        OpenMoreOptions(window);
                        Button advanced = Ui<Button>(window, "AdvancedToggleButton");
                        Click(advanced);
                        Pump(window);
                        Check.True(window.AdvancedExpanded, "Advanced expands from More options");
                        Check.True(advanced.IsVisible && (advanced.Content as string) == "Hide advanced", "Hide advanced stays reachable in the open shelf");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "AdvancedPanel").Visibility, "advanced form visible");
                        Check.False(Ui<Border>(window, "PhoneTipPanel").IsVisible, "phone tip hides in Advanced with the rest of the simple layer");
                        Click(advanced);
                        Pump(window);
                        Check.False(window.AdvancedExpanded, "Advanced collapses back to the simple view");
                        Check.Equal("Advanced", advanced.Content as string, "entry label restored");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SimplePanel").Visibility, "simple view restored");
                        CollapseMoreOptions(window);

                        // Mode switch folds More options and brings the Receive shortcut only on Receive.
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.False(more.IsChecked == true, "mode switch folds More options");
                        Check.True(Ui<Button>(window, "QuickListen").IsVisible, "Receive shortcut appears on Receive");
                        Check.Equal("Receive from any trusted device \u00b7 10 min", Ui<Button>(window, "QuickListen").Content as string, "Receive shortcut copy preserved on Receive");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "PhoneTipPanel").Visibility, "normal Wi-Fi Receive relies on nearby guidance, not a duplicate tip");
                        Check.False(Ui<Button>(window, "PairAnotherPhoneButton").IsVisible, "Pair another phone entry stays send-only in the simple view");
                        Check.True(scroll.ScrollableHeight < 1.0, "simple Receive also fits 920x740 without scrolling; h=" + scroll.ScrollableHeight);
                        OpenMoreOptions(window);
                        Check.True(Ui<Button>(window, "NoRouterButton").IsVisible && Ui<Button>(window, "AdvancedToggleButton").IsVisible, "Receive keeps Advanced and Offline Wi-Fi under More options");
                        Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible || Ui<Button>(window, "ChooseFastestButton").IsVisible || Ui<Button>(window, "DirectSendButton").IsVisible || Ui<CheckBox>(window, "UseZip").IsVisible, "send-only options stay hidden on Receive");
                        CollapseMoreOptions(window);
                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                        Check.False(Ui<Button>(window, "QuickListen").IsVisible, "Receive shortcut is gone again on Send");
                        Check.Equal("Selected \u00b7 Saved", FindMetaText(FindSimpleCard(window, pixel.Id)), "selected phone stays marked on Send");
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "PhoneTipPanel").Visibility, "phone tip returns on Send");
                        Check.False(window.IsBusy || window.IsConfirmationOpen || File.Exists(capture.Path), "polish interactions never send, review or start a child");
                        // The quiet pairing entry opens the existing pairing overlay without starting anything.
                        Click(Ui<Button>(window, "PairAnotherPhoneButton"));
                        Pump(window);
                        Check.True(window.IsPairOpen, "Pair another phone opens the pairing overlay");
                        Check.False(window.IsBusy || File.Exists(capture.Path), "opening pairing starts nothing");
                        Click(Ui<Button>(window, "PairCloseButton"));
                        Pump(window);
                        Check.False(window.IsPairOpen, "pairing overlay closes cleanly");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        // ---- New simple UX, nearby search, receive consent -------------------------------

        private static void SimpleDefaultFlow()
        {
            using (TempDir temp = new TempDir("wpf-simple-default"))
            {
                string file = Path.Combine(temp.Path, "holiday photo.jpg");
                File.WriteAllBytes(file, new byte[2048]);
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                DeviceProfile kitchen = seed.RememberVerified("Kitchen phone", Pin2, "192.168.1.50");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Check.False(window.AdvancedExpanded, "Advanced collapsed by default");
                        Check.Equal("Send to", Ui<TextBlock>(window, "FormHeading").Text, "friendly Send to heading");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "AdvancedPanel").Visibility, "technical form hidden");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "EmptyPairPanel").Visibility, "empty state hidden when phones are saved");
                        WrapPanel unusedChips = Ui<WrapPanel>(window, "DeviceChipsPanel");
                        Check.True(unusedChips.Children.Count == 3, "saved credentials still populate Advanced chips");
                        foreach (string hidden in new string[] { "PeerIpBox", "SendPortBox", "LocalIpBox", "ListenIpBox", "ListenPortBox", "PinBox", "SavedDeviceAddressBox", "PeerPinLabel", "PastePinButton" })
                        {
                            Check.False(Ui<FrameworkElement>(window, hidden).IsVisible, hidden + " not visible in the simple view");
                        }
                        Check.Equal("Choose a file", Ui<Button>(window, "PrimaryButton").Content as string, "primary action is Choose a file first");

                        StackPanel cards = Ui<StackPanel>(window, "DeviceCardsPanel");
                        Check.Equal(2, cards.Children.Count, "two friendly named phone cards");
                        string[] firstTexts = CollectTexts(FindSimpleCard(window, pixel.Id));
                        Check.True(firstTexts.Contains("Pixel 9") && firstTexts.Contains("Saved"), "card shows name and Saved label");
                        Check.False(firstTexts.Any(t => t.Contains("192.168.1.77") || t.Contains(Pin) || t.Contains("9440")), "card exposes no address, fingerprint, or port");
                        string[] secondTexts = CollectTexts(FindSimpleCard(window, kitchen.Id));
                        Check.True(secondTexts.Contains("Kitchen phone") && secondTexts.Contains("Saved"), "second card");
                        Check.False(firstTexts.Concat(secondTexts).Any(t => t.IndexOf("online", StringComparison.OrdinalIgnoreCase) >= 0 || t.IndexOf("nearby", StringComparison.OrdinalIgnoreCase) >= 0), "no fake online/nearby state before a real user action");
                        Check.True(window.SelectedDeviceId == null, "no device auto-selected");

                        // Compact phone tip below the saved phones and folded route/discovery extras.
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "PhoneTipPanel").Visibility, "compact phone tip shown below saved phones");
                        Check.Equal("On your phone", Ui<TextBlock>(window, "PhoneTipTitleText").Text, "phone tip title");
                        Check.Equal("Tap Ready for files, then accept the offer.", Ui<TextBlock>(window, "SimpleHintText").Text, "clear concise phone tip");
                        Check.False(Ui<Button>(window, "QuickListen").IsVisible, "Receive shortcut never appears on Send before a file is chosen");
                        Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby folded under More options");
                        Check.False(Ui<Button>(window, "ChooseFastestButton").IsVisible, "Choose fastest folded under More options");
                        Check.False(Ui<Button>(window, "DirectSendButton").IsVisible, "Direct send folded under More options");

                        // Choose a file, then the primary asks for a phone; no autoconnect.
                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        Pump(window);
                        Button pixelCardSend = FindCardSendButton(window, pixel.Id);
                        Button kitchenCardSend = FindCardSendButton(window, kitchen.Id);
                        Check.True(pixelCardSend != null && kitchenCardSend != null, "each saved card offers a one-click named send when no phone is selected");
                        Check.Equal("Send to Pixel 9", AutomationProperties.GetName(pixelCardSend), "card send names its recipient accessibly");
                        Check.Equal("Send to Kitchen phone", AutomationProperties.GetName(kitchenCardSend), "second card send names its recipient");
                        Check.True(CollectTexts(pixelCardSend).Contains("Send to Pixel 9"), "card send is visibly named");
                        Check.Equal("Choose a phone", Ui<Button>(window, "PrimaryButton").Content as string, "after choosing a file the primary asks for a phone");
                        Check.Equal("Choose a phone", AutomationProperties.GetName(Ui<Button>(window, "PrimaryButton")), "accessible primary name matches");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "no review before choosing a phone");
                        Check.Equal("Choose a phone", Ui<TextBlock>(window, "StatusTitle").Text, "choosing without a phone is explained");
                        Check.False(window.IsBusy, "nothing started");
                        Check.False(File.Exists(capture.Path), "choosing without a phone starts no child");

                        // Tap the saved phone card: selects only; still no process, no review, no address shown.
                        ClickSimpleCard(window, pixel.Id);
                        Pump(window);
                        Check.Equal(pixel.Id, window.SelectedDeviceId, "tap selects saved phone");
                        Check.Equal("Selected \u00b7 Saved", FindMetaText(FindSimpleCard(window, pixel.Id)), "selected card says Selected before Saved");
                        Check.True(FindCardCheckBadge(FindSimpleCard(window, pixel.Id), pixel.Id) != null, "selected card shows a checked badge");
                        Check.False(FindMetaText(FindSimpleCard(window, kitchen.Id)).StartsWith("Selected", StringComparison.Ordinal), "other saved card stays unselected");
                        Check.False(FindMetaText(FindSimpleCard(window, pixel.Id)).IndexOf("online", StringComparison.OrdinalIgnoreCase) >= 0 || FindMetaText(FindSimpleCard(window, pixel.Id)).IndexOf("nearby", StringComparison.OrdinalIgnoreCase) >= 0, "selected text never fakes online or nearby presence");
                        Check.False(window.IsConfirmationOpen, "tap never auto-connects or opens review");
                        Check.False(window.IsBusy, "tap starts no child");
                        Check.False(File.Exists(capture.Path), "no ftx.exe child was started by tapping a card");
                        Check.Equal("Send to Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "primary becomes Send to <name>");
                        Check.Equal("Send to Pixel 9", AutomationProperties.GetName(Ui<Button>(window, "PrimaryButton")), "named primary exposes the recipient to accessibility");
                        Check.Contains("Ready for files", AutomationProperties.GetHelpText(Ui<Button>(window, "PrimaryButton")), "named primary explains the phone step");
                        Check.True(FindCardSendButton(window, pixel.Id) == null, "selected phone is not duplicated by a card send button");
                        Check.True(FindCardSendButton(window, kitchen.Id) != null, "other saved phone keeps one-click named send");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SimplePanel").Visibility, "still in simple view");
                        Check.False(Ui<TextBox>(window, "PinBox").IsVisible || Ui<TextBox>(window, "SavedDeviceAddressBox").IsVisible || Ui<TextBox>(window, "LocalIpBox").IsVisible, "no technical inputs appear after selection");
                        Check.False(File.Exists(capture.Path), "selecting the phone never sends automatically");

                        // Route comparison stays behind More options and still opens explicit review only.
                        OpenMoreOptions(window);
                        Check.True(Ui<Button>(window, "ChooseFastestButton").IsVisible && Ui<Button>(window, "FindNearbyButton").IsVisible, "More options reveals route and discovery actions");
                        Check.False(Ui<Button>(window, "DirectSendButton").IsVisible, "diagnostic Direct dialog stays hidden outside Advanced");
                        window.DirectPairedAvailableOverride = delegate { return Task.FromResult(false); };
                        bool reviewedLan = false;
                        window.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(delegate {
                            foreach (Window dialog in window.OwnedWindows)
                            {
                                if (dialog.Title != "Choose fastest") continue;
                                var panel = (StackPanel)dialog.Content;
                                var row = panel.Children.OfType<StackPanel>().Last();
                                var review = row.Children.OfType<Button>().Last();
                                reviewedLan = (string)review.Content == "Review Local Wi-Fi";
                                if (reviewedLan) Click(review);
                                else dialog.Close();
                                break;
                            }
                        }));
                        Click(Ui<Button>(window, "ChooseFastestButton"));
                        Pump(window);
                        Check.True(reviewedLan && window.IsConfirmationOpen && !window.IsBusy, "estimate then review");
                        Check.False(File.Exists(capture.Path), "no connection while estimating");
                        window.DismissConfirmation();
                        Pump(window);
                        CollapseMoreOptions(window);
                        Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "More options folds route extras away again");

                        // ONE obvious named primary click sends directly through existing PrepareRequest(directPin):
                        // pin, saved target and validation still apply; no separate review and nothing sent on selection/tap.
                        Check.False(capture.ReadAll().Contains("--connect"), "no transfer before the explicit named Send click");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "named Send to <phone> skips the extra review");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "named primary sends directly and verifies; title=" + Ui<TextBlock>(window, "StatusTitle").Text + " detail=" + Ui<TextBlock>(window, "StatusDetail").Text);
                        Pump(window);
                        string directSend = capture.ReadAll();
                        Check.Contains("scenario=send-quick", directSend, "direct send ran the fake engine");
                        Check.Contains("args=send\u001f--connect\u001f192.168.1.77:9440\u001f--bind\u001f192.168.1.10\u001f--peer\u001f" + Pin + "\u001f--tls", directSend, "direct send uses saved pin and saved private address with TLS");
                        Check.Equal("Send to Pixel 9", AutomationProperties.GetName(Ui<Button>(window, "PrimaryButton")), "named primary remains named after the transfer");

                        // Receive from picker + folder.
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.Equal("Receive from", Ui<TextBlock>(window, "FormHeading").Text, "friendly Receive from heading");
                        Check.Equal(pixel.Id, window.SelectedDeviceId, "role-independent selection persists into Receive");
                        Check.True(Ui<Button>(window, "QuickListen").IsVisible, "Receive from any trusted device shortcut stays on Receive");
                        Check.Equal("Receive from any trusted device \u00b7 10 min", Ui<Button>(window, "QuickListen").Content as string, "Receive shortcut copy preserved on Receive");
                        Check.False(Ui<CheckBox>(window, "UseZip").IsVisible, "ZIP option stays hidden on Receive");
                        Check.Equal("Selected \u00b7 Saved", FindMetaText(FindSimpleCard(window, pixel.Id)), "selected card keeps its Selected text on Receive");
                        Check.Equal("Choose a folder", Ui<Button>(window, "PrimaryButton").Content as string, "receive primary asks for a folder first");
                        Check.Equal(Visibility.Visible, Ui<CheckBox>(window, "VisibleCheckBox").IsVisible ? Visibility.Visible : Visibility.Collapsed, "visibility choice available for Wi-Fi receive");
                        Check.False(Ui<CheckBox>(window, "VisibleCheckBox").IsChecked == true, "visibility off by default");
                        Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby is send-only");
                        Check.False(Ui<Button>(window, "ChooseFastestButton").IsVisible, "route selection is send-only");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "DeviceCardsPanel").Visibility, "Receive from shows the saved sender picker");
                        Check.True(CollectTexts(Ui<StackPanel>(window, "DeviceCardsPanel")).Any(t => t.Contains("Pixel 9")), "saved sender phone card listed");
                        ClickSimpleCard(window, kitchen.Id);
                        Pump(window);
                        Check.Equal(kitchen.Id, window.SelectedDeviceId, "tapping another card chooses that sender");
                        SetField(window, "_folderPath", folder);
                        InvokePrivate(window, "UpdateChooserState");
                        Pump(window);
                        Check.Equal("Receive from Kitchen phone", Ui<Button>(window, "PrimaryButton").Content as string, "primary becomes Receive from <name>");
                        Check.False(window.IsConfirmationOpen, "picking sender+folder does not auto-start listening");
                        Check.Equal(directSend, capture.ReadAll(), "selecting sender+folder does not start another child");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen, "Receive from opens explicit review");
                        Check.Contains("not advertised", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review states this receive is not advertised");
                        window.DismissConfirmation();

                        // Advanced toggle round-trip lives under More options and keeps the same selection and manual controls.
                        OpenMoreOptions(window);
                        Click(Ui<Button>(window, "AdvancedToggleButton"));
                        Pump(window);
                        Check.True(window.AdvancedExpanded, "Advanced expands");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "AdvancedPanel").Visibility, "advanced layer visible");
                        Check.True(Ui<TextBox>(window, "SavedDeviceAddressBox").IsVisible, "advanced technical fields available again");
                        Check.False(Ui<TextBox>(window, "PinBox").IsVisible, "manual pin stays collapsed while a saved device is selected");
                        ClickDeviceChip(window, null);
                        Pump(window);
                        Check.True(Ui<TextBox>(window, "PinBox").IsVisible, "manual pin field appears when Manual pin is chosen in Advanced");
                        ClickDeviceChip(window, kitchen.Id);
                        Pump(window);
                        Check.Equal("Review receive", Ui<Button>(window, "PrimaryButton").Content as string, "advanced primary copy");
                        Click(Ui<Button>(window, "AdvancedToggleButton"));
                        Pump(window);
                        Check.False(window.AdvancedExpanded, "Advanced collapses");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SimplePanel").Visibility, "simple layer restored");
                        Check.Equal(kitchen.Id, window.SelectedDeviceId, "selection preserved across toggle");
                        Check.Equal("Receive from Kitchen phone", Ui<Button>(window, "PrimaryButton").Content as string, "simple primary label restored");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // Empty state: prominent Pair phone entry before typing anything; no fake cards, no auto pairing start.
            using (TempDir temp = new TempDir("wpf-simple-empty"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window = OpenWindow(paths, new StaticSuggester(null), SelfExe(), false, 920, 740);
                try
                {
                    Check.Equal(Visibility.Visible, Ui<Border>(window, "EmptyPairPanel").Visibility, "prominent Pair phone panel when empty");
                    Check.Equal(Visibility.Collapsed, Ui<Border>(window, "PhoneTipPanel").Visibility, "phone tip hidden until a phone is saved");
                    Check.Equal("Tap Ready for files, then accept the offer.", Ui<TextBlock>(window, "SimpleHintText").Text, "phone tip copy kept concise");
                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "DeviceCardsPanel").Visibility, "no fake phone cards");
                    Check.True(Ui<Button>(window, "PairPhoneEmptyButton").IsVisible && Ui<Button>(window, "PairPhoneEmptyButton").IsEnabled, "Pair phone QR entry available before typing anything");
                    Check.False(window.IsPairOpen, "pair invite never starts automatically");
                    Check.False(window.IsBusy && false, "sanity");
                    Check.Equal("Choose a file", Ui<Button>(window, "PrimaryButton").Content as string, "still Choose a file first");
                    SetField(window, "_filePath", Path.Combine(temp.Path, "x.bin"));
                    File.WriteAllBytes(Path.Combine(temp.Path, "x.bin"), new byte[8]);
                    InvokePrivate(window, "UpdateChooserState");
                    Pump(window);
                    Check.Equal("Choose a phone", Ui<Button>(window, "PrimaryButton").Content as string, "no devices → still asks for a phone");
                    Click(Ui<Button>(window, "PrimaryButton"));
                    Pump(window);
                    Check.Equal("Choose a phone", Ui<TextBlock>(window, "StatusTitle").Text, "inline hint asks to choose or pair; nothing launches");
                    Check.False(window.IsPairOpen, "pressing the primary never auto-starts pairing");
                    Check.False(window.IsBusy, "nothing running");
                    Check.False(Directory.Exists(paths.AppDataRoot), "no storage created by simple UI review");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        private static T FindDialogControl<T>(DependencyObject root, string automationId) where T : FrameworkElement
        {
            if (root == null) return null;
            FrameworkElement element = root as FrameworkElement;
            if (element is T && AutomationProperties.GetAutomationId(element) == automationId) return element as T;
            foreach (object child in LogicalTreeHelper.GetChildren(root))
            {
                T found = FindDialogControl<T>(child as DependencyObject, automationId);
                if (found != null) return found;
            }
            if (root is Visual || root is System.Windows.Media.Media3D.Visual3D)
            {
                int count = VisualTreeHelper.GetChildrenCount(root);
                for (int i = 0; i < count; i++)
                {
                    T found = FindDialogControl<T>(VisualTreeHelper.GetChild(root, i), automationId);
                    if (found != null) return found;
                }
            }
            return null;
        }

        private static void InspectChooseFastest(MainWindow window, Action<Window> inspect)
        {
            OpenMoreOptions(window);
            Exception failure = null;
            bool seen = false;
            window.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(delegate {
                foreach (Window owned in window.OwnedWindows)
                {
                    if (owned.Title != "Choose fastest") continue;
                    seen = true;
                    try { inspect(owned); }
                    catch (Exception error) { failure = error; }
                    finally { try { if (owned.IsVisible) owned.Close(); } catch (Exception) { } }
                    break;
                }
            }));
            Click(Ui<Button>(window, "ChooseFastestButton"));
            Pump(window);
            if (failure != null) throw new Exception("Choose fastest inspection failed: " + failure.Message, failure);
            Check.True(seen, "Choose fastest dialog opened");
        }

        private static MainWindow.DirectReviewChoice RunDirectReview(MainWindow window, string savedName, string pin,
            string firstPath, long firstLength, string secondPath, long secondLength,
            MainWindow.DirectReviewPeer[] peers, MainWindow.DirectReviewPeer[] pairedPeers, Action<Window> inspect)
        {
            Exception failure = null;
            bool seen = false;
            window.Dispatcher.BeginInvoke(DispatcherPriority.ApplicationIdle, new Action(delegate {
                foreach (Window owned in window.OwnedWindows)
                {
                    if (owned.Title != "Send via Wi-Fi Direct") continue;
                    seen = true;
                    try { inspect(owned); }
                    catch (Exception error) { failure = error; }
                    finally { try { if (owned.IsVisible) owned.Close(); } catch (Exception) { } }
                    break;
                }
            }));
            MainWindow.DirectReviewChoice choice = window.ShowDirectReviewDialog(savedName, pin, firstPath, firstLength,
                secondPath, secondLength, peers, pairedPeers, null);
            if (failure != null) throw new Exception("Direct review inspection failed: " + failure.Message, failure);
            Check.True(seen, "Direct review dialog opened");
            return choice;
        }

        private static void DirectTwoFileReuseFlow()
        {
            string first = null, second = null, timingDir = null;
            EnginePaths paths = null;
            using (TempDir temp = new TempDir("wpf-direct-reuse"))
            {
                first = Path.Combine(temp.Path, "first 报告.bin");
                second = Path.Combine(temp.Path, "second.bin");
                string empty = Path.Combine(temp.Path, "empty.bin");
                string third = Path.Combine(temp.Path, "third.bin");
                File.WriteAllBytes(first, new byte[4096]);
                File.WriteAllBytes(second, new byte[2048]);
                File.WriteAllBytes(empty, new byte[0]);
                File.WriteAllBytes(third, new byte[64]);
                paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("OnePlus 12", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved phone");
                timingDir = Path.Combine(temp.Path, "timing");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.49.6"), SelfExe(), false, 920, 740);
                    try
                    {
                        // Startup with exactly two quoted positional local files only preselects; nothing connects.
                        window.ApplyStartupArguments(new string[] { first, second });
                        Pump(window);
                        Check.Equal(first, GetField(window, "_filePath") as string, "two-path startup first file");
                        string[] startupExtra = GetField(window, "_extraFiles") as string[];
                        Check.True(startupExtra != null && startupExtra.Length == 1 && startupExtra[0] == second, "two-path startup single extra");
                        Check.Contains("2 files", Ui<TextBlock>(window, "SelectedMetaText").Text, "two files shown in chooser");
                        Check.False(window.IsBusy || window.IsConfirmationOpen, "startup preselection never sends or reviews");
                        Check.False(File.Exists(capture.Path), "startup preselection starts no child");

                        // Drop also enters as the same first file plus one _extraFiles entry.
                        Check.True(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { second, first })), "two-file drop accepted");
                        Pump(window);
                        Check.Equal(second, GetField(window, "_filePath") as string, "drop first path");
                        string[] dropExtra = GetField(window, "_extraFiles") as string[];
                        Check.True(dropExtra != null && dropExtra.Length == 1 && dropExtra[0] == first, "drop exactly one extra");
                        Check.False(File.Exists(capture.Path), "drop starts no child");
                        window.ApplyStartupArguments(new string[] { first, second });
                        Pump(window);
                        ClickSimpleCard(window, pixel.Id);
                        Pump(window);
                        Check.Equal(pixel.Id, window.SelectedDeviceId, "saved phone selected for Direct");

                        // Validation happens before any discovery/connection: empty second and three-file selection fail closed.
                        window.ApplyStartupArguments(new string[] { first, empty });
                        Pump(window);
                        OpenMoreOptions(window);
                        window.SetAdvancedExpanded(true);
                        Pump(window);
                        Check.True(Ui<Button>(window, "DirectSendButton").IsVisible, "legacy two-file / group-owner Direct dialog is reachable in Advanced");
                        Click(Ui<Button>(window, "DirectSendButton"));
                        Pump(window);
                        Check.Equal("Check the selected files", Ui<TextBlock>(window, "StatusTitle").Text, "empty second rejected before connection");
                        Check.Contains("1 byte and 100 GB", Ui<TextBlock>(window, "StatusDetail").Text, "size bounds shown");
                        Check.False(window.IsBusy, "rejected pair never becomes busy");
                        Check.False(File.Exists(capture.Path), "rejected pair starts no child");
                        window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { first, second, third }));
                        Pump(window);
                        Click(Ui<Button>(window, "DirectSendButton"));
                        Pump(window);
                        Check.Equal("Use standard Send", Ui<TextBlock>(window, "StatusTitle").Text, "three files refused for Direct");
                        Check.Contains("exactly two preselected files", Ui<TextBlock>(window, "StatusDetail").Text, "exact two-file explanation");
                        Check.False(window.IsBusy || File.Exists(capture.Path), "third file rejection starts nothing");

                        // Two-file Direct review: both full paths and sizes in accessible text plus explicit same-connection guidance.
                        MainWindow.DirectReviewPeer unpaired = new MainWindow.DirectReviewPeer { Id = "oneplus-a", Name = "OnePlus 12", IsPaired = false, CanPair = true };
                        MainWindow.DirectReviewPeer paired = new MainWindow.DirectReviewPeer { Id = "oneplus-b", Name = "OnePlus 14", IsPaired = true, CanPair = true };
                        MainWindow.DirectReviewPeer[] peers = new MainWindow.DirectReviewPeer[] { unpaired, paired };
                        MainWindow.DirectReviewPeer[] pairedPeers = new MainWindow.DirectReviewPeer[] { paired };
                        RunDirectReview(window, "OnePlus 12", Pin, first, 4096, second, 2048, peers, pairedPeers, delegate(Window dialog) {
                            TextBlock details = FindDialogControl<TextBlock>(dialog, "DirectReviewDetails");
                            TextBlock guidance = FindDialogControl<TextBlock>(dialog, "DirectReviewTwoFileGuidance");
                            ListBox picker = FindDialogControl<ListBox>(dialog, "DirectReviewPeerPicker");
                            Button approve = FindDialogControl<Button>(dialog, "DirectReviewApproveButton");
                            CheckBox owner = FindDialogControl<CheckBox>(dialog, "DirectReviewOwnerOption");
                            Check.True(details != null && guidance != null && picker != null && approve != null && owner != null, "review controls present");
                            Check.Contains(first, details.Text, "first full path shown");
                            Check.Contains(second, details.Text, "second full path shown");
                            Check.Contains("4,096 bytes", details.Text, "first size shown");
                            Check.Contains("2,048 bytes", details.Text, "second size shown");
                            Check.Contains(first, AutomationProperties.GetName(details), "first full path in accessible name");
                            Check.Contains(second, AutomationProperties.GetName(details), "second full path in accessible name");
                            Check.Contains("same authenticated Wi-Fi Direct connection", guidance.Text, "same connection guidance explicit");
                            Check.Contains("Receive two files on one connection", guidance.Text, "phone setting named exactly");
                            Check.Contains("Receive two files on one connection", AutomationProperties.GetName(guidance), "guidance accessible text");
                            Check.Equal(2, picker.Items.Count, "both nearby phones listed");
                            picker.SelectedIndex = 0;
                            Check.Equal("Pair and send", approve.Content as string, "Pair and send label unchanged for unpaired phone");
                            picker.SelectedIndex = 1;
                            Check.Equal("Send", approve.Content as string, "Send label unchanged for paired phone");
                            owner.IsChecked = true;
                            Check.Equal(1, picker.Items.Count, "diagnostic owner lists only paired phone");
                            picker.SelectedIndex = 0;
                            Check.Equal("Advertise and send", approve.Content as string, "group owner approve label unchanged");
                            Check.True(FindDialogControl<CheckBox>(dialog, "DirectReviewRepairConsent") != null, "repair consent still present");
                            owner.IsChecked = false;
                            picker.SelectedIndex = 0;
                            Check.Equal("Pair and send", approve.Content as string, "normal unpaired label restored");
                        });

                        // Approving returns the selected peer without changing labels or starting a child.
                        MainWindow.DirectReviewChoice chosen = RunDirectReview(window, "OnePlus 12", Pin, first, 4096, second, 2048, peers, pairedPeers, delegate(Window dialog) {
                            ListBox picker = FindDialogControl<ListBox>(dialog, "DirectReviewPeerPicker");
                            Button approve = FindDialogControl<Button>(dialog, "DirectReviewApproveButton");
                            picker.SelectedIndex = 1;
                            Check.Equal("Send", approve.Content as string, "approved label remains Send");
                            Click(approve);
                        });
                        Check.True(chosen != null && chosen.Peer != null && chosen.Peer.Id == paired.Id && !chosen.GroupOwnerMode, "approved review returns exact peer");
                        Check.False(File.Exists(capture.Path), "review approval alone starts no child");

                        // Single-file Direct review keeps one path and no two-file guidance/labels.
                        RunDirectReview(window, "OnePlus 12", Pin, first, 4096, null, 0, peers, pairedPeers, delegate(Window dialog) {
                            TextBlock details = FindDialogControl<TextBlock>(dialog, "DirectReviewDetails");
                            Check.True(details != null && details.Text.Contains(first) && !details.Text.Contains(second), "single details only first file");
                            Check.True(FindDialogControl<TextBlock>(dialog, "DirectReviewTwoFileGuidance") == null, "single review has no two-file guidance");
                        });

                        // End-to-end fake CLI pair over a monitor-disabled Direct object: args, second-stage timing, CSV and route history.
                        string previousOverride = DirectSend.RecordDirectoryOverride;
                        DirectSend.RecordDirectoryOverride = timingDir;
                        try
                        {
                            var request = new TransferRequest { Kind = OperationKind.Send, Transport = TransportKind.Wifi,
                                LocalIp = "192.168.49.6", PeerIp = "192.168.49.1", Port = 45000, PeerPin = Pin,
                                Offline = true, OfflinePrefix = 24, DirectStream = true, DirectReuse = true, FilePath = first, ExtraFiles = new string[] { second } };
                            using (new EnvScope("FAKEFTX_SCENARIO", "send-direct-pair"))
                            {
                                RunFakeDirectTransfer(window, request, 4096, 2048, true);
                                Check.Contains("Verified", Ui<TextBlock>(window, "StatusTitle").Text, "pair verified title");
                                Check.Contains("2 files sent", Ui<TextBlock>(window, "StatusTitle").Text, "pair title counts both files");
                                string detail = Ui<TextBlock>(window, "StatusDetail").Text;
                                Check.Contains("first \u62a5\u544a.bin", detail, "first file in success detail");
                                Check.Contains("second.bin", detail, "second file in success detail");
                                string r1 = new string('1', 64) + ".fsreceipt";
                                string r2 = new string('2', 64) + ".fsreceipt";
                                Check.Contains(r1, detail, "first receipt in detail");
                                Check.Contains(r2, detail, "second receipt in detail");
                                Check.Contains("Second file:", detail, "second-file timing summary");
                                Check.Equal(r2, GetField(window, "_signedReceipt") as string, "pair success exports second/final receipt");
                                string captured = capture.ReadAll();
                                Check.Contains("scenario=send-direct-pair", captured, "pair scenario invoked");
                                Check.Contains("--direct-stream\u001f--direct-reuse\u001f--\u001f" + first + "\u001f" + second, captured, "CLI args pass reuse flag and both files");
                                string log = Path.Combine(timingDir, "direct-send-times.csv");
                                Check.True(File.Exists(log), "second-only timing CSV written");
                                string[] rows = File.ReadAllLines(log);
                                Check.Equal(1, rows.Length, "one CSV row for the pair");
                                string[] columns = rows[0].Split(',');
                                Check.Equal(12, columns.Length, "pair CSV has marker columns");
                                Check.Equal("2048", columns[1], "CSV logs second file bytes only");
                                double verifiedSeconds, markerSeconds, markerToPrep, progressRate;
                                Check.True(double.TryParse(columns[2], NumberStyles.Float, CultureInfo.InvariantCulture, out verifiedSeconds) && verifiedSeconds > 0.05, "CSV verified seconds are measured");
                                Check.True(double.TryParse(columns[9], NumberStyles.Float, CultureInfo.InvariantCulture, out progressRate) && progressRate > 0, "CSV keeps second progress MB/s");
                                Check.True(double.TryParse(columns[10], NumberStyles.Float, CultureInfo.InvariantCulture, out markerSeconds) && markerSeconds > 0, "CSV keeps precise marker stopwatch time");
                                Check.True(double.TryParse(columns[11], NumberStyles.Float, CultureInfo.InvariantCulture, out markerToPrep) && markerToPrep >= 0.05, "CSV keeps time from marker to second preparation");
                                Check.True(markerToPrep < 5.0 && verifiedSeconds < 15.0, "timing values bounded to the real flow");
                                Check.Equal(0, Directory.GetFiles(paths.AppDataRoot, "route-*.csv").Length, "pair success never contaminates single route history");
                            }

                            // A second failure after the verified first both keep the CSV at one row and display the first verified.
                            if (File.Exists(capture.Path)) File.Delete(capture.Path);
                            using (new EnvScope("FAKEFTX_SCENARIO", "send-direct-pair-fail-second"))
                            {
                                RunFakeDirectTransfer(window, request, 4096, 2048, false);
                                string title = Ui<TextBlock>(window, "StatusTitle").Text;
                                string detail = Ui<TextBlock>(window, "StatusDetail").Text;
                                Check.Contains("First file verified", title, "second failure title shows first verified");
                                Check.Contains("First file verified", detail, "second failure detail shows first verified");
                                Check.Contains("first \u62a5\u544a.bin", detail, "first file named on second failure");
                                Check.Contains(new string('1', 64) + ".fsreceipt", detail, "first receipt shown on second failure");
                                Check.Contains("Second file not verified", detail, "second failure honestly named");
                                Check.Equal(new string('1', 64) + ".fsreceipt", GetField(window, "_signedReceipt") as string, "first receipt remains exportable after second failure");
                            }
                            Check.Equal(1, File.ReadAllLines(Path.Combine(timingDir, "direct-send-times.csv")).Length, "failed second adds no timing row");
                            Check.Equal(0, Directory.GetFiles(paths.AppDataRoot, "route-*.csv").Length, "pair failure never contaminates single route history");
                        }
                        finally
                        {
                            DirectSend.RecordDirectoryOverride = previousOverride;
                        }
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void RunFakeDirectTransfer(MainWindow window, TransferRequest request, long firstLength, long secondLength, bool expectSuccess)
        {
            CancellationTokenSource cancel = new CancellationTokenSource();
            SetField(window, "_directSend", new DirectSend(false));
            SetField(window, "_directSendCancel", cancel);
            SetField(window, "_directLength", firstLength);
            SetField(window, "_directSecondLength", secondLength);
            Task task;
            try
            {
                task = (Task)InvokePrivate(window, "RunTransferAsync", request);
                Check.True(WaitFor(window, delegate { return task.IsCompleted; }, 15000), "fake direct transfer finished");
                task.GetAwaiter().GetResult();
                Check.Equal(expectSuccess ? StatusKind.Success : StatusKind.Error, LastStatusKind(window), "transfer result kind");
            }
            finally
            {
                SetField(window, "_directSend", null);
                SetField(window, "_directSendCancel", null);
                cancel.Dispose();
                Pump(window);
            }
        }

        private static StatusKind LastStatusKind(MainWindow window)
        {
            string title = Ui<TextBlock>(window, "StatusTitle").Text;
            if (title.Contains("Verified")) return StatusKind.Success;
            if (title.Contains("First file verified") || title.Contains("failed") || title.Contains("Could not") || title.Contains("not verified")) return StatusKind.Error;
            return StatusKind.Warning;
        }

        private static void ChooseFastestRoutesFlow()
        {
            using (TempDir temp = new TempDir("wpf-choose-fastest"))
            {
                // 10 GB determines Android-hosted Direct from the priors alone; SetLength allocates no payload up front.
                string file = Path.Combine(temp.Path, "archive.bin");
                using (FileStream sparse = File.Create(file)) sparse.SetLength(10000000000L);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                // No saved LAN address keeps the comparison on the two Direct roles with their priors.
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        ClickSimpleCard(window, pixel.Id);
                        Pump(window);
                        Check.Equal(pixel.Id, window.SelectedDeviceId, "saved phone selected for route selection");
                        Check.False(File.Exists(capture.Path), "nothing starts before estimating");

                        // No paired phone yet: Windows-hosting is visible, unchecked, unavailable, and clearly labeled.
                        window.DirectPairedAvailableOverride = delegate { return Task.FromResult(false); };
                        InspectChooseFastest(window, delegate(Window dialog) {
                            CheckBox android = FindDialogControl<CheckBox>(dialog, "ChooseFastestIncludeDirect");
                            CheckBox windowsHost = FindDialogControl<CheckBox>(dialog, "ChooseFastestIncludeWindowsDirect");
                            CheckBox fallback = FindDialogControl<CheckBox>(dialog, "ChooseFastestModelFallback");
                            TextBlock heading = FindDialogControl<TextBlock>(dialog, "ChooseFastestHeading");
                            TextBlock windowsEstimate = FindDialogControl<TextBlock>(dialog, "ChooseFastestWindowsEstimate");
                            TextBlock fallbackInfo = FindDialogControl<TextBlock>(dialog, "ChooseFastestFallbackInfo");
                            Button review = FindDialogControl<Button>(dialog, "ChooseFastestReviewButton");
                            Check.True(android != null && windowsHost != null && fallback != null && heading != null &&
                                windowsEstimate != null && fallbackInfo != null && review != null, "stable automation names present");
                            ScrollViewer scroll = FindDialogControl<ScrollViewer>(dialog, "ChooseFastestScroll");
                            Check.True(scroll != null && scroll.MaxHeight > 0 && scroll.MaxHeight <= Math.Max(170.0, SystemParameters.WorkArea.Height),
                                "body is scrollable within the work area while the footer stays outside the scroll region");
                            Check.True(android.IsEnabled && android.IsChecked == true, "Android-hosted Direct included by default");
                            Check.False(windowsHost.IsChecked == true, "Windows-hosting starts unchecked");
                            Check.False(windowsHost.IsEnabled, "Windows-hosting unavailable without a previously paired phone");
                            Check.Contains("40", windowsEstimate.Text, "conservative 40 s Windows setup prior shown");
                            Check.Contains("35", windowsEstimate.Text, "conservative 35 MB/s Windows rate prior shown");
                            Check.Contains("conservative cold-start estimate", windowsEstimate.Text, "cold-start label present");
                            Check.Contains("requires a previously paired phone", windowsEstimate.Text, "paired-phone requirement explained");
                            Check.Equal("Fastest estimate: Android-hosted Direct", heading.Text, "success times compared when sparse");
                            Check.Equal("Review Android-hosted Direct", review.Content as string, "review follows the success-time estimate");
                            Check.False(fallback.IsEnabled, "sparse data does not enable failure ranking");
                            Check.False(fallback.IsChecked == true, "fallback modeling starts off");
                            fallback.IsChecked = true; // Even forced programmatically, sparse data never switches to failure ranking.
                            Check.Equal("Fastest estimate: Android-hosted Direct", heading.Text, "sparse data ignores failure ranking");
                            Check.False(fallback.IsChecked == true, "sparse fallback option resets to off");
                        });
                        Check.False(File.Exists(capture.Path), "estimating never starts a child process");
                        Check.False(window.IsBusy || window.IsConfirmationOpen, "estimating never connects or opens review");

                        // Paired phone available: opt-in stays unchecked, and checking it alone starts nothing.
                        window.DirectPairedAvailableOverride = delegate { return Task.FromResult(true); };
                        InspectChooseFastest(window, delegate(Window dialog) {
                            CheckBox android = FindDialogControl<CheckBox>(dialog, "ChooseFastestIncludeDirect");
                            CheckBox windowsHost = FindDialogControl<CheckBox>(dialog, "ChooseFastestIncludeWindowsDirect");
                            CheckBox fallback = FindDialogControl<CheckBox>(dialog, "ChooseFastestModelFallback");
                            TextBlock heading = FindDialogControl<TextBlock>(dialog, "ChooseFastestHeading");
                            TextBlock windowsEstimate = FindDialogControl<TextBlock>(dialog, "ChooseFastestWindowsEstimate");
                            Button review = FindDialogControl<Button>(dialog, "ChooseFastestReviewButton");
                            Check.True(windowsHost.IsEnabled, "Windows-hosting available with a previously paired phone");
                            Check.False(windowsHost.IsChecked == true, "Windows-hosting still starts unchecked");
                            Check.Contains("excluded until you opt in", windowsEstimate.Text, "opt-in required and shown");
                            Check.Contains("conservative cold-start estimate", windowsEstimate.Text, "cold-start label remains visible");
                            Check.False(fallback.IsEnabled, "sparse data keeps failure ranking off after opt-in");
                            windowsHost.IsChecked = true; // Explicit opt-in only.
                            Check.Equal("Fastest estimate: Android-hosted Direct", heading.Text, "opt-in alone does not override faster estimates");
                            Check.False(File.Exists(capture.Path), "opting in starts no connection");
                            Check.False(window.IsBusy || window.IsConfirmationOpen, "opting in starts no transfer or review");
                            android.IsChecked = false;
                            Check.Equal("Fastest estimate: Windows-hosted Direct", heading.Text, "opted-in Windows route can be recommended");
                            Check.Equal("Review Windows-hosted Direct", review.Content as string, "review names the Windows-hosted route");
                            Check.False(fallback.IsEnabled, "one eligible route cannot model a fallback");
                            fallback.IsChecked = true;
                            Check.Equal("Fastest estimate: Windows-hosted Direct", heading.Text, "single eligible route stays on success time");
                            Check.False(fallback.IsChecked == true, "fallback option resets when unavailable");
                            Check.Contains("No automatic retry or fallback on another route", FindDialogControl<TextBlock>(dialog, "ChooseFastestInstructions").Text, "no automatic retry or fallback stated");
                        });
                        Check.False(File.Exists(capture.Path), "choosing and opting in still starts no child process");
                        Check.False(window.IsBusy || window.IsConfirmationOpen, "route selection never auto-connects");
                        Check.Equal(0, Directory.GetFiles(paths.AppDataRoot, "route-*.csv").Length, "estimating and opting in write no timing history");

                        // Reliable histories on both eligible Direct roles: fallback modeling becomes available but stays opt-in.
                        RouteHistory androidHistory = new RouteHistory(paths.AppDataRoot, Pin, ShareRoute.AndroidDirect);
                        RouteHistory windowsHistory = new RouteHistory(paths.AppDataRoot, Pin, ShareRoute.WindowsDirect);
                        for (int i = 0; i < 29; i++) androidHistory.RecordEstablished();
                        for (int i = 0; i < 29; i++) windowsHistory.RecordEstablished();
                        androidHistory.Record(new RouteEstimate(17, 58, 1));
                        windowsHistory.Record(new RouteEstimate(40, 35, 1));
                        window.DirectPairedAvailableOverride = delegate { return Task.FromResult(true); };
                        InspectChooseFastest(window, delegate(Window dialog) {
                            CheckBox windowsHost = FindDialogControl<CheckBox>(dialog, "ChooseFastestIncludeWindowsDirect");
                            CheckBox fallback = FindDialogControl<CheckBox>(dialog, "ChooseFastestModelFallback");
                            TextBlock heading = FindDialogControl<TextBlock>(dialog, "ChooseFastestHeading");
                            TextBlock fallbackInfo = FindDialogControl<TextBlock>(dialog, "ChooseFastestFallbackInfo");
                            windowsHost.IsChecked = true;
                            Check.True(fallback.IsEnabled, "reliable samples on every eligible route enable fallback modeling");
                            Check.False(fallback.IsChecked == true, "fallback modeling still waits for explicit user opt-in");
                            Check.Equal("Fastest estimate: Android-hosted Direct", heading.Text, "success time is compared until the user opts in");
                            fallback.IsChecked = true;
                            Check.Equal("Failure-adjusted estimate: Android-hosted Direct", heading.Text, "explicit opt-in uses failure-adjusted scores");
                            Check.Contains("Failure-adjusted scores", fallbackInfo.Text, "score explained");
                            Check.Contains("one fallback via Windows-hosted Direct", fallbackInfo.Text, "fastest other eligible success used as fallback");
                            Check.False(File.Exists(capture.Path), "failure-adjusted estimates never start a connection");
                            Check.False(window.IsBusy || window.IsConfirmationOpen, "failure-adjusted estimates never auto-fallback or retry");
                        });
                        Check.False(File.Exists(capture.Path), "closing the route dialog starts no child process");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void NearbySearchFlow()
        {
            using (TempDir temp = new TempDir("wpf-nearby"))
            {
                string file = Path.Combine(temp.Path, "clip.bin");
                File.WriteAllBytes(file, new byte[512]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                DeviceProfile kitchen = seed.RememberVerified("Kitchen phone", Pin2, "192.168.1.50");
                Check.True(seed.Save(), "seed saved");
                string beforeFile = File.ReadAllText(paths.DevicesFile);
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        window.NearbyMaskOverride = "255.255.255.0";
                        Check.Equal("Seen nearby", "Seen nearby", "sanity");
                        Check.Equal(0, window.NearbyHintCount, "no hints before an explicit search");
                        Check.False(File.Exists(capture.Path), "nothing run before clicking Find nearby");
                        Check.Equal("Saved", FindMetaText(FindSimpleCard(window, pixel.Id)), "card starts labelled Saved");
                        OpenMoreOptions(window);

                        Click(Ui<Button>(window, "FindNearbyButton"));
                        Check.True(WaitFor(window, delegate
                        {
                            string log = capture.ReadAll();
                            return !window.IsDiscovering && log.Contains("scenario=discover-nearby") && Ui<TextBlock>(window, "StatusTitle").Text.StartsWith("Nearby search finished", StringComparison.Ordinal);
                        }, 10000), "explicit nearby search finishes; status=" + Ui<TextBlock>(window, "StatusTitle").Text + " detail=" + Ui<TextBlock>(window, "StatusDetail").Text);
                        Pump(window);
                        string captured = capture.ReadAll();
                        Check.Contains("scenario=discover-nearby|env=<unset>|args=discover\u001f--nearby\u001f--bind\u001f192.168.1.10\u001f--timeout\u001f6", captured, "exact bounded discover command bound to this PC's private Wi-Fi IPv4, no progress env");
                        Check.Equal(1, captured.Split('\n').Count(line => line.StartsWith("scenario=", StringComparison.Ordinal) && line.Length > 0), "only the discovery child ran (no transfer, no autoconnect)");

                        // Only the known saved pin on this PC's private subnet is accepted.
                        Check.Equal(1, window.NearbyHintCount, "only the valid known-device hint is kept");
                        Check.Equal("Selected \u00b7 Ready nearby", FindMetaText(FindSimpleCard(window, kitchen.Id)), "selected matched saved phone card is labelled Selected and Ready nearby");
                        Check.Equal("Saved", FindMetaText(FindSimpleCard(window, pixel.Id)), "unmatched saved phone stays Saved");
                        string[] cardTexts = CollectTexts(Ui<StackPanel>(window, "DeviceCardsPanel"));
                        Check.False(cardTexts.Any(t => t.Contains("192.168.1.44") || t.Contains("192.168.1.50") || t.Contains("8.8.8.8")), "cards never show discovered addresses");
                        Check.False(File.Exists(paths.TrustStore), "nearby search never writes trust");
                        Check.Equal(beforeFile, File.ReadAllText(paths.DevicesFile), "nearby search never rewrites devices.json");
                        Check.Equal("192.168.1.50", window.DeviceStore.Find(kitchen.Id).Address, "saved address in memory unchanged; hint is separate and ephemeral");
                        Check.Contains("Kitchen phone is ready nearby", Ui<TextBlock>(window, "NearbyStatusText").Text, "nearby status promotes the ready phone by name");
                        Check.Contains("never saved", Ui<TextBlock>(window, "NearbyStatusText").Text, "status states hint is not persisted");

                        // No autoconnect: selection + review still required; review targets the refreshed address/port.
                        Check.Equal(0, window.DeviceStore.Devices.Count(d => d.Id == kitchen.Id && d.Address != "192.168.1.50"), "no device address rewritten");
                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        ClickSimpleCard(window, kitchen.Id);
                        Pump(window);
                        Check.Equal("Send to Kitchen phone", Ui<Button>(window, "PrimaryButton").Content as string, "primary ready to send to the nearby phone");
                        Check.False(File.Exists(capture.Path) && capture.ReadAll().Contains("--connect"), "tapping a seen-nearby phone never autoconnects");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "named primary sends directly using the fresh nearby hint");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "direct send to the nearby hint succeeds");
                        Pump(window);
                        string after = capture.ReadAll();
                        Check.Contains("scenario=send-quick|env=1|args=send\u001f--connect\u001f192.168.1.44:9555\u001f--bind\u001f192.168.1.10\u001f--peer\u001f" + Pin2 + "\u001f--tls", after, "transfer used the ephemeral hint target with TLS and saved pin");
                        Check.Equal(0, new DeviceStore(paths).Devices.Count(d => d.Address == "192.168.1.44"), "discovered address never persisted to devices.json");
                        Check.Equal("192.168.1.50", new DeviceStore(paths).Find(kitchen.Id).Address, "saved address still intact on disk");

                        // A new explicit search replaces hints; cancelling a hanging search clears them and stops cleanly.
                        using (new EnvScope("FAKEFTX_SCENARIO", "discover-hang"))
                        {
                            OpenMoreOptions(window);
                            Click(Ui<Button>(window, "FindNearbyButton"));
                            Check.True(WaitFor(window, delegate { return window.IsDiscovering; }, 4000), "second search running");
                            Check.Equal("Stop search", Ui<Button>(window, "CancelButton").Content as string, "bounded search offers an explicit stop");
                            Check.True(Ui<Button>(window, "CancelButton").IsVisible && !Ui<Button>(window, "PrimaryButton").IsVisible, "stop replaces primary while searching");
                            Check.Equal(0, window.NearbyHintCount, "new search clears old ephemeral hints immediately");
                            Click(Ui<Button>(window, "CancelButton"));
                            Check.True(WaitFor(window, delegate { return !window.IsDiscovering && Ui<TextBlock>(window, "StatusTitle").Text == "Nearby search stopped"; }, 6000), "search stops on request; status=" + Ui<TextBlock>(window, "StatusTitle").Text);
                            Pump(window);
                            Check.Equal(0, window.NearbyHintCount, "cancelled search leaves no hint");
                            Check.Equal("Selected \u00b7 Saved", FindMetaText(FindSimpleCard(window, kitchen.Id)), "selected card returns to Selected and Saved");
                            Check.False(Ui<StackPanel>(window, "AdvancedPanel").IsVisible, "nearby search never force-opens Advanced");
                        }
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static string FindMetaText(RadioButton card)
        {
            Grid layout = card.Content as Grid;
            if (layout == null || layout.Children.Count < 2) return string.Empty;
            StackPanel text = layout.Children[1] as StackPanel;
            if (text == null || text.Children.Count < 2) return string.Empty;
            TextBlock meta = text.Children[1] as TextBlock;
            return meta == null ? string.Empty : meta.Text ?? string.Empty;
        }

        private static void ReceiveConsentFlow()
        {
            // Accept: Wi-Fi visibility opt-in emits --advertise + mandatory --confirm-offer; saved sender name in dialog.
            using (TempDir temp = new TempDir("wpf-consent-accept"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile sender = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-multi-offer"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        ClickSimpleCard(window, sender.Id);
                        Pump(window);
                        Check.Equal("Choose a folder", Ui<Button>(window, "PrimaryButton").Content as string, "receive asks for a folder");
                        SetField(window, "_folderPath", folder);
                        InvokePrivate(window, "UpdateChooserState");
                        Pump(window);
                        Check.Equal("Receive from Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "simple receive primary");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").IsVisible ? Visibility.Visible : Visibility.Collapsed, "manual pin stays hidden behind simple view");

                        // Quiet receive review first (default: not advertised, still confirms offers).
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.Contains("not advertised", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "quiet receive is not advertised");
                        Check.Contains("Accept or Decline", Ui<TextBlock>(window, "ConfirmBehaviorValue").Text, "mandatory offer consent stated in review");
                        Check.NotContains("Advertised over mDNS", Ui<TextBlock>(window, "ConfirmBehaviorValue").Text, "no advertisement unless opted in");
                        window.DismissConfirmation();
                        Pump(window);

                        // Opt in to visibility explicitly.
                        Ui<CheckBox>(window, "VisibleCheckBox").IsChecked = true;
                        Pump(window);
                        Check.Equal(Visibility.Visible, Ui<CheckBox>(window, "VisibleCheckBox").IsChecked == true ? Visibility.Visible : Visibility.Collapsed, "visibility checkbox on");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.Contains("visible to nearby phones", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review states this receive is visible nearby");
                        Check.Contains("Advertised over mDNS", Ui<TextBlock>(window, "ConfirmBehaviorValue").Text, "review explains mDNS advertisement");
                        Click(Ui<Button>(window, "ConfirmApproveButton"));

                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled; }, 10000), "offer dialog shown for saved sender; title=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Pump(window);
                        Check.Equal("Accept file from Pixel 9?", Ui<TextBlock>(window, "OfferTitleText").Text, "matching local saved sender name shown without exposing the fingerprint");
                        Check.Equal("Pixel 9 \u00b7 saved sender", Ui<TextBlock>(window, "OfferFromValue").Text, "FROM row states saved sender");
                        Check.Equal("Quarterly Report 2026.pdf  (+2 more)", Ui<TextBlock>(window, "OfferFileValue").Text, "bounded sanitized basename + extra count");
                        Check.Equal("3 files \u00b7 10.0 GiB total", Ui<TextBlock>(window, "OfferSizeValue").Text, "real file count and total size");
                        Check.False(Ui<Button>(window, "OfferAcceptButton").IsDefault, "Accept never implicit");
                        Check.False(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form blocked behind offer dialog");
                        Check.False(window.IsDiscovering, "no paired-discovery state mixed in");
                        Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "PairOverlay").Visibility, "pair overlay never mixed with offer prompt");
                        Check.Equal("Connected \u00b7 Waiting for file", Ui<TextBlock>(window, "StatusTitle").Text, "offer arrives before any receiving progress");
                        Click(Ui<Button>(window, "OfferAcceptButton"));
                        List<UiSnapshot> snapshots = ObserveUntil(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000);
                        Check.Equal("File received \u2014 Verified", snapshots[snapshots.Count - 1].Title, "accepted offer ends verified");
                        Check.Contains("Quarterly Report 2026.pdf", snapshots[snapshots.Count - 1].Detail, "verified detail names the sanitized file");
                        Check.True(SawTitle(snapshots, t => t.StartsWith("Connected \u00b7 Receiving", StringComparison.Ordinal)), "receiving starts only after accept");
                        string captured = capture.ReadAll();
                        Check.Contains("env=1|args=receive\u001f--listen\u001f192.168.1.10:9440\u001f--out\u001f" + folder + "\u001f--collision\u001frename\u001f--advertise\u001f--name\u001fFastShare-PC\u001f--confirm-offer\u001f--peer\u001f" + Pin + "\u001f--tls", captured, "visible Wi-Fi receive emits --advertise --name FastShare-PC and mandatory --confirm-offer with saved pin");
                        Check.Equal(0, new DeviceStore(paths).Devices.Count(d => d.Name == "Pixel 9" && d.Pin != Pin), "no trust mutation during receive");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // Decline: fail closed with its own outcome, nothing saved, no verification.
            using (TempDir temp = new TempDir("wpf-consent-decline"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile sender = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-full-states"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        PrepareSimpleReceive(window, folder, sender.Id);
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen && Ui<Button>(window, "OfferDeclineButton").IsEnabled; }, 10000), "offer dialog for decline");
                        Click(Ui<Button>(window, "OfferDeclineButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "Offer declined"; }, 8000), "decline ends as Offer declined; title=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Pump(window);
                        Check.Contains("nothing was saved", Ui<TextBlock>(window, "StatusDetail").Text, "decline states nothing was saved");
                        Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "OfferOverlay").Visibility, "offer overlay hidden after decline");
                        Check.Equal(Visibility.Collapsed, Ui<ProgressBar>(window, "TransferProgress").Visibility, "no progress bar after decline");
                        Check.Equal(Visibility.Collapsed, Ui<Canvas>(window, "SuccessBurst").Visibility, "no celebration after decline");
                        Check.False(window.IsRememberOfferVisible, "no remember offer after decline");
                        Check.True(Directory.GetFiles(folder).Length == 0, "destination folder remains empty");
                        Check.True(Ui<Button>(window, "PrimaryButton").IsVisible, "UI usable again after decline");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // Timeout: automatic decline, fail closed.
            using (TempDir temp = new TempDir("wpf-consent-timeout"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile sender = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-full-states"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        window.OfferDecisionSecondsOverride = 0.3;
                        PrepareSimpleReceive(window, folder, sender.Id);
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen; }, 10000), "offer dialog appears for timeout");
                        Stopwatch timeoutWatch = Stopwatch.StartNew();
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "Offer expired"; }, 6000), "offer times out to Offer expired; title=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        timeoutWatch.Stop();
                        Pump(window);
                        Check.Contains("Nothing was saved", Ui<TextBlock>(window, "StatusDetail").Text, "timeout states nothing was saved");
                        Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "OfferOverlay").Visibility, "offer overlay hidden after timeout");
                        Check.False(window.IsRememberOfferVisible, "no remember offer after timeout");
                        Check.True(Directory.GetFiles(folder).Length == 0, "nothing received after timeout");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // Window close while the offer is pending fails closed (no accept, child stopped, bounded close).
            using (TempDir temp = new TempDir("wpf-consent-close"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile sender = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-full-states"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    bool closed = false;
                    try
                    {
                        PrepareSimpleReceive(window, folder, sender.Id);
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen; }, 10000), "offer pending before close");
                        Stopwatch closeWatch = Stopwatch.StartNew();
                        window.Close();
                        closed = true;
                        closeWatch.Stop();
                        Check.True(closeWatch.ElapsedMilliseconds < 5000, "close with pending offer is bounded; ms=" + closeWatch.ElapsedMilliseconds);
                        Check.False(window.IsOfferOpen, "pending offer cleared on close");
                        Check.True(Directory.GetFiles(folder).Length == 0, "closing while an offer is pending saves nothing");
                    }
                    finally
                    {
                        if (!closed) window.Close();
                    }
                }
            }
        }

        private static bool IsDescendantOf(DependencyObject node, DependencyObject ancestor)
        {
            while (node != null)
            {
                if (object.ReferenceEquals(node, ancestor)) return true;
                DependencyObject parent = VisualTreeHelper.GetParent(node);
                if (parent == null)
                {
                    FrameworkElement element = node as FrameworkElement;
                    if (element != null) parent = element.Parent;
                }
                node = parent;
            }
            return false;
        }

        private static DependencyObject HitTestVisual(FrameworkElement root, Point point)
        {
            HitTestResult result = VisualTreeHelper.HitTest(root, point);
            return result == null ? null : result.VisualHit;
        }

        private static bool HitTestHits(FrameworkElement root, FrameworkElement target)
        {
            if (target == null || !target.IsVisible || target.ActualWidth <= 0.0 || target.ActualHeight <= 0.0) return false;
            Point center = target.TranslatePoint(new Point(target.ActualWidth / 2.0, target.ActualHeight / 2.0), root);
            DependencyObject hit = HitTestVisual(root, center);
            return hit != null && IsDescendantOf(hit, target);
        }

        private static void AssertInsideHorizontal(FrameworkElement element, FrameworkElement ancestor, string message)
        {
            Rect bounds = BoundsIn(element, ancestor);
            Check.True(bounds.Left >= -1.0 && bounds.Right <= ancestor.ActualWidth + 1.0,
                message + "; left=" + bounds.Left.ToString("F1", CultureInfo.InvariantCulture) + " right=" + bounds.Right.ToString("F1", CultureInfo.InvariantCulture) + " ancestor=" + ancestor.ActualWidth.ToString("F1", CultureInfo.InvariantCulture));
        }

        private static void AssertPinnedOfferButtons(MainWindow window, FrameworkElement root, Border card, ScrollViewer scroll, Button accept, Button decline, string label)
        {
            Check.False(IsDescendantOf(accept, scroll), label + ": Accept lives outside the scrolling details");
            Check.False(IsDescendantOf(decline, scroll), label + ": Decline lives outside the scrolling details");
            Check.True(accept.IsVisible && decline.IsVisible && accept.IsEnabled && decline.IsEnabled, label + ": both offer buttons visible and enabled");
            Check.True(accept.ActualHeight >= 40.0 && decline.ActualHeight >= 40.0, label + ": offer buttons keep full height; " + accept.ActualHeight + "/" + decline.ActualHeight);
            Rect acceptBounds = BoundsIn(accept, root);
            Rect declineBounds = BoundsIn(decline, root);
            Rect cardBounds = BoundsIn(card, root);
            Rect scrollBounds = BoundsIn(scroll, root);
            Check.True(acceptBounds.Left >= -1.0 && acceptBounds.Right <= root.ActualWidth + 1.0 && acceptBounds.Top >= -1.0 && acceptBounds.Bottom <= root.ActualHeight + 1.0,
                label + ": Accept fully inside window; " + acceptBounds);
            Check.True(declineBounds.Left >= -1.0 && declineBounds.Right <= root.ActualWidth + 1.0 && declineBounds.Top >= -1.0 && declineBounds.Bottom <= root.ActualHeight + 1.0,
                label + ": Decline fully inside window; " + declineBounds);
            Check.True(acceptBounds.Left >= cardBounds.Left - 1.0 && acceptBounds.Right <= cardBounds.Right + 1.0 && acceptBounds.Top >= cardBounds.Top - 1.0 && acceptBounds.Bottom <= cardBounds.Bottom + 1.0,
                label + ": Accept fully inside the offer card; " + acceptBounds + " card=" + cardBounds);
            Check.True(declineBounds.Left >= cardBounds.Left - 1.0 && declineBounds.Right <= cardBounds.Right + 1.0 && declineBounds.Top >= cardBounds.Top - 1.0 && declineBounds.Bottom <= cardBounds.Bottom + 1.0,
                label + ": Decline fully inside the offer card; " + declineBounds + " card=" + cardBounds);
            Check.True(scrollBounds.Top >= cardBounds.Top - 1.0 && scrollBounds.Bottom <= acceptBounds.Top + 1.0 && scrollBounds.Bottom <= declineBounds.Top + 1.0,
                label + ": pinned footer sits below the details scroll viewport; scroll=" + scrollBounds + " accept=" + acceptBounds);
            Check.True(HitTestHits(root, accept) && HitTestHits(root, decline), label + ": both offer buttons are genuine hit-test targets");
            Point center = new Point(root.ActualWidth / 2.0, root.ActualHeight / 2.0);
            DependencyObject overlay = Ui<Grid>(window, "OfferOverlay");
            DependencyObject topHit = HitTestVisual(root, center);
            Check.True(topHit != null && IsDescendantOf(topHit, overlay), label + ": offer overlay sits on top of form and progress at window center; hit=" + (topHit == null ? "null" : topHit.GetType().Name));
        }

        private static bool ButtonsUnchanged(Button accept, Button decline, FrameworkElement root, Rect acceptBefore, Rect declineBefore)
        {
            Rect acceptAfter = BoundsIn(accept, root);
            Rect declineAfter = BoundsIn(decline, root);
            return Math.Abs(acceptAfter.Left - acceptBefore.Left) < 0.5 && Math.Abs(acceptAfter.Top - acceptBefore.Top) < 0.5
                && Math.Abs(declineAfter.Left - declineBefore.Left) < 0.5 && Math.Abs(declineAfter.Top - declineBefore.Top) < 0.5;
        }

        private static void SaveOfferPreview(MainWindow window, string fileName)
        {
            FrameworkElement root = window.RootVisual;
            window.UpdateLayout();
            int width = (int)Math.Round(root.ActualWidth);
            int height = (int)Math.Round(root.ActualHeight);
            Check.True(width > 600 && height > 400, fileName + " should render the whole window layout; " + width + "x" + height);
            RenderTargetBitmap bitmap = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
            bitmap.Render(root);
            PngBitmapEncoder encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(bitmap));
            string outPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, fileName);
            using (FileStream stream = new FileStream(outPath, FileMode.Create, FileAccess.Write, FileShare.None)) encoder.Save(stream);
            byte[] png = File.ReadAllBytes(outPath);
            Check.SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, png.Take(8), fileName + " PNG signature");
            Check.True(png.Length > 20000, fileName + " should contain substantive rendered UI; bytes=" + png.Length);
            int pngWidth = (png[16] << 24) | (png[17] << 16) | (png[18] << 8) | png[19];
            int pngHeight = (png[20] << 24) | (png[21] << 16) | (png[22] << 8) | png[23];
            Check.Equal(width, pngWidth, fileName + " width");
            Check.Equal(height, pngHeight, fileName + " height");
        }

        private static void IncomingOfferPresentationFlow()
        {
            using (TempDir temp = new TempDir("wpf-offer-presentation"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                string longSender = "Alexandra's Very Long Saved Phone Name (Galaxy S24 Ultra, Living Room)";
                DeviceProfile sender = seed.SavePairedPeer(longSender, Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                Check.True(longSender.Length > 60 && sender.Name.Length >= 55 && sender.Name.Length <= 60, "saved sender name is long and realistic; " + sender.Name.Length);
                string longLeaf = "Quarterly_Financial_Report_2026_Final_Approved_Long_File_Name_With_Extra_Details_For_The_Board_Meeting.pdf";
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-full-states"))
                using (new EnvScope("FAKEFTX_OFFER_PATH", "deeply/nested/fake/phone/folder/" + longLeaf))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        PrepareSimpleReceive(window, folder, sender.Id);
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled; }, 10000), "genuine FTX_OFFER opens the offer dialog; title=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Pump(window);

                        FrameworkElement root = window.RootVisual;
                        Grid offerOverlay = Ui<Grid>(window, "OfferOverlay");
                        Grid offlineOverlay = Ui<Grid>(window, "OfflineOverlay");
                        Grid pairOverlay = Ui<Grid>(window, "PairOverlay");
                        Border card = Ui<Border>(window, "OfferCard");
                        ScrollViewer scroll = Ui<ScrollViewer>(window, "OfferScroll");
                        Button accept = Ui<Button>(window, "OfferAcceptButton");
                        Button decline = Ui<Button>(window, "OfferDeclineButton");
                        TextBlock title = Ui<TextBlock>(window, "OfferTitleText");
                        TextBlock intro = Ui<TextBlock>(window, "OfferIntroText");
                        TextBlock from = Ui<TextBlock>(window, "OfferFromValue");
                        TextBlock file = Ui<TextBlock>(window, "OfferFileValue");
                        TextBlock size = Ui<TextBlock>(window, "OfferSizeValue");
                        TextBlock timeout = Ui<TextBlock>(window, "OfferTimeoutText");

                        // Both overlays must be direct children of Root, never trapped inside collapsed PairOverlay.
                        Check.True(object.ReferenceEquals(VisualTreeHelper.GetParent(offerOverlay), root), "OfferOverlay is a direct child of Root");
                        Check.True(object.ReferenceEquals(VisualTreeHelper.GetParent(offlineOverlay), root), "OfflineOverlay is a direct child of Root");
                        Check.Equal(Visibility.Collapsed, pairOverlay.Visibility, "PairOverlay stays collapsed and does not own the offer");
                        Check.Equal(Visibility.Visible, offerOverlay.Visibility, "offer overlay visible");
                        Check.True(offerOverlay.IsVisible, "offer overlay is genuinely visible (not hidden inside a collapsed ancestor)");
                        Check.True(offerOverlay.ActualWidth > 600.0 && offerOverlay.ActualHeight > 400.0, "offer overlay covers the window; " + offerOverlay.ActualWidth + "x" + offerOverlay.ActualHeight);
                        int offerZ = Panel.GetZIndex(offerOverlay);
                        foreach (string other in new string[] { "KeyOverlay", "ConfirmOverlay", "PairOverlay", "OfflineOverlay", "WiFiInfoLayer", "AppearanceLayer" })
                        {
                            Check.True(offerZ > Panel.GetZIndex(Ui<Grid>(window, other)), "offer overlay ZIndex sits above " + other);
                        }

                        // Fake saved phone data, bounded sanitization, countdown and deny-by-default controls.
                        Check.Equal("Accept file from " + sender.Name + "?", title.Text, "long saved sender name shown in the title");
                        Check.Equal(sender.Name + " \u00b7 saved sender", from.Text, "long sender shown in FROM row");
                        string expectedFile = FastShareValidation.SanitizeOfferFileName("deeply/nested/fake/phone/folder/" + longLeaf);
                        Check.Equal(expectedFile, file.Text, "long nested fake phone path is sanitized to its bounded basename");
                        Check.True(expectedFile.Length <= 80 && expectedFile.EndsWith("\u2026", StringComparison.Ordinal), "long filename is bounded with an ellipsis");
                        Check.Equal("1 file \u00b7 8.0 MiB", size.Text, "file size row");
                        Check.False(accept.IsDefault, "Accept is never the default button");
                        Check.False(decline.IsDefault, "Decline is never the default button");
                        Check.True(accept.IsEnabled && decline.IsEnabled, "both offer decisions are enabled");
                        Check.True(accept.IsVisible && decline.IsVisible, "both offer decisions are visible");

                        System.Text.RegularExpressions.Match countdown = System.Text.RegularExpressions.Regex.Match(timeout.Text, @"automatically in (\d+)s");
                        Check.True(countdown.Success, "countdown text present: " + timeout.Text);
                        int seconds = int.Parse(countdown.Groups[1].Value, CultureInfo.InvariantCulture);
                        Check.True(seconds >= 58 && seconds <= 60, "default offer countdown is 60s, not 20s; seen " + seconds);
                        Check.False(timeout.Text.Contains("in 20s"), "old 20s countdown is gone");

                        // 920x740: long sender and filename wrap within the card, buttons pinned and hit-testable.
                        Check.True(title.ActualHeight > 30.0, "long sender title wraps to multiple lines; h=" + title.ActualHeight);
                        Check.True(from.ActualHeight > 20.0, "long sender FROM value wraps; h=" + from.ActualHeight);
                        Check.True(file.ActualHeight > 20.0, "long sanitized filename wraps; h=" + file.ActualHeight);
                        Check.True(timeout.ActualHeight > 15.0, "timeout text wraps; h=" + timeout.ActualHeight);
                        AssertInsideHorizontal(title, card, "long title stays inside card");
                        AssertInsideHorizontal(intro, card, "intro stays inside card");
                        AssertInsideHorizontal(from, card, "FROM value stays inside card");
                        AssertInsideHorizontal(file, card, "FILE value stays inside card");
                        AssertInsideHorizontal(size, card, "SIZE value stays inside card");
                        AssertInsideHorizontal(timeout, card, "timeout text stays inside card");
                        AssertPinnedOfferButtons(window, root, card, scroll, accept, decline, "920x740");

                        // Render the genuine offer state with fake phone data for visual review.
                        SaveOfferPreview(window, "offer-preview.png");

                        // 640x420 small window: details scroll, Accept/Decline remain pinned, visible, unclipped and hit-testable.
                        Resize(window, 640, 420);
                        Pump(window);
                        Check.True(offerOverlay.IsVisible && offerOverlay.ActualHeight > 300.0, "offer remains visible in the small window; h=" + offerOverlay.ActualHeight);
                        Check.True(scroll.ScrollableHeight > 10.0, "long details overflow into the offer scroll region at 640x420; scrollable=" + scroll.ScrollableHeight);
                        AssertPinnedOfferButtons(window, root, card, scroll, accept, decline, "640x420");
                        AssertInsideHorizontal(title, card, "long title wraps inside the narrow card");
                        AssertInsideHorizontal(file, card, "long filename wraps inside the narrow card");
                        AssertInsideHorizontal(from, card, "long sender wraps inside the narrow card");
                        Check.True(title.ActualHeight > 30.0, "long title stays wrapped at 640x420; h=" + title.ActualHeight);
                        Rect acceptBefore = BoundsIn(accept, root);
                        Rect declineBefore = BoundsIn(decline, root);
                        scroll.ScrollToEnd();
                        Pump(window);
                        Check.True(scroll.VerticalOffset > 0.0, "offer details actually scrolled");
                        Check.True(ButtonsUnchanged(accept, decline, root, acceptBefore, declineBefore), "pinned buttons do not move when the details scroll");
                        Check.True(HitTestHits(root, accept) && HitTestHits(root, decline), "pinned buttons stay hit-testable after scrolling details to the end");
                        scroll.ScrollToHome();
                        Pump(window);
                        Check.True(HitTestHits(root, accept) && HitTestHits(root, decline), "pinned buttons stay hit-testable after scrolling details back to the top");

                        // Escape declines explicitly: no implicit acceptance, nothing saved, offscreen host undisturbed.
                        KeyEventArgs esc = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(window), 0, Key.Escape) { RoutedEvent = Keyboard.PreviewKeyDownEvent };
                        window.RaiseEvent(esc);
                        Pump(window);
                        Check.True(esc.Handled, "Escape is handled by the pending offer");
                        Check.False(window.IsOfferOpen, "Escape declines and closes the pending offer");
                        Check.Equal(Visibility.Collapsed, offerOverlay.Visibility, "offer overlay hidden after Escape decline");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "Offer declined"; }, 8000), "Escape decline ends as Offer declined; title=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Check.Contains("nothing was saved", Ui<TextBlock>(window, "StatusDetail").Text.ToLowerInvariant(), "decline states nothing was saved");
                        Check.True(Directory.GetFiles(folder).Length == 0, "Escape decline saves nothing");
                        Check.Equal(0, window.OfferWindowActivateAttempts, "offscreen test window is never activated");
                        Check.Equal(0, window.OfferWindowFlashAttempts, "offscreen test window is never flashed");
                        Check.False(window.Topmost, "offer never leaves Topmost set");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void IncomingOfferWindowRevealFlow()
        {
            using (TempDir temp = new TempDir("wpf-offer-reveal"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile sender = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-full-states"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        int activateCalls = 0, flashCalls = 0;
                        window.OfferActivateOverride = delegate { activateCalls++; return false; };
                        window.OfferFlashOverride = delegate { flashCalls++; return true; };
                        PrepareSimpleReceive(window, folder, sender.Id);

                        // 1. Offscreen test hosts (ShowInTaskbar=false) are never activated, restored or flashed.
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen && Ui<Button>(window, "OfferDeclineButton").IsEnabled; }, 10000), "first genuine offer opens");
                        Pump(window);
                        Check.Equal(0, activateCalls, "offscreen host not activated");
                        Check.Equal(0, flashCalls, "offscreen host not flashed");
                        Check.Equal(0, window.OfferWindowActivateAttempts, "no activation attempt recorded offscreen");
                        Check.Equal(0, window.OfferWindowFlashAttempts, "no flash attempt recorded offscreen");
                        Check.False(window.Topmost, "no persistent Topmost");
                        Click(Ui<Button>(window, "OfferDeclineButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "Offer declined"; }, 8000), "first offer declined");

                        // 2. Minimized real-looking main window: restore, one Activate attempt, flash when activation fails.
                        window.ShowInTaskbar = true;
                        window.WindowState = WindowState.Minimized;
                        Pump(window);
                        Check.Equal(WindowState.Minimized, window.WindowState, "window starts minimized");
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen && Ui<Button>(window, "OfferDeclineButton").IsEnabled; }, 10000), "second genuine offer opens");
                        Pump(window);
                        Check.Equal(WindowState.Normal, window.WindowState, "minimized main window restores for a genuine offer");
                        Check.Equal(1, activateCalls, "one Activate attempt for the genuine offer");
                        Check.Equal(1, flashCalls, "taskbar flashes once when activation fails");
                        Check.Equal(1, window.OfferWindowActivateAttempts, "exactly one activation attempt recorded");
                        Check.Equal(1, window.OfferWindowFlashAttempts, "exactly one flash attempt recorded");
                        Check.False(window.Topmost, "no persistent Topmost after flash fallback");
                        Check.True(HitTestHits(window.RootVisual, Ui<Button>(window, "OfferDeclineButton")), "pinned Decline is hit-testable after restore");
                        Click(Ui<Button>(window, "OfferDeclineButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "Offer declined"; }, 8000), "second offer declined");

                        // 3. Successful Activate: one attempt, no taskbar flash.
                        window.OfferActivateOverride = delegate { activateCalls++; return true; };
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled; }, 10000), "third genuine offer opens");
                        Pump(window);
                        Check.Equal(2, activateCalls, "one more Activate attempt for the third offer");
                        Check.Equal(1, flashCalls, "no taskbar flash when Activate succeeds");
                        Check.False(window.Topmost, "never Topmost");
                        Click(Ui<Button>(window, "OfferDeclineButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "Offer declined"; }, 8000), "third offer declined");
                        Check.Equal(0, Directory.GetFiles(folder).Length, "declined offers saved nothing");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void DropAndLaunchFlow()
        {
            using (TempDir temp = new TempDir("wpf-drop-launch"))
            {
                string file = Path.Combine(temp.Path, "Holiday video.mp4");
                string file2 = Path.Combine(temp.Path, "second.bin");
                File.WriteAllBytes(file, new byte[4096]);
                File.WriteAllBytes(file2, new byte[1024]);
                string folder = Path.Combine(temp.Path, "Folder");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ChooserEmptyPanel").Visibility, "empty drop panel shown on the empty Send chooser");
                        Check.Equal("Drop files here", Ui<TextBlock>(window, "EmptyTitleText").Text, "clear drop heading with no duplicate drop hint");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "DropCue").Visibility, "drop cue hidden at rest");
                        Check.True(Ui<Border>(window, "ChooserCard").AllowDrop, "Send chooser accepts drops");

                        DataObject goodData = new DataObject(DataFormats.FileDrop, new string[] { file });
                        Check.Equal(DragDropEffects.Copy, window.EvaluateDragPreview(goodData), "valid single local file drag offers Copy");
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "DropCue").Visibility, "subtle drop cue appears for one valid local file");
                        DataObject multiData = new DataObject(DataFormats.FileDrop, new string[] { file, file2 });
                        Check.Equal(DragDropEffects.Copy, window.EvaluateDragPreview(multiData), "multi-file drag accepted");
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "DropCue").Visibility, "cue shown for multiple files");
                        DataObject urlData = new DataObject(DataFormats.UnicodeText, "https://example.com/file.mp4");
                        Check.Equal(DragDropEffects.None, window.EvaluateDragPreview(urlData), "URL text drag refused");
                        DataObject uncData = new DataObject(DataFormats.FileDrop, new string[] { "\\\\server\\share\\file.bin" });
                        Check.Equal(DragDropEffects.None, window.EvaluateDragPreview(uncData), "network share drag refused");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "DropCue").Visibility, "cue hidden for network share");
                        Check.Equal(DragDropEffects.Copy, window.EvaluateDragPreview(goodData), "cue can appear again");
                        window.ClearDragPreview();
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "DropCue").Visibility, "cue hides on drag leave");
                        Check.True(GetField(window, "_filePath") == null, "drag hover never selects");

                        window.ApplyStartupArguments(new string[] { file });
                        Pump(window);
                        Check.Equal(file, GetField(window, "_filePath") as string, "launch argument selects the one local file");
                        Check.Equal("Holiday video.mp4", Ui<TextBlock>(window, "SelectedBaseNameText").Text, "selected hero shows the basename");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ChooserEmptyPanel").Visibility, "empty drop panel hidden once a file is selected");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "DropCue").Visibility, "cue stays hidden after drop");
                        Check.Equal("Choose a phone", Ui<Button>(window, "PrimaryButton").Content as string, "primary asks for a phone; nothing else");
                        Check.False(window.IsConfirmationOpen, "launch never opens review or approves");
                        Check.False(window.IsBusy, "launch never starts a process");
                        Check.False(File.Exists(capture.Path), "launch/drop starts no ftx.exe child");
                        Check.False(Directory.Exists(paths.AppDataRoot), "launch selects a file without creating storage/identity");

                        Check.False(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new[] { file, folder })), "mixed folder drop ignored");
                        Check.Equal(file, GetField(window, "_filePath") as string, "multi-file drop keeps existing selection");
                        Check.False(window.ApplyDrop(urlData), "URL text drop ignored");
                        Check.Equal(file, GetField(window, "_filePath") as string, "URL drop keeps existing selection");
                        Check.False(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { folder })), "folder drop ignored");
                        Check.Equal(file, GetField(window, "_filePath") as string, "folder drop keeps existing selection");
                        Check.False(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { "\\\\server\\share\\x.bin" })), "network share drop ignored");
                        Check.True(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { file2 })), "valid single drop accepted");
                        Check.Equal(file2, GetField(window, "_filePath") as string, "valid single drop selects that file");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ChooserEmptyPanel").Visibility, "empty drop panel hidden with selected dropped file");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "DropCue").Visibility, "cue hidden after drop");
                        Check.False(window.IsBusy || window.IsConfirmationOpen, "drop selects only, never sends or approves");
                        Check.False(File.Exists(capture.Path), "drop never spawned a child");

                        window.OpenKey();
                        Check.False(window.TryAcceptDroppedFile(file), "drop ignored while My key overlay is open");
                        Check.Equal(file2, GetField(window, "_filePath") as string, "selection unchanged under My key lock");
                        window.CloseKey();
                        // Two quoted positional startup paths are a validated preselection only.
                        window.ApplyStartupArguments(new string[] { file, file2 });
                        Pump(window);
                        Check.Equal(file, GetField(window, "_filePath") as string, "two-path launch keeps the first path");
                        string[] startedExtras = GetField(window, "_extraFiles") as string[];
                        Check.True(startedExtras != null && startedExtras.Length == 1 && startedExtras[0] == file2, "two-path launch stores exactly one extra file");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ChooserEmptyPanel").Visibility, "two files hide the empty drop panel");
                        Check.Contains("2 files", Ui<TextBlock>(window, "SelectedMetaText").Text, "two preselected files are shown");
                        Check.False(window.IsConfirmationOpen, "two-path launch never opens review");
                        Check.False(window.IsBusy, "two-path launch never starts a process or connection");
                        Check.False(File.Exists(capture.Path), "two-path launch starts no ftx.exe child");

                        window.OpenConfirmation(new TransferRequest { Kind = OperationKind.Send, LocalIp = "192.168.1.10", PeerIp = "192.168.1.50", Port = 9440, PeerPin = Pin, FilePath = file });
                        Check.False(window.TryAcceptDroppedFile(file), "drop ignored while confirmation overlay is open");
                        window.DismissConfirmation();
                        SetField(window, "_busy", true);
                        Check.False(window.TryAcceptDroppedFile(file), "drop ignored while busy");
                        SetField(window, "_busy", false);
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ChooserEmptyPanel").Visibility, "Receive empty chooser uses its own folder prompt");
                        Check.Equal("Choose a folder", Ui<TextBlock>(window, "EmptyTitleText").Text, "no Send drop prompt on Receive chooser");
                        Check.False(window.TryAcceptDroppedFile(file), "drop ignored in Receive mode");
                        Check.False(window.IsBusy, "still idle");
                    }
                    finally
                    {
                        window.Close();
                    }

                    string[][] invalidArgs = new string[][]
                    {
                        null, new string[0], new string[] { file, folder },
                        new string[] { file, file2, file }, new string[] { "https://example.com/a.bin" },
                        new string[] { "\\\\server\\share\\a.bin" }, new string[] { folder }, new string[] { "relative.bin" }, new string[] { Path.Combine(temp.Path, "missing.bin") },
                        new string[] { file, "relative.bin" }, new string[] { file, Path.Combine(temp.Path, "missing.bin") }
                    };
                    foreach (string[] argsValue in invalidArgs)
                    {
                        MainWindow empty = OpenWindow(new EnginePaths(Path.Combine(temp.Path, "Local-" + Guid.NewGuid().ToString("N"))), new StaticSuggester(null), SelfExe(), false, 920, 740);
                        try
                        {
                            empty.ApplyStartupArguments(argsValue);
                            Check.True(GetField(empty, "_filePath") == null, "unsafe or multi launch arguments are ignored");
                            Check.Equal(Visibility.Visible, Ui<StackPanel>(empty, "ChooserEmptyPanel").Visibility, "empty drop panel still visible when launch arg ignored");
                            Check.Equal("Drop files here", Ui<TextBlock>(empty, "EmptyTitleText").Text, "drop heading kept when launch arg ignored");
                            Check.False(empty.IsBusy || empty.IsConfirmationOpen, "ignored launch arg starts nothing");
                        }
                        finally
                        {
                            empty.Close();
                        }
                    }
                }
            }
        }

        private static void Resize(MainWindow window, double width, double height)
        {
            window.Width = width;
            window.Height = height;
            Pump(window);
        }

        private static Rect BoundsIn(FrameworkElement element, FrameworkElement ancestor)
        {
            return element.TransformToAncestor(ancestor).TransformBounds(new Rect(0, 0, element.ActualWidth, element.ActualHeight));
        }

        private static void FriendlyReviewFlow()
        {
            using (TempDir temp = new TempDir("wpf-friendly-review"))
            {
                string file = Path.Combine(temp.Path, "Holiday video 2026.mp4");
                File.WriteAllBytes(file, new byte[2048]);
                string folder = Path.Combine(temp.Path, "Shared Inbox");
                Directory.CreateDirectory(folder);
                // Guarded folder selection keeps the friendly review path (single regular files send directly now).
                string sendFolder = Path.Combine(temp.Path, "Shared Photos");
                Directory.CreateDirectory(sendFolder);
                File.WriteAllBytes(Path.Combine(sendFolder, "photo.jpg"), new byte[64]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        SetField(window, "_filePath", sendFolder);
                        SetField(window, "_sendFolder", true);
                        InvokePrivate(window, "UpdateChooserState");
                        ClickSimpleCard(window, pixel.Id);
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen && window.IsFriendlyConfirmation, "friendly review opens for the selected saved phone and folder");
                        FrameworkElement root = window.RootVisual;
                        ScrollViewer scroll = Ui<ScrollViewer>(window, "ConfirmScroll");
                        Check.Equal("Send to Pixel 9?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "headline names the saved phone");
                        Check.Contains("One file from this PC to Pixel 9.", Ui<TextBlock>(window, "ConfirmIntro").Text, "intro names the saved phone");
                        Check.True(Ui<Border>(window, "ConfirmFriendlyPanel").IsVisible, "friendly summary panel visible");
                        Check.Equal("FOLDER AND CONTENTS", Ui<TextBlock>(window, "ConfirmFriendlyKindText").Text, "folder label");
                        Check.Equal("Shared Photos", Ui<TextBlock>(window, "ConfirmFriendlyPrimaryText").Text, "selection basename front and center");
                        Check.Equal(sendFolder, Ui<TextBlock>(window, "ConfirmFriendlyPathText").Text, "full selection path shown in friendly panel");
                        Check.Equal(sendFolder, Ui<TextBlock>(window, "ConfirmFriendlyPrimaryText").ToolTip as string, "full path available as tooltip");
                        Check.Contains("Over Wi-Fi", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "transport front and center");
                        Check.Contains("Saved connection for Pixel 9", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "transport references the saved phone");
                        Check.Contains("Approve only if you meant to send this file to Pixel 9", Ui<TextBlock>(window, "ConfirmConsentText").Text, "explicit consent line");
                        Check.Contains("firewall", Ui<TextBlock>(window, "ConfirmNotice").Text, "notice still states no firewall changes");
                        string[] frontTexts = new string[]
                        {
                            Ui<TextBlock>(window, "ConfirmHeadline").Text, Ui<TextBlock>(window, "ConfirmIntro").Text,
                            Ui<TextBlock>(window, "ConfirmFriendlyPrimaryText").Text, Ui<TextBlock>(window, "ConfirmFriendlyPathText").Text,
                            Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, Ui<TextBlock>(window, "ConfirmConsentText").Text
                        };
                        Check.False(frontTexts.Any(t => t.Contains("192.168.1.77") || t.Contains("192.168.1.10") || t.Contains(Pin) || t.Contains("9440")), "friendly front shows no address, port, or fingerprint");

                        // Connection details collapsed but keyboard accessible before approval.
                        ToggleButton toggle = Ui<ToggleButton>(window, "ConfirmDetailsToggle");
                        Check.True(toggle.IsVisible && toggle.IsEnabled, "Connection details toggle visible before approval");
                        Check.True(toggle.Focusable && toggle.IsTabStop, "Connection details toggle is keyboard focusable and in tab order");
                        Check.Equal("Connection details", toggle.Content as string, "collapsed toggle label");
                        Check.Equal("Connection details", AutomationProperties.GetName(toggle), "toggle accessible name");
                        Check.Contains("addresses and the full fingerprint", AutomationProperties.GetHelpText(toggle), "toggle accessible help explains the disclosure");
                        Check.Equal(false, toggle.IsChecked == true, "details collapsed by default");
                        Check.False(Ui<StackPanel>(window, "ConfirmDetailsPanel").IsVisible, "connection details hidden by default");
                        Check.False(Ui<TextBlock>(window, "ConfirmAddressValue").IsVisible, "address hidden until details expand");
                        Check.False(Ui<TextBlock>(window, "ConfirmPinValue").IsVisible, "full fingerprint hidden until details expand");
                        Check.False(Ui<TextBlock>(window, "ConfirmPathValue").IsVisible, "technical path row hidden with details");
                        Check.False(Ui<Button>(window, "ConfirmApproveButton").IsDefault, "approve is never implicit");
                        Check.True(Ui<Button>(window, "ConfirmApproveButton").IsEnabled && Ui<Button>(window, "ConfirmCancelButton").IsEnabled, "approve and cancel available before expanding details");
                        Check.False(window.IsBusy, "opening review starts nothing");
                        Check.False(File.Exists(capture.Path), "no process started by review");

                        toggle.IsChecked = true;
                        Pump(window);
                        Check.True(Ui<StackPanel>(window, "ConfirmDetailsPanel").IsVisible, "details expand in place via the disclosure");
                        Check.Equal("Hide connection details", toggle.Content as string, "expanded toggle label");
                        Check.True(Ui<TextBlock>(window, "ConfirmAddressValue").IsVisible, "address visible once expanded");
                        Check.True(Ui<TextBlock>(window, "ConfirmPinValue").IsVisible, "fingerprint visible once expanded");
                        Check.Contains("192.168.1.77:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "saved target address shown in details");
                        Check.Contains("192.168.1.10", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "local bind shown in details");
                        Check.Equal(FastShareValidation.FormatPinRows(Pin), Ui<TextBlock>(window, "ConfirmPinValue").Text, "full two-row fingerprint shown in details");
                        Check.True(Ui<Button>(window, "ConfirmApproveButton").IsEnabled && !Ui<Button>(window, "ConfirmApproveButton").IsDefault, "approve remains explicit after expanding details");
                        Check.True(Ui<TextBlock>(window, "ConfirmPinValue").IsVisible && BoundsIn(Ui<TextBlock>(window, "ConfirmPinValue"), root).Width > 50, "details laid out in the scrollable card");
                        toggle.IsChecked = false;
                        Pump(window);
                        Check.False(Ui<StackPanel>(window, "ConfirmDetailsPanel").IsVisible, "details collapse again");
                        Check.Equal("Connection details", toggle.Content as string, "collapsed label restored");
                        Check.True(Ui<StackPanel>(window, "ConfirmDetailsPanel").Visibility == Visibility.Collapsed, "panel visibility collapsed state");
                        window.DismissConfirmation();
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "review dismissed without starting anything");

                        // 640x420: disclosure, full details, and both actions stay reachable by keyboard/scroll.
                        Resize(window, 640, 420);
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen && window.IsFriendlyConfirmation, "friendly review reopens at 640x420");
                        scroll = Ui<ScrollViewer>(window, "ConfirmScroll");
                        Check.True(scroll.ScrollableWidth < 1.0, "friendly review card has no horizontal overflow");
                        scroll.ScrollToHome();
                        Pump(window);
                        Check.True(Ui<ToggleButton>(window, "ConfirmDetailsToggle").IsVisible, "disclosure visible at top of small review");
                        Check.True(BoundsIn(Ui<ToggleButton>(window, "ConfirmDetailsToggle"), root).Bottom <= root.ActualHeight + 1.0, "disclosure reachable at 640x420");
                        toggle = Ui<ToggleButton>(window, "ConfirmDetailsToggle");
                        toggle.IsChecked = true;
                        Pump(window);
                        Ui<TextBlock>(window, "ConfirmPinValue").BringIntoView();
                        Pump(window);
                        Rect pinBounds = BoundsIn(Ui<TextBlock>(window, "ConfirmPinValue"), root);
                        Check.True(pinBounds.Top >= -1.0 && pinBounds.Bottom <= root.ActualHeight + 1.0, "expanded fingerprint reachable by scrolling at 640x420");
                        Button approve = Ui<Button>(window, "ConfirmApproveButton");
                        Button cancel = Ui<Button>(window, "ConfirmCancelButton");
                        approve.BringIntoView();
                        Pump(window);
                        Rect approveBounds = BoundsIn(approve, root);
                        Rect cancelBounds = BoundsIn(cancel, root);
                        Check.True(approveBounds.Top >= -1.0 && approveBounds.Bottom <= root.ActualHeight + 1.0 && approveBounds.Width >= 100.0, "approve reachable by scrolling at 640x420");
                        Check.True(cancelBounds.Top >= -1.0 && cancelBounds.Bottom <= root.ActualHeight + 1.0, "cancel reachable at 640x420");
                        Check.True(approveBounds.Left >= cancelBounds.Right - 0.5, "approve and cancel never overlap");
                        window.DismissConfirmation();
                        Resize(window, 920, 740);
                        Pump(window);

                        // Receive friendly review.
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        SetField(window, "_folderPath", folder);
                        InvokePrivate(window, "UpdateChooserState");
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.Equal("Receive from Pixel 9?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "receive headline names the saved sender");
                        Check.Equal("SAVE FOLDER", Ui<TextBlock>(window, "ConfirmFriendlyKindText").Text, "destination label");
                        Check.Equal("Shared Inbox", Ui<TextBlock>(window, "ConfirmFriendlyPrimaryText").Text, "destination basename front and center");
                        Check.Equal(folder, Ui<TextBlock>(window, "ConfirmFriendlyPathText").Text, "full destination path shown");
                        Check.Contains("Over Wi-Fi", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "receive transport shown");
                        Check.Contains("not advertised", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "quiet receive transport state");
                        Check.Contains("Accept or Decline", Ui<TextBlock>(window, "ConfirmConsentText").Text, "receive consent explains mandatory offers");
                        Check.False(Ui<StackPanel>(window, "ConfirmDetailsPanel").IsVisible, "receive details collapsed by default");
                        window.DismissConfirmation();
                        Ui<CheckBox>(window, "VisibleCheckBox").IsChecked = true;
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.Equal("Receive from Pixel 9?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "receive headline stays friendly when visible");
                        Check.Contains("visible to nearby phones", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "visible receive transport state shown up front");
                        Ui<ToggleButton>(window, "ConfirmDetailsToggle").IsChecked = true;
                        Pump(window);
                        Check.Contains("visible to nearby phones", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "technical details state the visibility opt-in");
                        Check.True(Ui<TextBlock>(window, "ConfirmAddressValue").IsVisible, "receive connection details available before approval");
                        window.DismissConfirmation();
                        Ui<CheckBox>(window, "VisibleCheckBox").IsChecked = false;
                        Pump(window);

                        // USB + saved phone, with Advanced open (legacy selected device pin).
                        window.SetAdvancedExpanded(true);
                        Pump(window);
                        Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                        Pump(window);
                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                        SetField(window, "_filePath", file);
                        SetField(window, "_sendFolder", false);
                        InvokePrivate(window, "UpdateChooserState");
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen && window.IsFriendlyConfirmation, "USB review is friendly for the saved phone");
                        Check.Equal("Send to Pixel 9?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "USB headline names the phone");
                        Check.Contains("Over USB cable", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "USB transport shown up front");
                        Check.Contains("loopback only, no Wi-Fi fallback", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "USB transport states loopback/no fallback");
                        Check.False(Ui<StackPanel>(window, "ConfirmDetailsPanel").IsVisible, "USB details collapsed by default");
                        Ui<ToggleButton>(window, "ConfirmDetailsToggle").IsChecked = true;
                        Pump(window);
                        Check.Contains("adb -d forward --no-rebind tcp:0 tcp:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "USB technical mapping in details");
                        Check.Equal(FastShareValidation.FormatPinRows(Pin), Ui<TextBlock>(window, "ConfirmPinValue").Text, "USB details show the full saved fingerprint");
                        window.DismissConfirmation();
                        Pump(window);
                        Check.False(File.Exists(capture.Path), "reviewing never ran adb or ftx");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // Manual Advanced flow: unchanged — full key and address always visible, no disclosure, original wording.
            using (TempDir temp = new TempDir("wpf-review-manual"))
            {
                string file = Path.Combine(temp.Path, "manual.bin");
                File.WriteAllBytes(file, new byte[64]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    // Manual pin intentionally equals a saved profile's pin: manual flow must still stay technical.
                    DeviceStore seed = window.DeviceStore;
                    DeviceProfile saved = seed.Add("Saved phone", Pin, "192.168.1.77", true);
                    Check.True(seed.Save(), "saved phone exists but is not selected");
                    PrepareManualSend(window, file, "192.168.1.50", "192.168.1.10");
                    Click(Ui<Button>(window, "PrimaryButton"));
                    Pump(window);
                    Check.True(window.IsConfirmationOpen && !window.IsFriendlyConfirmation, "manual Advanced review keeps the original technical layout");
                    Check.Equal("Send this file?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "manual headline unchanged");
                    Check.False(Ui<Border>(window, "ConfirmFriendlyPanel").IsVisible, "no friendly panel in manual flow");
                    Check.False(Ui<ToggleButton>(window, "ConfirmDetailsToggle").IsVisible, "no connection-details disclosure in manual flow");
                    Check.True(Ui<StackPanel>(window, "ConfirmDetailsPanel").IsVisible, "manual technical details always visible");
                    Check.True(Ui<TextBlock>(window, "ConfirmAddressValue").IsVisible, "manual address visible without expanding anything");
                    Check.True(Ui<TextBlock>(window, "ConfirmPinValue").IsVisible, "manual full fingerprint visible without expanding anything");
                    Check.Contains("192.168.1.50:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "manual target address");
                    Check.Equal(FastShareValidation.FormatPinRows(Pin), Ui<TextBlock>(window, "ConfirmPinValue").Text, "manual full key in two rows");
                    Check.Equal("manual.bin", System.IO.Path.GetFileName(file), "sanity");
                    window.DismissConfirmation();
                    Pump(window);
                }
                finally
                {
                    window.Close();
                }
            }
        }

        internal sealed class MockOfflineDetector : IOfflineWifiDetector
        {
            public bool Success;
            public OfflineWifiInfo Info;
            public string Reason = "No active private IPv4 Wi-Fi address was found. Join your phone network in Windows Wi-Fi, then choose Use this connection again.";
            public int Calls;

            public bool TryDetect(out OfflineWifiInfo info, out string reason)
            {
                Calls++;
                if (Success && Info != null)
                {
                    info = Info;
                    reason = null;
                    return true;
                }
                info = null;
                reason = Reason;
                return false;
            }

            public void Set(string localIp, int prefix, string gateway)
            {
                Success = true;
                Info = new OfflineWifiInfo
                {
                    LocalIp = localIp,
                    PrefixLength = prefix,
                    SubnetMask = FastShareValidation.PrefixToMask(prefix),
                    GatewayHint = gateway
                };
            }
        }

        private static void EnterOffline(MainWindow window, MockOfflineDetector detector)
        {
            OpenMoreOptions(window);
            Click(Ui<Button>(window, "NoRouterButton"));
            Pump(window);
            Check.True(window.IsOfflineDialogOpen, "Offline Wi-Fi dialog opens from No router?");
            Click(Ui<Button>(window, "OfflineUseButton"));
            Pump(window);
            Check.True(window.IsOfflineMode && !window.IsOfflineDialogOpen, "Use this connection activates Offline Wi-Fi; status=" + Ui<TextBlock>(window, "OfflineStatusText").Text);
        }

        private static void OfflineDialogAndStateFlow()
        {
            using (TempDir temp = new TempDir("wpf-offline-state"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    MockOfflineDetector detector = new MockOfflineDetector();
                    window.OfflineDetectorOverride = detector;
                    try
                    {
                        Button noRouter = Ui<Button>(window, "NoRouterButton");
                        Check.False(noRouter.IsVisible, "quiet No router? entry stays folded under More options by default");
                        OpenMoreOptions(window);
                        Check.True(noRouter.IsVisible && noRouter.IsEnabled, "quiet No router? entry visible under More options in normal Send");
                        Check.Equal("No router?", noRouter.Content as string, "quiet entry copy");
                        Check.True(noRouter.ActualHeight >= 30.0 && noRouter.ActualWidth >= 60.0, "quiet entry usable hit area");
                        Check.Equal("No router? Offline Wi-Fi", AutomationProperties.GetName(noRouter), "No router accessible name");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "OfflineBar").Visibility, "no active offline state at idle");
                        Check.False(window.IsOfflineMode, "offline mode off by default");
                        Check.False(window.IsOfflineDialogOpen, "offline dialog never auto-opens");
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.False(noRouter.IsVisible, "mode switch folds More options away again");
                        OpenMoreOptions(window);
                        Check.True(noRouter.IsVisible, "offline entry stays available under More options in Receive");
                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                        OpenMoreOptions(window);

                        Click(noRouter);
                        Pump(window);
                        Check.True(window.IsOfflineDialogOpen, "dialog opens only on explicit click");
                        Check.Equal(Visibility.Visible, Ui<Grid>(window, "OfflineOverlay").Visibility, "offline overlay visible");
                        Check.False(Ui<Button>(window, "OfflineUseButton").IsDefault, "Use this connection is never implicit");
                        Check.True(Ui<Button>(window, "OfflineUseButton").IsEnabled && Ui<Button>(window, "OfflineCloseButton").IsEnabled, "dialog actions enabled");
                        Check.False(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form interlocked behind offline dialog");
                        Check.Equal(0, detector.Calls, "opening the dialog performs no NIC detection or scanning");
                        string[] tutorial = CollectTexts(Ui<Border>(window, "OfflineCard"));
                        foreach (string needle in new string[] { "Offline Wi-Fi", "FastShare", "No router?", "Start", "Windows Wi-Fi flyout", "manually join", "Use this connection", "never joins", "never advertises or scans", "fresh QR code", "/8 to /30" })
                        {
                            Check.True(tutorial.Any(t => t.Contains(needle)), "tutorial explains: " + needle);
                        }
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "OfflineReadyPanel").Visibility, "no ready panel before detection");

                        // Failure: fail closed, stay in dialog, nothing activated or started.
                        Click(Ui<Button>(window, "OfflineUseButton"));
                        Pump(window);
                        Check.Equal(1, detector.Calls, "Use this connection runs detection once");
                        Check.True(window.IsOfflineDialogOpen, "dialog stays open when detection fails");
                        Check.False(window.IsOfflineMode, "offline mode not activated on failure");
                        Check.Equal(Visibility.Visible, Ui<TextBlock>(window, "OfflineStatusText").Visibility, "failure reason visible");
                        Check.Contains("No active private IPv4 Wi-Fi address", Ui<TextBlock>(window, "OfflineStatusText").Text, "curated failure reason shown");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "OfflineBar").Visibility, "no active state bar on failure");
                        Check.False(File.Exists(capture.Path), "no child process started by offline dialog");
                        Click(Ui<Button>(window, "OfflineCloseButton"));
                        Pump(window);
                        Check.False(window.IsOfflineDialogOpen, "Close dismisses the offline dialog");
                        Check.True(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form usable again");
                        Check.False(window.IsOfflineMode, "closing without Use never activates offline mode");

                        // Ambiguous/multiple gateway detection is the detector's fail-closed contract; UI shows its reason.
                        detector.Reason = "More than one on-link private gateway was reported on this Wi-Fi network, so no phone address hint can be trusted. Nothing was changed.";
                        Click(noRouter);
                        Pump(window);
                        Click(Ui<Button>(window, "OfflineUseButton"));
                        Pump(window);
                        Check.False(window.IsOfflineMode, "ambiguous gateway fails closed");
                        Check.Contains("More than one on-link private gateway", Ui<TextBlock>(window, "OfflineStatusText").Text, "ambiguous gateway reason shown");
                        detector.Reason = "No active private IPv4 Wi-Fi address was found.";

                        // Success: activate Offline Wi-Fi with visible state + Exit.
                        detector.Set("192.168.43.12", 24, "192.168.43.1");
                        Click(Ui<Button>(window, "OfflineUseButton"));
                        Pump(window);
                        Check.True(window.IsOfflineMode && !window.IsOfflineDialogOpen, "Use this connection activates offline mode and closes the dialog");
                        Check.Equal("192.168.43.12", window.OfflineInfo.LocalIp, "local offline IP adopted");
                        Check.Equal(24, window.OfflineInfo.PrefixLength, "offline prefix adopted");
                        Check.Equal("192.168.43.1", window.OfflineInfo.GatewayHint, "single on-link gateway kept only as hint");
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "OfflineBar").Visibility, "active Offline Wi-Fi bar visible");
                        Check.Equal("Offline Wi-Fi", Ui<TextBlock>(window, "OfflineBarTitle").Text, "active state label");
                        Check.Contains("192.168.43.12/24", Ui<TextBlock>(window, "OfflineBarDetail").Text, "active state shows local/subnet");
                        Check.Contains("hint 192.168.43.1", Ui<TextBlock>(window, "OfflineBarDetail").Text, "gateway described as a hint");
                        Check.Contains("saved TLS pin is still required", Ui<TextBlock>(window, "OfflineBarDetail").Text, "gateway hint never trusted for security");
                        Check.Equal("192.168.43.12", Ui<TextBox>(window, "LocalIpBox").Text, "Send local IP synchronized");
                        Check.Equal("192.168.43.12", Ui<TextBox>(window, "ListenIpBox").Text, "Receive local IP synchronized");
                        Check.Equal("192.168.43.12", Ui<TextBox>(window, "PairLocalIpBox").Text, "Pairing local IP synchronized");
                        Check.Equal(TransportKind.Wifi, window.CurrentTransport, "offline mode uses Wi-Fi only");
                        Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby hidden offline (no multicast scanning)");
                        Check.Contains("Offline Wi-Fi", FindMetaText(FindSimpleCard(window, pixel.Id)), "selected/visible phone card shows Offline Wi-Fi state with Saved");
                        Check.Contains("Saved", FindMetaText(FindSimpleCard(window, pixel.Id)), "device card still labelled Saved");
                        Check.True(Ui<ToggleButton>(window, "MoreOptionsToggleButton").IsVisible, "More options stays available offline for Advanced");
                        Check.False(Ui<Border>(window, "MoreOptionsPanel").IsVisible, "offline activation folds the shelf away");
                        OpenMoreOptions(window);
                        Check.True(Ui<Button>(window, "AdvancedToggleButton").IsVisible, "Advanced remains reachable offline");
                        Check.False(Ui<Button>(window, "NoRouterButton").IsVisible, "No router? hidden while Offline Wi-Fi is active");
                        Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby hidden offline (no multicast scanning)");
                        Check.False(Ui<Button>(window, "ChooseFastestButton").IsVisible, "Choose fastest hidden offline");
                        Check.False(Ui<Button>(window, "DirectSendButton").IsVisible, "Direct hidden offline");
                        CollapseMoreOptions(window);
                        Check.False(File.Exists(capture.Path), "activation alone starts no process");
                        Check.True(Ui<Button>(window, "OfflineExitButton").IsVisible && Ui<Button>(window, "OfflineExitButton").IsEnabled, "Exit control visible and enabled");
                        Check.Equal("Exit", Ui<Button>(window, "OfflineExitButton").Content as string, "Exit label");

                        // Receive: visibility/advertise is disabled offline.
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.False(Ui<StackPanel>(window, "VisibilityPanel").IsVisible, "visibility opt-in hidden offline");
                        Check.False(Ui<CheckBox>(window, "VisibleCheckBox").IsEnabled, "visibility checkbox disabled offline");
                        Check.Equal("Offline Wi-Fi", Ui<TextBlock>(window, "PhoneTipTitleText").Text, "phone tip title reflects offline state");
                        Check.Contains("Pick who may send on this network", Ui<TextBlock>(window, "SimpleHintText").Text, "offline Receive tip stays concise");
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "PhoneTipPanel").Visibility, "offline Receive keeps the compact tip because Receive nearby is hidden");
                        Check.False(Ui<CheckBox>(window, "UseZip").IsVisible, "ZIP option hidden on Receive offline");
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "OfflineBar").Visibility, "offline state stays visible in Receive");

                        // USB is blocked while offline; no transport auto-switch.
                        window.SetAdvancedExpanded(true);
                        Pump(window);
                        Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                        Pump(window);
                        Check.Equal(TransportKind.Wifi, window.CurrentTransport, "USB selection refused while Offline Wi-Fi is active");
                        Check.Equal("Offline Wi-Fi", Ui<TextBlock>(window, "StatusTitle").Text, "status explains why USB was refused");
                        Check.Contains("are not used while Offline Wi-Fi is active", Ui<TextBlock>(window, "StatusDetail").Text, "USB/Direct refusal detail");
                        window.SetAdvancedExpanded(false);
                        Pump(window);

                        // Exit: leaves offline mode, restores normal suggestion, touches nothing else.
                        Click(Ui<Button>(window, "OfflineExitButton"));
                        Pump(window);
                        Check.False(window.IsOfflineMode, "Exit leaves offline mode");
                        Check.True(window.OfflineInfo == null, "offline snapshot cleared on exit");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "OfflineBar").Visibility, "active state bar hidden after Exit");
                        Check.Equal("192.168.1.10", Ui<TextBox>(window, "LocalIpBox").Text, "normal .NET Wi-Fi suggestion restored after Exit");
                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                        Check.False(FindMetaText(FindSimpleCard(window, pixel.Id)).Contains("Offline Wi-Fi"), "device card returns to normal Saved label");
                        Check.True(Ui<ToggleButton>(window, "MoreOptionsToggleButton").IsVisible, "More options available again in normal LAN mode");
                        Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby stays folded by default in simple Send");
                        OpenMoreOptions(window);
                        Check.True(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby available again under More options in normal LAN mode");
                        Check.True(noRouter.IsVisible && noRouter.IsEnabled, "No router? available again after Exit");
                        Check.False(File.Exists(capture.Path), "offline dialog and Exit started no process");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void OfflineTransferFlow()
        {
            // A: gateway hint send + verification before review and before approval + no saved LAN use.
            using (TempDir temp = new TempDir("wpf-offline-gateway"))
            {
                string file = Path.Combine(temp.Path, "Offline clip.bin");
                File.WriteAllBytes(file, new byte[2048]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    MockOfflineDetector detector = new MockOfflineDetector();
                    detector.Set("192.168.43.12", 24, "192.168.43.1");
                    window.OfflineDetectorOverride = detector;
                    try
                    {
                        EnterOffline(window, detector);
                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        ClickSimpleCard(window, pixel.Id);
                        Pump(window);
                        Check.Equal("Send to Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "primary names the saved phone");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen && window.IsFriendlyConfirmation, "friendly offline review opens");
                        Check.Equal("Send to Pixel 9?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "friendly headline");
                        Check.Contains("Over Offline Wi-Fi", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "offline transport shown up front");
                        Check.Contains("/24", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "offline subnet shown up front");
                        Check.Contains("no advertisement", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "offline transport states no advertisement");
                        Check.False(Ui<StackPanel>(window, "ConfirmDetailsPanel").IsVisible, "connection details collapsed");
                        Check.False(File.Exists(capture.Path), "review starts nothing");
                        Ui<ToggleButton>(window, "ConfirmDetailsToggle").IsChecked = true;
                        Pump(window);
                        Check.Contains("192.168.43.1:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "gateway used only as the send address hint");
                        Check.Contains("192.168.43.12", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "local offline bind shown");
                        Check.Contains("--require-local-ip 192.168.43.12 --offline-prefix 24", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review names strict engine guard");
                        Check.Contains("rejects any peer outside this /24 subnet", Ui<TextBlock>(window, "ConfirmBehaviorValue").Text, "review states peer subnet rejection");
                        Check.NotContains("192.168.1.77", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "saved LAN address outside the offline subnet is never targeted");
                        Check.Contains("changes no Wi-Fi profile, VPN, route, or firewall setting", Ui<TextBlock>(window, "ConfirmNotice").Text, "offline notice states no network changes");
                        Click(Ui<Button>(window, "ConfirmApproveButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "gateway-hint offline send verifies");
                        Pump(window);
                        string captured = capture.ReadAll();
                        Check.Contains("send\u001f--connect\u001f192.168.43.1:9440\u001f--bind\u001f192.168.43.12\u001f--require-local-ip\u001f192.168.43.12\u001f--offline-prefix\u001f24\u001f--peer\u001f" + Pin + "\u001f--tls", captured, "ftx send carries pin, TLS, require-local-ip and offline-prefix");
                        Check.False(captured.Contains("192.168.1.77"), "saved LAN address never sent to ftx in offline mode");
                        Check.Equal("192.168.1.77", window.DeviceStore.Find(pixel.Id).Address, "offline send never rewrites the saved LAN address");
                        Check.Equal("192.168.1.77", new DeviceStore(paths).Find(pixel.Id).Address, "persisted saved LAN address untouched by offline hint");
                        Check.True(window.IsOfflineMode && Ui<Border>(window, "OfflineBar").Visibility == Visibility.Visible, "offline state remains active after transfer");

                        // Verify before review: NIC no longer matches -> fail closed, never auto-switch.
                        int sendsBefore = captured.Split('\n').Count(line => line.StartsWith("scenario=send", StringComparison.Ordinal));
                        detector.Success = false;
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "changed NIC blocks review");
                        Check.Equal("Offline Wi-Fi changed", Ui<TextBlock>(window, "StatusTitle").Text, "changed NIC reported");
                        Check.True(window.IsOfflineMode, "offline mode stays explicit; no automatic switch");
                        Check.True(Ui<Border>(window, "OfflineBar").IsVisible, "offline active state remains visible");
                        Check.Equal(sendsBefore, capture.ReadAll().Split('\n').Count(line => line.StartsWith("scenario=send", StringComparison.Ordinal)), "no process started when NIC changed");

                        // Verify before approval: subnet/local changed after review -> dismiss and fail closed.
                        detector.Set("192.168.43.12", 24, "192.168.43.1");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen, "review opens again once NIC matches");
                        detector.Set("192.168.43.99", 24, "192.168.43.1");
                        Click(Ui<Button>(window, "ConfirmApproveButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "approval dismissed when offline NIC changed after review");
                        Check.Equal("Offline Wi-Fi changed", Ui<TextBlock>(window, "StatusTitle").Text, "approval failure reported");
                        Check.Contains("fresh QR", Ui<TextBlock>(window, "StatusDetail").Text, "changed address advises fresh QR pairing");
                        Check.Equal(sendsBefore, capture.ReadAll().Split('\n').Count(line => line.StartsWith("scenario=send", StringComparison.Ordinal)), "no child started after failed approval verification");
                        Check.True(window.IsOfflineMode && Ui<Border>(window, "OfflineBar").IsVisible, "still offline active, never auto switched");

                        detector.Set("192.168.43.12", 24, "192.168.43.1");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen, "review reopens after NIC restored");
                        Click(Ui<Button>(window, "ConfirmApproveButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "verified after restored NIC");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // B: no gateway hint, saved LAN address outside subnet -> fail closed; Find nearby unavailable offline; fresh QR Pair phone exchanges address; offline receive never advertises.
            using (TempDir temp = new TempDir("wpf-offline-pair"))
            {
                string file = Path.Combine(temp.Path, "Offline file.bin");
                File.WriteAllBytes(file, new byte[2048]);
                string folder = Path.Combine(temp.Path, "Offline Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", FakeFtx.PairedPin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    MockOfflineDetector detector = new MockOfflineDetector();
                    detector.Set("192.168.43.12", 24, null);
                    window.OfflineDetectorOverride = detector;
                    try
                    {
                        EnterOffline(window, detector);
                        Check.True(window.OfflineInfo.GatewayHint == null, "no gateway hint available");
                        Check.Contains("no gateway hint", Ui<TextBlock>(window, "OfflineBarDetail").Text, "active state explains no gateway hint");
                        Check.Contains("Pair phone", Ui<TextBlock>(window, "OfflineBarDetail").Text, "active state points to fresh QR pairing");
                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        ClickSimpleCard(window, pixel.Id);
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "saved LAN address outside offline subnet blocks review");
                        Check.Equal("Phone address needed", Ui<TextBlock>(window, "StatusTitle").Text, "fail-closed title");
                        Check.Contains("Pair phone", Ui<TextBlock>(window, "StatusDetail").Text, "advises fresh QR Pair phone");
                        Check.Contains("fresh QR", Ui<TextBlock>(window, "StatusDetail").Text, "explains fresh QR address exchange");
                        Check.False(capture.ReadAll().Contains("--connect"), "no transfer child or saved LAN attempt");
                        Check.Equal("192.168.1.77", window.DeviceStore.Find(pixel.Id).Address, "saved LAN address unchanged");

                        // Find nearby is refused offline (no multicast scanning).
                        Task discoveryTask = window.RunNearbyDiscoveryAsync();
                        Check.True(WaitFor(window, delegate { return discoveryTask.IsCompleted; }, 3000), "offline discovery request returns immediately");
                        Check.Equal("Find nearby is unavailable offline", Ui<TextBlock>(window, "StatusTitle").Text, "Find nearby refused offline");
                        Check.Contains("Pair phone", Ui<TextBlock>(window, "StatusDetail").Text, "offline refusal points to fresh QR pairing");
                        Check.False(capture.ReadAll().Contains("discover"), "no discovery child started offline");

                        // Fresh QR Pair phone on active offline Wi-Fi exchanges the phone's current address.
                        using (new EnvScope("FAKEFTX_PAIR_PEER", "192.168.43.25:51888"))
                        {
                            window.SetAdvancedExpanded(true);
                            Pump(window);
                            Click(Ui<Button>(window, "PairPhoneButton"));
                            Check.True(WaitFor(window, delegate
                            {
                                return window.IsPairOpen && Ui<TextBlock>(window, "PairSasText").Text == "K7M2Q-9XW4P" && Ui<Button>(window, "PairConfirmButton").IsEnabled;
                            }, 12000), "offline pair invite reaches SAS; status=" + Ui<TextBlock>(window, "PairStatusText").Text + " error=" + Ui<TextBlock>(window, "PairErrorText").Text);
                            Check.Equal("192.168.43.12", Ui<TextBox>(window, "PairLocalIpBox").Text, "pairing uses the detected offline local IP");
                            string pairCapture = capture.ReadAll();
                            Check.Contains("scenario=pair-invite|env=<unset>|args=pair\u001finvite\u001f--bind\u001f192.168.43.12:0\u001f--host\u001f192.168.43.12", pairCapture, "offline QR pairing binds/advertises the offline Wi-Fi IP only");
                            Check.False(pairCapture.Contains("--yes"), "pairing still requires interactive SAS");
                            Click(Ui<Button>(window, "PairConfirmButton"));
                            Check.True(WaitFor(window, delegate { return !window.IsPairOpen && window.OfflineSessionHintCount == 1; }, 8000), "fresh offline QR pairing holds the in-subnet phone address in memory for this session");
                            Pump(window);
                            Check.Equal("192.168.1.77", window.DeviceStore.Find(pixel.Id).Address, "existing home LAN address preserved in memory");
                            Check.Equal("192.168.1.77", new DeviceStore(paths).Find(pixel.Id).Address, "devices.json home LAN address is NOT overwritten by offline re-pairing");
                            Check.Equal("192.168.1.77", Ui<TextBox>(window, "SavedDeviceAddressBox").Text, "Advanced still shows the saved home LAN address");
                            Check.Equal(FakeFtx.PairedPin, window.DeviceStore.Find(pixel.Id).Pin, "verified pin still saved");
                            Check.True(window.DeviceStore.Find(pixel.Id).Paired, "paired state still saved");
                            Check.Equal("Pixel 9", window.DeviceStore.Find(pixel.Id).Name, "verified name still saved");
                            Check.Equal(1, window.OfflineSessionHintCount, "offline peer address held by pin in memory only");
                        }

                        // Send now uses the in-subnet paired address with strict guard flags.
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen && window.IsFriendlyConfirmation, "review opens after fresh offline pairing");
                        Ui<ToggleButton>(window, "ConfirmDetailsToggle").IsChecked = true;
                        Pump(window);
                        Check.Contains("192.168.43.25:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "send targets the paired address inside the offline subnet");
                        Check.Contains("--require-local-ip 192.168.43.12 --offline-prefix 24", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "strict guard in review");
                        Click(Ui<Button>(window, "ConfirmApproveButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "offline send after fresh pairing verifies");
                        string sendCapture = capture.ReadAll();
                        Check.Contains("send\u001f--connect\u001f192.168.43.25:9440\u001f--bind\u001f192.168.43.12\u001f--require-local-ip\u001f192.168.43.12\u001f--offline-prefix\u001f24\u001f--peer\u001f" + FakeFtx.PairedPin + "\u001f--tls", sendCapture, "offline send uses pinned in-subnet address and strict guard");

                        // C: pairing detection retry after changed local address + offline receive (no advertise, offer consent).
                        detector.Success = false;
                        Click(Ui<Button>(window, "PairPhoneButton"));
                        Check.True(WaitFor(window, delegate
                        {
                            return window.IsPairOpen && Ui<TextBlock>(window, "PairErrorText").Visibility == Visibility.Visible && Ui<TextBlock>(window, "PairErrorText").Text.Contains("Pairing was not started");
                        }, 5000), "pairing fails closed when offline NIC detection fails");
                        Check.Equal("Offline Wi-Fi changed", Ui<TextBlock>(window, "PairStatusText").Text, "pairing failure title");
                        Check.Equal(1, capture.ReadAll().Split('\n').Count(line => line.StartsWith("scenario=pair-invite", StringComparison.Ordinal)), "no new pairing child when detection fails");
                        detector.Set("192.168.43.77", 24, "192.168.43.1");
                        using (new EnvScope("FAKEFTX_PAIR_PEER", "192.168.43.25:51888"))
                        {
                            Click(Ui<Button>(window, "PairStartButton"));
                            Check.True(WaitFor(window, delegate
                            {
                                return window.IsPairOpen && Ui<TextBlock>(window, "PairSasText").Text == "K7M2Q-9XW4P" && Ui<Button>(window, "PairConfirmButton").IsEnabled;
                            }, 12000), "Try again retries NIC detection and starts pairing on the freshly detected offline address; error=" + Ui<TextBlock>(window, "PairErrorText").Text);
                            Check.Equal("192.168.43.77", Ui<TextBox>(window, "PairLocalIpBox").Text, "pairing local address refreshed from detection retry");
                            Check.Contains("--bind\u001f192.168.43.77:0\u001f--host\u001f192.168.43.77", capture.ReadAll(), "pair invite uses the freshly detected offline address");
                            Click(Ui<Button>(window, "PairConfirmButton"));
                            Check.True(WaitFor(window, delegate { return !window.IsPairOpen; }, 8000), "pairing completes after detection retry");
                            Pump(window);
                        }
                        Check.Equal("192.168.43.77", window.OfflineInfo.LocalIp, "active offline snapshot refreshed by explicit pairing retry");
                        Check.Equal("192.168.43.77", Ui<TextBox>(window, "LocalIpBox").Text, "Send local IP updated");
                        Check.Contains("192.168.43.77/24", Ui<TextBlock>(window, "OfflineBarDetail").Text, "active state shows refreshed local/subnet");

                        // Verified session pairing hint is used ahead of the single gateway hint and is never persisted.
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen && window.IsFriendlyConfirmation, "offline send review opens after pairing retry");
                        Ui<ToggleButton>(window, "ConfirmDetailsToggle").IsChecked = true;
                        Pump(window);
                        Check.Contains("192.168.43.25:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "session paired offline address used ahead of the gateway hint");
                        Check.NotContains("192.168.43.1", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "gateway not targeted when a verified session pairing address exists");
                        Check.NotContains("192.168.1.77", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "home LAN address never used for offline send");
                        Check.False(window.IsBusy, "review alone starts nothing");
                        window.DismissConfirmation();
                        Pump(window);

                        // Offline receive: visibility disabled, no --advertise, strict guard, offer consent still mandatory.
                        using (new EnvScope("FAKEFTX_SCENARIO", "receive-full-states"))
                        {
                            window.SelectMode(OperationKind.Receive);
                            Pump(window);
                            Check.False(Ui<StackPanel>(window, "VisibilityPanel").IsVisible, "visibility opt-in hidden during offline receive");
                            Check.False(Ui<CheckBox>(window, "VisibleCheckBox").IsEnabled, "visibility checkbox disabled during offline receive");
                            Check.Equal(pixel.Id, window.SelectedDeviceId, "saved sender selection persists");
                            SetField(window, "_folderPath", folder);
                            InvokePrivate(window, "UpdateChooserState");
                            Pump(window);
                            Click(Ui<Button>(window, "PrimaryButton"));
                            Pump(window);
                            Check.True(window.IsConfirmationOpen && window.IsFriendlyConfirmation, "friendly offline receive review");
                            Check.Equal("Receive from Pixel 9?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "friendly receive headline");
                            Check.Contains("Over Offline Wi-Fi", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "offline receive transport up front");
                            Check.Contains("/24", Ui<TextBlock>(window, "ConfirmFriendlyTransportText").Text, "offline receive subnet up front");
                            Check.Contains("Accept or Decline", Ui<TextBlock>(window, "ConfirmConsentText").Text, "offer consent still mandatory offline");
                            Ui<ToggleButton>(window, "ConfirmDetailsToggle").IsChecked = true;
                            Pump(window);
                            Check.Contains("192.168.43.77:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "offline receive listens on refreshed local IP");
                            Check.Contains("not advertised", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "offline receive not advertised");
                            Check.Contains("--require-local-ip 192.168.43.77 --offline-prefix 24", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "offline receive review names strict guard");
                            Check.Contains("Offline Wi-Fi only", Ui<TextBlock>(window, "ConfirmBehaviorValue").Text, "receive behavior states offline-only subnet enforcement");
                            Click(Ui<Button>(window, "ConfirmApproveButton"));
                            Check.True(WaitFor(window, delegate { return window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled; }, 10000), "offline receive still asks for explicit offer consent");
                            Check.Equal("Accept file from Pixel 9?", Ui<TextBlock>(window, "OfferTitleText").Text, "offer shows saved sender name offline");
                            Click(Ui<Button>(window, "OfferAcceptButton"));
                            List<UiSnapshot> snapshots = ObserveUntil(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000);
                            Check.Equal("File received \u2014 Verified", snapshots[snapshots.Count - 1].Title, "offline receive verifies after explicit accept");
                            string all = capture.ReadAll();
                            string receiveLine = all.Split('\n').FirstOrDefault(line => line.Contains("args=receive\u001f")) ?? string.Empty;
                            Check.Contains("receive\u001f--listen\u001f192.168.43.77:9440\u001f--out\u001f" + folder + "\u001f--collision\u001frename\u001f--confirm-offer\u001f--require-local-ip\u001f192.168.43.77\u001f--offline-prefix\u001f24\u001f--peer\u001f" + FakeFtx.PairedPin + "\u001f--tls", receiveLine, "offline receive args: listen offline IP, confirm-offer, strict guard, TLS/pin");
                            Check.False(receiveLine.Contains("--advertise"), "offline receive never emits --advertise");
                            Check.True(window.IsOfflineMode && Ui<Border>(window, "OfflineBar").Visibility == Visibility.Visible, "offline state still active after receive");
                        }

                        // Exit clears session hints and restores the original saved home LAN address for normal LAN review.
                        Check.Equal(1, window.OfflineSessionHintCount, "session pairing hint still held before Exit");
                        Click(Ui<Button>(window, "OfflineExitButton"));
                        Pump(window);
                        Check.False(window.IsOfflineMode, "Exit leaves offline mode");
                        Check.Equal(0, window.OfflineSessionHintCount, "offline session pairing hints cleared on Exit");
                        Check.Equal("192.168.1.77", new DeviceStore(paths).Find(pixel.Id).Address, "devices.json home LAN address intact after Exit");
                        Check.Equal("192.168.1.77", Ui<TextBox>(window, "SavedDeviceAddressBox").Text, "Advanced shows the original home LAN address after Exit");
                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                        // Advanced is still open from fresh QR pairing: it keeps the guarded review path.
                        Check.True(window.AdvancedExpanded, "Advanced remains open after offline pairing");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen, "Advanced normal LAN review opens after Exit");
                        Check.Contains("192.168.1.77:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "normal LAN review targets the restored home LAN address");
                        Check.NotContains("--offline-prefix", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "offline guard flags gone after Exit");
                        window.DismissConfirmation();
                        Pump(window);
                        // Back in the simple view the same saved phone and file send directly from the named primary.
                        window.SetAdvancedExpanded(false);
                        Pump(window);
                        Check.Equal("Send to Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "simple primary names the restored saved phone");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "normal simple LAN Send to the restored saved address sends directly after Exit");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "normal LAN direct send verifies after Exit");
                        Pump(window);
                        string normalSendLine = capture.ReadAll().Split('\n').FirstOrDefault(line => line.Contains("--connect\u001f192.168.1.77:9440")) ?? string.Empty;
                        Check.Contains("args=send\u001f--connect\u001f192.168.1.77:9440\u001f--bind\u001f192.168.1.10\u001f--peer\u001f" + FakeFtx.PairedPin + "\u001f--tls", normalSendLine, "normal LAN send targets the restored home LAN address with TLS and no offline guard");
                        Check.NotContains("--offline-prefix", normalSendLine, "offline guard flags gone after Exit");
                        Check.NotContains("--require-local-ip", normalSendLine, "offline local guard gone after Exit");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // D: new offline-only pairing saves an empty address; session hint works without a gateway; network change clears it; Remember never persists offline addresses.
            using (TempDir temp = new TempDir("wpf-offline-session"))
            {
                string file = Path.Combine(temp.Path, "Session file.bin");
                File.WriteAllBytes(file, new byte[1024]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    MockOfflineDetector detector = new MockOfflineDetector();
                    detector.Set("192.168.43.12", 24, null);
                    window.OfflineDetectorOverride = detector;
                    try
                    {
                        EnterOffline(window, detector);
                        using (new EnvScope("FAKEFTX_PAIR_PEER", "192.168.43.30:51888"))
                        {
                            Click(Ui<Button>(window, "PairPhoneEmptyButton"));
                            Check.True(WaitFor(window, delegate
                            {
                                return window.IsPairOpen && Ui<TextBlock>(window, "PairSasText").Text == "K7M2Q-9XW4P" && Ui<Button>(window, "PairConfirmButton").IsEnabled;
                            }, 12000), "offline-only pairing reaches SAS; error=" + Ui<TextBlock>(window, "PairErrorText").Text);
                            Click(Ui<Button>(window, "PairConfirmButton"));
                            Check.True(WaitFor(window, delegate { return !window.IsPairOpen && window.DeviceStore.Devices.Count == 1; }, 8000), "offline-only pairing completes");
                            Pump(window);
                        }
                        DeviceProfile device = window.DeviceStore.Devices[0];
                        Check.Equal("Pixel 9", device.Name, "offline-only pairing saves verified name");
                        Check.Equal(FakeFtx.PairedPin, device.Pin, "offline-only pairing saves verified pin");
                        Check.True(device.Paired, "offline-only pairing saves paired state");
                        Check.Equal("", device.Address, "new offline-only pairing saves an EMPTY address, not the offline peer address");
                        Check.Equal("", new DeviceStore(paths).FindByPin(FakeFtx.PairedPin).Address, "devices.json has empty address for the new offline-only device");
                        Check.Equal("", Ui<TextBox>(window, "SavedDeviceAddressBox").Text, "Advanced shows no persisted address");
                        Check.Equal(1, window.OfflineSessionHintCount, "verified in-subnet offline peer address held by pin in memory for this session");
                        Check.Contains("kept only for this offline session", Ui<TextBlock>(window, "StatusDetail").Text, "paired status explains the session-only offline address");

                        // No gateway: session pairing address works for send review.
                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        ClickSimpleCard(window, device.Id);
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen && window.IsFriendlyConfirmation, "no-gateway offline send review opens via session pairing address");
                        Ui<ToggleButton>(window, "ConfirmDetailsToggle").IsChecked = true;
                        Pump(window);
                        Check.Contains("192.168.43.30:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "session paired address used as send target without a gateway");
                        Check.Contains("--require-local-ip 192.168.43.12 --offline-prefix 24", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "strict guard still present");
                        window.DismissConfirmation();
                        Pump(window);

                        // Network change clears the in-memory session hint and fails closed.
                        detector.Set("192.168.43.99", 24, null);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "network change blocks review");
                        Check.Equal("Offline Wi-Fi changed", Ui<TextBlock>(window, "StatusTitle").Text, "network change reported");
                        Check.Equal(0, window.OfflineSessionHintCount, "offline session hints cleared on network change");
                        Check.Equal("", new DeviceStore(paths).FindByPin(FakeFtx.PairedPin).Address, "network change still never writes an offline address");

                        // Manual offline transfer completion: Remember must not persist the offline peer address.
                        detector.Set("192.168.43.12", 24, null);
                        window.SetAdvancedExpanded(true);
                        Pump(window);
                        ClickDeviceChip(window, null);
                        Pump(window);
                        Ui<TextBox>(window, "PeerIpBox").Text = "192.168.43.30";
                        Check.True(window.ApplyPastedFingerprint(Pin), "manual pin for offline manual transfer");
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen && !window.IsFriendlyConfirmation, "manual offline review opens");
                        Check.Equal("Send this file over Offline Wi-Fi?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "manual offline review headline");
                        Check.Contains("--require-local-ip 192.168.43.12 --offline-prefix 24", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "manual offline review names strict guard");
                        Click(Ui<Button>(window, "ConfirmApproveButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "manual offline transfer verifies");
                        Pump(window);
                        Check.Contains("send\u001f--connect\u001f192.168.43.30:9440\u001f--bind\u001f192.168.43.12\u001f--require-local-ip\u001f192.168.43.12\u001f--offline-prefix\u001f24", capture.ReadAll(), "manual offline send carried strict guard");
                        Check.True(window.IsRememberOfferVisible, "verified manual offline transfer offers Remember");
                        Check.NotContains("192.168.43", Ui<TextBlock>(window, "RememberDetailText").Text, "Remember offer never mentions/persists the offline address");
                        Check.Equal("Phone", Ui<TextBox>(window, "RememberNameBox").Text, "default name has no offline address");
                        Ui<TextBox>(window, "RememberNameBox").Text = "Offline manual phone";
                        Click(Ui<Button>(window, "RememberSaveButton"));
                        Check.True(WaitFor(window, delegate { return window.DeviceStore.Devices.Count == 2 && !window.IsRememberOfferVisible; }, 5000), "Remember saves the verified device");
                        Pump(window);
                        DeviceProfile remembered = window.DeviceStore.FindByPin(Pin);
                        Check.True(remembered != null, "remembered device present");
                        Check.Equal("Offline manual phone", remembered.Name, "remembered name");
                        Check.Equal("", remembered.Address, "Remember after offline completion saves an EMPTY address (no offline address persisted)");
                        Check.Equal("", new DeviceStore(paths).FindByPin(Pin).Address, "devices.json remembered device has empty address");
                        Check.Equal(0, window.OfflineSessionHintCount, "network change cleared the earlier QR session hint and Remember/transfer completion never re-adds or persists an offline address");

                        // Exit leaves session state clean; persistent state stays address-free/unchanged.
                        Click(Ui<Button>(window, "OfflineExitButton"));
                        Pump(window);
                        Check.Equal(0, window.OfflineSessionHintCount, "Exit clears remaining session hints");
                        Check.False(window.IsOfflineMode, "offline mode off after Exit");
                        Check.Equal("", new DeviceStore(paths).FindByPin(FakeFtx.PairedPin).Address, "offline-only device still has empty address on disk");
                        Check.Equal("", new DeviceStore(paths).FindByPin(Pin).Address, "remembered offline device still has empty address on disk");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void PreviewLayout(MainWindow window)
        {
            FrameworkElement root = window.RootVisual;
            root.Measure(new Size(920, 740));
            root.Arrange(new Rect(0, 0, 920, 740));
            root.UpdateLayout();
        }

        private static void SavePreview(MainWindow window, string fileName)
        {
            FrameworkElement root = window.RootVisual;
            PreviewLayout(window);
            PreviewLayout(window);
            RenderTargetBitmap bitmap = new RenderTargetBitmap(920, 740, 96, 96, PixelFormats.Pbgra32);
            bitmap.Render(root);
            PngBitmapEncoder encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(bitmap));
            string outPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, fileName);
            using (FileStream stream = new FileStream(outPath, FileMode.Create, FileAccess.Write, FileShare.None)) encoder.Save(stream);
            byte[] png = File.ReadAllBytes(outPath);
            Check.SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, png.Take(8), fileName + " PNG signature");
            Check.True(png.Length > 20000, fileName + " should contain substantive rendered UI; bytes=" + png.Length);
        }

        private static MainWindow CreatePreviewWindow(EnginePaths paths, string suggestion)
        {
            EnsureApplication();
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
            MainWindow window = new MainWindow(paths, new StaticSuggester(suggestion));
            window.WiFiBandDetectorOverride = new StubWiFiBandDetector();
            Task wifiRefresh = window.RefreshWiFiBandAsync();
            wifiRefresh.GetAwaiter().GetResult();
            window.AnimationsOverride = false;
            window.FitToWorkAreaOnShow = false;
            window.EnginePathOverride = SelfExe();
            return window;
        }

        private static void TransferSceneAndPreviewsFlow()
        {
            // 1. Motion state machine: packet travel only during real payload; paused on stall; reduced motion static; hidden stops timer.
            TransferScene scene = new TransferScene();
            scene.Width = 204;
            scene.Height = 56;
            try
            {
                Check.Equal(TransferSceneMode.Hidden, scene.Mode, "scene starts hidden");
                Check.False(scene.TimerRunning || scene.HasPayload || scene.IsPacketAnimating, "no idle timer or packets");
                scene.ReducedMotion = false;
                scene.SetWaiting(false);
                Check.Equal(TransferSceneMode.Waiting, scene.Mode, "waiting state before payload");
                Check.True(scene.TimerRunning, "waiting pulse uses bounded timer");
                Check.False(scene.HasPayload || scene.IsPacketAnimating, "waiting never draws packet travel before payload");
                double pulse0 = scene.PulseValue;
                scene.StepForTests(0.1);
                Check.True(scene.PulseValue > pulse0, "waiting pulse advances subtly");
                Check.Equal(0.0, scene.Phase, "no packet phase advance before payload");
                Check.Equal(Visibility.Collapsed, scene.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible, "waiting shows scene visibility");

                scene.SetActive(false, false);
                Check.Equal(TransferSceneMode.Active, scene.Mode, "active payload state");
                Check.True(scene.HasPayload && scene.IsPacketAnimating && scene.TimerRunning, "payload packet streaking runs only while active");
                Check.False(scene.IsReceive, "Send direction is PC to phone");
                scene.StepForTests(0.3);
                double phase = scene.Phase;
                Check.True(phase > 0.05 && phase < 1.0, "packet phase advances and stays normalized");
                scene.StepForTests(10.0);
                Check.True(scene.Phase >= 0.0 && scene.Phase < 1.0, "phase bounded after long tick");

                scene.SetActive(false, true);
                Check.True(scene.IsStalled, "stalled state");
                Check.False(scene.IsPacketAnimating || scene.TimerRunning, "stalled freezes packets and stops timer");
                double stalledPhase = scene.Phase;
                scene.StepForTests(0.4);
                Check.Equal(stalledPhase, scene.Phase, "no packet travel while stalled");
                scene.SetActive(false, false);
                scene.StepForTests(0.2);
                Check.True(scene.Phase > stalledPhase, "packets resume after stall clears");

                scene.SetActive(true, false);
                Check.True(scene.IsReceive && scene.IsPacketAnimating, "Receive direction is reversed phone to PC");
                double beforeReceive = scene.Phase;
                scene.StepForTests(0.25);
                Check.True(scene.Phase != beforeReceive, "receive packets animate along reversed route");

                scene.ReducedMotion = true;
                Check.False(scene.TimerRunning || scene.IsPacketAnimating, "reduced motion: no timers and no moving packets");
                Check.True(scene.HasPayload, "reduced motion keeps static payload scene");
                double frozen = scene.Phase;
                scene.StepForTests(0.3);
                Check.Equal(frozen, scene.Phase, "reduced motion never advances packet phase");
                scene.ReducedMotion = false;
                scene.Hide();
                Check.Equal(TransferSceneMode.Hidden, scene.Mode, "Hide stops scene");
                Check.False(scene.TimerRunning || scene.HasPayload || scene.IsPacketAnimating, "finish/error/cancel/decline state leaves no animation running");
            }
            finally
            {
                scene.Hide();
            }

            // 2. Real fake-engine transfers drive the scene states and produce offscreen preview PNGs (no network/adb/user data).
            using (TempDir temp = new TempDir("wpf-design-previews"))
            {
                string file = Path.Combine(temp.Path, "Quarterly report.pdf");
                File.WriteAllBytes(file, new byte[4096]);
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile phone = seed.SavePairedPeer("Phone", Pin, "192.168.1.50");
                Check.True(seed.Save(), "preview profile saved");

                // Idle Send and Receive previews (unwindowed root at 920x740, synthetic suggestion only).
                MainWindow idle = CreatePreviewWindow(paths, "192.168.1.10");
                SavePreview(idle, "preview-send.png");
                idle.SelectMode(OperationKind.Receive);
                Pump(idle);
                SavePreview(idle, "preview-receive.png");
                Check.Equal("Receive from", Ui<TextBlock>(idle, "FormHeading").Text, "receive preview shows Receive from heading");
                idle.Close();

                // Sending progress preview via fake send child.
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "send-full-states"))
                {
                    MainWindow window = CreatePreviewWindow(paths, "192.168.1.10");
                    try
                    {
                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        ClickSimpleCard(window, phone.Id);
                        PreviewLayout(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        PreviewLayout(window);
                        Check.False(window.IsConfirmationOpen, "named Send to <phone> starts directly without a separate review");
                        bool sawChecking = false, captured = false;
                        Stopwatch watch = Stopwatch.StartNew();
                        while (watch.ElapsedMilliseconds < 12000 && !captured)
                        {
                            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                            PreviewLayout(window);
                            string title = Ui<TextBlock>(window, "StatusTitle").Text;
                            if (!sawChecking && title.StartsWith("Connected \u00b7 Checking file", StringComparison.Ordinal) && title.Contains("%"))
                            {
                                sawChecking = true;
                                TransferScene s = (TransferScene)Ui<Grid>(window, "TransferSceneHost").Children[0];
                                Check.Equal(Visibility.Visible, s.Visibility, "scene visible during pre-payload wait");
                                Check.Equal(TransferSceneMode.Waiting, s.Mode, "scene waits before payload");
                                Check.False(s.HasPayload || s.IsPacketAnimating || s.TimerRunning, "no byte travel or timer before payload (reduced motion)");
                            }
                            ProgressBar bar = Ui<ProgressBar>(window, "TransferProgress");
                            if (title.StartsWith("Connected \u00b7 Sending", StringComparison.Ordinal) && !bar.IsIndeterminate && bar.Value >= 20.0 && bar.Value <= 80.0)
                            {
                                TransferScene s = (TransferScene)Ui<Grid>(window, "TransferSceneHost").Children[0];
                                Check.Equal(TransferSceneMode.Active, s.Mode, "scene active with real payload progress");
                                Check.True(s.HasPayload && !s.IsReceive, "Send scene has payload traveling PC to phone");
                                Check.Equal(Visibility.Visible, Ui<TextBlock>(window, "TransferPercentBig").Visibility, "large percent visible during sending");
                                Check.Contains("%", Ui<TextBlock>(window, "TransferPercentBig").Text, "large percent text");
                                Check.True(Ui<TextBlock>(window, "StatusDetail").Text.Contains("MB/s"), "measured speed remains in compact status");
                                SavePreview(window, "preview-sending.png");
                                captured = true;
                            }
                            if (!captured) Thread.Sleep(8);
                        }
                        Check.True(sawChecking, "checking stage observed before sending");
                        Check.True(captured, "sending progress state captured for preview");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "send preview flow completes verified");
                        Check.Equal(TransferSceneMode.Hidden, ((TransferScene)Ui<Grid>(window, "TransferSceneHost").Children[0]).Mode, "scene hidden after finish");
                        Check.False(((TransferScene)Ui<Grid>(window, "TransferSceneHost").Children[0]).TimerRunning, "no animation timer after finish");
                        Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "TransferPercentBig").Visibility, "large percent hidden after finish");
                    }
                    finally
                    {
                        window.Close();
                    }
                }

                // Receiving progress preview via fake receive child + explicit offer Accept.
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-full-states"))
                {
                    MainWindow window = CreatePreviewWindow(paths, "192.168.1.10");
                    try
                    {
                        window.SelectMode(OperationKind.Receive);
                        SetField(window, "_folderPath", folder);
                        InvokePrivate(window, "UpdateChooserState");
                        ClickSimpleCard(window, phone.Id);
                        PreviewLayout(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        PreviewLayout(window);
                        Click(Ui<Button>(window, "ConfirmApproveButton"));
                        bool sawWaitingForFile = false, captured = false;
                        Stopwatch watch = Stopwatch.StartNew();
                        while (watch.ElapsedMilliseconds < 14000 && !captured)
                        {
                            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                            PreviewLayout(window);
                            if (window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled)
                            {
                                TransferScene sOffer = (TransferScene)Ui<Grid>(window, "TransferSceneHost").Children[0];
                                Check.Equal(TransferSceneMode.Waiting, sOffer.Mode, "receive offer wait uses pulse, not packet travel");
                                Check.False(sOffer.IsPacketAnimating || sOffer.HasPayload, "no byte travel before offer accepted");
                                Click(Ui<Button>(window, "OfferAcceptButton"));
                            }
                            string title = Ui<TextBlock>(window, "StatusTitle").Text;
                            if (title == "Connected \u00b7 Waiting for file" && !window.IsOfferOpen)
                            {
                                sawWaitingForFile = true;
                                TransferScene s = (TransferScene)Ui<Grid>(window, "TransferSceneHost").Children[0];
                                Check.Equal(TransferSceneMode.Waiting, s.Mode, "receive waiting state is pulse-only");
                                Check.False(s.IsPacketAnimating || s.HasPayload, "no packet travel before first received payload");
                            }
                            ProgressBar bar = Ui<ProgressBar>(window, "TransferProgress");
                            if (title.StartsWith("Connected \u00b7 Receiving", StringComparison.Ordinal) && !bar.IsIndeterminate && bar.Value >= 20.0 && bar.Value <= 80.0)
                            {
                                TransferScene s = (TransferScene)Ui<Grid>(window, "TransferSceneHost").Children[0];
                                Check.Equal(TransferSceneMode.Active, s.Mode, "receive scene active with real payload");
                                Check.True(s.HasPayload && s.IsReceive, "Receive scene reversed, payload traveling phone to PC");
                                Check.Equal(Visibility.Visible, Ui<TextBlock>(window, "TransferPercentBig").Visibility, "large percent visible during receiving");
                                SavePreview(window, "preview-receiving.png");
                                captured = true;
                            }
                            if (!captured) Thread.Sleep(8);
                        }
                        Check.True(sawWaitingForFile, "waiting-for-file stage observed before receiving");
                        Check.True(captured, "receiving progress state captured for preview");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "receive preview flow completes verified");
                        Check.Equal(TransferSceneMode.Hidden, ((TransferScene)Ui<Grid>(window, "TransferSceneHost").Children[0]).Mode, "scene hidden after verified receive");
                        Check.False(((TransferScene)Ui<Grid>(window, "TransferSceneHost").Children[0]).TimerRunning, "no animation timer after verified receive");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static double Contrast(System.Windows.Media.Color a, System.Windows.Media.Color b)
        {
            return ColorBlindTheme.ContrastRatio(a, b);
        }

        private static RadioButton AppearanceOptionFor(MainWindow window, AppearanceMode mode)
        {
            switch (mode)
            {
                case AppearanceMode.RedGreen: return Ui<RadioButton>(window, "AppearanceRedGreenOption");
                case AppearanceMode.BlueYellow: return Ui<RadioButton>(window, "AppearanceBlueYellowOption");
                case AppearanceMode.HighContrast: return Ui<RadioButton>(window, "AppearanceHighContrastOption");
                default: return Ui<RadioButton>(window, "AppearanceDefaultOption");
            }
        }

        private static Border TemplateBorderOf(Control control, string name)
        {
            control.ApplyTemplate();
            Border border = control.Template.FindName(name, control) as Border;
            Check.True(border != null, "Missing template part " + name);
            return border;
        }

        private static void OpenAppearancePopupForTest(MainWindow window)
        {
            Button toggle = Ui<Button>(window, "ColorBlindButton");
            if (!window.IsAppearancePopupOpen) Click(toggle);
            Pump(window);
            Check.True(window.IsAppearancePopupOpen, "appearance popup should be open");
        }

        private static void TapAppearanceOption(MainWindow window, AppearanceMode mode)
        {
            OpenAppearancePopupForTest(window);
            RadioButton option = AppearanceOptionFor(window, mode);
            option.IsChecked = true;
            Pump(window);
            option.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent, option));
            Pump(window);
            Check.False(window.IsAppearancePopupOpen, "choosing a palette closes the popup");
            Check.Equal(mode, window.AppearanceMode, "chosen palette applied");
        }

        private static void AssertAppearancePalette(MainWindow window, AppearanceMode mode)
        {
            ThemePalette p = ColorBlindTheme.GetPalette(mode);
            bool accessible = mode != AppearanceMode.Default;
            Check.Equal(mode, window.AppearanceMode, "active appearance mode");
            Check.Equal(accessible, window.IsColorBlindMode, mode + " IsColorBlindMode");
            Check.Equal(p.Canvas, ((SolidColorBrush)((Panel)window.RootVisual).Background).Color, mode + " root canvas");
            Check.Equal(accessible ? p.Canvas : Color.FromRgb(0xF8, 0xF9, 0xF5), ((SolidColorBrush)window.Background).Color, mode + " window canvas");
            Check.Equal(p.Primary, ((SolidColorBrush)Ui<Button>(window, "PrimaryButton").Background).Color, mode + " primary button");
            Check.Equal(Colors.White, ((SolidColorBrush)Ui<Button>(window, "PrimaryButton").Foreground).Color, mode + " primary button text stays white");
            Check.Equal(p.Soft, ((SolidColorBrush)Ui<Border>(window, "ChooserCard").Background).Color, mode + " hero surface");
            Check.Equal(accessible ? p.Primary : Color.FromRgb(0xC9, 0xD8, 0xFA), ((SolidColorBrush)Ui<Border>(window, "ChooserCard").BorderBrush).Color, mode + " hero boundary");
            Check.Equal(p.Ink, ((SolidColorBrush)Ui<TextBlock>(window, "WordmarkText").Foreground).Color, mode + " wordmark ink");
            Check.Equal(p.Ink, ((SolidColorBrush)Ui<TextBlock>(window, "FormHeading").Foreground).Color, mode + " heading ink");
            Check.Equal(p.Primary, ((SolidColorBrush)Ui<RadioButton>(window, "SendModeButton").Foreground).Color, mode + " selected mode label");
            Check.Equal(p.Secondary, ((SolidColorBrush)Ui<RadioButton>(window, "ReceiveModeButton").Foreground).Color, mode + " idle mode label");
            Check.Equal(p.Primary, ((SolidColorBrush)Ui<System.Windows.Shapes.Path>(window, "SendArrowIcon").Stroke).Color, mode + " active up-right Send arrow");
            Check.Equal(p.Secondary, ((SolidColorBrush)Ui<System.Windows.Shapes.Path>(window, "ReceiveArrowIcon").Stroke).Color, mode + " inactive down-left Receive arrow");
            string sendGeo = Ui<System.Windows.Shapes.Path>(window, "SendArrowIcon").Data.ToString(CultureInfo.InvariantCulture).Replace(" ", "").ToUpperInvariant();
            string receiveGeo = Ui<System.Windows.Shapes.Path>(window, "ReceiveArrowIcon").Data.ToString(CultureInfo.InvariantCulture).Replace(" ", "").ToUpperInvariant();
            Check.True(sendGeo.StartsWith("M3,11L11,3"), "active arrow keeps distinct up-right geometry; geo=" + sendGeo);
            Check.True(receiveGeo.StartsWith("M11,3L3,11"), "inactive arrow keeps distinct down-left geometry; geo=" + receiveGeo);
            string suffix = ColorBlindTheme.ArtworkSuffix(mode);
            Check.True(ReferenceEquals(Ui<Image>(window, "EmptyBackImage").Source, window.RootVisual.FindResource("FolderBackArt" + suffix)), mode + " folder artwork swapped");
            Check.True(ReferenceEquals(Ui<Image>(window, "EmptyFrontImage").Source, window.RootVisual.FindResource("FolderSendFrontArt" + suffix)), mode + " folder front/arrow artwork swapped");
            Check.True(ReferenceEquals(Ui<Image>(window, "SelectedBackImage").Source, window.RootVisual.FindResource("FolderBackArt" + suffix)), mode + " selected folder artwork swapped");

            TextBox pinInput = Ui<TextBox>(window, "PinBox");
            pinInput.ApplyTemplate();
            Border peerField = pinInput.Template.FindName("Border", pinInput) as Border;
            Check.True(peerField != null, "pin field template border present");
            Check.Equal(accessible ? p.Border : Color.FromRgb(0xD7, 0xDE, 0xEB), ((SolidColorBrush)peerField.BorderBrush).Color, mode + " input boundary");
            Check.Equal(Colors.White, ((SolidColorBrush)peerField.Background).Color, mode + " input stays white");

            ProgressBar bar = Ui<ProgressBar>(window, "TransferProgress");
            Check.Equal(p.Primary, ((SolidColorBrush)bar.Foreground).Color, mode + " progress fill");
            Check.Equal(accessible ? p.Soft : Color.FromRgb(0xDC, 0xE6, 0xFA), ((SolidColorBrush)bar.Background).Color, mode + " progress track");
            Check.Equal(accessible ? p.Border : Color.FromRgb(0xD7, 0xDE, 0xEB), ((SolidColorBrush)bar.BorderBrush).Color, mode + " progress track boundary");

            RadioButton card = FindSimpleCard(window, phoneIdForPaletteAssert);
            card.ApplyTemplate();
            card.UpdateLayout();
            Border chrome = card.Template.FindName("Chrome", card) as Border;
            Check.True(chrome != null, "selected saved card chrome present");
            Check.Equal(p.Soft, ((SolidColorBrush)chrome.Background).Color, mode + " selected saved card background");
            Check.Equal(p.Primary, ((SolidColorBrush)chrome.BorderBrush).Color, mode + " selected saved card boundary");
            string meta = FindMetaText(card);
            Check.True(meta.StartsWith("Selected \u00b7 ", StringComparison.Ordinal), mode + " selected saved card text");
            Border selectedBadge = FindCardCheckBadge(card, phoneIdForPaletteAssert);
            Check.True(selectedBadge != null && selectedBadge.Visibility == Visibility.Visible && selectedBadge.Width >= 20.0, mode + " selected saved card shows its checked badge");
            Check.Equal(p.Primary, ((SolidColorBrush)selectedBadge.Background).Color, mode + " checked badge uses the palette primary");
            Check.False(meta.IndexOf("online", StringComparison.OrdinalIgnoreCase) >= 0 || meta.IndexOf("nearby", StringComparison.OrdinalIgnoreCase) >= 0, mode + " selected text never claims online or nearby");

            // Status recipes in each palette: shapes plus text, never hue alone.
            InvokePrivate(window, "SetStatus", StatusKind.Warning, "Offline Wi-Fi changed", "Warning detail text.");
            string warnGlyph = Ui<System.Windows.Shapes.Path>(window, "StatusGlyph").Data.ToString(CultureInfo.InvariantCulture);
            if (accessible)
            {
                Check.True((warnGlyph.Contains("Z") || warnGlyph.Contains("z")) && warnGlyph.Contains("M8,5.8"), mode + " warning uses triangle + exclamation shape; glyph=" + warnGlyph);
            }
            else
            {
                Check.True(warnGlyph.Contains("M8,3") && warnGlyph.Contains("M8,12.4"), "default warning glyph unchanged; glyph=" + warnGlyph);
            }
            Check.Equal(accessible ? p.ErrorText : Color.FromRgb(0x8A, 0x5A, 0x00), ((SolidColorBrush)Ui<TextBlock>(window, "StatusTitle").Foreground).Color, mode + " warning title color");
            InvokePrivate(window, "SetStatus", StatusKind.Error, "Could not send the file", "Error detail text.");
            string errorGlyph = Ui<System.Windows.Shapes.Path>(window, "StatusGlyph").Data.ToString(CultureInfo.InvariantCulture);
            if (accessible)
            {
                Check.Equal(warnGlyph, errorGlyph, mode + " error uses warning triangle + exclamation icon");
            }
            else
            {
                Check.True(errorGlyph.Contains("M4,4") && errorGlyph.Contains("M12,4"), "default error glyph unchanged; glyph=" + errorGlyph);
            }
            Check.Equal("Could not send the file", Ui<TextBlock>(window, "StatusTitle").Text, mode + " error text preserved with icon");
            Check.Contains("Error detail text", Ui<TextBlock>(window, "StatusDetail").Text, mode + " error detail text visible");
            Check.Equal(accessible ? p.ErrorText : Color.FromRgb(0xC9, 0x35, 0x3B), ((SolidColorBrush)Ui<TextBlock>(window, "StatusTitle").Foreground).Color, mode + " error text color");
            InvokePrivate(window, "SetStatus", StatusKind.Success, "File sent \u2014 Verified", "Transfer complete and verified.");
            string successGlyph = Ui<System.Windows.Shapes.Path>(window, "StatusGlyph").Data.ToString(CultureInfo.InvariantCulture).Replace(" ", "").ToUpperInvariant();
            Check.True(successGlyph.StartsWith("M3,8.5L6.8,12"), mode + " success keeps drawn check glyph; glyph=" + successGlyph);
            Check.Contains("Verified", Ui<TextBlock>(window, "StatusTitle").Text, mode + " Verified text accompanies check shape");
            Check.Equal(accessible ? p.SuccessText : Color.FromRgb(0x0A, 0x6B, 0x4B), ((SolidColorBrush)Ui<TextBlock>(window, "StatusTitle").Foreground).Color, mode + " success text color");
            Check.Equal(accessible ? p.SuccessBg : Color.FromRgb(0xE3, 0xF7, 0xEF), ((SolidColorBrush)Ui<Border>(window, "StatusIconBadge").Background).Color, mode + " success badge");
            InvokePrivate(window, "SetStatus", StatusKind.Working, "Connected \u00b7 Sending 25%", "1.0 MB/s \u00b7 3.0 MiB left");
            Check.Contains("A5.5", Ui<System.Windows.Shapes.Path>(window, "StatusGlyph").Data.ToString(CultureInfo.InvariantCulture).Replace(" ", "").ToUpperInvariant(), mode + " working glyph is the arc");
            Check.Equal(accessible ? p.Primary : Color.FromRgb(0x26, 0x56, 0xE8), ((SolidColorBrush)Ui<System.Windows.Shapes.Path>(window, "StatusGlyph").Stroke).Color, mode + " working glyph color");
            InvokePrivate(window, "SetStatus", StatusKind.Idle, "Ready", "");
        }

        private static string phoneIdForPaletteAssert;

        private static void AssertPreparedStateKept(MainWindow window, string file, string deviceId)
        {
            Check.True(window.AdvancedExpanded, "Advanced stays expanded across palette changes");
            Check.Equal(deviceId, window.SelectedDeviceId, "device selection preserved across palette changes");
            Check.Equal(file, GetField(window, "_filePath") as string, "selected file preserved across palette changes");
            Check.Equal("9440", Ui<TextBox>(window, "ListenPortBox").Text, "Advanced input preserved across palette changes");
            Check.Equal("Accessible report.pdf", Ui<TextBlock>(window, "SelectedBaseNameText").Text, "hero file name preserved across palette changes");
        }

        private static void ColorBlindModeFlow()
        {
            // 1. Pure palette contract: four genuinely different schemes; accessible modes meet WCAG text/boundary contrast.
            AppearanceMode[] modes = new AppearanceMode[] { AppearanceMode.Default, AppearanceMode.RedGreen, AppearanceMode.BlueYellow, AppearanceMode.HighContrast };
            HashSet<Color> canvases = new HashSet<Color>(), primaries = new HashSet<Color>(), accents = new HashSet<Color>();
            foreach (AppearanceMode mode in modes)
            {
                ThemePalette p = ColorBlindTheme.GetPalette(mode);
                canvases.Add(p.Canvas); primaries.Add(p.Primary); accents.Add(p.Accent2);
                if (mode == AppearanceMode.Default) continue;
                Check.True(Contrast(p.Primary, Colors.White) >= 4.5, mode + " primary on white >= 4.5:1");
                Check.True(Contrast(p.Ink, p.Soft) >= 4.5, mode + " ink on soft >= 4.5:1");
                Check.True(Contrast(p.Secondary, p.Canvas) >= 4.5, mode + " secondary text on canvas >= 4.5:1");
                Check.True(Contrast(p.ErrorText, p.ErrorBg) >= 4.5, mode + " error text on error surface >= 4.5:1");
                Check.True(Contrast(p.SuccessText, p.SuccessBg) >= 4.5, mode + " success text on success surface >= 4.5:1");
                Check.True(Contrast(p.Border, Colors.White) >= 3.0, mode + " visible boundaries >= 3:1");
                Check.True(Contrast(p.Primary, p.Soft) >= 4.5, mode + " selection text on soft >= 4.5:1");
            }
            Check.True(canvases.Count == 4 && primaries.Count == 4 && accents.Count == 4, "all four palettes genuinely differ (canvas, primary, accent)");
            ThemePalette rg = ColorBlindTheme.RedGreenPalette;
            Check.Equal(Color.FromRgb(0x16, 0x46, 0xA9), rg.Primary, "Red-green uses high-contrast blue #1646A9");
            Check.Equal(Color.FromRgb(0x87, 0x46, 0x00), rg.Accent2, "Red-green uses deep amber #874600");
            Check.Equal(Color.FromRgb(0xFF, 0xF2, 0xCD), rg.Soft, "Red-green uses cream #FFF2CD");
            Check.Equal(Color.FromRgb(0x0D, 0x19, 0x30), rg.Ink, "Red-green uses ink #0D1930");
            ThemePalette by = ColorBlindTheme.BlueYellowPalette;
            Check.Equal(Color.FromRgb(0x07, 0x5E, 0x54), by.Primary, "Blue-yellow uses dark teal");
            Check.Equal(Color.FromRgb(0xB0, 0x12, 0x4A), by.Accent2, "Blue-yellow uses raspberry");
            Check.True(Contrast(by.Primary, Colors.White) >= 4.5 && Contrast(by.Accent2, Colors.White) >= 4.5, "Blue-yellow light/dark contrast clear");
            ThemePalette hc = ColorBlindTheme.HighContrastPalette;
            Check.Equal(Colors.White, hc.Canvas, "High contrast uses white canvas");
            Check.Equal(Colors.Black, hc.Ink, "High contrast uses black ink");
            Check.Equal(Colors.Black, hc.Primary, "High contrast uses black primary");
            Check.Equal(Colors.Black, hc.Border, "High contrast uses strong black borders");

            using (TempDir temp = new TempDir("wpf-colorblind"))
            {
                string file = Path.Combine(temp.Path, "Accessible report.pdf");
                File.WriteAllBytes(file, new byte[2048]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile phone = seed.SavePairedPeer("Phone", Pin, "192.168.1.50");
                Check.True(seed.Save(), "seed saved");
                phoneIdForPaletteAssert = phone.Id;
                string devicesBefore = File.ReadAllText(paths.DevicesFile);

                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        // Default mode is untouched and preferred until the user opts in.
                        Check.False(window.IsColorBlindMode, "color-blind mode off by default");
                        Check.Equal(AppearanceMode.Default, window.AppearanceMode, "Default selected initially");
                        Check.False(window.IsAppearancePopupOpen, "popup closed initially");
                        Check.False(File.Exists(paths.AppearanceFile), "default load never creates appearance preference");
                        Check.Equal(Color.FromRgb(0xF5, 0xF7, 0xFC), ((SolidColorBrush)((Panel)window.RootVisual).Background).Color, "normal canvas unchanged");
                        Check.Equal(Color.FromRgb(0xEA, 0xF0, 0xFF), ((SolidColorBrush)Ui<Border>(window, "ChooserCard").Background).Color, "normal hero surface unchanged");
                        Check.Equal(Color.FromRgb(0x26, 0x56, 0xE8), ((SolidColorBrush)Ui<Button>(window, "PrimaryButton").Background).Color, "normal cobalt CTA unchanged");
                        Check.Contains("M3,8", Ui<System.Windows.Shapes.Path>(window, "StatusGlyph").Data.ToString(CultureInfo.InvariantCulture), "normal idle glyph unchanged");

                        // Header icon-only control immediately left of My key, 44px target, accessible name/tooltip, keyboard focusable.
                        Button toggle = Ui<Button>(window, "ColorBlindButton");
                        Button myKey = Ui<Button>(window, "MyKeyButton");
                        StackPanel headerActions = toggle.Parent as StackPanel;
                        Check.True(headerActions != null && ReferenceEquals(headerActions, toggle.Parent) && ReferenceEquals(headerActions, myKey.Parent), "toggle and My key share the right header actions row");
                        Check.True(headerActions.Children.IndexOf(toggle) + 1 == headerActions.Children.IndexOf(myKey), "contrast icon button is immediately left of My key");
                        Check.Equal(1, Grid.GetColumn(headerActions), "header action stack is in the right header column");
                        Check.Equal(44.0, toggle.Width, "toggle width 44");
                        Check.Equal(44.0, toggle.Height, "toggle height 44");
                        Check.True(toggle.ActualWidth >= 44.0 && toggle.ActualHeight >= 44.0, "toggle laid out at least 44x44; actual=" + toggle.ActualWidth + "x" + toggle.ActualHeight);
                        Check.True(toggle.Focusable && toggle.IsTabStop, "toggle is keyboard focusable");
                        Check.True(toggle.FocusVisualStyle != null, "toggle has visible keyboard focus style");
                        Check.Equal("Color-blind mode", AutomationProperties.GetName(toggle), "toggle accessible name");
                        Check.Equal("Color-blind mode", toggle.ToolTip as string, "toggle tooltip");
                        Check.Contains("Default", AutomationProperties.GetHelpText(toggle), "toggle accessible help lists schemes");
                        Check.Equal(0, CollectTexts(toggle).Length, "toggle is icon-only with no visible text");
                        Check.Contains("A8,8", ((System.Windows.Shapes.Path)((Canvas)toggle.Content).Children[1]).Data.ToString(CultureInfo.InvariantCulture), "toggle icon has a native circular half-filled vector path");
                        Check.True(((Canvas)toggle.Content).Children[0] is System.Windows.Shapes.Ellipse, "toggle icon uses a native circular ring");

                        // Superseded Advanced checkbox is gone from Send and Receive.
                        Check.True(window.RootVisual.FindName("ColorBlindCheckBox") == null, "Advanced checkbox removed");
                        Check.True(window.RootVisual.FindName("ColorBlindCard") == null, "Advanced color-blind card removed");
                        window.SetAdvancedExpanded(true);
                        Pump(window);
                        string advancedText = string.Join(" | ", CollectTexts(Ui<StackPanel>(window, "AdvancedPanel")));
                        Check.False(advancedText.Contains("Color-blind mode"), "no leftover Color-blind mode control in Advanced");
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.True(toggle.IsVisible && toggle.IsEnabled, "toggle remains in header on Receive");
                        Check.False(string.Join(" | ", CollectTexts(Ui<StackPanel>(window, "AdvancedPanel"))).Contains("Color-blind mode"), "no Advanced color-blind control in Receive");
                        window.SelectMode(OperationKind.Send);
                        Pump(window);

                        // Select file, device and Advanced input for state-preservation checks.
                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        ClickDeviceChip(window, phone.Id);
                        Ui<TextBox>(window, "ListenPortBox").Text = "9440";
                        Pump(window);
                        Check.False(window.IsBusy, "preparation is idle");

                        // Open popup: anchored below and inside the window, small, four single-select checked options.
                        Click(toggle);
                        Pump(window);
                        Check.True(window.IsAppearancePopupOpen, "clicking the contrast icon opens the popup");
                        Grid layer = Ui<Grid>(window, "AppearanceLayer");
                        Border popup = Ui<Border>(window, "AppearancePopup");
                        Check.Equal(Visibility.Visible, layer.Visibility, "popup layer visible");
                        Rect popupBounds = popup.TransformToAncestor(window.RootVisual).TransformBounds(new Rect(0, 0, popup.ActualWidth, popup.ActualHeight));
                        Rect toggleBounds = toggle.TransformToAncestor(window.RootVisual).TransformBounds(new Rect(0, 0, toggle.ActualWidth, toggle.ActualHeight));
                        Check.True(popupBounds.Top >= toggleBounds.Bottom, "popup anchored below the contrast button; popupTop=" + popupBounds.Top + " buttonBottom=" + toggleBounds.Bottom);
                        Check.True(popupBounds.Left >= 0 && popupBounds.Right <= window.RootVisual.ActualWidth + 0.5, "popup stays inside window horizontally");
                        Check.True(popupBounds.Top >= 0 && popupBounds.Bottom <= window.RootVisual.ActualHeight + 0.5, "popup stays inside window vertically");
                        Check.True(popupBounds.Width <= 360 && popupBounds.Height <= 380, "popup is small; " + popupBounds.Width + "x" + popupBounds.Height);
                        Check.True(popupBounds.Right >= window.RootVisual.ActualWidth - 80, "popup is anchored near the top-right header control");

                        string[] expectedNames = new string[] { "Default", "Red\u2013green", "Blue\u2013yellow", "High contrast" };
                        for (int i = 0; i < modes.Length; i++)
                        {
                            RadioButton option = AppearanceOptionFor(window, modes[i]);
                            Check.True(option.IsVisible && option.IsEnabled, expectedNames[i] + " option visible and enabled");
                            Check.Equal("AppearancePalette", option.GroupName, expectedNames[i] + " option shares single-select group");
                            Check.Equal(expectedNames[i], AutomationProperties.GetName(option), expectedNames[i] + " option accessible name");
                            Check.True(option.Focusable && option.IsTabStop, expectedNames[i] + " option keyboard focusable");
                            Check.Equal(i == 0, option.IsChecked == true, expectedNames[i] + " initial checked state");
                            Check.Equal(i == 0 ? Visibility.Visible : Visibility.Collapsed, TemplateBorderOf(option, "CheckDot").Visibility, expectedNames[i] + " check mark state");
                        }
                        string popupText = string.Join(" | ", CollectTexts(popup));
                        Check.Contains("Blue and amber", popupText, "Red-green option explains blue and amber scheme");
                        Check.Contains("Dark teal and raspberry", popupText, "Blue-yellow option explains dark teal and raspberry");
                        Check.Contains("Monochrome", popupText, "High contrast option explains monochrome scheme");
                        Check.Contains("saved only on this PC", popupText, "popup explains appearance-only saving");

                        // Keyboard navigation: Down previews/applies next palette live and moves the check mark; popup stays open.
                        RadioButton optDefault = AppearanceOptionFor(window, AppearanceMode.Default);
                        KeyEventArgs down = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(optDefault), 0, Key.Down) { RoutedEvent = Keyboard.PreviewKeyDownEvent };
                        optDefault.RaiseEvent(down);
                        Pump(window);
                        Check.True(down.Handled, "Down arrow handled by popup keyboard navigation");
                        Check.True(window.IsAppearancePopupOpen, "keyboard navigation keeps popup open until confirmed");
                        Check.Equal(AppearanceMode.RedGreen, window.AppearanceMode, "keyboard Down applies Red-green live");
                        Check.True(AppearanceOptionFor(window, AppearanceMode.RedGreen).IsChecked == true, "checked single selection moves with keyboard");
                        Check.True(AppearanceOptionFor(window, AppearanceMode.Default).IsChecked == false, "previous option unchecked");
                        Check.Equal(Visibility.Visible, TemplateBorderOf(AppearanceOptionFor(window, AppearanceMode.RedGreen), "CheckDot").Visibility, "check mark shown on current Red-green option");
                        Check.Equal(Visibility.Collapsed, TemplateBorderOf(optDefault, "CheckDot").Visibility, "check mark hidden on Default option");
                        Check.Contains("\"mode\":\"redGreen\"", File.ReadAllText(paths.AppearanceFile), "keyboard choice persisted as appearance-only mode");
                        Check.Equal(devicesBefore, File.ReadAllText(paths.DevicesFile), "devices.json untouched by appearance change");
                        Check.True(!Directory.Exists(paths.IdentityDirectory) || Directory.GetFiles(paths.IdentityDirectory, "*", SearchOption.AllDirectories).Length == 0, "identity files untouched/not created");
                        Check.False(File.Exists(paths.TrustStore), "trust store untouched/not created");
                        Check.False(File.Exists(capture.Path), "appearance popup starts no engine/child process");
                        AssertPreparedStateKept(window, file, phone.Id);

                        // Popup itself follows the palette (visible boundary + checked background + check dot).
                        ThemePalette rgPalette = ColorBlindTheme.RedGreenPalette;
                        Check.Equal(rgPalette.Border, ((SolidColorBrush)popup.BorderBrush).Color, "popup border uses visible Red-green boundary");
                        Check.Equal(Colors.White, ((SolidColorBrush)popup.Background).Color, "popup surface stays white");
                        Border rgChrome = TemplateBorderOf(AppearanceOptionFor(window, AppearanceMode.RedGreen), "OptionChrome");
                        Check.Equal(rgPalette.Soft, ((SolidColorBrush)rgChrome.Background).Color, "checked option background uses Red-green cream");
                        Check.Equal(rgPalette.Primary, ((SolidColorBrush)rgChrome.BorderBrush).Color, "checked option boundary uses Red-green blue");
                        Check.Equal(rgPalette.Primary, ((SolidColorBrush)TemplateBorderOf(AppearanceOptionFor(window, AppearanceMode.RedGreen), "CheckDot").Background).Color, "check dot uses Red-green blue");
                        AssertAppearancePalette(window, AppearanceMode.RedGreen);
                        AssertPreparedStateKept(window, file, phone.Id);

                        // Escape dismisses the popup without reverting or losing state.
                        KeyEventArgs esc = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(window), 0, Key.Escape) { RoutedEvent = Keyboard.PreviewKeyDownEvent };
                        window.RaiseEvent(esc);
                        Pump(window);
                        Check.True(esc.Handled, "Escape handled by popup");
                        Check.False(window.IsAppearancePopupOpen, "Escape dismisses popup");
                        Check.Equal(Visibility.Collapsed, layer.Visibility, "popup layer hidden after Escape");
                        Check.Equal(AppearanceMode.RedGreen, window.AppearanceMode, "Escape keeps the already-applied palette");
                        AssertPreparedStateKept(window, file, phone.Id);

                        // Keyboard Enter/Space applies and closes.
                        OpenAppearancePopupForTest(window);
                        RadioButton hcOption = AppearanceOptionFor(window, AppearanceMode.HighContrast);
                        KeyEventArgs enter = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(hcOption), 0, Key.Enter) { RoutedEvent = Keyboard.PreviewKeyDownEvent };
                        hcOption.RaiseEvent(enter);
                        Pump(window);
                        Check.True(enter.Handled, "Enter handled on popup option");
                        Check.False(window.IsAppearancePopupOpen, "Enter applies and closes popup");
                        Check.Equal(AppearanceMode.HighContrast, window.AppearanceMode, "Enter chose High contrast");
                        Check.Contains("\"mode\":\"highContrast\"", File.ReadAllText(paths.AppearanceFile), "keyboard selection persisted");
                        AssertAppearancePalette(window, AppearanceMode.HighContrast);
                        AssertPreparedStateKept(window, file, phone.Id);

                        // Outside click dismisses without changing the selection.
                        OpenAppearancePopupForTest(window);
                        MouseButtonEventArgs outside = new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left) { RoutedEvent = UIElement.MouseLeftButtonDownEvent };
                        Ui<Grid>(window, "AppearanceDismissLayer").RaiseEvent(outside);
                        Pump(window);
                        Check.False(window.IsAppearancePopupOpen, "outside click dismisses popup");
                        Check.Equal(AppearanceMode.HighContrast, window.AppearanceMode, "outside dismissal keeps current palette");
                        AssertPreparedStateKept(window, file, phone.Id);

                        // Tap applies & closes: Blue-yellow then Default then High contrast, each palette distinct and live.
                        TapAppearanceOption(window, AppearanceMode.BlueYellow);
                        Check.Contains("\"mode\":\"blueYellow\"", File.ReadAllText(paths.AppearanceFile), "Blue-yellow persisted");
                        AssertAppearancePalette(window, AppearanceMode.BlueYellow);
                        AssertPreparedStateKept(window, file, phone.Id);
                        // Tapping already-checked current option also closes.
                        OpenAppearancePopupForTest(window);
                        RadioButton blueOption = AppearanceOptionFor(window, AppearanceMode.BlueYellow);
                        Check.True(blueOption.IsChecked == true, "current Blue-yellow option shows check");
                        blueOption.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent, blueOption));
                        Pump(window);
                        Check.False(window.IsAppearancePopupOpen, "tapping current option closes popup");
                        Check.Equal(AppearanceMode.BlueYellow, window.AppearanceMode, "current palette unchanged");

                        OpenAppearancePopupForTest(window);
                        TemplateBorderOf(AppearanceOptionFor(window, AppearanceMode.BlueYellow), "OptionChrome");
                        Check.Equal(ColorBlindTheme.BlueYellowPalette.Soft, ((SolidColorBrush)TemplateBorderOf(AppearanceOptionFor(window, AppearanceMode.BlueYellow), "OptionChrome").Background).Color, "Blue-yellow checked option background");
                        Check.Equal(ColorBlindTheme.BlueYellowPalette.Primary, ((SolidColorBrush)TemplateBorderOf(AppearanceOptionFor(window, AppearanceMode.BlueYellow), "CheckDot").Background).Color, "Blue-yellow check dot");
                        TapAppearanceOption(window, AppearanceMode.Default);
                        Check.Contains("\"mode\":\"default\"", File.ReadAllText(paths.AppearanceFile), "Default persisted");
                        AssertAppearancePalette(window, AppearanceMode.Default);
                        AssertPreparedStateKept(window, file, phone.Id);
                        Check.True(ReferenceEquals(Ui<Image>(window, "EmptyBackImage").Source, window.RootVisual.FindResource("FolderBackArt")), "Default restores base folder artwork");

                        TapAppearanceOption(window, AppearanceMode.HighContrast);
                        Check.Contains("\"mode\":\"highContrast\"", File.ReadAllText(paths.AppearanceFile), "High contrast persisted");
                        AssertAppearancePalette(window, AppearanceMode.HighContrast);
                        OpenAppearancePopupForTest(window);
                        Border hcChrome = TemplateBorderOf(AppearanceOptionFor(window, AppearanceMode.HighContrast), "OptionChrome");
                        Check.Equal(ColorBlindTheme.HighContrastPalette.Primary, ((SolidColorBrush)hcChrome.BorderBrush).Color, "High contrast checked option border is black");
                        Check.Equal(ColorBlindTheme.HighContrastPalette.Soft, ((SolidColorBrush)hcChrome.Background).Color, "High contrast checked option background");
                        Check.Equal(ColorBlindTheme.HighContrastPalette.Primary, ((SolidColorBrush)TemplateBorderOf(AppearanceOptionFor(window, AppearanceMode.HighContrast), "CheckDot").Background).Color, "High contrast check dot is black");
                        KeyEventArgs esc2 = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(window), 0, Key.Escape) { RoutedEvent = Keyboard.PreviewKeyDownEvent };
                        window.RaiseEvent(esc2);
                        Pump(window);
                        Check.False(window.IsAppearancePopupOpen, "popup closed before transfer");

                        // QR stays exact opaque black & white even in High contrast.
                        window.SetAdvancedExpanded(false);
                        Pump(window);
                        using (new EnvScope("FAKEFTX_SCENARIO", "pair-invite"))
                        {
                            window.SetAdvancedExpanded(true);
                            Pump(window);
                            Click(Ui<Button>(window, "PairPhoneButton"));
                            Check.True(WaitFor(window, delegate { return window.IsPairOpen && Ui<Button>(window, "PairConfirmButton").IsEnabled; }, 12000), "pairing QR renders in High contrast");
                            BitmapSource qr = Ui<Image>(window, "PairQrImage").Source as BitmapSource;
                            Check.True(qr != null, "QR bitmap present");
                            byte[] qrPixels = new byte[qr.PixelWidth * qr.PixelHeight * 4];
                            qr.CopyPixels(qrPixels, qr.PixelWidth * 4, 0);
                            bool pure = true;
                            for (int i = 0; i < qrPixels.Length; i += 4)
                            {
                                if (qrPixels[i + 3] != 255 || (qrPixels[i] != 0 && qrPixels[i] != 255) || qrPixels[i] != qrPixels[i + 1] || qrPixels[i] != qrPixels[i + 2]) { pure = false; break; }
                            }
                            Check.True(pure, "QR stays opaque exact black/white in High contrast");
                            Check.Equal(Colors.White, ((SolidColorBrush)Ui<Border>(window, "PairQrHost").Background).Color, "QR host stays white");
                            window.ClosePairingOverlay();
                            Pump(window);
                        }
                        Check.True(window.AdvancedExpanded, "Advanced remains expanded after pairing overlay");
                        Check.Equal(phone.Id, window.SelectedDeviceId, "selection preserved after pairing overlay");
                        AssertPreparedStateKept(window, file, phone.Id);

                        // Live palette switching during a real fake-engine transfer never interrupts it or drops state.
                        using (new EnvScope("FAKEFTX_SCENARIO", "send-full-states"))
                        {
                            Click(Ui<Button>(window, "PrimaryButton"));
                            Pump(window);
                            Check.True(window.IsConfirmationOpen, "review opens in High contrast");
                            Click(Ui<Button>(window, "ConfirmApproveButton"));
                            Check.True(WaitFor(window, delegate
                            {
                                return window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.StartsWith("Connected \u00b7 Sending", StringComparison.Ordinal);
                            }, 10000), "transfer reaches sending in color-blind mode");
                            TransferScene scene = (TransferScene)Ui<Grid>(window, "TransferSceneHost").Children[0];
                            Check.Equal(AppearanceMode.HighContrast, scene.Appearance, "transfer scene uses selected High contrast palette");
                            Check.True(scene.IsReceive == false, "Send scene direction PC to phone");
                            Check.Equal(Visibility.Visible, Ui<TextBlock>(window, "StatusTitle").IsVisible ? Visibility.Visible : Visibility.Collapsed, "status title visible");
                            Check.Equal(Visibility.Visible, Ui<TextBlock>(window, "TransferPercentBig").Visibility, "large percent visible during sending");
                            Check.Equal(ColorBlindTheme.HighContrastPalette.Primary, ((SolidColorBrush)Ui<TextBlock>(window, "TransferPercentBig").Foreground).Color, "large percent uses High contrast ink/black");
                            Check.Equal(ColorBlindTheme.HighContrastPalette.Primary, ((SolidColorBrush)Ui<ProgressBar>(window, "TransferProgress").Foreground).Color, "progress bar uses High contrast fill");
                            bool animationsBefore = window.AnimationsEnabled;
                            bool reducedBefore = scene.ReducedMotion;

                            OpenAppearancePopupForTest(window);
                            Check.True(window.IsBusy, "opening popup does not disturb active transfer");
                            RadioButton rgOption = AppearanceOptionFor(window, AppearanceMode.RedGreen);
                            rgOption.IsChecked = true;
                            Pump(window);
                            rgOption.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent, rgOption));
                            Pump(window);
                            Check.True(window.IsBusy, "switching to Red-green live leaves transfer running");
                            Check.False(window.IsAppearancePopupOpen, "popup closed after live palette tap");
                            Check.Equal(AppearanceMode.RedGreen, window.AppearanceMode, "live Red-green applied during transfer");
                            Check.Equal(AppearanceMode.RedGreen, scene.Appearance, "transfer scene recolored live during transfer");
                            Check.Equal(rg.Primary, ((SolidColorBrush)Ui<TextBlock>(window, "TransferPercentBig").Foreground).Color, "large percent recolored live to Red-green blue");
                            Check.Equal(animationsBefore, window.AnimationsEnabled, "palette choice never changes motion preference");
                            Check.Equal(reducedBefore, scene.ReducedMotion, "palette choice and reduced motion stay independent");
                            AssertPreparedStateKept(window, file, phone.Id);

                            TapAppearanceOption(window, AppearanceMode.Default);
                            Check.True(window.IsBusy, "switching to Default live leaves transfer running");
                            Check.Equal(AppearanceMode.Default, scene.Appearance, "transfer scene returns to Default");
                            Check.Equal(Color.FromRgb(0x26, 0x56, 0xE8), ((SolidColorBrush)Ui<TextBlock>(window, "TransferPercentBig").Foreground).Color, "large percent back to cobalt");
                            AssertPreparedStateKept(window, file, phone.Id);

                            TapAppearanceOption(window, AppearanceMode.HighContrast);
                            Check.True(window.IsBusy, "switching back to High contrast live leaves transfer running");
                            Check.Equal(AppearanceMode.HighContrast, scene.Appearance, "scene returns to High contrast");

                            Check.True(WaitFor(window, delegate
                            {
                                return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified");
                            }, 12000), "transfer completes verified across live palette switches; status=" + Ui<TextBlock>(window, "StatusTitle").Text);
                            Check.Equal(TransferSceneMode.Hidden, scene.Mode, "scene hidden after verified receipt");
                            Check.False(scene.TimerRunning, "no animation timer left after verified receipt");
                            Check.Contains("Verified", Ui<TextBlock>(window, "StatusTitle").Text, "verified receipt text");
                            Check.Equal(ColorBlindTheme.HighContrastPalette.SuccessText, ((SolidColorBrush)Ui<TextBlock>(window, "StatusTitle").Foreground).Color, "verified receipt uses High contrast success color");
                            Check.Contains("M3,8.5L6.8,12", Ui<System.Windows.Shapes.Path>(window, "StatusGlyph").Data.ToString(CultureInfo.InvariantCulture).Replace(" ", "").ToUpperInvariant(), "verified receipt check glyph");
                            Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "TransferPercentBig").Visibility, "large percent hidden after finish");
                            AssertPreparedStateKept(window, file, phone.Id);
                        }
                    }
                    finally
                    {
                        window.Close();
                    }
                }

                // Persistence in the same isolated local profile: reload opens in High contrast with popup check in the right place.
                MainWindow reloaded = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    Check.True(reloaded.IsColorBlindMode, "saved color-blind choice loads for the same local profile");
                    Check.Equal(AppearanceMode.HighContrast, reloaded.AppearanceMode, "saved High contrast mode restored");
                    Check.Equal(ColorBlindTheme.HighContrastPalette.Canvas, ((SolidColorBrush)((Panel)reloaded.RootVisual).Background).Color, "reloaded window starts in saved palette");
                    Check.Equal(ColorBlindTheme.HighContrastPalette.Primary, ((SolidColorBrush)Ui<Button>(reloaded, "PrimaryButton").Background).Color, "reloaded CTA uses saved palette");
                    Check.True(ReferenceEquals(Ui<Image>(reloaded, "EmptyBackImage").Source, reloaded.RootVisual.FindResource("FolderBackArtHc")), "reloaded artwork uses High contrast variant");
                    OpenAppearancePopupForTest(reloaded);
                    Check.True(AppearanceOptionFor(reloaded, AppearanceMode.HighContrast).IsChecked == true, "popup checks restored High contrast option");
                    Check.Equal(Visibility.Visible, TemplateBorderOf(AppearanceOptionFor(reloaded, AppearanceMode.HighContrast), "CheckDot").Visibility, "restored option shows current check mark");
                    Check.Equal(Visibility.Collapsed, TemplateBorderOf(AppearanceOptionFor(reloaded, AppearanceMode.Default), "CheckDot").Visibility, "other options show no check mark");
                    TapAppearanceOption(reloaded, AppearanceMode.Default);
                    Check.False(reloaded.IsColorBlindMode, "choosing Default disables color-blind mode");
                    Check.Equal(Color.FromRgb(0xF5, 0xF7, 0xFC), ((SolidColorBrush)((Panel)reloaded.RootVisual).Background).Color, "normal canvas restored");
                    Check.Equal(Color.FromRgb(0xEA, 0xF0, 0xFF), ((SolidColorBrush)Ui<Border>(reloaded, "ChooserCard").Background).Color, "normal hero restored");
                    Check.Equal(Color.FromRgb(0x26, 0x56, 0xE8), ((SolidColorBrush)Ui<Button>(reloaded, "PrimaryButton").Background).Color, "normal cobalt CTA restored");
                    Check.True(ReferenceEquals(Ui<Image>(reloaded, "EmptyBackImage").Source, reloaded.RootVisual.FindResource("FolderBackArt")), "normal folder artwork restored");
                    Check.Contains("\"mode\":\"default\"", File.ReadAllText(paths.AppearanceFile), "return to Default persisted");
                    Check.Equal(devicesBefore, File.ReadAllText(paths.DevicesFile), "devices.json never changed across palette choices");
                    Check.True(!Directory.Exists(paths.IdentityDirectory) || Directory.GetFiles(paths.IdentityDirectory, "*", SearchOption.AllDirectories).Length == 0, "identity untouched across palette choices");
                }
                finally
                {
                    reloaded.Close();
                }

                // Separate local profile keeps its own default: no leakage of appearance preference.
                using (TempDir other = new TempDir("wpf-colorblind-other"))
                {
                    EnginePaths otherPaths = new EnginePaths(Path.Combine(other.Path, "Local AppData"));
                    MainWindow fresh = OpenWindow(otherPaths, new StaticSuggester(null), SelfExe(), false, 920, 740);
                    try
                    {
                        Check.False(fresh.IsColorBlindMode, "separate local profile defaults to normal mode");
                        Check.Equal(AppearanceMode.Default, fresh.AppearanceMode, "separate profile starts at Default");
                        Check.False(File.Exists(otherPaths.AppearanceFile), "no appearance file created for untouched profile");
                        Check.Equal(Color.FromRgb(0xF5, 0xF7, 0xFC), ((SolidColorBrush)((Panel)fresh.RootVisual).Background).Color, "separate profile keeps normal canvas");
                        OpenAppearancePopupForTest(fresh);
                        Check.True(AppearanceOptionFor(fresh, AppearanceMode.Default).IsChecked == true, "separate profile popup checks Default");
                    }
                    finally
                    {
                        fresh.Close();
                    }
                }
            }

            // 2. Real offscreen popup preview PNG (fake data only, 920x740, reduced-motion rendering).
            using (TempDir previewTemp = new TempDir("wpf-colorblind-preview"))
            {
                EnginePaths previewPaths = new EnginePaths(Path.Combine(previewTemp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(previewPaths);
                seed.SavePairedPeer("Phone", Pin, "192.168.1.50");
                Check.True(seed.Save(), "popup preview profile saved");
                MainWindow preview = CreatePreviewWindow(previewPaths, "192.168.1.10");
                try
                {
                    preview.SelectAppearanceMode(AppearanceMode.RedGreen);
                    preview.OpenAppearancePopup();
                    Pump(preview);
                    Check.True(preview.IsAppearancePopupOpen, "popup is open for the preview render");
                    SavePreview(preview, "preview-colorblind-popup.png");
                    Check.Equal(AppearanceMode.RedGreen, preview.AppearanceMode, "popup preview rendered in Red-green palette");
                    Check.True(preview.IsAppearancePopupOpen, "popup stays open across the offscreen render");
                }
                finally
                {
                    preview.Close();
                }
            }
        }

        private static void ReceiveNearbyFlow()
        {
            // 1. One-tap Receive nearby on normal Wi-Fi Receive: default destination, helper, args, offer consent, visibility off after.
            using (TempDir temp = new TempDir("wpf-receive-nearby"))
            {
                string downloadsRoot = Path.Combine(temp.Path, "Downloads");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile phone = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.50");
                Check.True(seed.Save(), "seed saved");
                string devicesBefore = File.ReadAllText(paths.DevicesFile);
                string expectedDest = Path.GetFullPath(Path.Combine(downloadsRoot, "FastShare"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-full-states"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    window.DefaultDownloadsRootOverride = downloadsRoot;
                    try
                    {
                        Check.Equal(phone.Id, window.SelectedDeviceId, "sole saved phone selected at startup");
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.Equal(phone.Id, window.SelectedDeviceId, "sole saved phone restored/selected in Receive");
                        Border panel = Ui<Border>(window, "ReceiveNearbyPanel");
                        Button nearby = Ui<Button>(window, "ReceiveNearbyButton");
                        Check.Equal(Visibility.Visible, panel.Visibility, "Receive nearby panel visible on normal Wi-Fi Receive");
                        Check.True(nearby.IsVisible && nearby.IsEnabled, "one-tap Receive nearby control available");
                        Check.Equal("Receive nearby", nearby.Content as string, "visible Receive nearby label");
                        Check.Equal("Receive nearby", AutomationProperties.GetName(nearby), "Receive nearby accessible name");
                        Check.Contains("up to 10 minutes", AutomationProperties.GetHelpText(nearby), "accessible help includes visibility limit");
                        string helper = Ui<TextBlock>(window, "ReceiveNearbyHelperText").Text;
                        Check.Contains("up to 10 minutes", helper, "helper states visibility limit");
                        Check.Contains("this Wi-Fi", helper, "helper states it is visible on Wi-Fi");
                        Check.Contains("Only Pixel 9 can send", helper, "helper names the only trusted phone allowed");
                        Check.Contains("every file still needs your Accept", helper, "helper states every file needs Accept");
                        Check.Equal(expectedDest, window.DefaultReceiveDestination, "default destination is Downloads\\FastShare");
                        Check.Contains(expectedDest, Ui<TextBlock>(window, "ReceiveNearbyDestinationText").Text, "destination visible before tap");
                        Check.Contains("never overwritten", Ui<TextBlock>(window, "ReceiveNearbyDestinationText").Text, "collision-safe destination explained");
                        Check.False(Directory.Exists(expectedDest), "default destination is not created before the explicit tap");
                        Check.False(window.IsBusy, "nothing started before tap");
                        Check.False(File.Exists(capture.Path), "no child before the explicit tap");

                        // Visibility helper is omitted outside normal Wi-Fi Receive (Send, USB, Offline, Advanced).
                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                        Check.Equal(Visibility.Collapsed, panel.Visibility, "Receive nearby hidden on Send");
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                        Pump(window);
                        Check.Equal(Visibility.Collapsed, panel.Visibility, "Receive nearby hidden on USB receive");
                        Ui<RadioButton>(window, "WifiTransportButton").IsChecked = true;
                        Pump(window);
                        Check.Equal(Visibility.Visible, panel.Visibility, "Receive nearby visible again on Wi-Fi receive");
                        SetField(window, "_offlineMode", true);
                        InvokePrivate(window, "UpdateSimpleVisibility");
                        Pump(window);
                        Check.Equal(Visibility.Collapsed, panel.Visibility, "Receive nearby hidden in Offline Wi-Fi");
                        SetField(window, "_offlineMode", false);
                        InvokePrivate(window, "UpdateSimpleVisibility");
                        Pump(window);
                        Check.Equal(Visibility.Visible, panel.Visibility, "Receive nearby visible after leaving Offline Wi-Fi");

                        // One explicit tap starts immediately: no redundant review overlay, pinned TLS, advertise with FastShare-PC, confirm-offer.
                        Click(nearby);
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "one-tap Receive nearby opens no redundant review");
                        Check.True(window.IsBusy, "tap starts the receiver");
                        Check.True(window.IsReceiveNearbyActive && window.IsVisibilityWindowActive, "quick visibility session active");
                        Check.True(Directory.Exists(expectedDest), "default destination created on the explicit tap");
                        Check.Equal(expectedDest, GetField(window, "_folderPath") as string, "default destination stored as the selected folder");
                        Check.Equal("FastShare", Ui<TextBlock>(window, "SelectedBaseNameText").Text, "chooser visibly shows the destination folder");
                        Check.True(WaitFor(window, delegate
                        {
                            return window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled;
                        }, 10000), "quick receive still requires explicit Accept for the offered file; status=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Check.True(window.IsBusy, "waiting for Accept keeps receiver running");
                        Check.Equal(Visibility.Visible, Ui<TextBlock>(window, "ReceiveNearbyVisibilityText").Visibility, "active visibility indicator shown");
                        Check.False(string.IsNullOrEmpty(Ui<TextBlock>(window, "ReceiveNearbyVisibilityText").Text), "active visibility helper text present");
                        string captured = capture.ReadAll();
                        string expectedArgs = "scenario=receive-full-states|env=1|args=receive\u001f--listen\u001f192.168.1.10:9440\u001f--out\u001f" + expectedDest +
                            "\u001f--collision\u001frename\u001f--advertise\u001f--name\u001fFastShare-PC\u001f--confirm-offer\u001f--peer\u001f" + Pin +
                            "\u001f--tls\u001f--identity\u001f" + paths.IdentityDirectory + "\u001f--journal\u001f" + paths.ReceiveJournal;
                        Check.Contains(expectedArgs, captured, "quick receive emits exact pinned TLS + advertise + FastShare-PC + confirm-offer + rename collision args");
                        Check.False(captured.Contains("--trust"), "quick receive adds no new trust");
                        Check.False(captured.Contains("pair\u001f") || captured.Contains("trust\u001f"), "no pairing or trust child ran");
                        Check.Equal(1, captured.Split('\n').Count(line => line.StartsWith("scenario=", StringComparison.Ordinal)), "only one receive child ran");
                        Check.Equal(devicesBefore, File.ReadAllText(paths.DevicesFile), "quick receive does not rewrite devices.json");
                        Check.False(File.Exists(paths.TrustStore), "quick receive never writes a trust store");

                        Click(Ui<Button>(window, "OfferAcceptButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate
                        {
                            return !window.IsBusy && !window.IsReceiveNearbyActive && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified");
                        }, 12000), "accepted quick receive completes verified; status=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Pump(window);
                        Check.Equal("File received \u2014 Verified", Ui<TextBlock>(window, "StatusTitle").Text, "verified receipt shown");
                        Check.Equal(phone.Id, window.SelectedDeviceId, "trusted phone selection retained");
                        Check.False(window.IsVisibilityWindowActive, "visibility timer stopped after receive");
                        Check.False(window.IsAdvertiseActive, "advertising state off after receive");
                        Check.False(Ui<CheckBox>(window, "VisibleCheckBox").IsChecked == true, "manual visibility checkbox is off after receive");
                        Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "ReceiveNearbyVisibilityText").Visibility, "active visibility indicator hidden after receive");
                        string idleHelper = Ui<TextBlock>(window, "ReceiveNearbyHelperText").Text;
                        Check.Contains("Only Pixel 9 can send", idleHelper, "helper returns to idle trusted-phone guidance");
                        Check.False(idleHelper.Contains("is active"), "helper no longer claims active visibility");
                        Check.True(File.Exists(paths.SelectionFile), "explicit selection preference persisted");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // 2. Ten-minute listening cap (shortened via test seam): stops only a still-listening receiver; selected folder wins over default.
            using (TempDir temp = new TempDir("wpf-receive-nearby-timeout"))
            {
                string downloadsRoot = Path.Combine(temp.Path, "Downloads");
                string customInbox = Path.Combine(temp.Path, "Chosen Inbox");
                Directory.CreateDirectory(customInbox);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile phone = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.50");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-hang-listening"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    window.DefaultDownloadsRootOverride = downloadsRoot;
                    window.VisibilityWindowSecondsOverride = 0.45;
                    try
                    {
                        window.SelectMode(OperationKind.Receive);
                        SetField(window, "_folderPath", customInbox);
                        InvokePrivate(window, "UpdateChooserState");
                        InvokePrivate(window, "UpdateReceiveNearbyUi");
                        Pump(window);
                        Check.Contains(customInbox, Ui<TextBlock>(window, "ReceiveNearbyDestinationText").Text, "selected folder shown as destination");
                        Click(Ui<Button>(window, "ReceiveNearbyButton"));
                        Pump(window);
                        Check.True(window.IsBusy, "listening receive starts");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && !window.IsReceiveNearbyActive; }, 8000), "short visibility window ends listening receiver");
                        Pump(window);
                        Check.Equal("Receive nearby ended", Ui<TextBlock>(window, "StatusTitle").Text, "timeout result has its own honest title");
                        Check.Contains("No sender connected", Ui<TextBlock>(window, "StatusDetail").Text, "timeout detail explains why it stopped");
                        Check.Contains("visibility is off", Ui<TextBlock>(window, "StatusDetail").Text, "timeout detail states visibility off");
                        Check.False(window.IsVisibilityWindowActive, "visibility timer stopped after timeout");
                        Check.False(window.IsAdvertiseActive, "advertise state off after timeout");
                        Check.False(Ui<CheckBox>(window, "VisibleCheckBox").IsChecked == true, "visibility checkbox off after timeout");
                        Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "ReceiveNearbyVisibilityText").Visibility, "active visibility indicator hidden after timeout");
                        string captured = capture.ReadAll();
                        Check.Contains("--out\u001f" + customInbox + "\u001f--collision\u001frename\u001f--advertise\u001f--name\u001fFastShare-PC", captured, "selected folder and safe collision used; FastShare-PC advertised");
                        Check.False(Directory.Exists(Path.Combine(downloadsRoot, "FastShare")), "default destination not created when a folder is already selected");
                        Check.False(captured.Contains("--trust"), "timeout receive adds no trust");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // 3. Expiry never interrupts a connected/authenticated transfer: complete the accepted offer and verify.
            using (TempDir temp = new TempDir("wpf-receive-nearby-auth"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile phone = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.50");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-full-states"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    window.DefaultDownloadsRootOverride = Path.Combine(temp.Path, "Downloads");
                    window.VisibilityWindowSecondsOverride = 1.2;
                    try
                    {
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Click(Ui<Button>(window, "ReceiveNearbyButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled; }, 10000), "connected transfer reaches offer before visibility window ends");
                        Check.True(WaitFor(window, delegate { return !window.IsVisibilityWindowActive; }, 5000), "visibility window expiry processed after peer connected");
                        Pump(window);
                        Check.True(window.IsBusy, "visibility expiry does not interrupt connected/authenticated transfer");
                        Check.True(window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled, "offer still awaiting Accept");
                        Check.False(Ui<TextBlock>(window, "StatusTitle").Text.Contains("ended"), "no timeout cancellation title during connected transfer");
                        Click(Ui<Button>(window, "OfferAcceptButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "connected transfer finishes verified after visibility expiry; status=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Check.Equal("File received \u2014 Verified", Ui<TextBlock>(window, "StatusTitle").Text, "verified receipt still shown");
                        Check.False(window.IsAdvertiseActive, "advertise off after connected transfer completes");
                        Check.False(Ui<CheckBox>(window, "VisibleCheckBox").IsChecked == true, "visibility off after connected transfer completes");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // 4. No saved phone: explicit one-time Pair phone guidance for both Receive nearby and Find nearby; no child starts.
            using (TempDir temp = new TempDir("wpf-receive-nearby-empty"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    window.DefaultDownloadsRootOverride = Path.Combine(temp.Path, "Downloads");
                    try
                    {
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "ReceiveNearbyPanel").Visibility, "Receive nearby panel still visible with guidance when empty");
                        Check.True(Ui<Button>(window, "ReceiveNearbyButton").IsEnabled, "Receive nearby control reachable for guidance");
                        string helper = Ui<TextBlock>(window, "ReceiveNearbyHelperText").Text;
                        Check.Contains("Pair phone once first", helper, "no saved phone guidance says one-time Pair phone first");
                        Check.Contains("Find nearby", helper, "guidance explains Find nearby cannot see unopened/unpaired receivers");
                        Check.Contains("visible on Wi-Fi for up to 10 minutes", helper, "guidance keeps visibility helper facts");
                        Check.Contains("every file needs Accept", helper, "guidance keeps Accept requirement");
                        Check.True(Ui<Button>(window, "PairPhoneEmptyButton").IsVisible, "Pair phone CTA visible in empty state");
                        Click(Ui<Button>(window, "ReceiveNearbyButton"));
                        Pump(window);
                        Check.Equal("Pair phone first", Ui<TextBlock>(window, "StatusTitle").Text, "tapping Receive nearby without a phone gives Pair phone-first guidance");
                        Check.Contains("Find nearby", Ui<TextBlock>(window, "StatusDetail").Text, "guidance explains discovery limitation");
                        Check.False(window.IsBusy, "no receiver started without a saved phone");
                        Check.False(window.IsPairOpen, "guidance does not auto-start pairing");
                        Check.False(File.Exists(capture.Path), "no child started by empty Receive nearby");

                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                        Click(Ui<Button>(window, "FindNearbyButton"));
                        Pump(window);
                        Check.Equal("Pair phone first", Ui<TextBlock>(window, "StatusTitle").Text, "Find nearby with no saved phone gives Pair phone-first guidance");
                        Check.Contains("Find nearby matches saved phones", Ui<TextBlock>(window, "StatusDetail").Text, "guidance explains Find nearby matches saved phones only");
                        Check.Contains("paired and opened", Ui<TextBlock>(window, "StatusDetail").Text, "guidance explains unopened/unpaired receivers are invisible");
                        Check.False(window.IsDiscovering, "no discovery runs with no saved phone");
                        Check.False(File.Exists(capture.Path), "no discovery child started with no saved phone");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // 5. Find nearby requires a concrete private Wi-Fi bind address and is bounded by the UI timeout (not only engine).
            using (TempDir temp = new TempDir("wpf-nearby-bind"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.50");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("8.8.8.8"), SelfExe(), false, 920, 740);
                    try
                    {
                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                        Click(Ui<Button>(window, "FindNearbyButton"));
                        Pump(window);
                        Check.Equal("Nearby search needs Wi-Fi", Ui<TextBlock>(window, "StatusTitle").Text, "non-private suggestion is rejected as a discovery bind");
                        Check.False(window.IsDiscovering, "no discovery attempted without a private bind address");
                        Check.False(File.Exists(capture.Path), "no discovery child started for a non-private bind address");

                        Ui<TextBox>(window, "LocalIpBox").Text = "192.168.1.10";
                        window.NearbyDiscoveryUiTimeoutMsOverride = 250;
                        using (new EnvScope("FAKEFTX_SCENARIO", "discover-hang"))
                        {
                            Click(Ui<Button>(window, "FindNearbyButton"));
                            Pump(window);
                            Check.True(window.IsDiscovering, "explicit discovery started with concrete private bind");
                            Check.True(WaitFor(window, delegate { return !window.IsDiscovering; }, 4000), "hard UI timeout stops a hanging discovery");
                            Pump(window);
                            Check.Equal("Nearby search finished", Ui<TextBlock>(window, "StatusTitle").Text, "timed-out bounded search ends with finished status");
                            string captured = capture.ReadAll();
                            Check.Contains("scenario=discover-hang", captured, "bounded discover child ran");
                            Check.Contains("args=discover\u001f--nearby\u001f--bind\u001f192.168.1.10\u001f--timeout\u001f6", captured, "discover uses concrete private Wi-Fi IPv4 bind and 6-second engine timeout");
                            Check.Equal(0, window.NearbyHintCount, "timed-out search leaves no hints");
                            Check.False(File.Exists(paths.TrustStore), "discovery never writes trust");
                        }
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void SavedPhoneRestoreAndPersistenceFlow()
        {
            // 1. Sole saved phone selected; multiple restore explicit last pin; manual entry preserved across modes and restart.
            using (TempDir temp = new TempDir("wpf-selection-restore"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                DeviceProfile kitchen = seed.RememberVerified("Kitchen phone", Pin2, "192.168.1.50");
                Check.True(seed.Save(), "seed saved");
                SelectionPreferences.Save(paths, new DeviceSelectionPreference { LastSelectedPin = kitchen.Pin, ExplicitSelection = true });

                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    Check.Equal(kitchen.Id, window.SelectedDeviceId, "multiple saved phones restore the explicit last selection matched by pin");
                    Check.True(FindSimpleCard(window, kitchen.Id).IsChecked == true, "restored selection shown on the phone card");
                    Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SavedDevicePanel").Visibility, "saved device row visible for restored selection");
                    window.SelectMode(OperationKind.Receive);
                    Pump(window);
                    Check.Equal(kitchen.Id, window.SelectedDeviceId, "restored selection kept in Receive");
                    window.SelectMode(OperationKind.Send);
                    Pump(window);
                    Check.Equal(kitchen.Id, window.SelectedDeviceId, "restored selection kept back in Send");

                    ClickSimpleCard(window, pixel.Id);
                    Pump(window);
                    Check.Equal(pixel.Id, window.SelectedDeviceId, "explicit saved phone tap updates selection");
                    Check.Contains(Pin, File.ReadAllText(paths.SelectionFile), "explicit selection preference stores the chosen saved pin");
                    Check.Equal(2, window.DeviceStore.Devices.Count, "selection preference never adds/removes devices");

                    // Explicit Manual pin choice is persisted and never overwritten by restore.
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    ClickDeviceChip(window, null);
                    Pump(window);
                    Check.True(window.SelectedDeviceId == null, "explicit manual choice clears saved selection");
                    Check.True(File.ReadAllText(paths.SelectionFile).Contains("\"manual\":true"), "manual preference persisted");
                    Ui<TextBox>(window, "PinBox").Text = Pin;
                    window.SelectMode(OperationKind.Receive);
                    Pump(window);
                    Check.True(window.SelectedDeviceId == null, "manual entry preserved: no saved phone auto-selected on Receive");
                    Check.Equal(Pin, Ui<TextBox>(window, "PinBox").Text, "typed manual fingerprint preserved across mode switch");
                    window.SelectMode(OperationKind.Send);
                    Pump(window);
                    Check.True(window.SelectedDeviceId == null, "manual entry preserved back in Send");
                    Check.Equal(Pin, Ui<TextBox>(window, "PinBox").Text, "typed manual fingerprint preserved back in Send");
                }
                finally
                {
                    window.Close();
                }

                MainWindow manualReload = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    Check.True(manualReload.SelectedDeviceId == null, "persisted manual preference is preserved at startup even with saved phones");
                    ClickSimpleCard(manualReload, kitchen.Id);
                    Pump(manualReload);
                    Check.Equal(kitchen.Id, manualReload.SelectedDeviceId, "choosing a saved phone again exits manual preference");
                    Check.Contains(kitchen.Pin, File.ReadAllText(paths.SelectionFile), "new explicit saved selection persisted by pin");
                }
                finally
                {
                    manualReload.Close();
                }

                MainWindow savedReload = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    Check.Equal(kitchen.Id, savedReload.SelectedDeviceId, "saved pin selection restored again on startup");
                    savedReload.SelectMode(OperationKind.Receive);
                    Pump(savedReload);
                    Check.Equal(kitchen.Id, savedReload.SelectedDeviceId, "saved pin selection stays selected in Receive");
                }
                finally
                {
                    savedReload.Close();
                }
            }

            // 2. Remembered receiver persists after a verified Send, restores at startup, and is usable for both directions.
            using (TempDir temp = new TempDir("wpf-remember-send-persist"))
            {
                string file = Path.Combine(temp.Path, "persist-send.bin");
                File.WriteAllBytes(file, new byte[2048]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "send-quick"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        PrepareManualSend(window, file, "192.168.1.50", "192.168.1.10");
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "manual send verified");
                        Pump(window);
                        Check.True(window.IsRememberOfferVisible, "remember offered after verified send");
                        Ui<TextBox>(window, "RememberNameBox").Text = "Desk receiver";
                        Click(Ui<Button>(window, "RememberSaveButton"));
                        Check.True(WaitFor(window, delegate { return window.DeviceStore.Devices.Count == 1 && window.SelectedDeviceId != null && !window.IsRememberOfferVisible; }, 5000), "remembered receiver saved and selected");
                        Pump(window);
                    }
                    finally
                    {
                        window.Close();
                    }

                    DeviceProfile stored = new DeviceStore(paths).FindByPin(Pin);
                    Check.True(stored != null, "remembered receiver persisted in devices.json after Send");
                    Check.Equal("Desk receiver", stored.Name, "remembered receiver name persisted");
                    Check.Equal("192.168.1.50", stored.Address, "remembered receiver address persisted");
                    Check.Equal(Pin, stored.Pin, "remembered receiver pin persisted");
                    string captureBefore = capture.ReadAll();

                    MainWindow reopened = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Check.Equal(stored.Id, reopened.SelectedDeviceId, "sole remembered receiver restored/selected on startup");
                        reopened.SelectMode(OperationKind.Receive);
                        Pump(reopened);
                        Check.Equal(stored.Id, reopened.SelectedDeviceId, "remembered receiver stays selected in Receive");
                        reopened.SelectMode(OperationKind.Send);
                        Pump(reopened);
                        Check.Equal(stored.Id, reopened.SelectedDeviceId, "remembered receiver stays selected back in Send");
                        Check.Equal(captureBefore, capture.ReadAll(), "startup and mode restore start no engine child");

                        // Saved remembered receiver is used directly by the named Send primary, without manual pin entry or review.
                        SetField(reopened, "_filePath", file);
                        InvokePrivate(reopened, "UpdateChooserState");
                        Pump(reopened);
                        Check.Equal("Send to Desk receiver", Ui<Button>(reopened, "PrimaryButton").Content as string, "sole remembered receiver is named on the primary");
                        Check.Equal("Send to Desk receiver", AutomationProperties.GetName(Ui<Button>(reopened, "PrimaryButton")), "accessible primary names the remembered receiver");
                        Check.Equal(captureBefore, capture.ReadAll(), "selecting the file starts no child before the explicit click");
                        Click(Ui<Button>(reopened, "PrimaryButton"));
                        Pump(reopened);
                        Check.False(reopened.IsConfirmationOpen, "saved remembered receiver sends directly without extra review");
                        Check.True(WaitFor(reopened, delegate { return !reopened.IsBusy && Ui<TextBlock>(reopened, "StatusTitle").Text.Contains("Verified"); }, 12000), "remembered receiver direct send verifies");
                        Pump(reopened);
                        string rememberedSend = capture.ReadAll();
                        Check.Contains("send\u001f--connect\u001f192.168.1.50:9440\u001f--bind\u001f192.168.1.10\u001f--peer\u001f" + Pin + "\u001f--tls", rememberedSend, "direct send uses the remembered receiver address and pin with TLS");
                    }
                    finally
                    {
                        reopened.Close();
                    }
                }
            }

            // 3. Remembered sender persists after a verified Receive, restores at startup, and is usable for both directions.
            using (TempDir temp = new TempDir("wpf-remember-receive-persist"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "receive-full-states"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        PrepareManualReceive(window, folder, "192.168.1.10");
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled; }, 10000), "manual receive offer shown");
                        Click(Ui<Button>(window, "OfferAcceptButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "manual receive verified");
                        Pump(window);
                        Check.True(window.IsRememberOfferVisible, "remember offered after verified receive");
                        Ui<TextBox>(window, "RememberNameBox").Text = "Desk sender";
                        Click(Ui<Button>(window, "RememberSaveButton"));
                        Check.True(WaitFor(window, delegate { return window.DeviceStore.Devices.Count == 1 && window.SelectedDeviceId != null && !window.IsRememberOfferVisible; }, 5000), "remembered sender saved and selected");
                        Pump(window);
                    }
                    finally
                    {
                        window.Close();
                    }

                    DeviceProfile stored = new DeviceStore(paths).FindByPin(Pin);
                    Check.True(stored != null, "remembered sender persisted in devices.json after Receive");
                    Check.Equal("Desk sender", stored.Name, "remembered sender name persisted");
                    Check.Equal("192.168.1.77", stored.Address, "remembered sender address from accepted peer persisted");
                    Check.Equal(Pin, stored.Pin, "remembered sender pin persisted");
                    string captureBefore = capture.ReadAll();

                    MainWindow reopened = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Check.Equal(stored.Id, reopened.SelectedDeviceId, "sole remembered sender restored/selected on startup");
                        reopened.SelectMode(OperationKind.Send);
                        Pump(reopened);
                        Check.Equal(stored.Id, reopened.SelectedDeviceId, "remembered sender stays selected in Send");
                        reopened.SelectMode(OperationKind.Receive);
                        Pump(reopened);
                        Check.Equal(stored.Id, reopened.SelectedDeviceId, "remembered sender stays selected in Receive");
                        Check.Equal(captureBefore, capture.ReadAll(), "startup and mode restore start no engine child");

                        SetField(reopened, "_folderPath", folder);
                        InvokePrivate(reopened, "UpdateChooserState");
                        Click(Ui<Button>(reopened, "PrimaryButton"));
                        Pump(reopened);
                        Check.True(reopened.IsConfirmationOpen, "saved remembered sender opens Receive review");
                        Check.Equal(FastShareValidation.FormatPinRows(Pin), Ui<TextBlock>(reopened, "ConfirmPinValue").Text, "review uses the remembered sender pin");
                        Check.Contains("not advertised", Ui<TextBlock>(reopened, "ConfirmAddressValue").Text, "manual receive remains quiet unless visibility is explicitly chosen");
                        reopened.DismissConfirmation();
                        Pump(reopened);
                        Check.Equal(captureBefore, capture.ReadAll(), "review alone starts no receive child");
                    }
                    finally
                    {
                        reopened.Close();
                    }
                }
            }
        }

        private static void SetWiFiBandMetadata(MainWindow window, StubWiFiBandDetector detector, WiFiBandMetadata metadata)
        {
            detector.Result = metadata;
            Task refresh = window.RefreshWiFiBandAsync();
            refresh.GetAwaiter().GetResult();
            Pump(window);
        }

        private static WiFiBandMetadata BandMetadata(WiFiBand active, bool known, bool b24, bool b5, bool b6, int? signal, bool? go5, bool? go6, string model)
        {
            return new WiFiBandMetadata
            {
                CardModel = model,
                ActiveBand = active,
                SupportedBandsKnown = known,
                Supported24 = b24,
                Supported5 = b5,
                Supported6 = b6,
                P2pGo5GHz = go5,
                P2pGo6GHz = go6,
                SignalPercent = signal
            };
        }

        private static void WiFiBandFlow()
        {
            // ---- 1. Trustworthy pure netsh parsing (synthetic text only; netsh is never executed). ----
            string interfaces5 = "There is 1 interface on the system:\r\n\r\n    Name                   : Wi-Fi\r\n    Description            : Intel(R) Wi-Fi 6 AX201 160MHz\r\n    GUID                   : 11111111-2222-3333-4444-555555555555\r\n    Physical address       : aa:bb:cc:dd:ee:ff\r\n    Interface type         : Primary\r\n    State                  : connected\r\n    SSID                   : Secret Network\r\n    BSSID                  : 11:22:33:44:55:66\r\n    Network type           : Infrastructure\r\n    Radio type             : 802.11ax\r\n    Authentication         : WPA3-Personal\r\n    Cipher                 : CCMP\r\n    Connection mode        : Profile\r\n    Band                   : 5 GHz\r\n    Channel                : 36\r\n    Receive rate (Mbps)    : 1201\r\n    Transmit rate (Mbps)   : 1201\r\n    Signal                 : 82% \r\n    Profile                : HomeNet\r\n";
            string drivers5 = "Interface name : Wi-Fi\r\n    Driver                  : Intel(R) Wi-Fi 6 AX201 160MHz\r\n    Vendor                  : Intel Corporation\r\n    Provider                : Microsoft\r\n    Date                    : 01-01-2025\r\n    Version                 : 23.50.0.1\r\n    INF file                : oem1.inf\r\n    Type                    : Native Wi-Fi Driver\r\n    Radio types supported     : 802.11a 802.11b 802.11g 802.11n 802.11ac 802.11ax\r\n    Number of supported bands : 2\r\n    2.4 GHz [ 20 40 ]\r\n    5 GHz [ 20 40 80 160 ]\r\n";
            string caps5 = "Wireless capabilities\r\n    P2P GO on 2.4 GHz : Supported\r\n    P2P GO on 5 GHz : Supported\r\n    P2P GO on 6 GHz : Not Supported\r\n";
            WiFiBandMetadata parsed = NetshWiFiBandDetector.ParseOutputs(interfaces5, drivers5, caps5);
            Check.Equal("Intel(R) Wi-Fi 6 AX201 160MHz", parsed.CardModel, "card model comes only from adapter Description");
            Check.Equal(WiFiBand.Band5, parsed.ActiveBand, "active band comes only from Band field, not channel or rate");
            Check.True(parsed.SupportedBandsKnown && parsed.Supported24 && parsed.Supported5 && !parsed.Supported6, "driver supported bands parsed from listed band lines + count");
            Check.True(parsed.P2pGo5GHz == true && parsed.P2pGo6GHz == false, "P2P GO 5/6 GHz capabilities parsed");
            Check.True(parsed.SignalPercent == 82, "signal percent parsed only from explicit Signal field");
            Check.Equal("5 GHz", WiFiBandMetadata.BandDisplayName(parsed.ActiveBand), "active band display");
            Check.Equal("2.4 GHz, 5 GHz", WiFiBandMetadata.BandListDisplay(parsed), "supported bands display");
            Check.Equal("5 GHz: Supported \u00b7 6 GHz: Not Supported", WiFiBandMetadata.P2pGoDisplay(parsed.P2pGo5GHz, parsed.P2pGo6GHz), "P2P GO display");
            string combined = parsed.ToString() + "|" + parsed.CardModel + "|" + WiFiBandMetadata.BandListDisplay(parsed);
            Check.False(combined.Contains("Secret Network") || combined.Contains("HomeNet") || combined.Contains("11:22:33") || combined.Contains("aa:bb:cc") || combined.Contains("11111111-2222"), "SSID, profile, BSSID, MAC, GUID are discarded and never enter metadata/ToString");

            // Channel/rates/brand cannot infer band when Band is absent.
            string noBand = interfaces5.Replace("    Band                   : 5 GHz\r\n", "");
            WiFiBandMetadata parsedNoBand = NetshWiFiBandDetector.ParseOutputs(noBand, drivers5, caps5);
            Check.Equal(WiFiBand.Unknown, parsedNoBand.ActiveBand, "missing Band stays Unknown even with 5 GHz-capable card model, channel 36 and high rates");

            // Multiple adapters: select the single connected adapter and its matching driver section.
            string multiInterfaces = "There are 2 interfaces on the system:\r\n\r\n    Name                   : Old USB Wi-Fi\r\n    Description            : Old 2.4-only dongle\r\n    State                  : disconnected\r\n    Band                   : 2.4 GHz\r\n    Signal                 : 95%\r\n\r\n    Name                   : Wi-Fi\r\n    Description            : Intel(R) Wi-Fi 6E AX211\r\n    State                  : connected\r\n    Band                   : 6 GHz\r\n    Signal                 : 64%\r\n";
            string multiDrivers = "Interface name : Old USB Wi-Fi\r\n    Number of supported bands : 1\r\n    2.4 GHz [ 20 ]\r\n\r\nInterface name : Wi-Fi\r\n    Number of supported bands : 3\r\n    2.4 GHz [ 20 40 ]\r\n    5 GHz [ 20 40 80 160 ]\r\n    6 GHz [ 80 160 320 ]\r\n";
            string capsBoth = "P2P GO on 5 GHz : Supported\r\nP2P GO on 6 GHz : Supported\r\n";
            WiFiBandMetadata multi = NetshWiFiBandDetector.ParseOutputs(multiInterfaces, multiDrivers, capsBoth);
            Check.Equal("Intel(R) Wi-Fi 6E AX211", multi.CardModel, "connected adapter selected over disconnected one");
            Check.Equal(WiFiBand.Band6, multi.ActiveBand, "selected adapter active band");
            Check.True(multi.SupportedBandsKnown && multi.Supported24 && multi.Supported5 && multi.Supported6, "driver section scoped by matching Interface name");
            Check.True(multi.P2pGo5GHz == true && multi.P2pGo6GHz == true, "global capabilities applied to single selected adapter");

            // Two connected adapters: ambiguous -> Unknown.
            string twoConnected = multiInterfaces.Replace("    State                  : disconnected\r\n    Band                   : 2.4 GHz\r\n    Signal                 : 95%\r\n", "    State                  : connected\r\n    Band                   : 2.4 GHz\r\n    Signal                 : 95%\r\n");
            WiFiBandMetadata ambiguous = NetshWiFiBandDetector.ParseOutputs(twoConnected, multiDrivers, capsBoth);
            Check.Equal(WiFiBand.Unknown, ambiguous.ActiveBand, "multiple connected adapters are ambiguous");
            Check.True(ambiguous.CardModel == null && !ambiguous.SupportedBandsKnown && !ambiguous.P2pGo5GHz.HasValue && !ambiguous.P2pGo6GHz.HasValue, "ambiguous adapters fail closed for all fields");

            // Driver interface-name mismatch: drivers cannot be attributed -> band support unknown.
            string mismatchedDrivers = multiDrivers.Replace("Interface name : Wi-Fi\r\n", "Interface name : Different Adapter\r\n");
            WiFiBandMetadata mismatch = NetshWiFiBandDetector.ParseOutputs(multiInterfaces.Replace("    State                  : disconnected\r\n    Band                   : 2.4 GHz\r\n    Signal                 : 95%\r\n", ""), mismatchedDrivers, capsBoth);
            Check.True(mismatch.CardModel != null, "adapter row still identified");
            Check.False(mismatch.SupportedBandsKnown, "mismatched Interface name leaves driver bands unknown");

            // Locale/format not recognized -> Unknown (never guess).
            string localized = "Il y a 1 interface sur le syst\u00e8me:\r\n    Nom                    : Wi-Fi\r\n    Description            : Carte Wi-Fi\r\n    \u00c9tat                  : connect\u00e9\r\n    Bande                  : 5 GHz\r\n";
            WiFiBandMetadata localizedResult = NetshWiFiBandDetector.ParseOutputs(localized, drivers5, caps5);
            Check.Equal(WiFiBand.Unknown, localizedResult.ActiveBand, "unsupported locale labels remain Unknown");
            Check.True(localizedResult.CardModel == null && !localizedResult.SupportedBandsKnown, "unsupported locale fails closed");

            // Count mismatch and active/supported contradiction fail closed.
            string badCountDrivers = drivers5.Replace("Number of supported bands : 2", "Number of supported bands : 3");
            WiFiBandMetadata badCount = NetshWiFiBandDetector.ParseOutputs(interfaces5, badCountDrivers, caps5);
            Check.False(badCount.SupportedBandsKnown, "supported band count mismatch is Unknown");
            string inconsistentInterfaces = interfaces5.Replace("Band                   : 5 GHz", "Band                   : 6 GHz");
            WiFiBandMetadata inconsistent = NetshWiFiBandDetector.ParseOutputs(inconsistentInterfaces, drivers5, caps5);
            Check.Equal(WiFiBand.Unknown, inconsistent.ActiveBand, "active band not in driver-supported set becomes Unknown");
            Check.False(inconsistent.SupportedBandsKnown && inconsistent.P2pGo5GHz.HasValue, "contradictory band facts fail closed");

            // Single driver section without Interface name is still usable; unknown/partial capability values stay null.
            string noInterfaceDrivers = "Number of supported bands : 1\r\n    2.4 GHz [ 20 40 ]\r\n";
            string interfaces24 = interfaces5.Replace("Band                   : 5 GHz", "Band                   : 2.4 GHz");
            WiFiBandMetadata only24 = NetshWiFiBandDetector.ParseOutputs(interfaces24, noInterfaceDrivers, "P2P GO on 5 GHz : Unknown\r\n");
            Check.True(only24.SupportedBandsKnown && only24.Supported24 && !only24.Supported5 && !only24.Supported6, "single unnamed driver section is used and verified 2.4-only");
            Check.Equal(WiFiBand.Band24, only24.ActiveBand, "active 2.4 GHz matches 2.4-only driver bands");
            Check.True(only24.IsVerified24Only, "2.4-only hardware flag");
            Check.False(only24.P2pGo5GHz.HasValue || only24.P2pGo6GHz.HasValue, "unknown/absent GO values remain Unknown");
            Check.Equal("Unknown", WiFiBandMetadata.P2pGoDisplay(null, null), "P2P GO display unknown");

            // Fixed absolute netsh path; no PATH/relative command.
            string netshPath = NetshWiFiBandDetector.NetshExecutablePath;
            Check.True(!string.IsNullOrEmpty(netshPath) && Path.IsPathRooted(netshPath) && netshPath.EndsWith("System32\\netsh.exe", StringComparison.OrdinalIgnoreCase), "netsh is addressed by fixed absolute System32 path; got " + netshPath);
            Check.False(NetshWiFiBandDetector.InterfacesArguments.Contains("connect") || NetshWiFiBandDetector.InterfacesArguments.Contains("show networks"), "detector uses read-only show interfaces, never scans or connects");

            // ---- 2. UI: compact readout, accessible popup, visibility, refresh, warnings, color modes. ----
            using (TempDir temp = new TempDir("wpf-wifi-band"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                seed.SavePairedPeer("Phone", Pin, "192.168.1.50");
                Check.True(seed.Save(), "seed saved");
                StubWiFiBandDetector detector = new StubWiFiBandDetector();
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740, detector);
                try
                {
                    Check.True(detector.Calls >= 1, "startup refresh runs detector once loaded; calls=" + detector.Calls);
                    Button bandButton = Ui<Button>(window, "WiFiBandButton");
                    TextBlock bandText = Ui<TextBlock>(window, "WiFiBandText");
                    Check.Equal(Visibility.Visible, bandButton.Visibility, "band readout visible on normal Wi-Fi Send");
                    Check.Equal("Wi-Fi \u00b7 5 GHz", bandText.Text, "compact readout shows Wi-Fi · active band");
                    Check.Equal("WiFiBandButton", AutomationProperties.GetAutomationId(bandButton), "band readout automation id");
                    Check.Contains("Wi-Fi \u00b7 5 GHz", AutomationProperties.GetName(bandButton), "band readout accessible name includes visible readout");
                    Check.Equal(Visibility.Collapsed, Ui<Border>(window, "WiFiBandWarning").Visibility, "no warning on 5 GHz");
                    window.SelectMode(OperationKind.Receive);
                    Pump(window);
                    Check.Equal(Visibility.Visible, bandButton.Visibility, "band readout visible on normal Wi-Fi Receive");
                    Check.Equal("Wi-Fi \u00b7 5 GHz", bandText.Text, "band readout remains accurate on Receive");

                    // Hidden on USB / Offline.
                    Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                    Pump(window);
                    Check.Equal(Visibility.Collapsed, bandButton.Visibility, "band readout hidden on USB receive");
                    Ui<RadioButton>(window, "WifiTransportButton").IsChecked = true;
                    Pump(window);
                    Check.Equal(Visibility.Visible, bandButton.Visibility, "band readout returns on Wi-Fi");
                    SetField(window, "_offlineMode", true);
                    InvokePrivate(window, "UpdateSimpleVisibility");
                    Pump(window);
                    Check.Equal(Visibility.Collapsed, bandButton.Visibility, "band readout hidden in Offline Wi-Fi");
                    SetField(window, "_offlineMode", false);
                    InvokePrivate(window, "UpdateSimpleVisibility");
                    Pump(window);
                    Check.Equal(Visibility.Visible, bandButton.Visibility, "band readout returns after Offline Wi-Fi");

                    // Detail popup anchored inside window; model, active band, driver bands, P2P GO 5/6.
                    Click(bandButton);
                    Pump(window);
                    Check.True(window.IsWiFiInfoPopupOpen, "clicking readout opens detail popup");
                    Grid infoLayer = Ui<Grid>(window, "WiFiInfoLayer");
                    Border infoPopup = Ui<Border>(window, "WiFiInfoPopup");
                    Check.Equal(Visibility.Visible, infoLayer.Visibility, "info popup layer visible");
                    Check.Equal("Intel(R) Wi-Fi 6 AX201 160MHz", Ui<TextBlock>(window, "WiFiInfoModelText").Text, "popup shows card model");
                    Check.Equal("5 GHz", Ui<TextBlock>(window, "WiFiInfoActiveBandText").Text, "popup shows active band");
                    Check.Equal("2.4 GHz, 5 GHz", Ui<TextBlock>(window, "WiFiInfoSupportedBandsText").Text, "popup shows driver supported bands");
                    Check.Equal("5 GHz: Supported \u00b7 6 GHz: Not Supported", Ui<TextBlock>(window, "WiFiInfoP2pGoText").Text, "popup shows P2P GO 5/6 GHz support");
                    RootedPopupBounds(window, bandButton, infoPopup, "Wi-Fi info popup");
                    Check.True(Ui<Button>(window, "WiFiInfoCloseButton").IsVisible && Ui<Button>(window, "WiFiInfoCloseButton").Focusable, "popup close control accessible");
                    KeyEventArgs esc = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(window), 0, Key.Escape) { RoutedEvent = Keyboard.PreviewKeyDownEvent };
                    window.RaiseEvent(esc);
                    Pump(window);
                    Check.True(esc.Handled && !window.IsWiFiInfoPopupOpen, "Escape closes info popup");
                    Check.Equal(Visibility.Collapsed, infoLayer.Visibility, "info popup layer hidden after Escape");
                    Click(bandButton);
                    Pump(window);
                    MouseButtonEventArgs outside = new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left) { RoutedEvent = UIElement.MouseLeftButtonDownEvent };
                    Ui<Grid>(window, "WiFiInfoDismissLayer").RaiseEvent(outside);
                    Pump(window);
                    Check.False(window.IsWiFiInfoPopupOpen, "outside click closes info popup");
                    Click(bandButton);
                    Pump(window);
                    Click(Ui<Button>(window, "WiFiInfoCloseButton"));
                    Pump(window);
                    Check.False(window.IsWiFiInfoPopupOpen, "Close button closes info popup");

                    // Unknown metadata and activation refresh.
                    SetWiFiBandMetadata(window, detector, WiFiBandMetadata.Unknown);
                    Check.Equal("Wi-Fi \u00b7 Unknown", bandText.Text, "unknown metadata readout says Unknown");
                    Check.Equal(Visibility.Collapsed, Ui<Border>(window, "WiFiBandWarning").Visibility, "no warning when detection is Unknown");
                    Click(bandButton);
                    Pump(window);
                    Check.Equal("Unknown", Ui<TextBlock>(window, "WiFiInfoModelText").Text, "unknown popup model");
                    Check.Equal("Unknown", Ui<TextBlock>(window, "WiFiInfoActiveBandText").Text, "unknown popup band");
                    Check.Equal("Unknown", Ui<TextBlock>(window, "WiFiInfoSupportedBandsText").Text, "unknown popup supported bands");
                    Check.Equal("Unknown", Ui<TextBlock>(window, "WiFiInfoP2pGoText").Text, "unknown popup GO support");
                    CloseWiFiInfoForTest(window);
                    int callsBeforeActivate = detector.Calls;
                    detector.Result = BandMetadata(WiFiBand.Band6, true, true, true, true, 88, true, true, "Wi-Fi 6E Card");
                    InvokePrivate(window, "OnWindowActivatedWiFiBand", window, EventArgs.Empty);
                    Check.True(WaitFor(window, delegate { return detector.Calls > callsBeforeActivate && window.WiFiBandInfo.ActiveBand == WiFiBand.Band6; }, 2000), "activation refreshes Wi-Fi band metadata");
                    Pump(window);
                    Check.Equal("Wi-Fi \u00b7 6 GHz", bandText.Text, "readout updates after activation refresh");

                    // 2.4 GHz current + strong + 6 supported -> yellow warning, triangle, dark text, suggest 6 GHz.
                    Border warning = Ui<Border>(window, "WiFiBandWarning");
                    TextBlock warningTitle = Ui<TextBlock>(window, "WiFiBandWarningTitle");
                    TextBlock warningAction = Ui<TextBlock>(window, "WiFiBandWarningActionText");
                    System.Windows.Shapes.Path warningIcon = Ui<System.Windows.Shapes.Path>(window, "WiFiBandWarningIcon");
                    SetWiFiBandMetadata(window, detector, BandMetadata(WiFiBand.Band24, true, true, true, true, 86, true, true, "Wi-Fi 6E Card"));
                    Check.Equal("Wi-Fi \u00b7 2.4 GHz", bandText.Text, "2.4 GHz readout");
                    Check.Equal(Visibility.Visible, warning.Visibility, "2.4 GHz warning visible");
                    Check.Equal("2.4 GHz \u00b7 Slower Wi-Fi", warningTitle.Text, "exact warning title");
                    Check.True(warningIcon.IsVisible && warningIcon.Data.ToString(CultureInfo.InvariantCulture).Contains("L14.8,13.9"), "triangle warning icon visible");
                    Check.True(warningIcon.Data.ToString(CultureInfo.InvariantCulture).Contains("M8,5.8"), "warning icon includes exclamation mark");
                    Check.Equal(Color.FromRgb(0xFF, 0xF4, 0xD9), ((SolidColorBrush)warning.Background).Color, "yellow warning background");
                    Check.Equal(Color.FromRgb(0x8A, 0x5A, 0x00), ((SolidColorBrush)warningTitle.Foreground).Color, "dark warning text");
                    Check.Equal(Color.FromRgb(0x8A, 0x5A, 0x00), ((SolidColorBrush)warningIcon.Stroke).Color, "dark warning icon");
                    Check.Equal("Switch to 6 GHz for faster Wi-Fi.", warningAction.Text, "strong signal + 6 GHz capability suggests 6 GHz");

                    // Not strong (or unknown signal) with 6 + 5 available -> suggest 5 GHz.
                    SetWiFiBandMetadata(window, detector, BandMetadata(WiFiBand.Band24, true, true, true, true, 55, true, false, "Wi-Fi 6E Card"));
                    Check.Equal("Switch to 5 GHz for faster Wi-Fi.", warningAction.Text, "weak/unknown signal suggests 5 GHz instead of 6 GHz");
                    SetWiFiBandMetadata(window, detector, BandMetadata(WiFiBand.Band24, true, true, true, false, 90, true, false, "Wi-Fi 5 Card"));
                    Check.Equal("Switch to 5 GHz for faster Wi-Fi.", warningAction.Text, "5 GHz-only upgrade suggests 5 GHz");
                    SetWiFiBandMetadata(window, detector, BandMetadata(WiFiBand.Band24, false, false, false, false, 90, null, null, "Wi-Fi Card"));
                    Check.Equal("Switch to 5 GHz if your router offers it, or move closer to the router.", warningAction.Text, "2.4 current with unknown driver bands stays honest");

                    // Verified 2.4-only hardware (active band unknown) still warns.
                    SetWiFiBandMetadata(window, detector, BandMetadata(WiFiBand.Unknown, true, true, false, false, 90, null, null, "2.4-only Card"));
                    Check.Equal("Wi-Fi \u00b7 Unknown", bandText.Text, "readout remains Unknown when active band absent");
                    Check.Equal(Visibility.Visible, warning.Visibility, "verified 2.4-only hardware shows warning");
                    Check.Equal("2.4 GHz \u00b7 Slower Wi-Fi", warningTitle.Text, "verified-only uses same exact warning title");
                    Check.Contains("supports only 2.4 GHz", warningAction.Text, "2.4-only suggestion names hardware limitation");
                    Check.Contains("5 or 6 GHz", warningAction.Text, "2.4-only suggests 5 or 6 GHz upgrade");

                    // Color-blind/High contrast modes keep readable dynamic warning colors and text/icon cues.
                    SetWiFiBandMetadata(window, detector, BandMetadata(WiFiBand.Band24, true, true, true, true, 90, true, false, "Wi-Fi 6 Card"));
                    window.SelectAppearanceMode(AppearanceMode.RedGreen);
                    Pump(window);
                    Check.Equal(ColorBlindTheme.RedGreenPalette.ErrorBg, ((SolidColorBrush)warning.Background).Color, "Red-green warning background follows palette");
                    Check.Equal(ColorBlindTheme.RedGreenPalette.ErrorText, ((SolidColorBrush)warningTitle.Foreground).Color, "Red-green warning text follows palette");
                    Check.Equal(ColorBlindTheme.RedGreenPalette.ErrorBorder, ((SolidColorBrush)warning.BorderBrush).Color, "Red-green warning border follows palette");
                    Check.Equal(warningIcon.Data.ToString(CultureInfo.InvariantCulture), Ui<System.Windows.Shapes.Path>(window, "WiFiBandWarningIcon").Data.ToString(CultureInfo.InvariantCulture), "warning keeps triangle + exclamation shape in color-blind mode");
                    window.SelectAppearanceMode(AppearanceMode.HighContrast);
                    Pump(window);
                    Check.Equal(ColorBlindTheme.HighContrastPalette.ErrorBg, ((SolidColorBrush)warning.Background).Color, "High contrast warning background follows palette");
                    Check.Equal(ColorBlindTheme.HighContrastPalette.ErrorText, ((SolidColorBrush)warningTitle.Foreground).Color, "High contrast warning text is black");
                    Check.Equal(ColorBlindTheme.HighContrastPalette.ErrorBorder, ((SolidColorBrush)warning.BorderBrush).Color, "High contrast warning border is black");
                    Check.Equal(Visibility.Visible, warning.Visibility, "warning remains visible with shape/text in High contrast");
                    window.SelectAppearanceMode(AppearanceMode.Default);
                    Pump(window);
                    Check.Equal(Color.FromRgb(0xFF, 0xF4, 0xD9), ((SolidColorBrush)warning.Background).Color, "Default yellow warning restored");

                    // 5 GHz again clears warning.
                    SetWiFiBandMetadata(window, detector, BandMetadata(WiFiBand.Band5, true, true, true, false, 80, true, false, "Wi-Fi 5 Card"));
                    Check.Equal(Visibility.Collapsed, warning.Visibility, "warning hidden on 5 GHz");

                    // Partial GO support is displayed honestly.
                    SetWiFiBandMetadata(window, detector, BandMetadata(WiFiBand.Band5, true, true, true, false, 80, true, null, "Wi-Fi 5 Card"));
                    Click(bandButton);
                    Pump(window);
                    Check.Equal("5 GHz: Supported \u00b7 6 GHz: Unknown", Ui<TextBlock>(window, "WiFiInfoP2pGoText").Text, "partial P2P GO knowledge shown honestly");
                    CloseWiFiInfoForTest(window);
                }
                finally
                {
                    window.Close();
                }
            }
        }

        private static void CloseWiFiInfoForTest(MainWindow window)
        {
            if (!window.IsWiFiInfoPopupOpen) return;
            KeyEventArgs esc = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(window), 0, Key.Escape) { RoutedEvent = Keyboard.PreviewKeyDownEvent };
            window.RaiseEvent(esc);
            Pump(window);
        }

        private static void RootedPopupBounds(MainWindow window, FrameworkElement anchor, FrameworkElement popup, string label)
        {
            FrameworkElement root = window.RootVisual;
            Rect popupBounds = popup.TransformToAncestor(root).TransformBounds(new Rect(0, 0, popup.ActualWidth, popup.ActualHeight));
            Rect anchorBounds = anchor.TransformToAncestor(root).TransformBounds(new Rect(0, 0, anchor.ActualWidth, anchor.ActualHeight));
            Check.True(popupBounds.Width > 100 && popupBounds.Height > 80, label + " has usable size");
            Check.True(popupBounds.Top >= anchorBounds.Bottom - 0.5, label + " sits below the readout");
            Check.True(popupBounds.Left >= -0.5 && popupBounds.Right <= root.ActualWidth + 0.5, label + " stays inside horizontally");
            Check.True(popupBounds.Top >= -0.5 && popupBounds.Bottom <= root.ActualHeight + 0.5, label + " stays inside vertically");
        }

        private static void SimpleEverydaySendFlow()
        {
            // 1. Sole saved phone: drop/pick selects only; ONE named Send to <phone> click sends directly (no review).
            using (TempDir temp = new TempDir("wpf-everyday-single"))
            {
                string file1 = Path.Combine(temp.Path, "photo one.jpg");
                string file2 = Path.Combine(temp.Path, "photo two.jpg");
                string folder = Path.Combine(temp.Path, "Album folder");
                File.WriteAllBytes(file1, new byte[2048]);
                File.WriteAllBytes(file2, new byte[1024]);
                Directory.CreateDirectory(folder);
                File.WriteAllBytes(Path.Combine(folder, "inside.bin"), new byte[32]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin2, "192.168.1.77");
                Check.True(seed.Save(), "seed sole saved phone");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Check.Equal(pixel.Id, window.SelectedDeviceId, "sole saved phone is unambiguous and selected at startup");
                        Check.Equal("Choose a file", Ui<Button>(window, "PrimaryButton").Content as string, "primary asks for a file first");
                        Check.False(window.IsBusy || window.IsConfirmationOpen, "startup selects but never sends");
                        Check.False(File.Exists(capture.Path), "startup starts no child");
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "PhoneTipPanel").Visibility, "phone tip sits below the saved phone");
                        Check.Equal("On your phone", Ui<TextBlock>(window, "PhoneTipTitleText").Text, "phone tip title");
                        Check.Equal("Tap Ready for files, then accept the offer.", Ui<TextBlock>(window, "SimpleHintText").Text, "simple hint states the everyday phone step");
                        Check.Equal("Selected \u00b7 Saved", FindMetaText(FindSimpleCard(window, pixel.Id)), "sole saved phone card is clearly marked selected");
                        Check.True(FindCardCheckBadge(FindSimpleCard(window, pixel.Id), pixel.Id) != null, "sole selected phone shows its checked badge");
                        Check.False(Ui<Button>(window, "QuickListen").IsVisible, "Receive shortcut stays out of Send");
                        Check.True(Ui<ToggleButton>(window, "MoreOptionsToggleButton").IsVisible, "More options toggle available");
                        Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible || Ui<Button>(window, "ChooseFastestButton").IsVisible || Ui<Button>(window, "DirectSendButton").IsVisible, "route and discovery extras are folded by default");
                        Check.True(FindCardSendButton(window, pixel.Id) == null, "sole selected phone uses only the named footer primary, not a duplicate card button");

                        // Drop selects only; no automatic send, review, discovery or child.
                        Check.True(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { file1 })), "drop accepted");
                        Pump(window);
                        Check.Equal("Send to Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "named primary names the recipient");
                        Check.Equal("Send to Pixel 9", AutomationProperties.GetName(Ui<Button>(window, "PrimaryButton")), "primary AutomationName includes the recipient");
                        Check.Contains("No extra review", AutomationProperties.GetHelpText(Ui<Button>(window, "PrimaryButton")), "primary help explains direct send");
                        Check.False(window.IsBusy || window.IsConfirmationOpen, "drop never sends or opens review");
                        Check.False(File.Exists(capture.Path), "drop starts no child");

                        // Enter alone never sends automatically.
                        KeyEventArgs enter = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(window), 0, Key.Enter) { RoutedEvent = Keyboard.PreviewKeyDownEvent };
                        window.RaiseEvent(enter);
                        Pump(window);
                        Check.False(window.IsBusy || window.IsConfirmationOpen, "Enter alone never sends");
                        Check.False(File.Exists(capture.Path), "Enter alone starts no child");

                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "named Send to <phone> starts directly without a review overlay");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "direct send verifies; status=" + Ui<TextBlock>(window, "StatusTitle").Text + " detail=" + Ui<TextBlock>(window, "StatusDetail").Text);
                        Pump(window);
                        string sentOne = capture.ReadAll();
                        Check.Contains("scenario=send-quick", sentOne, "fake send child ran");
                        Check.Contains("args=send\u001f--connect\u001f192.168.1.77:9440\u001f--bind\u001f192.168.1.10\u001f--peer\u001f" + Pin2 + "\u001f--tls", sentOne, "direct send used saved pin, saved address, TLS");
                        Check.Contains("\u001f--\u001f" + file1, sentOne, "direct send passed the selected file");

                        // 2. Multiple regular files: one named click sends the whole validated selection directly.
                        Check.True(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { file1, file2 })), "multi-file drop accepted");
                        Pump(window);
                        Check.Equal("Send to Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "primary still names the recipient for several files");
                        Check.False(window.IsBusy || window.IsConfirmationOpen, "multi-file drop selects only");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "multi-file simple send skips the extra review");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "multi-file direct send verifies");
                        Pump(window);
                        string sentTwo = capture.ReadAll();
                        Check.Contains("args=send\u001f--connect\u001f192.168.1.77:9440", sentTwo, "multi-file send targeted the saved phone");
                        Check.Contains("\u001f--\u001f" + file1 + "\u001f" + file2, sentTwo, "both selected regular files were passed to the engine");

                        // 3. Folder stays on the existing guarded review path and never sends on selection or first click.
                        int sendsBeforeFolder = sentTwo.Split('\n').Count(line => line.StartsWith("scenario=send", StringComparison.Ordinal));
                        SetField(window, "_filePath", folder);
                        SetField(window, "_extraFiles", null);
                        SetField(window, "_sendFolder", true);
                        InvokePrivate(window, "UpdateChooserState");
                        Pump(window);
                        Check.Equal("Send to Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "folder primary still names the recipient");
                        Check.Contains("Review", AutomationProperties.GetHelpText(Ui<Button>(window, "PrimaryButton")), "folder primary explains review is required");
                        Check.False(window.IsBusy || window.IsConfirmationOpen, "selecting a folder never sends");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen && window.IsFriendlyConfirmation, "folder send keeps the explicit friendly review");
                        Check.False(window.IsBusy, "folder review alone starts nothing");
                        Check.Equal(sendsBeforeFolder, capture.ReadAll().Split('\n').Count(line => line.StartsWith("scenario=send", StringComparison.Ordinal)), "no child started before folder approval");
                        window.DismissConfirmation();
                        Pump(window);
                        SetField(window, "_sendFolder", false);
                        SetField(window, "_filePath", null);
                        InvokePrivate(window, "UpdateChooserState");
                        Pump(window);
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // 4. Duplicate saved names stay on the guarded review path (no direct primary or card send).
            using (TempDir temp = new TempDir("wpf-everyday-duplicate"))
            {
                string file = Path.Combine(temp.Path, "dup.bin");
                File.WriteAllBytes(file, new byte[256]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile first = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                seed.RememberVerified("Kitchen phone", Pin2, "192.168.1.50");
                Check.True(seed.Save(), "seed duplicate names");
                File.WriteAllText(paths.DevicesFile, File.ReadAllText(paths.DevicesFile).Replace("Kitchen phone", "Pixel 9"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Check.Equal(2, window.DeviceStore.Devices.Count(d => d.Name == "Pixel 9"), "two saved devices share the same visible name");
                        Check.True(window.SelectedDeviceId == null, "duplicate names are not auto-selected");
                        Check.True(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { file })), "drop accepted");
                        Pump(window);
                        Check.True(FindCardSendButton(window, first.Id) == null, "no one-click card send for ambiguous duplicate names");
                        ClickSimpleCard(window, first.Id);
                        Pump(window);
                        Check.Equal("Send to Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "primary names the chosen saved phone");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen, "duplicate-name send stays on the explicit review path");
                        Check.False(window.IsBusy || File.Exists(capture.Path), "review starts no child for duplicate names");
                        window.DismissConfirmation();
                        Pump(window);
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // 5. Missing usable saved address: explicit click runs ONE bounded saved-pin lookup, then sends to the validated fresh hint.
            using (TempDir temp = new TempDir("wpf-everyday-lookup"))
            {
                string file = Path.Combine(temp.Path, "lookup.bin");
                File.WriteAllBytes(file, new byte[512]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin2, "");
                Check.True(seed.Save(), "seed saved phone with no address");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        window.NearbyMaskOverride = "255.255.255.0";
                        Check.Equal(pixel.Id, window.SelectedDeviceId, "sole address-free saved phone is selected");
                        Check.True(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { file })), "drop accepted");
                        Pump(window);
                        Check.False(File.Exists(capture.Path), "drop/selection never starts background discovery or a child");
                        Check.Equal("Send to Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "primary is named for the address-free saved phone");

                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "address-free simple send does not open review");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && !window.IsDiscovering && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 16000), "single bounded lookup then direct send verifies; status=" + Ui<TextBlock>(window, "StatusTitle").Text + " detail=" + Ui<TextBlock>(window, "StatusDetail").Text);
                        Pump(window);
                        string log = capture.ReadAll();
                        string[] lines = log.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        Check.Equal(1, lines.Count(line => line.StartsWith("scenario=discover-nearby", StringComparison.Ordinal)), "exactly one bounded saved-pin lookup ran (no retries)");
                        Check.Contains("scenario=discover-nearby|env=<unset>|args=discover\u001f--nearby\u001f--bind\u001f192.168.1.10\u001f--timeout\u001f6", log, "lookup uses the existing bounded discover-nearby command");
                        Check.Equal(1, lines.Count(line => line.StartsWith("scenario=send-quick", StringComparison.Ordinal)), "exactly one direct send ran after the lookup");
                        Check.Contains("args=send\u001f--connect\u001f192.168.1.44:9555\u001f--bind\u001f192.168.1.10\u001f--peer\u001f" + Pin2 + "\u001f--tls", log, "send uses the validated fresh nearby endpoint and saved pin");
                        Check.Equal(pixel.Id, window.SelectedDeviceId, "recipient selection unchanged by the lookup");
                        Check.Equal("", window.DeviceStore.Find(pixel.Id).Address, "fresh hint is never saved to the profile");
                        Check.Equal("", new DeviceStore(paths).Find(pixel.Id).Address, "devices.json still has no address");
                        Check.False(File.Exists(paths.TrustStore), "lookup never writes trust");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // 6. Missing address and lookup finds nothing: bounded single attempt, no send, clear phone guidance.
            using (TempDir temp = new TempDir("wpf-everyday-lookup-fail"))
            {
                string file = Path.Combine(temp.Path, "nope.bin");
                File.WriteAllBytes(file, new byte[512]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "");
                Check.True(seed.Save(), "seed unmatched pin with no address");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        window.NearbyMaskOverride = "255.255.255.0";
                        Check.True(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { file })), "drop accepted");
                        Pump(window);
                        Check.False(File.Exists(capture.Path), "drop starts nothing");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return !window.IsDiscovering && !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("reachable"); }, 12000), "lookup finishes with unreachable guidance; status=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Pump(window);
                        string log = capture.ReadAll();
                        Check.Equal("Pixel 9 isn\u2019t reachable yet", Ui<TextBlock>(window, "StatusTitle").Text, "unreachable title names the saved phone");
                        string detail = Ui<TextBlock>(window, "StatusDetail").Text;
                        Check.Contains("Ready for files", detail, "guidance tells the user what to tap on the phone");
                        Check.Contains("More options", detail, "guidance points to Find nearby under More options");
                        Check.Contains("Send to Pixel 9 again", detail, "guidance explains the explicit retry");
                        Check.False(log.Contains("args=send"), "no send attempted when no endpoint was found");
                        Check.Equal(1, log.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries).Count(line => line.StartsWith("scenario=discover-nearby", StringComparison.Ordinal)), "lookup runs once and never retries");
                        Check.False(window.IsConfirmationOpen || window.IsBusy, "nothing else starts after a failed lookup");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // 7. Multiple saved devices with no explicit choice: one-click named card send (no selection click first).
            using (TempDir temp = new TempDir("wpf-everyday-card-send"))
            {
                string file = Path.Combine(temp.Path, "card.bin");
                File.WriteAllBytes(file, new byte[256]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                DeviceProfile kitchen = seed.RememberVerified("Kitchen phone", Pin2, "192.168.1.50");
                Check.True(seed.Save(), "seed two saved phones");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Check.True(window.SelectedDeviceId == null, "multiple saved phones start with no explicit choice");
                        Check.True(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { file })), "drop accepted");
                        Pump(window);
                        Check.Equal("Choose a phone", Ui<Button>(window, "PrimaryButton").Content as string, "generic primary asks for a phone instead of silently sending");
                        Button pixelSend = FindCardSendButton(window, pixel.Id);
                        Button kitchenSend = FindCardSendButton(window, kitchen.Id);
                        Check.True(pixelSend != null && kitchenSend != null, "both saved cards offer one-click named send");
                        Check.Equal("Send to Pixel 9", AutomationProperties.GetName(pixelSend), "first card send named accessibly");
                        Check.Equal("Send to Kitchen phone", AutomationProperties.GetName(kitchenSend), "second card send named accessibly");
                        Check.False(File.Exists(capture.Path), "selecting the file starts no child before card send");

                        Click(pixelSend);
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "one-click card send skips the extra review");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "card send to Pixel 9 verifies");
                        Pump(window);
                        string first = capture.ReadAll();
                        Check.Contains("args=send\u001f--connect\u001f192.168.1.77:9440\u001f--bind\u001f192.168.1.10\u001f--peer\u001f" + Pin + "\u001f--tls", first, "Pixel card sent to its saved endpoint and pin");
                        Check.Equal(pixel.Id, window.SelectedDeviceId, "card send also selects that explicit phone");
                        Check.Equal("Send to Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "primary becomes named for the chosen phone");
                        Check.True(FindCardSendButton(window, pixel.Id) == null, "selected card no longer duplicates the named primary");
                        Button otherCard = FindCardSendButton(window, kitchen.Id);
                        Check.True(otherCard != null, "other saved card keeps one-click send");

                        Click(otherCard);
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "other card one-click send skips review");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "card send to Kitchen phone verifies");
                        Pump(window);
                        string both = capture.ReadAll();
                        Check.Contains("args=send\u001f--connect\u001f192.168.1.50:9440\u001f--bind\u001f192.168.1.10\u001f--peer\u001f" + Pin2 + "\u001f--tls", both, "Kitchen card sent to its saved endpoint and pin");
                        Check.Equal(kitchen.Id, window.SelectedDeviceId, "other card send selects that phone");
                        Check.Equal("Send to Kitchen phone", Ui<Button>(window, "PrimaryButton").Content as string, "primary follows the last explicitly chosen card");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // 8. Unreachable receiver: direct send failure adds clear phone/Ready-for-files guidance and leaks no raw stderr.
            using (TempDir temp = new TempDir("wpf-everyday-unreachable"))
            using (new EnvScope("FAKEFTX_SCENARIO", "send-refused"))
            {
                string file = Path.Combine(temp.Path, "unreachable.bin");
                File.WriteAllBytes(file, new byte[256]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile pixel = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed reachable-looking saved phone");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Check.True(window.ApplyDrop(new DataObject(DataFormats.FileDrop, new string[] { file })), "drop accepted");
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "direct send failure does not open review");
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "Could not send the file"; }, 12000), "refused direct send reports failure; status=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Pump(window);
                        string detail = Ui<TextBlock>(window, "StatusDetail").Text;
                        Check.Contains("refused the connection", detail, "original refused explanation kept");
                        Check.Contains("On Pixel 9, open FastShare and tap Ready for files", detail, "failure guidance names the phone and the phone step");
                        Check.Contains("Send to Pixel 9 again", detail, "failure guidance explains the explicit retry");
                        Check.Contains("More options", detail, "failure guidance points to Find nearby under More options");
                        Check.False(detail.Contains("RAW-SECRET"), "raw engine stderr never shown");
                        Check.Equal(1, capture.ReadAll().Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries).Count(line => line.StartsWith("scenario=send-refused", StringComparison.Ordinal)), "one direct attempt; no automatic retry or fallback");
                        Check.Equal(pixel.Id, window.SelectedDeviceId, "recipient stays selected after failure");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        private static void PrepareSimpleReceive(MainWindow window, string folder, string senderId)
        {
            window.SelectMode(OperationKind.Receive);
            Pump(window);
            ClickSimpleCard(window, senderId);
            Pump(window);
            SetField(window, "_folderPath", folder);
            InvokePrivate(window, "UpdateChooserState");
            Pump(window);
        }

        // ---- Shared helpers --------------------------------------------------------------

        private sealed class StaticSuggester : IWifiAddressSuggester
        {
            private readonly string _address;
            public StaticSuggester(string address) { _address = address; }
            public bool TrySuggest(out string address, out string reason)
            {
                address = string.IsNullOrEmpty(_address) ? null : _address;
                reason = string.IsNullOrEmpty(_address) ? "No active Wi-Fi IPv4 address was found." : "Active Wi-Fi address";
                return !string.IsNullOrEmpty(_address);
            }
        }

        internal sealed class MockUsbAdb : IUsbAdb
        {
            public readonly List<string> Calls = new List<string>();
            public string DevicesOutput = "List of devices attached\r\nR58M123456A\tdevice\r\n\r\n";
            public int DevicesExit = 0;
            public bool DevicesStarted = true;
            public string ForwardOutput = "41235\r\n";
            public int ForwardExit = 0;
            public bool ForwardStarted = true;
            public int ReverseExit = 0;
            public bool ReverseStarted = true;
            public int RemoveExit = 0;

            public Task<AdbOutcome> ListDevicesAsync(CancellationToken cancellationToken)
            {
                lock (Calls) Calls.Add("devices");
                return Task.FromResult(new AdbOutcome { Started = DevicesStarted, ExitCode = DevicesExit, StandardOutput = DevicesOutput });
            }

            public Task<AdbOutcome> ForwardAsync(int phonePort, CancellationToken cancellationToken)
            {
                lock (Calls) Calls.Add("forward:" + phonePort.ToString(CultureInfo.InvariantCulture));
                return Task.FromResult(new AdbOutcome { Started = ForwardStarted, ExitCode = ForwardExit, StandardOutput = ForwardOutput });
            }

            public Task<AdbOutcome> RemoveForwardAsync(int localPort)
            {
                lock (Calls) Calls.Add("remove-forward:" + localPort.ToString(CultureInfo.InvariantCulture));
                return Task.FromResult(new AdbOutcome { Started = true, ExitCode = RemoveExit, StandardOutput = "" });
            }

            public Task<AdbOutcome> ReverseAsync(int phonePort, int pcPort, CancellationToken cancellationToken)
            {
                lock (Calls) Calls.Add("reverse:" + phonePort.ToString(CultureInfo.InvariantCulture) + "->" + pcPort.ToString(CultureInfo.InvariantCulture));
                return Task.FromResult(new AdbOutcome { Started = ReverseStarted, ExitCode = ReverseExit, StandardOutput = "" });
            }

            public Task<AdbOutcome> RemoveReverseAsync(int phonePort)
            {
                lock (Calls) Calls.Add("remove-reverse:" + phonePort.ToString(CultureInfo.InvariantCulture));
                return Task.FromResult(new AdbOutcome { Started = true, ExitCode = RemoveExit, StandardOutput = "" });
            }

            public string[] Snapshot()
            {
                lock (Calls) return Calls.ToArray();
            }
        }

        private sealed class UiSnapshot
        {
            public string Title;
            public string Detail;
            public double BarValue;
            public bool Indeterminate;
            public bool BarVisible;
            public bool BurstVisible;
            public bool Busy;
        }

        private sealed class CaptureScope : IDisposable
        {
            private readonly string _previous;
            public string Path { get; private set; }

            public CaptureScope(string directory)
            {
                Path = System.IO.Path.Combine(directory, "fakeftx-capture.txt");
                _previous = Environment.GetEnvironmentVariable("FAKEFTX_CAPTURE");
                Environment.SetEnvironmentVariable("FAKEFTX_CAPTURE", Path);
            }

            public string ReadAll()
            {
                if (!File.Exists(Path)) return string.Empty;
                for (int attempt = 0; attempt < 6; attempt++)
                {
                    try
                    {
                        using (FileStream stream = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        using (StreamReader reader = new StreamReader(stream))
                        {
                            return reader.ReadToEnd();
                        }
                    }
                    catch (IOException)
                    {
                        Thread.Sleep(5);
                    }
                }
                return string.Empty;
            }

            public void Dispose()
            {
                Environment.SetEnvironmentVariable("FAKEFTX_CAPTURE", _previous);
            }
        }

        private sealed class EnvScope : IDisposable
        {
            private readonly string _name;
            private readonly string _previous;
            public EnvScope(string name, string value)
            {
                _name = name;
                _previous = Environment.GetEnvironmentVariable(name);
                Environment.SetEnvironmentVariable(name, value);
            }
            public void Dispose()
            {
                Environment.SetEnvironmentVariable(_name, _previous);
            }
        }

        private static string SelfExe()
        {
            return Process.GetCurrentProcess().MainModule.FileName;
        }

        private static void EnsureApplication()
        {
            if (Application.Current == null)
            {
                _application = new Application();
                _application.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            }
        }

        private static MainWindow OpenWindow(EnginePaths paths, IWifiAddressSuggester suggester, string engineOverride, bool fakeAdb, double width, double height, IWiFiBandDetector wifiBandDetector = null)
        {
            EnsureApplication();
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
            MainWindow window = new MainWindow(paths, suggester);
            window.WiFiBandDetectorOverride = wifiBandDetector ?? new StubWiFiBandDetector();
            window.AnimationsOverride = false;
            window.FitToWorkAreaOnShow = false;
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.Left = -32000;
            window.Top = -32000;
            window.ShowInTaskbar = false;
            window.ShowActivated = false;
            window.Width = width;
            window.Height = height;
            window.EnginePathOverride = engineOverride;
            if (fakeAdb)
            {
                window.UsbAdbOverride = new MockUsbAdb();
                window.SetAdvancedExpanded(true);
            }
            window.Show();
            Pump(window);
            return window;
        }

        private static void Pump(MainWindow window)
        {
            window.UpdateLayout();
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
        }

        private static bool WaitFor(MainWindow window, Func<bool> condition, int timeoutMilliseconds)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMilliseconds)
            {
                window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                window.UpdateLayout();
                if (condition()) return true;
                Thread.Sleep(8);
            }
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
            return condition();
        }

        private static T Ui<T>(MainWindow window, string name) where T : class
        {
            T element = window.RootVisual.FindName(name) as T;
            Check.True(element != null, "Missing UI element: " + name);
            return element;
        }

        private static void SetField(object target, string name, object value)
        {
            FieldInfo field = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
            Check.True(field != null, "Missing private field: " + name);
            field.SetValue(target, value);
        }

        private static object GetField(object target, string name)
        {
            FieldInfo field = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
            Check.True(field != null, "Missing private field: " + name);
            return field.GetValue(target);
        }

        private static object InvokePrivate(object target, string name, params object[] arguments)
        {
            MethodInfo method = target.GetType().GetMethod(name, BindingFlags.Instance | BindingFlags.NonPublic);
            Check.True(method != null, "Missing private method: " + name);
            return method.Invoke(target, arguments);
        }

        private static void Click(Button button)
        {
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent, button));
        }

        private static void ClickDeviceChip(MainWindow window, string deviceId)
        {
            WrapPanel chips = Ui<WrapPanel>(window, "DeviceChipsPanel");
            foreach (UIElement child in chips.Children)
            {
                RadioButton chip = child as RadioButton;
                if (chip == null) continue;
                string tag = chip.Tag as string ?? string.Empty;
                if (deviceId == null ? tag.Length == 0 : tag == deviceId)
                {
                    chip.IsChecked = true;
                    return;
                }
            }
            throw new Exception("Device chip not found: " + (deviceId ?? "<manual>"));
        }

        private static RadioButton FindSimpleCard(MainWindow window, string deviceId)
        {
            StackPanel cards = Ui<StackPanel>(window, "DeviceCardsPanel");
            foreach (UIElement child in cards.Children)
            {
                RadioButton card = child as RadioButton;
                if (card != null && string.Equals(card.Tag as string, deviceId, StringComparison.Ordinal)) return card;
            }
            throw new Exception("Simple phone card not found: " + deviceId);
        }

        private static void ClickSimpleCard(MainWindow window, string deviceId)
        {
            FindSimpleCard(window, deviceId).IsChecked = true;
        }

        private static void OpenMoreOptions(MainWindow window)
        {
            ToggleButton toggle = Ui<ToggleButton>(window, "MoreOptionsToggleButton");
            if (toggle.IsChecked != true) toggle.IsChecked = true;
            Pump(window);
        }

        private static void CollapseMoreOptions(MainWindow window)
        {
            ToggleButton toggle = Ui<ToggleButton>(window, "MoreOptionsToggleButton");
            if (toggle.IsChecked == true) toggle.IsChecked = false;
            Pump(window);
        }

        private static Button FindCardSendButton(MainWindow window, string deviceId)
        {
            Grid layout = FindSimpleCard(window, deviceId).Content as Grid;
            if (layout == null) return null;
            foreach (UIElement child in layout.Children)
            {
                Button button = child as Button;
                if (button != null && AutomationProperties.GetAutomationId(button) == "CardSend_" + deviceId) return button;
            }
            return null;
        }

        private static Border FindCardCheckBadge(RadioButton card, string deviceId)
        {
            Grid layout = card == null ? null : card.Content as Grid;
            if (layout == null) return null;
            foreach (UIElement child in layout.Children)
            {
                Border border = child as Border;
                if (border != null && AutomationProperties.GetAutomationId(border) == "DeviceCardCheck_" + deviceId) return border;
            }
            return null;
        }

        private static RadioButton FindChip(MainWindow window, string deviceId)
        {
            WrapPanel chips = Ui<WrapPanel>(window, "DeviceChipsPanel");
            foreach (UIElement child in chips.Children)
            {
                RadioButton chip = child as RadioButton;
                if (chip == null) continue;
                string tag = chip.Tag as string ?? string.Empty;
                if (deviceId == null ? tag.Length == 0 : tag == deviceId) return chip;
            }
            return null;
        }

        private static UiSnapshot Capture(MainWindow window)
        {
            ProgressBar bar = Ui<ProgressBar>(window, "TransferProgress");
            return new UiSnapshot
            {
                Title = Ui<TextBlock>(window, "StatusTitle").Text,
                Detail = Ui<TextBlock>(window, "StatusDetail").Text,
                BarValue = bar.Value,
                Indeterminate = bar.IsIndeterminate,
                BarVisible = bar.Visibility == Visibility.Visible,
                BurstVisible = Ui<Canvas>(window, "SuccessBurst").Visibility == Visibility.Visible,
                Busy = window.IsBusy
            };
        }

        private static List<UiSnapshot> ObserveUntil(MainWindow window, Func<bool> stop, int timeoutMilliseconds, bool autoAcceptOffer = false)
        {
            List<UiSnapshot> snapshots = new List<UiSnapshot>();
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMilliseconds)
            {
                window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                window.UpdateLayout();
                if (autoAcceptOffer && window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled)
                {
                    Click(Ui<Button>(window, "OfferAcceptButton"));
                    window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                    window.UpdateLayout();
                }
                snapshots.Add(Capture(window));
                if (stop != null && stop()) break;
                Thread.Sleep(8);
            }
            snapshots.Add(Capture(window));
            return snapshots;
        }

        private static bool SawTitle(List<UiSnapshot> snapshots, Func<string, bool> predicate)
        {
            return snapshots.Any(snapshot => snapshot.Title != null && predicate(snapshot.Title));
        }

        private static string Titles(List<UiSnapshot> snapshots)
        {
            return string.Join(" | ", snapshots.Select(snapshot => snapshot.Title).Distinct().ToArray());
        }

        private static void PrepareManualSend(MainWindow window, string file, string peerIp, string localIp)
        {
            window.SetAdvancedExpanded(true);
            Pump(window);
            window.SelectMode(OperationKind.Send);
            SetField(window, "_filePath", file);
            InvokePrivate(window, "UpdateChooserState");
            Ui<TextBox>(window, "PeerIpBox").Text = peerIp;
            Ui<TextBox>(window, "LocalIpBox").Text = localIp;
            Check.True(window.ApplyPastedFingerprint(Pin), "manual pin accepted");
            Pump(window);
        }

        private static void PrepareManualReceive(MainWindow window, string folder, string localIp)
        {
            window.SetAdvancedExpanded(true);
            Pump(window);
            window.SelectMode(OperationKind.Receive);
            SetField(window, "_folderPath", folder);
            InvokePrivate(window, "UpdateChooserState");
            Ui<TextBox>(window, "ListenIpBox").Text = localIp;
            Check.True(window.ApplyPastedFingerprint(Pin), "manual pin accepted for receive");
            Pump(window);
        }

        private static void OpenAndApprove(MainWindow window)
        {
            Click(Ui<Button>(window, "PrimaryButton"));
            Pump(window);
            Check.True(window.IsConfirmationOpen, "review overlay should open");
            Click(Ui<Button>(window, "ConfirmApproveButton"));
        }

        private static void AssertReachable(MainWindow window, string name)
        {
            FrameworkElement element = Ui<FrameworkElement>(window, name);
            FrameworkElement root = window.RootVisual;
            Rect bounds = element.TransformToAncestor(root).TransformBounds(new Rect(0, 0, element.ActualWidth, element.ActualHeight));
            if (bounds.Top < -1.0 || bounds.Bottom > root.ActualHeight + 1.0)
            {
                element.BringIntoView();
                Pump(window);
                bounds = element.TransformToAncestor(root).TransformBounds(new Rect(0, 0, element.ActualWidth, element.ActualHeight));
            }
            Check.True(element.IsVisible && bounds.Top >= -1.0 && bounds.Bottom <= root.ActualHeight + 1.0, name + " should be reachable without clipping");
        }

        private static string[] CollectTexts(DependencyObject root)
        {
            List<string> texts = new List<string>();
            if (root == null) return texts.ToArray();
            if (root is TextBlock) texts.Add(((TextBlock)root).Text ?? string.Empty);
            TextBox box = root as TextBox;
            if (box != null) texts.Add(box.Text ?? string.Empty);
            int count = VisualTreeHelper.GetChildrenCount(root);
            for (int i = 0; i < count; i++)
            {
                texts.AddRange(CollectTexts(VisualTreeHelper.GetChild(root, i)));
            }
            return texts.ToArray();
        }

        // ---- A. Send progress flow -------------------------------------------------------

        private static void ProgressSendFlow()
        {
            using (TempDir temp = new TempDir("wpf-progress-send"))
            {
                string file = Path.Combine(temp.Path, "payload file.bin");
                File.WriteAllBytes(file, new byte[4096]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                using (new EnvScope("FAKEFTX_SCENARIO", "send-full-states"))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        PrepareManualSend(window, file, "192.168.1.50", "192.168.1.10");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen, "review opens for Wi-Fi send");
                        Check.Contains("192.168.1.50:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review keeps the exact Wi-Fi target");
                        Click(Ui<Button>(window, "ConfirmApproveButton"));

                        List<UiSnapshot> snapshots = ObserveUntil(window, delegate
                        {
                            return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified");
                        }, 12000);

                        Check.Equal(OperationKind.Send, window.CurrentMode, "mode remains Send");
                        // Explicit prehash stage, separate from sending throughput.
                        List<UiSnapshot> checking = snapshots.Where(s => s.Title != null && s.Title.StartsWith("Connected \u00b7 Checking file", StringComparison.Ordinal)).ToList();
                        Check.True(checking.Count > 0, "Connected \u00b7 Checking file stage shown; titles=" + Titles(snapshots));
                        Check.True(checking.Any(s => s.Title.Contains("50%")), "checking percent is real; titles=" + Titles(snapshots));
                        Check.True(checking.All(s => !s.Detail.Contains("MB/s") && !s.Detail.Contains("ETA")), "checking never shows transfer speed or ETA");
                        Check.True(checking.Any(s => s.Detail.Contains("Checked 5.0 MiB / 10.0 MiB")), "checking shows real prehash bytes; details=" + string.Join(" | ", checking.Select(s => s.Detail).Distinct().ToArray()));

                        // Sending stage: numbers reset to the transferred file and real throughput appears.
                        int firstSending = snapshots.FindIndex(s => s.Title != null && s.Title.StartsWith("Connected \u00b7 Sending", StringComparison.Ordinal));
                        Check.True(firstSending >= 0, "Connected \u00b7 Sending shown; titles=" + Titles(snapshots));
                        List<UiSnapshot> sending = snapshots.Skip(firstSending).Where(s => s.Title != null && s.Title.StartsWith("Connected \u00b7 Sending", StringComparison.Ordinal)).ToList();
                        Check.True(sending.Any(s => s.Title == "Connected \u00b7 Sending 25%" && s.Detail.StartsWith("1.0 / 4.0 MiB", StringComparison.Ordinal)), "sending resets to the real file: 25% and 1.0 / 4.0 MB; got " + string.Join(" | ", sending.Select(s => s.Title + " => " + s.Detail).Distinct().ToArray()));
                        Check.True(sending.Where(s => s.Detail.Contains("/")).All(s => !s.Detail.Contains("10.0 MiB")), "prehash numbers never leak into sending");
                        Check.True(sending.Any(s => s.Detail.Contains("MB/s") && s.Detail.Contains("ETA")), "sending shows measured MB/s and ETA when not stalled");
                        Check.True(sending.Where(s => s.Detail.Contains("1.0 / 4.0 MiB")).All(s => s.BarVisible && !s.Indeterminate && Math.Abs(s.BarValue - 25.0) < 0.01), "progress bar is a real determinate 25%");
                        Check.True(sending.Any(s => s.BurstVisible == false), "no verified celebration during sending");
                        int firstWaitingReceiver = snapshots.FindIndex(s => s.Title == "Connected \u00b7 Waiting for receiver");
                        Check.True(firstWaitingReceiver >= 0 && firstWaitingReceiver < firstSending, "sender shows Connected \u00b7 Waiting for receiver after checking and before sending; titles=" + Titles(snapshots));
                        Check.Contains("Waiting for the receiver to accept", snapshots[firstWaitingReceiver].Detail, "waiting-for-receiver detail explains the offer gate");
                        Check.True(snapshots[firstWaitingReceiver].BarVisible && snapshots[firstWaitingReceiver].Indeterminate, "waiting-for-receiver has no fake percent");
                        Check.True(snapshots.Take(firstWaitingReceiver).Any(s => s.Title == "Connected \u00b7 Checking file 50%"), "waiting-for-receiver follows real checking progress");

                        // Once Sending starts, late informational lines and earlier stages never come back.
                        List<UiSnapshot> afterSending = snapshots.Skip(firstSending).ToList();
                        Check.False(afterSending.Any(s => s.Title.StartsWith("Connected to ", StringComparison.Ordinal) || s.Title.StartsWith("Using local address", StringComparison.Ordinal) ||
                            s.Title.StartsWith("Listening on ", StringComparison.Ordinal) || s.Title.StartsWith("Sender connected", StringComparison.Ordinal)), "late informational lines never revert the session title; titles=" + Titles(snapshots));
                        Check.False(afterSending.Any(s => s.Title.StartsWith("Connected \u00b7 Checking file", StringComparison.Ordinal) || s.Title.StartsWith("Starting ftx.exe", StringComparison.Ordinal)), "checking/starting never returns after sending began");
                        Check.False(afterSending.Any(s => s.Title.StartsWith("Connected \u00b7 Sending 50%", StringComparison.Ordinal) && s.Detail.Contains("5.0 / 10.0")), "stale prehash 50% never becomes a sending state");

                        // Finalizing is distinct from verified.
                        int firstFinalizing = snapshots.FindIndex(s => s.Title == "Finalizing...");
                        Check.True(firstFinalizing > firstSending, "Finalizing... stage appears after sending; titles=" + Titles(snapshots));
                        UiSnapshot finalizing = snapshots[firstFinalizing];
                        Check.True(finalizing.Busy, "still busy while finalizing");
                        Check.True(finalizing.BarVisible && !finalizing.Indeterminate && Math.Abs(finalizing.BarValue - 100.0) < 0.01, "finalizing holds a full real bar");
                        Check.Contains("Not verified yet", finalizing.Detail, "finalizing clearly says it is not verified yet");
                        Check.False(finalizing.Title.Contains("Verified"), "finalizing is not titled verified");
                        Check.False(finalizing.BurstVisible, "no celebration during finalizing");
                        Check.False(finalizing.Detail.Contains("MB/s"), "finalizing shows no sending throughput");

                        // Verified only after exit code 0 with the complete + saved lines.
                        UiSnapshot last = snapshots[snapshots.Count - 1];
                        Check.False(last.Busy, "transfer finished");
                        Check.Equal("File sent \u2014 Verified", last.Title, "final verified title");
                        Check.Contains("Transfer complete and verified", last.Detail, "final detail states verification");
                        Check.Contains("file.bin", last.Detail, "final detail names the saved file");
                        Check.Equal(Visibility.Collapsed, Ui<ProgressBar>(window, "TransferProgress").Visibility, "progress bar hidden after completion");
                        Check.Contains("8.5", Ui<System.Windows.Shapes.Path>(window, "StatusGlyph").Data.ToString(CultureInfo.InvariantCulture), "static verified check glyph restored (reduced motion)");
                        Check.False(window.IsConfirmationOpen, "overlay closed during the run");

                        // Manual verified transfer offers Remember; nothing saved until the user chooses.
                        Check.True(window.IsRememberOfferVisible, "remember offer appears after a verified manual transfer");
                        Check.Equal(0, window.DeviceStore.Devices.Count, "verified transfer alone saves nothing");
                        Check.Equal("Receiver 192.168.1.50", Ui<TextBox>(window, "RememberNameBox").Text, "remember name prefilled from verified target");

                        string captured = capture.ReadAll();
                        Check.Contains("env=1", captured, "send child received FASTSHARE_PROGRESS=1");
                        Check.Contains("send\u001f--connect\u001f192.168.1.50:9440\u001f--bind\u001f192.168.1.10\u001f--peer\u001f" + Pin + "\u001f--tls", captured, "ftx send arguments unchanged and pinned");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        // ---- B. Receive progress flow + remember -----------------------------------------

        private static void ProgressReceiveFlow()
        {
            using (TempDir temp = new TempDir("wpf-progress-receive"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        PrepareManualReceive(window, folder, "192.168.1.10");
                        OpenAndApprove(window);
                        // Mandatory offer consent: nothing is received until the user explicitly accepts.
                        List<string> preOfferTitles = new List<string>();
                        Stopwatch preWatch = Stopwatch.StartNew();
                        while (preWatch.ElapsedMilliseconds < 10000)
                        {
                            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                            window.UpdateLayout();
                            preOfferTitles.Add(Ui<TextBlock>(window, "StatusTitle").Text);
                            if (window.IsOfferOpen && Ui<Grid>(window, "OfferOverlay").Visibility == Visibility.Visible && Ui<Button>(window, "OfferAcceptButton").IsEnabled) break;
                            Thread.Sleep(8);
                        }
                        Check.True(window.IsOfferOpen && Ui<Grid>(window, "OfferOverlay").Visibility == Visibility.Visible && Ui<Button>(window, "OfferAcceptButton").IsEnabled, "offer dialog appears after authentication; title=" + Ui<TextBlock>(window, "StatusTitle").Text + " detail=" + Ui<TextBlock>(window, "StatusDetail").Text);
                        Check.True(preOfferTitles.Contains("Listening on 192.168.1.10:9440"), "listening stage shown before the sender arrives; seen=" + string.Join(" | ", preOfferTitles.Distinct().ToArray()));
                        Check.True(preOfferTitles.Contains("Sender connected from 192.168.1.77:51000"), "accepted stage shown before authentication");
                        Check.True(preOfferTitles.Contains("Connected \u00b7 Waiting for file"), "Connected Waiting for file shown before the offer dialog");
                        Check.Equal("Accept this file?", Ui<TextBlock>(window, "OfferTitleText").Text, "unsaved sender offer title");
                        Check.Contains("Unsaved sender", Ui<TextBlock>(window, "OfferFromValue").Text, "unsaved sender shown without inventing a name");
                        Check.Equal("movie.bin", Ui<TextBlock>(window, "OfferFileValue").Text, "sanitized basename shown (subfolder stripped)");
                        Check.Equal("1 file \u00b7 8.0 MiB", Ui<TextBlock>(window, "OfferSizeValue").Text, "real count and size shown");
                        Check.False(Ui<Button>(window, "OfferAcceptButton").IsDefault, "Accept is never the default button");
                        Check.True(Ui<Button>(window, "OfferDeclineButton").IsEnabled, "Decline available");
                        Check.Contains("declined automatically in", Ui<TextBlock>(window, "OfferTimeoutText").Text, "automatic decline countdown explained");
                        Check.Equal(Visibility.Visible, Ui<Grid>(window, "OfferOverlay").Visibility, "offer overlay visible");
                        Check.False(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form blocked behind the offer dialog");
                        Check.True(window.IsBusy, "still receiving while the offer waits for consent");
                        Check.Equal("Connected \u00b7 Waiting for file", Ui<TextBlock>(window, "StatusTitle").Text, "pre-offer stage remains explicit");
                        Check.NotContains("Receiving ", Ui<TextBlock>(window, "StatusTitle").Text, "no receiving progress before consent");
                        Click(Ui<Button>(window, "OfferAcceptButton"));
                        Pump(window);
                        Check.False(window.IsOfferOpen, "offer closes after explicit Accept");
                        Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "OfferOverlay").Visibility, "offer overlay hidden after Accept");
                        List<UiSnapshot> snapshots = ObserveUntil(window, delegate
                        {
                            return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified");
                        }, 12000);

                        int firstWaiting = snapshots.FindIndex(s => s.Title == "Connected \u00b7 Waiting for file");
                        Check.True(firstWaiting >= 0, "receive shows Connected \u00b7 Waiting for file after authentication; titles=" + Titles(snapshots));
                        Check.Contains("Waiting for the sender", snapshots[firstWaiting].Detail, "waiting detail explains the sender is checking the file");
                        Check.False(snapshots[firstWaiting].Detail.Contains("MB/s"), "waiting shows no throughput");
                        Check.False(SawTitle(snapshots, t => t.StartsWith("Connected \u00b7 Checking file", StringComparison.Ordinal)), "receive never shows sender prehash checking");
                        int firstReceiving = snapshots.FindIndex(s => s.Title != null && s.Title.StartsWith("Connected \u00b7 Receiving", StringComparison.Ordinal));
                        Check.True(firstReceiving > firstWaiting, "Connected \u00b7 Receiving follows Waiting for file; titles=" + Titles(snapshots));
                        List<UiSnapshot> receiving = snapshots.Skip(firstReceiving).Where(s => s.Title.StartsWith("Connected \u00b7 Receiving", StringComparison.Ordinal)).ToList();
                        Check.True(receiving.Any(s => s.Title == "Connected \u00b7 Receiving 25%" && s.Detail.StartsWith("2.0 / 8.0 MiB", StringComparison.Ordinal)), "receiving shows real bytes and percent; got " + string.Join(" | ", receiving.Select(s => s.Title + " => " + s.Detail).Distinct().ToArray()));
                        Check.True(receiving.Any(s => s.BarVisible && !s.Indeterminate && Math.Abs(s.BarValue - 25.0) < 0.01), "determinate 25% bar on receive");
                        Check.False(snapshots.Skip(firstReceiving).Any(s => s.Title.StartsWith("Connected to ", StringComparison.Ordinal) || s.Title.StartsWith("Sender connected", StringComparison.Ordinal) || s.Title.StartsWith("Listening on ", StringComparison.Ordinal)), "late informational lines never revert receive progress");
                        int firstFinalizing = snapshots.FindIndex(s => s.Title == "Finalizing...");
                        Check.True(firstFinalizing > firstReceiving, "finalizing shown on receive");
                        Check.False(snapshots[firstFinalizing].BurstVisible, "no verified celebration while finalizing");
                        Check.False(snapshots[firstFinalizing].Title.Contains("Verified"), "finalizing not verified");
                        UiSnapshot last = snapshots[snapshots.Count - 1];
                        Check.Equal("File received \u2014 Verified", last.Title, "verified receive title");
                        Check.Contains("Saved as", last.Detail, "verified receive detail names the saved file");
                        Check.Contains("movie.bin", last.Detail, "saved filename shown");
                        Check.False(last.Detail.Contains("RAW-SECRET"), "raw stderr never shown");

                        string captured = capture.ReadAll();
                        Check.Contains("receive\u001f--listen\u001f192.168.1.10:9440", captured, "receive command unchanged");
                        Check.Contains("env=1", captured, "receive child received FASTSHARE_PROGRESS=1");

                        // Remember uses the real accepted peer IP and saves only the verified, normalized pin.
                        Check.True(window.IsRememberOfferVisible, "remember offer after verified manual receive");
                        Check.Equal("Sender 192.168.1.77", Ui<TextBox>(window, "RememberNameBox").Text, "name prefilled from accepted peer IP");
                        Check.Contains("192.168.1.77", Ui<TextBlock>(window, "RememberDetailText").Text, "detail states saved address");
                        Click(Ui<Button>(window, "RememberSaveButton"));
                        Check.True(WaitFor(window, delegate
                        {
                            return window.DeviceStore.Devices.Count == 1 && window.SelectedDeviceId != null && !window.IsRememberOfferVisible;
                        }, 4000), "remember saves the device and selects it");
                        DeviceProfile device = window.DeviceStore.Devices[0];
                        Check.Equal("Sender 192.168.1.77", device.Name, "remembered name");
                        Check.Equal("192.168.1.77", device.Address, "remembered address from accepted sender");
                        Check.Equal(Pin, device.Pin, "remembered pin");
                        Check.False(device.Paired, "remembered transfer peer is not marked as paired");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin collapses once the remembered device is selected");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SavedDevicePanel").Visibility, "saved device row shown");
                        Check.True(File.Exists(paths.DevicesFile), "devices.json written on remember");
                        Check.Equal("Device saved", Ui<TextBlock>(window, "StatusTitle").Text, "saved status shown");
                        Check.Equal(OperationKind.Receive, window.CurrentMode, "still in Receive after saving");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        // ---- C. Stall, recovery, heartbeat ----------------------------------------------

        private static void ProgressStallAndHeartbeat()
        {
            using (TempDir temp = new TempDir("wpf-progress-stall"))
            {
                string file = Path.Combine(temp.Path, "gap.bin");
                File.WriteAllBytes(file, new byte[2048]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window;
                using (new EnvScope("FAKEFTX_SCENARIO", "send-gap"))
                {
                window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    window.StallThresholdOverride = 0.3;
                    PrepareManualSend(window, file, "192.168.1.50", "192.168.1.10");
                    Click(Ui<Button>(window, "PrimaryButton"));
                    Pump(window);
                    int ticks = 0;
                    DispatcherTimer heartbeat = new DispatcherTimer(DispatcherPriority.Input);
                    heartbeat.Interval = TimeSpan.FromMilliseconds(15);
                    heartbeat.Tick += delegate { ticks++; };
                    heartbeat.Start();
                    Click(Ui<Button>(window, "ConfirmApproveButton"));
                    List<UiSnapshot> snapshots = ObserveUntil(window, delegate
                    {
                        return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified");
                    }, 12000);
                    heartbeat.Stop();

                    List<UiSnapshot> stalled = snapshots.Where(s => s.Title != null && s.Title.StartsWith("Connected \u00b7 Sending", StringComparison.Ordinal) && s.Title.Contains("No updates")).ToList();
                    Check.True(stalled.Count > 0, "stall state shown while no counters arrive; titles=" + Titles(snapshots));
                    Check.True(stalled.Any(s => s.Title.Contains("25%")), "stalled title keeps the last real percentage; titles=" + string.Join(" | ", stalled.Select(s => s.Title).Distinct().ToArray()));
                    foreach (UiSnapshot snapshot in stalled)
                    {
                        Check.Contains("No updates for", snapshot.Detail, "stalled detail explains how long there has been no update");
                        Check.NotContains("MB/s", snapshot.Detail, "stalled detail never shows a stale speed");
                        Check.NotContains("ETA", snapshot.Detail, "stalled detail never shows a stale ETA");
                        Check.True(snapshot.BarVisible && !snapshot.Indeterminate && Math.Abs(snapshot.BarValue - 25.0) < 0.01, "stalled bar keeps the last real 25%");
                    }
                    UiSnapshot recovered = snapshots.FirstOrDefault(s => s.Title != null && s.Title.StartsWith("Connected \u00b7 Sending 50%", StringComparison.Ordinal));
                    Check.True(recovered != null, "recovery sample shown after the gap; titles=" + Titles(snapshots));
                    Check.False(recovered.Title.Contains("No updates"), "stall marker cleared on the new sample");
                    Check.Contains("1.0 / 2.0 MiB", recovered.Detail, "recovered detail shows fresh real bytes");
                    Check.Contains("\u2014 MB/s", recovered.Detail, "stale pre-stall speed discarded after recovery");
                    Check.Contains("ETA \u2014", recovered.Detail, "ETA unknown until speed is measured fresh");
                    Check.Equal("File sent \u2014 Verified", snapshots[snapshots.Count - 1].Title, "transfer still completes verified");
                    Check.True(ticks >= 5, "dispatcher heartbeat kept ticking during the active transfer (ticks=" + ticks + ")");
                }
                finally
                {
                    window.Close();
                }
                }
            }
        }

        // ---- D. Burst coalescing + heartbeat --------------------------------------------

        private static void ProgressBurstCoalesced()
        {
            using (TempDir temp = new TempDir("wpf-progress-burst"))
            {
                string file = Path.Combine(temp.Path, "spam.bin");
                File.WriteAllBytes(file, new byte[1024]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window;
                using (new EnvScope("FAKEFTX_SCENARIO", "send-spam"))
                {
                window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    PrepareManualSend(window, file, "192.168.1.50", "192.168.1.10");
                    Click(Ui<Button>(window, "PrimaryButton"));
                    Pump(window);
                    int ticks = 0;
                    DispatcherTimer heartbeat = new DispatcherTimer(DispatcherPriority.Input);
                    heartbeat.Interval = TimeSpan.FromMilliseconds(15);
                    heartbeat.Tick += delegate { ticks++; };
                    heartbeat.Start();
                    Click(Ui<Button>(window, "ConfirmApproveButton"));
                    List<UiSnapshot> snapshots = ObserveUntil(window, delegate
                    {
                        return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified");
                    }, 12000);
                    heartbeat.Stop();

                    Check.True(ticks >= 3, "heartbeat kept firing while 600 progress lines streamed in (ticks=" + ticks + ")");
                    int firstSending = snapshots.FindIndex(s => s.Title != null && s.Title.StartsWith("Connected \u00b7 Sending", StringComparison.Ordinal));
                    Check.True(firstSending >= 0, "Connected \u00b7 Sending shown during the burst; titles=" + Titles(snapshots));
                    Check.False(snapshots.Any(s => s.Title == "Establishing" || s.Title.StartsWith("Establishing", StringComparison.Ordinal)), "never stuck Establishing");
                    Check.False(snapshots.Any(s => s.Title.StartsWith("Connected to ", StringComparison.Ordinal)), "informational connected never overwrote progress");
                    UiSnapshot last = snapshots[snapshots.Count - 1];
                    Check.Equal("File sent \u2014 Verified", last.Title, "burst still ends verified");
                    Check.Contains("95.4 MiB", last.Detail, "final saved size formatted from the real completion line (100,000,000 bytes)");
                }
                finally
                {
                    window.Close();
                }
                }
            }
        }

        // ---- E. Direct state machine rules ----------------------------------------------

        private static void ProgressStateMachineDirect()
        {
            using (TempDir temp = new TempDir("wpf-state-machine"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window = OpenWindow(paths, new StaticSuggester(null), null, false, 920, 740);
                try
                {
                    SetField(window, "_busy", true);
                    SetField(window, "_mode", OperationKind.Send);
                    SetField(window, "_transferClock", Stopwatch.StartNew());
                    InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.Authenticated });
                    Check.Equal("Connected \u00b7 Checking file", Ui<TextBlock>(window, "StatusTitle").Text, "authenticated starts checking on send");
                    Check.True(Ui<ProgressBar>(window, "TransferProgress").IsIndeterminate, "pre-first-bytes stage is explicit and indeterminate");

                    InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.Preparing, Bytes = 1048576, TotalBytes = 4194304 });
                    Check.Equal("Connected \u00b7 Checking file 25%", Ui<TextBlock>(window, "StatusTitle").Text, "checking progress");
                    Check.Equal("Checked 1.0 MiB / 4.0 MiB", Ui<TextBlock>(window, "StatusDetail").Text, "checking counts");

                    foreach (EngineEventKind late in new EngineEventKind[] { EngineEventKind.Connected, EngineEventKind.BindingLocal, EngineEventKind.Listening, EngineEventKind.PeerAccepted, EngineEventKind.Authenticated })
                    {
                        InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = late, Text = "192.168.1.50:9440" });
                        Check.Equal("Connected \u00b7 Checking file 25%", Ui<TextBlock>(window, "StatusTitle").Text, "late " + late + " never reverts checking");
                    }

                    InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.WaitingForReceiver });
                    Check.Equal("Connected \u00b7 Waiting for receiver", Ui<TextBlock>(window, "StatusTitle").Text, "FTX_WAITING shows Waiting for receiver");
                    Check.Contains("Waiting for the receiver to accept", Ui<TextBlock>(window, "StatusDetail").Text, "waiting-for-receiver detail");
                    Check.True(Ui<ProgressBar>(window, "TransferProgress").IsIndeterminate, "waiting-for-receiver shows no fake percent");
                    InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.Preparing, Bytes = 4194304, TotalBytes = 4194304 });
                    Check.Equal("Connected \u00b7 Waiting for receiver", Ui<TextBlock>(window, "StatusTitle").Text, "late preparing never reverts Waiting for receiver");
                    InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.WaitingForReceiver });
                    Check.Equal("Connected \u00b7 Waiting for receiver", Ui<TextBlock>(window, "StatusTitle").Text, "duplicate waiting marker is harmless");

                    InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 1048576, TotalBytes = 4194304 });
                    Check.Equal("Connected \u00b7 Sending 25%", Ui<TextBlock>(window, "StatusTitle").Text, "first FTX_PROGRESS switches to Connected Sending");
                    Check.Contains("1.0 / 4.0 MiB", Ui<TextBlock>(window, "StatusDetail").Text, "sending numbers reset from checking");
                    Check.False(Ui<TextBlock>(window, "StatusDetail").Text.Contains("Checked"), "checking text gone");
                    Check.False(Ui<ProgressBar>(window, "TransferProgress").IsIndeterminate, "bar is determinate from real progress");
                    Check.True(Math.Abs(Ui<ProgressBar>(window, "TransferProgress").Value - 25.0) < 0.01, "bar value equals real percent");

                    foreach (EngineEventKind late in new EngineEventKind[] { EngineEventKind.Preparing, EngineEventKind.Connected, EngineEventKind.BindingLocal, EngineEventKind.Listening, EngineEventKind.PeerAccepted, EngineEventKind.Authenticated })
                    {
                        InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = late, Bytes = 4194304, TotalBytes = 4194304, Text = "192.168.1.50:9440" });
                        Check.Equal("Connected \u00b7 Sending 25%", Ui<TextBlock>(window, "StatusTitle").Text, "late or duplicate " + late + " never reverts Connected Sending");
                        Check.Contains("1.0 / 4.0 MiB", Ui<TextBlock>(window, "StatusDetail").Text, "late " + late + " never resets sending numbers");
                    }

                    InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.FileSaved, Text = "file.bin", Bytes = 4194304 });
                    Check.Equal("Finalizing...", Ui<TextBlock>(window, "StatusTitle").Text, "finalizing after the last bytes");
                    Check.Contains("Not verified yet", Ui<TextBlock>(window, "StatusDetail").Text, "finalizing explicitly not verified");
                    Check.True(Math.Abs(Ui<ProgressBar>(window, "TransferProgress").Value - 100.0) < 0.01 && !Ui<ProgressBar>(window, "TransferProgress").IsIndeterminate, "finalizing bar full and determinate");
                    InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.Progress, Bytes = 0, TotalBytes = 4194304 });
                    InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.Connected, Text = "192.168.1.50:9440" });
                    InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.Authenticated });
                    Check.Equal("Finalizing...", Ui<TextBlock>(window, "StatusTitle").Text, "nothing reverts finalizing");

                    SetField(window, "_busy", false);
                    InvokePrivate(window, "SetStatus", StatusKind.Success, "File sent \u2014 Verified", "Transfer complete and verified.");
                    Check.Equal("File sent \u2014 Verified", Ui<TextBlock>(window, "StatusTitle").Text, "verified status only from the verified outcome");
                    Check.Equal(Visibility.Collapsed, Ui<ProgressBar>(window, "TransferProgress").Visibility, "bar hidden once verified");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        // ---- F. Pairing success ----------------------------------------------------------

        private static void PairingSuccessFlow()
        {
            using (TempDir temp = new TempDir("wpf-pair-success"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                Check.False(Directory.Exists(paths.AppDataRoot), "nothing exists before Pair phone");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Check.Equal("192.168.1.10", Ui<TextBox>(window, "PairLocalIpBox").Text, "suggested Wi-Fi address prefilled for pairing");
                        Click(Ui<Button>(window, "PairPhoneEmptyButton"));
                        Check.True(WaitFor(window, delegate
                        {
                            return window.IsPairOpen && Ui<TextBlock>(window, "PairSasText").Text == "K7M2Q-9XW4P" && Ui<Button>(window, "PairConfirmButton").IsEnabled;
                        }, 12000), "pair invite reaches the SAS prompt; status=" + Ui<TextBlock>(window, "PairStatusText").Text + " error=" + Ui<TextBlock>(window, "PairErrorText").Text);

                        Check.Equal(Visibility.Visible, Ui<Grid>(window, "PairOverlay").Visibility, "pair overlay visible");
                        Check.False(window.IsBusy, "pairing is not a transfer");
                        Check.False(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form blocked behind pairing");
                        Check.False(Ui<Border>(window, "ModePanel").IsEnabled, "mode switch blocked behind pairing");
                        Check.False(Ui<Button>(window, "MyKeyButton").IsEnabled, "My key blocked behind pairing");
                        Check.False(Ui<Button>(window, "PairConfirmButton").IsDefault, "SAS confirm is never the default button");
                        Check.Equal("Codes match \u2014 confirm", Ui<Button>(window, "PairConfirmButton").Content as string, "explicit SAS confirm label");
                        Check.True(Ui<Button>(window, "PairDeclineButton").IsEnabled, "decline available at the SAS prompt");

                        // QR is the CLI Unicode block output, rendered verbatim; the raw invitation URI never reaches the UI.
                        string qrText = Ui<TextBlock>(window, "PairQrText").Text;
                        Check.True(qrText.StartsWith("                         \n", StringComparison.Ordinal), "QR keeps the leading quiet-zone row and spaces verbatim");
                        Check.Contains("\u2588\u2580\u2580\u2580\u2580\u2580\u2588", qrText, "QR block glyphs rendered; text=" + qrText.Replace('\u2588', '#').Replace('\u2580', '^').Replace('\u2584', '_').Replace('\n', '|'));
                        Check.Equal(5, qrText.Split('\n').Length, "QR line count matches the CLI output");
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "PairQrHost").Visibility, "QR host visible");
                        Check.Equal(Visibility.Visible, Ui<Border>(window, "PairSasPanel").Visibility, "SAS panel visible");
                        TextBlock sasText = Ui<TextBlock>(window, "PairSasText");
                        Check.Equal("K7M2Q-9XW4P", sasText.Text, "displayed SAS text remains intact");
                        Check.True(string.IsNullOrEmpty(AutomationProperties.GetName(sasText)), "static Automation Name no longer masks the displayed SAS as UIA Name");
                        Check.Equal("Pairing confirmation code", AutomationProperties.GetHelpText(sasText), "SAS purpose is carried as HelpText");
                        Check.Contains("Compare this code", Ui<TextBlock>(window, "PairStatusText").Text, "status asks the user to compare the code");
                        // Visible QR is now an opaque exact black/white module bitmap; raw CLI text stays hidden for tests.
                        Image qrImage = Ui<Image>(window, "PairQrImage");
                        Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "PairQrText").Visibility, "raw CLI block text is hidden");
                        Check.True(qrImage.Source is BitmapSource, "visible QR is a raster bitmap, not anti-aliased glyphs");
                        Check.Equal(Stretch.None, qrImage.Stretch, "bitmap is shown unscaled (one bitmap pixel per device pixel)");
                        Check.Equal(BitmapScalingMode.NearestNeighbor, RenderOptions.GetBitmapScalingMode(qrImage), "nearest neighbor scaling only");
                        Check.Equal(EdgeMode.Aliased, RenderOptions.GetEdgeMode(qrImage), "no anti-aliasing edges");
                        BitmapSource qrBitmap = (BitmapSource)qrImage.Source;
                        string[] qrLines = qrText.Split('\n');
                        QrModuleMatrix qrMatrix = QrBlockBitmap.DecodeLines(qrLines);
                        double qrDpi = 96.0 * VisualTreeHelper.GetDpi(window).DpiScaleX;
                        int qrModulePx = QrBlockBitmap.ModulePixelsForDpi(qrDpi);
                        Check.Equal(qrMatrix.Width * qrModulePx, qrBitmap.PixelWidth, "bitmap width uses integral module pixels for the current DPI");
                        Check.Equal(qrMatrix.Height * qrModulePx, qrBitmap.PixelHeight, "bitmap height uses integral module pixels for the current DPI");
                        int qrStride = qrBitmap.PixelWidth * 4;
                        byte[] qrPixels = new byte[qrStride * qrBitmap.PixelHeight];
                        qrBitmap.CopyPixels(qrPixels, qrStride, 0);
                        for (int my = 0; my < qrMatrix.Height; my++)
                        {
                            for (int mx = 0; mx < qrMatrix.Width; mx++)
                            {
                                byte expected = qrMatrix.IsBlack(mx, my) ? (byte)0 : (byte)255;
                                for (int dy = 0; dy < qrModulePx; dy++)
                                {
                                    for (int dx = 0; dx < qrModulePx; dx++)
                                    {
                                        int p = (my * qrModulePx + dy) * qrStride + (mx * qrModulePx + dx) * 4;
                                        if (qrPixels[p] != expected || qrPixels[p + 1] != expected || qrPixels[p + 2] != expected || qrPixels[p + 3] != 255)
                                        {
                                            throw new Exception("rendered QR bitmap is not a uniform opaque module block at (" + mx + "," + my + ")");
                                        }
                                    }
                                }
                            }
                        }
                        Check.True(qrMatrix.Width == 25 && qrMatrix.Height == 10, "mock QR matrix is 25 x 10 modules (5 lines, each split into two rows)");
                        Check.False(qrMatrix.IsBlack(0, 0) || qrMatrix.IsBlack(0, qrMatrix.Height - 1), "quiet-zone corners remain white modules");
                        Check.True(qrMatrix.IsBlack(2, 2) || qrMatrix.IsBlack(3, 2), "block glyphs decoded to black modules");
                        string[] texts = CollectTexts(Ui<Grid>(window, "PairOverlay"));
                        foreach (string text in texts)
                        {
                            Check.NotContains("ftx://", text, "raw invitation URI never shown in the pairing UI");
                            Check.NotContains(FakeFtx.InvitationSecretB64, text, "pairing secret never shown in the pairing UI");
                            Check.NotContains(Pin, text, "unpaired fingerprint never shown in the pairing UI");
                        }

                        // Nothing is trusted or saved before the local user confirms the SAS.
                        Check.Equal(0, window.DeviceStore.Devices.Count, "no device saved before SAS confirmation");
                        Check.False(File.Exists(paths.DevicesFile), "devices.json not written before confirmation");
                        Check.False(File.Exists(paths.TrustStore), "trust store not written before confirmation");

                        string capturedBefore = capture.ReadAll();
                        Check.Contains("scenario=pair-invite|env=<unset>|args=pair\u001finvite\u001f--bind\u001f192.168.1.10:0\u001f--host\u001f192.168.1.10\u001f--identity\u001f" + paths.IdentityDirectory + "\u001f--trust\u001f" + paths.TrustStore, capturedBefore, "exact pair invite arguments and no progress env");
                        Check.NotContains("--yes", capturedBefore, "pairing never passes --yes");
                        Check.NotContains("--timeout", capturedBefore, "pairing keeps the engine default lifetime");

                        Click(Ui<Button>(window, "PairConfirmButton"));
                        Check.True(WaitFor(window, delegate
                        {
                            return !window.IsPairOpen && window.DeviceStore.Devices.Count == 1;
                        }, 8000), "confirming the SAS completes pairing and saves the device; status=" + Ui<TextBlock>(window, "StatusTitle").Text + " detail=" + Ui<TextBlock>(window, "StatusDetail").Text);
                        Pump(window);

                        DeviceProfile device = window.DeviceStore.Devices[0];
                        Check.Equal("Pixel 9", device.Name, "peer name from 'paired with' line");
                        Check.Equal(FakeFtx.PairedPin, device.Pin, "peer pin from 'paired with' line");
                        Check.Equal("192.168.1.77", device.Address, "peer IP from incoming pairing line");
                        Check.True(device.Paired, "paired device flagged as trusted");
                        Check.True(File.Exists(paths.DevicesFile), "local profile persisted under LocalAppData");
                        Check.True(File.Exists(paths.TrustStore), "ftx trust store written by pair invite --trust");
                        DeviceStore reloaded = new DeviceStore(paths);
                        Check.Equal(1, reloaded.Devices.Count, "profile reloads");
                        Check.Equal(FakeFtx.PairedPin, reloaded.Devices[0].Pin, "pin persisted");
                        Check.Equal("192.168.1.77", reloaded.Devices[0].Address, "address persisted");
                        Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "PairOverlay").Visibility, "pair overlay closes after success");
                        Check.True(Ui<Image>(window, "PairQrImage").Source == null, "QR bitmap cleared after success");
                        Check.Equal("", Ui<TextBlock>(window, "PairQrText").Text, "raw QR text cleared after success");
                        Check.Equal("Paired with Pixel 9", Ui<TextBlock>(window, "StatusTitle").Text, "paired status shown");
                        Check.Contains("Saved to Devices", Ui<TextBlock>(window, "StatusDetail").Text, "paired detail explains the saved device");
                        Check.Equal(Visibility.Collapsed, Ui<Canvas>(window, "SuccessBurst").Visibility, "pairing never plays the verified transfer celebration");
                        Check.Equal(device.Id, window.SelectedDeviceId, "newly paired device is selected");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin collapsed when paired device is selected");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SavedDevicePanel").Visibility, "saved device row visible");
                        Check.Equal("", Ui<TextBox>(window, "PinBox").Text, "manual pin box empty after pairing");
                        Check.True(FindChip(window, device.Id).IsChecked == true, "device chip checked");
                        Check.True(window.IsPairOpen == false, "pair overlay closed");
                        Check.True(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form usable again");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "DeviceCardsPanel").Visibility, "friendly phone card appears after pairing");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "EmptyPairPanel").Visibility, "empty Pair phone panel hidden once a phone is saved");
                        Check.Equal(1, Ui<StackPanel>(window, "DeviceCardsPanel").Children.Count, "one named phone card in the simple chooser");
                        Check.True(FindSimpleCard(window, device.Id).IsChecked == true, "simple phone card is selected after pairing");
                        Check.Equal("Choose a file", Ui<Button>(window, "PrimaryButton").Content as string, "simple primary still asks for a file first");
                        SetField(window, "_filePath", Path.Combine(temp.Path, "pair-test.bin"));
                        File.WriteAllBytes(Path.Combine(temp.Path, "pair-test.bin"), new byte[16]);
                        InvokePrivate(window, "UpdateChooserState");
                        Pump(window);
                        Check.Equal("Send to Pixel 9", Ui<Button>(window, "PrimaryButton").Content as string, "after a file and a phone are chosen the primary becomes Send to <name>");
                        Check.False(window.IsConfirmationOpen, "choosing file and phone never auto-connects; review is still required");
                        SetField(window, "_filePath", null);
                        InvokePrivate(window, "UpdateChooserState");
                        Pump(window);
                        string[] cardTexts = CollectTexts(FindSimpleCard(window, device.Id));
                        Check.True(cardTexts.Contains("Pixel 9") && cardTexts.Contains("Selected \u00b7 Saved"), "selected card shows friendly name, Selected text and Saved label");
                        Check.True(FindCardCheckBadge(FindSimpleCard(window, device.Id), device.Id) != null, "newly paired selected card shows a checked badge");
                        Check.False(cardTexts.Any(text => text.Contains("192.168.1.77") || text.Contains(FakeFtx.PairedPin) || text.Contains("9440")), "card shows no address, port, or fingerprint");

                        // Role independent: selection persists across Send and Receive.
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.Equal(device.Id, window.SelectedDeviceId, "saved device stays selected in Receive");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin stays collapsed in Receive");
                        Check.Equal("Receive from", Ui<TextBlock>(window, "FormHeading").Text, "receive heading");
                        Check.Equal("Ready", Ui<TextBlock>(window, "StatusTitle").Text, "mode switch clears the pairing status to Ready");
                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                        Check.Equal(device.Id, window.SelectedDeviceId, "saved device stays selected back in Send");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin still collapsed in Send");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        // ---- G. Decline, timeout, cancel, layout -----------------------------------------

        private static void PairingDeclineTimeoutCancel()
        {
            string previousMode = Environment.GetEnvironmentVariable("FAKEFTX_PAIR_MODE");
            try
            {
                // Decline at the SAS prompt.
                using (TempDir temp = new TempDir("wpf-pair-decline"))
                {
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Click(Ui<Button>(window, "PairPhoneEmptyButton"));
                        Check.True(WaitFor(window, delegate
                        {
                            return window.IsPairOpen && Ui<Button>(window, "PairConfirmButton").IsEnabled;
                        }, 12000), "SAS prompt reached");
                        Click(Ui<Button>(window, "PairDeclineButton"));
                        Check.True(WaitFor(window, delegate
                        {
                            return Ui<TextBlock>(window, "PairErrorText").Visibility == Visibility.Visible && Ui<TextBlock>(window, "PairStatusText").Text == "Pairing declined";
                        }, 8000), "decline completes with a curated warning; status=" + Ui<TextBlock>(window, "PairStatusText").Text + " error=" + Ui<TextBlock>(window, "PairErrorText").Text);
                        Check.Contains("Nothing was saved", Ui<TextBlock>(window, "PairErrorText").Text, "decline explains nothing was saved");
                        Check.True(window.IsPairOpen, "overlay stays for a retry after decline");
                        Check.Equal(0, window.DeviceStore.Devices.Count, "no device saved after decline");
                        Check.False(File.Exists(paths.DevicesFile), "no profile written after decline");
                        Check.False(File.Exists(paths.TrustStore), "no trust entry written after decline");
                        Check.Equal(Visibility.Collapsed, Ui<Border>(window, "PairSasPanel").Visibility, "SAS panel hidden after decline");
                        Check.Equal("Try again", Ui<Button>(window, "PairStartButton").Content as string, "retry available");
                        window.ClosePairingOverlay();
                        Check.False(window.IsPairOpen, "overlay closes");
                        Check.True(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form usable after closing pair overlay");
                        Check.Equal(OperationKind.Send, window.CurrentMode, "closing pairing never changes mode");
                    }
                    finally
                    {
                        window.Close();
                    }
                }

                // Timeout.
                Environment.SetEnvironmentVariable("FAKEFTX_PAIR_MODE", "timeout");
                using (TempDir temp = new TempDir("wpf-pair-timeout"))
                {
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Click(Ui<Button>(window, "PairPhoneEmptyButton"));
                        Check.True(WaitFor(window, delegate
                        {
                            return Ui<TextBlock>(window, "PairErrorText").Visibility == Visibility.Visible;
                        }, 8000), "timeout error shown");
                        Check.Equal("Pairing code expired", Ui<TextBlock>(window, "PairStatusText").Text, "timeout title");
                        Check.Contains("expired", Ui<TextBlock>(window, "PairErrorText").Text, "timeout detail");
                        Check.Equal(0, window.DeviceStore.Devices.Count, "nothing saved on timeout");
                        Check.Equal("Try again", Ui<Button>(window, "PairStartButton").Content as string, "retry shown after timeout");
                        Check.True(Ui<Button>(window, "PairStartButton").IsEnabled, "retry enabled");
                        window.ClosePairingOverlay();
                    }
                    finally
                    {
                        window.Close();
                    }
                }
                Environment.SetEnvironmentVariable("FAKEFTX_PAIR_MODE", null);

                // Cancel while waiting.
                Environment.SetEnvironmentVariable("FAKEFTX_PAIR_MODE", "hang");
                using (TempDir temp = new TempDir("wpf-pair-cancel"))
                {
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        Click(Ui<Button>(window, "PairPhoneEmptyButton"));
                        Check.True(WaitFor(window, delegate { return Ui<Border>(window, "PairQrHost").Visibility == Visibility.Visible; }, 8000), "QR shown while waiting");
                        Check.Equal("Cancel", Ui<Button>(window, "PairCloseButton").Content as string, "active pairing offers Cancel");
                        Click(Ui<Button>(window, "PairCloseButton"));
                        Check.False(window.IsPairOpen, "cancel closes pair overlay");
                        Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "PairOverlay").Visibility, "pair overlay hidden after cancel");
                        Check.True(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form usable after cancelling pairing");
                        Check.Equal(0, window.DeviceStore.Devices.Count, "nothing saved after cancel");
                        Check.False(File.Exists(paths.DevicesFile), "no profile after cancel");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
                Environment.SetEnvironmentVariable("FAKEFTX_PAIR_MODE", null);

                // 640x420 reachability with QR and SAS visible.
                using (TempDir temp = new TempDir("wpf-pair-small"))
                {
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 640, 420);
                    try
                    {
                        Click(Ui<Button>(window, "PairPhoneEmptyButton"));
                        Check.True(WaitFor(window, delegate { return window.IsPairOpen && Ui<Button>(window, "PairConfirmButton").IsEnabled; }, 12000), "SAS reached at 640x420");
                        Pump(window);
                        FrameworkElement root = window.RootVisual;
                        ScrollViewer scroll = Ui<ScrollViewer>(window, "PairScroll");
                        Check.True(scroll.ScrollableWidth < 1.0, "pair card never overflows horizontally");
                        Check.True(root.ActualWidth <= 641.0 && root.ActualHeight <= 421.0, "pairing fits the small window");
                        Check.True(Ui<Border>(window, "PairCard").ActualWidth <= root.ActualWidth, "pair card inside root width");
                        Ui<Button>(window, "PairConfirmButton").BringIntoView();
                        Pump(window);
                        Rect confirmBounds = Ui<Button>(window, "PairConfirmButton").TransformToAncestor(root).TransformBounds(new Rect(0, 0, Ui<Button>(window, "PairConfirmButton").ActualWidth, Ui<Button>(window, "PairConfirmButton").ActualHeight));
                        Rect declineBounds = Ui<Button>(window, "PairDeclineButton").TransformToAncestor(root).TransformBounds(new Rect(0, 0, Ui<Button>(window, "PairDeclineButton").ActualWidth, Ui<Button>(window, "PairDeclineButton").ActualHeight));
                        Check.True(confirmBounds.Top >= -1.0 && confirmBounds.Bottom <= root.ActualHeight + 1.0, "confirm reachable at 640x420");
                        Check.True(declineBounds.Top >= -1.0 && declineBounds.Bottom <= root.ActualHeight + 1.0, "decline reachable at 640x420");
                        Check.True(confirmBounds.Left >= declineBounds.Right - 0.5, "confirm and decline do not overlap");
                        window.ClosePairingOverlay();
                        Check.False(window.IsPairOpen, "cleanup closes pairing");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
            finally
            {
                Environment.SetEnvironmentVariable("FAKEFTX_PAIR_MODE", previousMode);
            }
        }

        // ---- H. Devices: select, edit, forget --------------------------------------------

        private static void DevicesSelectEditForget()
        {
            using (TempDir temp = new TempDir("wpf-devices"))
            {
                string file = Path.Combine(temp.Path, "doc.bin");
                File.WriteAllBytes(file, new byte[1024]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile paired = seed.SavePairedPeer("Pixel 9", Pin, "192.168.1.77");
                DeviceProfile remembered = seed.RememberVerified("Kitchen phone", Pin2, "192.168.1.50");
                Check.True(seed.Save(), "seed store saved");
                Directory.CreateDirectory(paths.AppDataRoot);
                File.WriteAllText(paths.TrustStore, "fake-trust-store");

                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                    try
                    {
                        window.SetAdvancedExpanded(true);
                        Pump(window);
                        WrapPanel chips = Ui<WrapPanel>(window, "DeviceChipsPanel");
                        Check.Equal(3, chips.Children.Count, "manual chip plus two saved devices");
                        Check.True(FindChip(window, null).IsChecked == true, "manual pin selected by default");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin visible in manual mode");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "SavedDevicePanel").Visibility, "saved device row hidden in manual mode");

                        // Choose the paired device.
                        ClickDeviceChip(window, paired.Id);
                        Pump(window);
                        Check.Equal(paired.Id, window.SelectedDeviceId, "paired device selected");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin collapsed when a saved device is selected");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SavedDevicePanel").Visibility, "saved device row visible");
                        Check.Equal("Pixel 9", Ui<TextBlock>(window, "SavedDeviceNameText").Text, "device name shown");
                        Check.Contains("Paired and trusted", Ui<TextBlock>(window, "SavedDeviceMetaText").Text, "paired meta shown");
                        Check.Equal("192.168.1.77", Ui<TextBox>(window, "SavedDeviceAddressBox").Text, "saved address shown");
                        Check.Equal("", Ui<TextBox>(window, "PinBox").Text, "manual pin box stays empty");
                        Check.False(Ui<TextBox>(window, "PinBox").IsVisible, "manual pin field not visible");
                        Check.False(Ui<Button>(window, "PastePinButton").IsVisible, "Paste hidden with the collapsed manual pin");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ReceiverIpField").Visibility, "separate Receiver IP field folded into the saved device address");

                        // Editable address changes only the address; the pin, name and paired flag are untouched.
                        Ui<TextBox>(window, "SavedDeviceAddressBox").Text = "192.168.1.80";
                        Pump(window);
                        Check.True(WaitFor(window, delegate { return string.Equals(window.DeviceStore.Find(paired.Id).Address, "192.168.1.80", StringComparison.Ordinal); }, 2000), "address edit applied in memory");
                        Check.Equal(Pin, window.DeviceStore.Find(paired.Id).Pin, "pin unchanged by address edit");
                        Check.Equal("Pixel 9", window.DeviceStore.Find(paired.Id).Name, "name unchanged by address edit");
                        Check.True(window.DeviceStore.Find(paired.Id).Paired, "paired flag unchanged by address edit");
                        Check.True(WaitFor(window, delegate { Task t = window.DeviceStore.FlushAsync(); return t.IsCompleted; }, 4000), "background save completes");
                        DeviceStore reloaded = new DeviceStore(paths);
                        Check.Equal("192.168.1.80", reloaded.Find(paired.Id).Address, "edited address persisted");
                        Check.Equal(Pin, reloaded.Find(paired.Id).Pin, "persisted pin unchanged");
                        Check.Contains("192.168.1.80", FindChipText(window, paired.Id), "chip meta updated with the new address");

                        // Invalid text never alters the saved address or pin.
                        Ui<TextBox>(window, "SavedDeviceAddressBox").Text = "999.1.2.3";
                        Pump(window);
                        Check.Equal("192.168.1.80", window.DeviceStore.Find(paired.Id).Address, "invalid address edit ignored for the saved profile");
                        Check.Equal("999.1.2.3", Ui<TextBox>(window, "SavedDeviceAddressBox").Text, "invalid text stays in the box for the user to fix");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.False(window.IsConfirmationOpen, "invalid saved address blocks review");
                        Check.Equal("Check the details", Ui<TextBlock>(window, "StatusTitle").Text, "invalid address reported inline");
                        Check.Contains("Receiver IPv4", Ui<TextBlock>(window, "StatusDetail").Text, "error names the receiver address");
                        Ui<TextBox>(window, "SavedDeviceAddressBox").Text = "192.168.1.80";
                        Pump(window);

                        // Review uses the saved pin and edited address, in both modes the device stays selected.
                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        Ui<TextBox>(window, "LocalIpBox").Text = "192.168.1.10";
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen, "review opens with saved device");
                        Check.Contains("192.168.1.80:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review targets the edited saved address");
                        Check.Contains("192.168.1.10", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review keeps the local bind");
                        Check.Equal(FastShareValidation.FormatPinRows(Pin), Ui<TextBlock>(window, "ConfirmPinValue").Text, "review uses the saved pin");
                        window.DismissConfirmation();
                        Pump(window);

                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.Equal(paired.Id, window.SelectedDeviceId, "selection persists into Receive");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin collapsed in Receive");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SavedDevicePanel").Visibility, "saved device visible in Receive");
                        Check.Equal("Receive from", Ui<TextBlock>(window, "FormHeading").Text, "receive heading");
                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                        Check.Equal(paired.Id, window.SelectedDeviceId, "selection persists back into Send");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin collapsed in Send");
                        Check.Equal("192.168.1.80", Ui<TextBox>(window, "SavedDeviceAddressBox").Text, "edited address preserved across mode switches");

                        // Manual chip restores manual entry without a stale pin.
                        ClickDeviceChip(window, null);
                        Pump(window);
                        Check.True(window.SelectedDeviceId == null, "manual entry selected");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin visible");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "SavedDevicePanel").Visibility, "saved device row hidden");
                        Check.Equal("", Ui<TextBox>(window, "PinBox").Text, "no stale pin leaks into manual entry");

                        // Forget a remembered (not paired) device: no trust command needed.
                        ClickDeviceChip(window, remembered.Id);
                        Pump(window);
                        Check.Contains("Remembered after a verified transfer", Ui<TextBlock>(window, "SavedDeviceMetaText").Text, "remembered meta");
                        Click(Ui<Button>(window, "ForgetDeviceButton"));
                        Check.True(WaitFor(window, delegate { return window.DeviceStore.Devices.Count == 1 && window.SelectedDeviceId == null; }, 5000), "remembered device forgotten");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin restored after forget");
                        Check.Equal(2, chips.Children.Count, "chip removed");
                        Check.NotContains("trust-remove", capture.ReadAll(), "non-paired remembered device needs no trust-store command");

                        // Forget the paired device: fake ftx trust remove runs with the exact pin + trust path and the device goes.
                        ClickDeviceChip(window, paired.Id);
                        Pump(window);
                        Click(Ui<Button>(window, "ForgetDeviceButton"));
                        Check.True(WaitFor(window, delegate { return window.DeviceStore.Devices.Count == 0 && !window.IsBusy && window.SelectedDeviceId == null; }, 6000), "paired device forgotten");
                        Pump(window);
                        string captured = capture.ReadAll();
                        Check.Contains("scenario=trust-remove|env=<unset>|args=trust\u001fremove\u001f" + Pin + "\u001f--trust\u001f" + paths.TrustStore, captured, "forget removes the exact trust entry");
                        Check.False(File.Exists(paths.TrustStore), "trust store removed by the trusted removal command");
                        Check.Equal(0, new DeviceStore(paths).Devices.Count, "forgotten device gone from devices.json");
                        Check.Equal("Forgot Pixel 9", Ui<TextBlock>(window, "StatusTitle").Text, "forget status shown");
                        Check.Equal(1, chips.Children.Count, "only the manual chip remains");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual entry restored after forgetting the last device");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // If the trust entry cannot be removed, the local profile must be kept (never claim a false forget).
            using (TempDir temp = new TempDir("wpf-devices-forget-fail"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile paired = seed.SavePairedPeer("Keep me", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), Path.Combine(temp.Path, "missing-ftx.exe"), false, 920, 740);
                try
                {
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    ClickDeviceChip(window, paired.Id);
                    Pump(window);
                    Click(Ui<Button>(window, "ForgetDeviceButton"));
                    Check.True(WaitFor(window, delegate { return Ui<TextBlock>(window, "StatusTitle").Text == "Could not remove trust entry"; }, 4000), "forget failure surfaced");
                    Check.Equal(1, window.DeviceStore.Devices.Count, "device kept when its trust entry could not be removed");
                    Check.Equal(paired.Id, window.SelectedDeviceId, "device remains selected");
                    Check.Equal(1, new DeviceStore(paths).Devices.Count, "profile on disk unchanged");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        private static string FindChipText(MainWindow window, string deviceId)
        {
            RadioButton chip = FindChip(window, deviceId);
            if (chip == null) return string.Empty;
            StackPanel content = chip.Content as StackPanel;
            if (content == null || content.Children.Count < 2) return string.Empty;
            TextBlock meta = content.Children[1] as TextBlock;
            return meta == null ? string.Empty : meta.Text ?? string.Empty;
        }

        // ---- I. Remember offer -----------------------------------------------------------

        private static void RememberOfferFlow()
        {
            // Offered after a verified manual send and saves the normalized pin + address.
            using (TempDir temp = new TempDir("wpf-remember-save"))
            {
                string file = Path.Combine(temp.Path, "note.txt");
                File.WriteAllText(file, "hello");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    PrepareManualSend(window, file, "192.168.1.50", "192.168.1.10");
                    OpenAndApprove(window);
                    Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "manual send verified");
                    Pump(window);
                    Check.True(window.IsRememberOfferVisible, "remember panel offered after verified manual transfer");
                    Check.Contains("Remember this device?", Ui<TextBlock>(window, "RememberTitleText").Text, "remember title");
                    Check.Equal("Receiver 192.168.1.50", Ui<TextBox>(window, "RememberNameBox").Text, "default name");
                    Check.Equal(0, window.DeviceStore.Devices.Count, "nothing saved before choosing Remember");
                    Ui<TextBox>(window, "RememberNameBox").Text = "Lab receiver";
                    Click(Ui<Button>(window, "RememberSaveButton"));
                    Check.True(WaitFor(window, delegate { return window.DeviceStore.Devices.Count == 1 && window.SelectedDeviceId != null && !window.IsRememberOfferVisible; }, 5000), "remember saves and selects the device");
                    Pump(window);
                    DeviceProfile device = window.DeviceStore.Devices[0];
                    Check.Equal("Lab receiver", device.Name, "custom name saved");
                    Check.Equal("192.168.1.50", device.Address, "verified target address saved");
                    Check.Equal(Pin, device.Pin, "verified pin saved");
                    Check.False(device.Paired, "remembered device is not marked as paired");
                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin collapses once the device is selected");
                    Check.True(File.Exists(paths.DevicesFile), "profile written");
                    DeviceStore reloaded = new DeviceStore(paths);
                    Check.Equal(1, reloaded.Devices.Count, "remembered device reloads");
                    Check.Equal("Lab receiver", reloaded.Devices[0].Name, "persisted remembered name");
                    Check.Equal("Device saved", Ui<TextBlock>(window, "StatusTitle").Text, "saved status");
                }
                finally
                {
                    window.Close();
                }
            }

            // Existing saved pin: Remember never overwrites name/address/pin silently; it selects the saved profile.
            using (TempDir temp = new TempDir("wpf-remember-existing"))
            {
                string file = Path.Combine(temp.Path, "note.txt");
                File.WriteAllText(file, "hello");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile original = seed.Add("Original", Pin, "10.0.0.9", false);
                Check.True(seed.Save(), "seed saved");
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    PrepareManualSend(window, file, "192.168.1.50", "192.168.1.10");
                    OpenAndApprove(window);
                    Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "manual send verified");
                    Pump(window);
                    Check.True(window.IsRememberOfferVisible, "remember offered for a manual transfer even if the pin is already saved");
                    Ui<TextBox>(window, "RememberNameBox").Text = "Renamed by user";
                    Click(Ui<Button>(window, "RememberSaveButton"));
                    Check.True(WaitFor(window, delegate { return window.SelectedDeviceId == original.Id && !window.IsRememberOfferVisible; }, 5000), "existing profile selected");
                    Pump(window);
                    Check.Equal(1, window.DeviceStore.Devices.Count, "no duplicate or overwrite");
                    DeviceProfile stored = window.DeviceStore.Find(original.Id);
                    Check.Equal("Original", stored.Name, "existing name not overwritten");
                    Check.Equal("10.0.0.9", stored.Address, "existing address not overwritten");
                    Check.Equal(Pin, stored.Pin, "pin unchanged");
                    Check.Equal("Already saved as Original", Ui<TextBlock>(window, "StatusTitle").Text, "status explains existing profile kept");
                    Check.Contains("left unchanged", Ui<TextBlock>(window, "StatusDetail").Text, "detail states nothing was overwritten");
                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin collapsed for the existing profile");
                }
                finally
                {
                    window.Close();
                }
            }

            // Not now dismisses the offer and saves nothing.
            using (TempDir temp = new TempDir("wpf-remember-not-now"))
            {
                string file = Path.Combine(temp.Path, "note.txt");
                File.WriteAllText(file, "hello");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    PrepareManualSend(window, file, "192.168.1.50", "192.168.1.10");
                    OpenAndApprove(window);
                    Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "send verified");
                    Pump(window);
                    Check.True(window.IsRememberOfferVisible, "offer present after verified send");
                    Click(Ui<Button>(window, "RememberNotNowButton"));
                    Check.False(window.IsRememberOfferVisible, "Not now dismisses the offer");
                    Check.Equal(0, window.DeviceStore.Devices.Count, "Not now saves nothing");
                    Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin remains available after Not now");
                }
                finally
                {
                    window.Close();
                }
            }

            // Skipped transfer (warning, not verified) never offers Remember.
            using (TempDir temp = new TempDir("wpf-remember-skipped"))
            using (new EnvScope("FAKEFTX_SCENARIO", "send-skip"))
            {
                string file = Path.Combine(temp.Path, "note.txt");
                File.WriteAllText(file, "hello");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    PrepareManualSend(window, file, "192.168.1.50", "192.168.1.10");
                    OpenAndApprove(window);
                    Check.True(WaitFor(window, delegate { return !window.IsBusy; }, 12000), "skipped transfer finishes");
                    Pump(window);
                    Check.Contains("skipped", Ui<TextBlock>(window, "StatusTitle").Text.ToLowerInvariant(), "skipped transfer is a warning, not verified: " + Ui<TextBlock>(window, "StatusTitle").Text);
                    Check.False(Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"), "skipped file is not verified");
                    Check.False(window.IsRememberOfferVisible, "no remember offer for a skipped (unverified) transfer");
                    Check.Equal(0, window.DeviceStore.Devices.Count, "skipped transfer saves nothing");
                }
                finally
                {
                    window.Close();
                }
            }

            // Failed transfer never offers Remember and never shows raw stderr.
            using (TempDir temp = new TempDir("wpf-remember-failed"))
            using (new EnvScope("FAKEFTX_SCENARIO", "send-fail"))
            {
                string file = Path.Combine(temp.Path, "note.txt");
                File.WriteAllText(file, "hello");
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), false, 920, 740);
                try
                {
                    PrepareManualSend(window, file, "192.168.1.50", "192.168.1.10");
                    OpenAndApprove(window);
                    Check.True(WaitFor(window, delegate { return !window.IsBusy; }, 12000), "failed transfer finishes");
                    Pump(window);
                    Check.Equal("Could not send the file", Ui<TextBlock>(window, "StatusTitle").Text, "failed transfer title");
                    Check.Contains("closed", Ui<TextBlock>(window, "StatusDetail").Text, "curated connection-closed explanation");
                    Check.NotContains("RAW-SECRET-42", Ui<TextBlock>(window, "StatusDetail").Text, "raw stderr never shown");
                    Check.False(window.IsRememberOfferVisible, "no remember offer after a failed transfer");
                    Check.Equal(0, window.DeviceStore.Devices.Count, "failed transfer saves nothing");
                    Check.Equal(Visibility.Collapsed, Ui<Canvas>(window, "SuccessBurst").Visibility, "no celebration on failure");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        // ---- J. USB flows ----------------------------------------------------------------

        private static void UsbSendAndReceiveFlows()
        {
            using (TempDir temp = new TempDir("wpf-usb-send"))
            {
                string file = Path.Combine(temp.Path, "usb file.bin");
                File.WriteAllBytes(file, new byte[4096]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), true, 920, 740);
                    MockUsbAdb adb = (MockUsbAdb)window.UsbAdbOverride;
                    try
                    {
                        Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                        Pump(window);
                        Check.Equal(TransportKind.Usb, window.CurrentTransport, "USB transport selected explicitly");
                        Check.True(adb.Calls.Count == 0, "selecting USB never runs adb");
                        Check.False(Directory.Exists(paths.AppDataRoot), "selecting USB creates no storage or identity");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "SendWifiPanel").Visibility, "Wi-Fi fields collapsed in USB mode");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SendUsbPanel").Visibility, "USB fields visible");
                        Check.False(Ui<TextBox>(window, "PeerIpBox").IsVisible, "no receiver IP field in USB mode");
                        Check.False(Ui<TextBox>(window, "LocalIpBox").IsVisible, "no local Wi-Fi IP field in USB mode");
                        Check.Contains("No Wi-Fi fallback", Ui<TextBlock>(window, "UsbSendHintText").Text, "USB hint states no Wi-Fi fallback");
                        Check.Equal("9440", Ui<TextBox>(window, "UsbSendPhonePortBox").Text, "USB phone port default");

                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        Ui<TextBox>(window, "UsbSendPhonePortBox").Text = "9555";
                        Check.True(window.ApplyPastedFingerprint(Pin), "manual pin for legacy/unsaved USB phone");
                        Pump(window);
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen, "USB send review opens");
                        Check.Equal("Send this file over USB?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "USB send review headline");
                        Check.Contains("adb -d forward --no-rebind tcp:0 tcp:9555", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review names the exact adb forward");
                        Check.Contains("127.0.0.1", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review states loopback");
                        Check.Contains("No Wi-Fi fallback", Ui<TextBlock>(window, "ConfirmBehaviorValue").Text, "review states no fallback");
                        Check.True(adb.Calls.Count == 0, "review alone never runs adb or ftx");
                        int ticks = 0;
                        DispatcherTimer heartbeat = new DispatcherTimer(DispatcherPriority.Input);
                        heartbeat.Interval = TimeSpan.FromMilliseconds(15);
                        heartbeat.Tick += delegate { ticks++; };
                        heartbeat.Start();
                        Click(Ui<Button>(window, "ConfirmApproveButton"));
                        List<UiSnapshot> snapshots = ObserveUntil(window, delegate
                        {
                            return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified");
                        }, 12000);
                        heartbeat.Stop();
                        Check.Equal("File sent \u2014 Verified", snapshots[snapshots.Count - 1].Title, "USB send ends verified");
                        Check.True(SawTitle(snapshots, t => t.StartsWith("Connected \u00b7 Sending", StringComparison.Ordinal)), "USB send shows Connected Sending; titles=" + Titles(snapshots));
                        int firstUsbSending = snapshots.FindIndex(s => s.Title != null && s.Title.StartsWith("Connected \u00b7 Sending", StringComparison.Ordinal));
                        Check.False(snapshots.Skip(firstUsbSending).Any(s => s.Title.StartsWith("Connected to ", StringComparison.Ordinal) || s.Title.StartsWith("Listening on ", StringComparison.Ordinal) || s.Title.StartsWith("Using local address", StringComparison.Ordinal)), "USB informational lines never revert progress; titles=" + Titles(snapshots));
                        Check.True(ticks >= 5, "dispatcher heartbeat ticked during USB transfer (ticks=" + ticks + ")");

                        string[] calls = adb.Snapshot();
                        Check.SequenceEqual(new string[] { "devices", "forward:9555", "remove-forward:41235" }, calls, "adb call order: check, forward, exact cleanup");
                        string captured = capture.ReadAll();
                        Check.Contains("env=1", captured, "USB ftx child received FASTSHARE_PROGRESS=1");
                        Check.Contains("send\u001f--connect\u001f127.0.0.1:41235\u001f--bind\u001f127.0.0.1\u001f--peer\u001f" + Pin + "\u001f--tls", captured, "ftx connects to the concrete adb loopback port with TLS and the known pin");
                        Check.False(captured.Contains("192.168."), "USB ftx command contains no Wi-Fi address");
                        Check.True(window.IsRememberOfferVisible, "verified manual USB transfer may still be remembered");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            using (TempDir temp = new TempDir("wpf-usb-receive"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), true, 920, 740);
                    MockUsbAdb adb = (MockUsbAdb)window.UsbAdbOverride;
                    try
                    {
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                        Pump(window);
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ReceiveWifiPanel").Visibility, "Wi-Fi receive fields collapsed in USB mode");
                        Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ReceiveUsbPanel").Visibility, "USB receive fields visible");
                        Check.Equal("9440", Ui<TextBox>(window, "UsbReceivePcPortBox").Text, "PC port default");
                        Check.Equal("9440", Ui<TextBox>(window, "UsbReceivePhonePortBox").Text, "phone port default");
                        SetField(window, "_folderPath", folder);
                        InvokePrivate(window, "UpdateChooserState");
                        Ui<TextBox>(window, "UsbReceivePhonePortBox").Text = "9666";
                        Check.True(window.ApplyPastedFingerprint(Pin), "manual pin for USB receive");
                        Pump(window);
                        Check.True(adb.Calls.Count == 0, "preparing USB receive never runs adb");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.Equal("Start listening over USB?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "USB receive review headline");
                        Check.Contains("127.0.0.1:9440", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review names the loopback listener");
                        Check.Contains("9666", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review names the phone port");
                        Check.Contains("adb -d reverse --no-rebind", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "review names adb reverse");
                        Click(Ui<Button>(window, "ConfirmApproveButton"));
                        Check.True(WaitFor(window, delegate { return window.IsOfferOpen && Ui<Button>(window, "OfferAcceptButton").IsEnabled; }, 10000), "USB receive also asks for explicit offer consent");
                        Check.Equal("Accept this file?", Ui<TextBlock>(window, "OfferTitleText").Text, "unsaved manual pin shows generic offer title");
                        Click(Ui<Button>(window, "OfferAcceptButton"));
                        List<UiSnapshot> snapshots = ObserveUntil(window, delegate
                        {
                            return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified");
                        }, 14000);
                        UiSnapshot last = snapshots[snapshots.Count - 1];
                        Check.Equal("File received \u2014 Verified", last.Title, "USB receive ends verified");
                        Check.Contains("movie.bin", last.Detail, "saved file named");
                        Check.True(SawTitle(snapshots, t => t.StartsWith("Connected \u00b7 Waiting for file", StringComparison.Ordinal)), "USB receive waits for the phone after TLS");
                        Check.True(SawTitle(snapshots, t => t.StartsWith("Connected \u00b7 Receiving", StringComparison.Ordinal)), "USB receive shows Connected Receiving; titles=" + Titles(snapshots));
                        string[] calls = adb.Snapshot();
                        Check.SequenceEqual(new string[] { "devices", "reverse:9666->9440", "remove-reverse:9666" }, calls, "adb call order: check, reverse after listening, exact cleanup");
                        string captured = capture.ReadAll();
                        Check.Contains("receive\u001f--listen\u001f127.0.0.1:9440\u001f--out\u001f" + folder + "\u001f--collision\u001frename\u001f--confirm-offer\u001f--peer\u001f" + Pin + "\u001f--tls", captured, "ftx listens on concrete loopback and confirms offers with TLS and the known pin");
                        Check.Contains("env=1", captured, "USB receive child received FASTSHARE_PROGRESS=1");
                        Check.False(captured.Contains("192.168."), "USB ftx receive command contains no Wi-Fi address");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // Existing saved/paired phone over USB: the saved pin is used automatically, manual pin stays collapsed,
            // and the saved Wi-Fi address is not part of the USB command.
            using (TempDir temp = new TempDir("wpf-usb-saved-device"))
            {
                string file = Path.Combine(temp.Path, "legacy.bin");
                File.WriteAllBytes(file, new byte[4096]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile phone = seed.SavePairedPeer("Paired phone", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), true, 920, 740);
                    MockUsbAdb adb = (MockUsbAdb)window.UsbAdbOverride;
                    try
                    {
                        Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                        Pump(window);
                        ClickDeviceChip(window, phone.Id);
                        Pump(window);
                        Check.Equal(phone.Id, window.SelectedDeviceId, "paired phone selected for USB send");
                        Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin collapsed for saved phone in USB mode");
                        Check.Equal("", Ui<TextBox>(window, "PinBox").Text, "manual pin box empty");
                        SetField(window, "_filePath", file);
                        InvokePrivate(window, "UpdateChooserState");
                        Ui<TextBox>(window, "UsbSendPhonePortBox").Text = "9555";
                        Pump(window);
                        Check.True(adb.Calls.Count == 0, "preparing saved-device USB send never runs adb");
                        Click(Ui<Button>(window, "PrimaryButton"));
                        Pump(window);
                        Check.True(window.IsConfirmationOpen, "USB review opens with saved phone and no manual pin");
                        Check.Equal(FastShareValidation.FormatPinRows(Pin), Ui<TextBlock>(window, "ConfirmPinValue").Text, "saved pin is the known pin for USB");
                        Check.Contains("adb -d forward --no-rebind tcp:0 tcp:9555", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "USB forward mapping shown");
                        Check.NotContains("192.168.1.77", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "saved Wi-Fi address is not used for USB");
                        Click(Ui<Button>(window, "ConfirmApproveButton"));
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text.Contains("Verified"); }, 12000), "saved-device USB send verified");
                        Pump(window);
                        Check.Equal("File sent \u2014 Verified", Ui<TextBlock>(window, "StatusTitle").Text, "verified title");
                        string[] calls = adb.Snapshot();
                        Check.SequenceEqual(new string[] { "devices", "forward:9555", "remove-forward:41235" }, calls, "saved-device USB adb calls");
                        string captured = capture.ReadAll();
                        Check.Contains("send\u001f--connect\u001f127.0.0.1:41235\u001f--bind\u001f127.0.0.1\u001f--peer\u001f" + Pin + "\u001f--tls", captured, "saved pin passed to loopback TLS send");
                        Check.False(captured.Contains("192.168.1.77"), "saved LAN address never leaks into the USB ftx command");
                        Check.False(window.IsRememberOfferVisible, "saved-device transfer does not ask to remember again");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }
        }

        // ---- K. USB fail closed, cancel, close ------------------------------------------

        private static void PrepareUsbSend(MainWindow window, string file, string phonePort)
        {
            SetField(window, "_filePath", file);
            InvokePrivate(window, "UpdateChooserState");
            Ui<TextBox>(window, "UsbSendPhonePortBox").Text = phonePort;
            Check.True(window.ApplyPastedFingerprint(Pin), "manual pin");
            Pump(window);
        }

        private static void PrepareUsbReceive(MainWindow window, string folder, string phonePort)
        {
            SetField(window, "_folderPath", folder);
            InvokePrivate(window, "UpdateChooserState");
            Ui<TextBox>(window, "UsbReceivePhonePortBox").Text = phonePort;
            Check.True(window.ApplyPastedFingerprint(Pin), "manual pin");
            Pump(window);
        }

        private static void UsbFailClosedAndCleanup()
        {
            // Forward conflict: no ftx child, no cleanup of something not owned, no Wi-Fi fallback.
            using (TempDir temp = new TempDir("wpf-usb-forward-fail"))
            {
                string file = Path.Combine(temp.Path, "a.bin");
                File.WriteAllBytes(file, new byte[64]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), true, 920, 740);
                    MockUsbAdb adb = (MockUsbAdb)window.UsbAdbOverride;
                    adb.ForwardExit = 1;
                    adb.ForwardOutput = "";
                    try
                    {
                        Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                        Pump(window);
                        PrepareUsbSend(window, file, "9555");
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "USB port mapping failed"; }, 6000), "forward failure reported; title=" + Ui<TextBlock>(window, "StatusTitle").Text + " detail=" + Ui<TextBlock>(window, "StatusDetail").Text + " busy=" + window.IsBusy + " calls=" + string.Join(",", adb.Snapshot()));
                        Check.Contains("no existing mapping was removed", Ui<TextBlock>(window, "StatusDetail").Text, "forward failure states nothing was removed");
                        Check.Contains("No Wi-Fi fallback", Ui<TextBlock>(window, "StatusDetail").Text, "forward failure states no Wi-Fi fallback");
                        Check.SequenceEqual(new string[] { "devices", "forward:9555" }, adb.Snapshot(), "no cleanup and no ftx child after failed forward");
                        Check.Equal("", capture.ReadAll(), "ftx.exe was never started");
                        Check.False(window.IsRememberOfferVisible, "no remember offer on failure");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // Reverse conflict: listener is cancelled, no remove-reverse for a mapping that was not created, no Wi-Fi fallback.
            using (TempDir temp = new TempDir("wpf-usb-reverse-fail"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), true, 920, 740);
                    MockUsbAdb adb = (MockUsbAdb)window.UsbAdbOverride;
                    adb.ReverseExit = 1;
                    try
                    {
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                        Pump(window);
                        PrepareUsbReceive(window, folder, "9666");
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "USB port mapping failed"; }, 8000), "reverse conflict reported; status=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Check.Contains("left untouched", Ui<TextBlock>(window, "StatusDetail").Text, "reverse conflict says the existing mapping was left untouched");
                        Check.Contains("No Wi-Fi fallback", Ui<TextBlock>(window, "StatusDetail").Text, "reverse conflict states no fallback");
                        Check.SequenceEqual(new string[] { "devices", "reverse:9666->9440" }, adb.Snapshot(), "no remove-reverse for a mapping this app does not own");
                        string captured = capture.ReadAll();
                        Check.Contains("receive\u001f--listen\u001f127.0.0.1:9440", captured, "only the loopback ftx listener ran; no Wi-Fi attempt");
                        Check.False(captured.Contains("scenario=send") || captured.Contains("send\u001f--connect"), "no send/Wi-Fi fallback child ran");
                        Check.False(window.IsRememberOfferVisible, "no remember offer after conflict");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // Missing / unauthorized / multiple devices fail closed before any mapping.
            string[] deviceOutputs = new string[]
            {
                "List of devices attached\r\n\r\n",
                "List of devices attached\r\nR58M\tunauthorized\r\n",
                "List of devices attached\r\nA\tdevice\r\nB\tdevice\r\n"
            };
            string[] expectedTexts = new string[] { "No USB phone", "not authorized", "More than one" };
            for (int i = 0; i < deviceOutputs.Length; i++)
            {
                using (TempDir temp = new TempDir("wpf-usb-devices-" + i.ToString(CultureInfo.InvariantCulture)))
                {
                    string file = Path.Combine(temp.Path, "a.bin");
                    File.WriteAllBytes(file, new byte[64]);
                    EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                    using (CaptureScope capture = new CaptureScope(temp.Path))
                    {
                        MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), true, 920, 740);
                        MockUsbAdb adb = (MockUsbAdb)window.UsbAdbOverride;
                        adb.DevicesOutput = deviceOutputs[i];
                        try
                        {
                            Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                            Pump(window);
                            PrepareUsbSend(window, file, "9555");
                            OpenAndApprove(window);
                            Check.True(WaitFor(window, delegate { return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "USB not ready"; }, 6000), "USB device check fails closed: " + expectedTexts[i]);
                            Check.Contains(expectedTexts[i], Ui<TextBlock>(window, "StatusDetail").Text, "curated device message");
                            Check.Contains("No Wi-Fi fallback", Ui<TextBlock>(window, "StatusDetail").Text, "no fallback stated");
                            Check.SequenceEqual(new string[] { "devices" }, adb.Snapshot(), "no forward/reverse attempted without exactly one authorized device");
                            Check.Equal("", capture.ReadAll(), "no ftx child started");
                        }
                        finally
                        {
                            window.Close();
                        }
                    }
                }
            }

            // Receiver cannot bind: no reverse mapping is attempted, listener exits with a curated port error.
            using (TempDir temp = new TempDir("wpf-usb-listen-fail"))
            using (new EnvScope("FAKEFTX_SCENARIO", "receive-listen-fail"))
            {
                string folder = Path.Combine(temp.Path, "Inbox");
                Directory.CreateDirectory(folder);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), true, 920, 740);
                    MockUsbAdb adb = (MockUsbAdb)window.UsbAdbOverride;
                    try
                    {
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                        Pump(window);
                        PrepareUsbReceive(window, folder, "9666");
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate { return !window.IsBusy; }, 8000), "listener failure finishes");
                        Pump(window);
                        Check.Equal("Could not receive the file", Ui<TextBlock>(window, "StatusTitle").Text, "listener failure title");
                        Check.Contains("port", Ui<TextBlock>(window, "StatusDetail").Text.ToLowerInvariant(), "curated port explanation");
                        Check.NotContains("RAW-SECRET-42", Ui<TextBlock>(window, "StatusDetail").Text, "raw stderr never shown");
                        Check.SequenceEqual(new string[] { "devices" }, adb.Snapshot(), "no reverse mapping is attempted when the listener never opened");
                        Check.Contains("receive\u001f--listen\u001f127.0.0.1:9440", capture.ReadAll(), "ftx listener was the only child, on loopback");
                        Check.False(window.IsRememberOfferVisible, "no remember offer after listener failure");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // Cancel during a USB send kills the child, then removes exactly the owned forward mapping once.
            using (TempDir temp = new TempDir("wpf-usb-cancel"))
            using (new EnvScope("FAKEFTX_SCENARIO", "hang-after-progress"))
            {
                string file = Path.Combine(temp.Path, "a.bin");
                File.WriteAllBytes(file, new byte[64]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                using (CaptureScope capture = new CaptureScope(temp.Path))
                {
                    MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), true, 920, 740);
                    MockUsbAdb adb = (MockUsbAdb)window.UsbAdbOverride;
                    try
                    {
                        Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                        Pump(window);
                        PrepareUsbSend(window, file, "9555");
                        OpenAndApprove(window);
                        Check.True(WaitFor(window, delegate
                        {
                            return Ui<TextBlock>(window, "StatusTitle").Text.StartsWith("Connected \u00b7 Sending", StringComparison.Ordinal);
                        }, 8000), "USB send reached Sending before cancel");
                        Check.Equal("Cancel", Ui<Button>(window, "CancelButton").Content as string, "cancel available while busy");
                        Check.True(Ui<Button>(window, "CancelButton").IsVisible && !Ui<Button>(window, "PrimaryButton").IsVisible, "Cancel replaces the primary action while busy");
                        Click(Ui<Button>(window, "CancelButton"));
                        Check.True(WaitFor(window, delegate
                        {
                            return !window.IsBusy && Ui<TextBlock>(window, "StatusTitle").Text == "Cancelled";
                        }, 8000), "cancel finishes with Cancelled; title=" + Ui<TextBlock>(window, "StatusTitle").Text);
                        Pump(window);
                        Check.SequenceEqual(new string[] { "devices", "forward:9555", "remove-forward:41235" }, adb.Snapshot(), "cancel removes only the exact owned forward mapping once");
                        Check.Contains("env=1", capture.ReadAll(), "fake USB ftx child had FASTSHARE_PROGRESS=1 (and was then stopped)");
                        Check.Equal(Visibility.Collapsed, Ui<ProgressBar>(window, "TransferProgress").Visibility, "progress hidden after cancel");
                        Check.True(Ui<Button>(window, "PrimaryButton").IsVisible, "primary action restored after cancel");
                        Check.False(window.IsRememberOfferVisible, "no remember offer after cancel");
                    }
                    finally
                    {
                        window.Close();
                    }
                }
            }

            // Closing the window during an active USB send cancels the child and synchronously cleans up the owned mapping.
            using (TempDir temp = new TempDir("wpf-usb-close"))
            using (new EnvScope("FAKEFTX_SCENARIO", "hang-after-progress"))
            {
                string file = Path.Combine(temp.Path, "a.bin");
                File.WriteAllBytes(file, new byte[64]);
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), SelfExe(), true, 920, 740);
                MockUsbAdb adb = (MockUsbAdb)window.UsbAdbOverride;
                bool closed = false;
                try
                {
                    Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                    Pump(window);
                    PrepareUsbSend(window, file, "9555");
                    OpenAndApprove(window);
                    Check.True(WaitFor(window, delegate
                    {
                        return Ui<TextBlock>(window, "StatusTitle").Text.StartsWith("Connected \u00b7 Sending", StringComparison.Ordinal);
                    }, 8000), "USB send reached Sending before close");
                    Stopwatch closeWatch = Stopwatch.StartNew();
                    window.Close();
                    closed = true;
                    closeWatch.Stop();
                    string[] calls = adb.Snapshot();
                    Check.SequenceEqual(new string[] { "devices", "forward:9555", "remove-forward:41235" }, calls, "window close removes the exact owned forward mapping once");
                    Check.True(closeWatch.ElapsedMilliseconds < 5000, "close cleanup is bounded and prompt; ms=" + closeWatch.ElapsedMilliseconds);
                }
                finally
                {
                    if (!closed) window.Close();
                }
            }
        }

        // ---- L. Wi-Fi suggestion and layout ---------------------------------------------

        private static void WifiSuggestionAndLayout()
        {
            using (TempDir temp = new TempDir("wpf-wifi-suggestion"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.44"), null, false, 920, 740);
                try
                {
                    Check.Equal("192.168.1.44", Ui<TextBox>(window, "LocalIpBox").Text, "unambiguous active Wi-Fi IPv4 suggested in Send");
                    Check.Equal("192.168.1.44", Ui<TextBox>(window, "PairLocalIpBox").Text, "same suggestion ready for Pair phone");
                    Check.False(Directory.Exists(paths.AppDataRoot), "suggestion opens no sockets and creates no storage");
                    window.SelectMode(OperationKind.Receive);
                    Pump(window);
                    Check.Equal("192.168.1.44", Ui<TextBox>(window, "ListenIpBox").Text, "suggestion fills the empty Receive address");
                    window.SelectMode(OperationKind.Send);
                    Pump(window);
                    Ui<TextBox>(window, "LocalIpBox").Text = "10.0.0.5";
                    window.SelectMode(OperationKind.Receive);
                    window.SelectMode(OperationKind.Send);
                    Pump(window);
                    Check.Equal("10.0.0.5", Ui<TextBox>(window, "LocalIpBox").Text, "user-entered IP is never overwritten by a suggestion");
                }
                finally
                {
                    window.Close();
                }

                MainWindow none = OpenWindow(new EnginePaths(Path.Combine(temp.Path, "LocalAppData2")), new StaticSuggester(null), null, false, 920, 740);
                try
                {
                    Check.Equal("", Ui<TextBox>(none, "LocalIpBox").Text, "no suggestion when Wi-Fi is absent or ambiguous");
                    Check.Equal("", Ui<TextBox>(none, "ListenIpBox").Text, "receive address also blank without a suggestion");
                    none.SelectMode(OperationKind.Receive);
                    Pump(none);
                    Check.Equal("", Ui<TextBox>(none, "ListenIpBox").Text, "ambiguous suggestion leaves fields empty");
                }
                finally
                {
                    none.Close();
                }
            }

            // Saved-device layout at default and small sizes, both modes.
            using (TempDir temp = new TempDir("wpf-saved-layout"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local AppData"));
                DeviceStore seed = new DeviceStore(paths);
                DeviceProfile device = seed.SavePairedPeer("Pixel 9 Pro XL", Pin, "192.168.1.77");
                Check.True(seed.Save(), "seed saved");
                MainWindow window = OpenWindow(paths, new StaticSuggester("192.168.1.10"), null, false, 920, 740);
                try
                {
                    Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "DeviceCardsPanel").Visibility, "named phone card replaces the empty state");
                    Check.Equal(1, Ui<StackPanel>(window, "DeviceCardsPanel").Children.Count, "one friendly card");
                    ClickSimpleCard(window, device.Id);
                    Pump(window);
                    Check.Equal(device.Id, window.SelectedDeviceId, "tapping a simple card selects the phone without connecting");
                    Check.False(window.IsConfirmationOpen, "tapping a card never opens review or starts work");
                    Check.Equal("Choose a file", Ui<Button>(window, "PrimaryButton").Content as string, "simple primary still asks for a file first");
                    SetField(window, "_filePath", Path.Combine(temp.Path, "layout.bin"));
                    File.WriteAllBytes(Path.Combine(temp.Path, "layout.bin"), new byte[16]);
                    InvokePrivate(window, "UpdateChooserState");
                    Pump(window);
                    Check.Equal("Send to Pixel 9 Pro XL", Ui<Button>(window, "PrimaryButton").Content as string, "after choosing a file the primary becomes Send to <name>");
                    SetField(window, "_filePath", null);
                    InvokePrivate(window, "UpdateChooserState");
                    Pump(window);
                    Check.False(Ui<TextBox>(window, "SavedDeviceAddressBox").IsVisible, "simple view hides the address field");
                    Check.False(window.IsBusy, "still idle after selecting a card");
                    string[] simpleTexts = CollectTexts(Ui<StackPanel>(window, "DeviceCardsPanel"));
                    Check.False(simpleTexts.Any(t => t.Contains("192.168.1.77") || t.Contains(Pin) || t.Contains("9440")), "simple card shows no address, port, or fingerprint");
                    window.SetAdvancedExpanded(true);
                    Pump(window);
                    double[][] sizes = new double[][] { new double[] { 920, 740 }, new double[] { 640, 420 } };
                    foreach (double[] size in sizes)
                    {
                        window.Width = size[0];
                        window.Height = size[1];
                        Pump(window);
                        ScrollViewer scroll = Ui<ScrollViewer>(window, "MainScroll");
                        Check.True(scroll.ScrollableWidth < 1.0, "saved device form never overflows horizontally at " + size[0] + "x" + size[1]);
                        Check.True(Ui<StackPanel>(window, "SavedDevicePanel").IsVisible && !Ui<StackPanel>(window, "ManualPinPanel").IsVisible, "saved device row shown while manual pin stays collapsed");
                        Check.True(FindChip(window, device.Id).IsVisible, "device chip visible");
                        AssertReachable(window, "SavedDeviceAddressBox");
                        AssertReachable(window, "ForgetDeviceButton");
                        AssertReachable(window, "PrimaryButton");
                        window.SelectMode(OperationKind.Receive);
                        Pump(window);
                        Check.True(scroll.ScrollableWidth < 1.0, "Receive with saved device has no horizontal overflow");
                        AssertReachable(window, "SavedDeviceAddressBox");
                        AssertReachable(window, "ListenIpBox");
                        window.SelectMode(OperationKind.Send);
                        Pump(window);
                    }
                    // Switching this window's transport to USB must not invoke adb (no activation by default).
                    Ui<RadioButton>(window, "UsbTransportButton").IsChecked = true;
                    Pump(window);
                    Check.Equal(TransportKind.Usb, window.CurrentTransport, "USB selected in saved-device window");
                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin stays collapsed for a saved device in USB mode");
                    Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SavedDevicePanel").Visibility, "saved device row remains usable in USB mode (address editable for future Wi-Fi sends)");
                    AssertReachable(window, "UsbSendPhonePortBox");
                }
                finally
                {
                    window.Close();
                }
            }
        }
    }
}
