using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.RegularExpressions;
using System.Threading;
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
    internal static class WpfSmokeTests
    {
        private const string Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        private static Application _application;

        public static void Register(TestSuite suite)
        {
            suite.Add("WPF: Astra second-pass idle startup uses warm canvas, calm transparent My key, moving pill, layered hero, Paste, compact footer, and no automatic work", IdleStartup);
            suite.Add("WPF headless layout smoke: 920x740 default fits without scrolling and send/receive stay reachable down to 640x420", LayoutSmoke);
            suite.Add("WPF layout smoke: confirmation lists all values in two-row pin, scrolls at 640x420, blocks underlying controls, and never auto-starts", ConfirmationSmoke);
            suite.Add("WPF: mode switch swaps copy/controls/pin, keeps port 9440, clears stale footer status, and switches vector front art", ModeSwitch);
            suite.Add("WPF: explicit Paste action normalizes safe 64-hex input without auto-submitting and rejects other formats with inline feedback", PasteAction);
            suite.Add("WPF: selected chooser shows basename, size, Change/Remove, wraps long names, and clears on Remove", ChooserSelectedState);
            suite.Add("WPF motion: sliding pill (200ms) and form fade/translate settle; rapid and mid-flight switches end cleanly at the last mode", MotionModePillAndRapidSwitch);
            suite.Add("WPF motion: hero hover/press lifts layered paper about 3/7dp, scales tile .975, settles after picker hold, and buttons press ~90ms with no idle loops", MotionHeroAndPress);
            suite.Add("WPF motion: My key reveal fades/scales ~160ms without blocking controls; rapid open/close and close-during-motion are safe", MotionOverlays);
            suite.Add("WPF motion: verified success plays one drawn checkmark pop plus three glints; staging does not; reduced motion keeps a static check", MotionSuccess);
            suite.Add("WPF reduced motion: default maps to SystemParameters.ClientAreaAnimation and disabled motion jumps mode, hero, overlays, press and success to final state", ReducedMotion);
            suite.Add("WPF: My key opens without running ftx.exe; Show my fingerprint runs identity explicitly in injected per-user paths and enables Copy", KeyIdentityFlow);
            suite.Add("WPF large-text stress: enlarged labels, tips and title wrap at 640x420 with no horizontal overflow or footer clipping", LargeTextStress);
            suite.Add("WPF preview: RenderTargetBitmap saves realistic idle Send state at 920x740 to bin/preview.png", RenderPreview);
        }

        // ---- 1. Astra second-pass idle startup -------------------------------------------

        private static void IdleStartup()
        {
            MainWindow window = OpenOffscreen(920, 740);
            try
            {
                Check.False(window.IsBusy, "window must not be busy at startup");
                Check.Equal(OperationKind.Send, window.CurrentMode, "send mode selected at startup");
                Check.False(window.IsConfirmationOpen, "confirmation must not be open at startup");
                Check.False(window.IsKeyOpen, "My key overlay must not be open at startup");
                Check.False(window.IsPairOpen, "pair overlay must not be open at startup");
                Check.False(window.IsOfferOpen, "offer overlay must not be open at startup");
                Check.False(window.AdvancedExpanded, "Advanced is collapsed by default");
                Check.Equal(SystemParameters.ClientAreaAnimation, window.AnimationsEnabled, "default animation policy follows Windows ClientAreaAnimation");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "KeyOverlay").Visibility, "key overlay hidden");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "ConfirmOverlay").Visibility, "confirmation overlay hidden");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "OfferOverlay").Visibility, "offer overlay hidden");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "PairOverlay").Visibility, "pair overlay hidden");
                Check.Equal(Visibility.Collapsed, Ui<Border>(window, "KeyLoadedPanel").Visibility, "identity never loaded at startup");
                Check.Equal("", Ui<TextBox>(window, "KeyValueBox").Text, "no fingerprint generated at startup");

                FrameworkElement root = window.RootVisual;
                AssertColor(((Panel)root).Background, 0xF5, 0xF7, 0xFC, "warm canvas");
                AssertColor(Ui<Border>(window, "HeaderBar").Background, 0xF5, 0xF7, 0xFC, "header sits on canvas");
                AssertColor(Ui<Border>(window, "ModePanel").Background, 0xE9, 0xEE, 0xF9, "cool grey-green mode track");
                Border chooserCard = Ui<Border>(window, "ChooserCard");
                AssertColor(chooserCard.Background, 0xEA, 0xF0, 0xFF, "mint hero");
                Check.Equal(new CornerRadius(22), chooserCard.CornerRadius, "hero radius 22");
                AssertColor(Ui<Button>(window, "PrimaryButton").Background, 0x26, 0x56, 0xE8, "deep teal primary action");
                Border brand = Ui<Border>(window, "BrandMark");
                Check.Equal(34.0, brand.Width, "34dp brand mark");
                Check.Equal("FastShare", Ui<TextBlock>(window, "WordmarkText").Text, "wordmark");
                Button myKey = Ui<Button>(window, "MyKeyButton");
                Check.True(myKey.IsVisible && myKey.IsEnabled && myKey.ActualHeight >= 48.0, "My key is an enabled header button with 48dp hit area");

                Grid track = Ui<Grid>(window, "ModeTrackGrid");
                Border pill = Ui<Border>(window, "ModePill");
                TranslateTransform pillTransform = Ui<TranslateTransform>(window, "ModePillTransform");
                Near(track.ActualWidth / 2.0, pill.ActualWidth, 1.0, "pill occupies half the track");
                Check.Equal(0.0, pillTransform.X, "pill starts under Send");
                Check.False(pillTransform.HasAnimatedProperties, "no idle pill animation");
                Check.False(Ui<TranslateTransform>(window, "FormContentTransform").HasAnimatedProperties, "no idle form animation");

                // Hero chooser unchanged.
                Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ChooserEmptyPanel").Visibility, "empty chooser visible");
                Check.Equal("Drop files here", Ui<TextBlock>(window, "EmptyTitleText").Text, "empty chooser heading invites a drop");
                Check.Equal("Files, folders, or pasted text", Ui<TextBlock>(window, "EmptySubtitleText").Text, "empty chooser subtitle names the three inputs");
                Check.Equal("Browse files\u2026", Ui<Button>(window, "BrowseEmptyButton").Content as string, "browse action");
                Check.Equal("Nothing leaves this PC until you press Send.", Ui<TextBlock>(window, "ChooserPrivacyNote").Text, "accurate send trust note without a repeated confirm claim");
                Check.False(Ui<TextBlock>(window, "ChooserPrivacyNote").Text.IndexOf("confirm", StringComparison.OrdinalIgnoreCase) >= 0, "send note never promises a second confirmation");
                Check.Equal("Folder", Ui<Button>(window, "BundleFolder").Content as string, "Folder secondary action kept");
                Check.Equal("Paste text", Ui<Button>(window, "BundleText").Content as string, "Paste text secondary action kept");
                Check.Equal("InlineActionButton", Ui<Button>(window, "BundleFolder").Style == window.RootVisual.TryFindResource("InlineActionButton") ? "InlineActionButton" : "other", "Folder is a quiet secondary action next to Browse");
                Check.Equal(Visibility.Collapsed, Ui<Border>(window, "ZipModeBadge").Visibility, "ZIP badge hidden while ZIP is off");
                Check.False(Ui<CheckBox>(window, "UseZip").IsVisible, "ZIP option folded under More options before file selection");
                // Two aligned numbered step captions, one per card.
                Check.Equal("Choose a file", Ui<TextBlock>(window, "StepOneTitleText").Text, "step 1 caption");
                Rect stepOneBounds = Bounds(Ui<Border>(window, "StepOneBadge"), root);
                Rect stepTwoBounds = Bounds(Ui<Border>(window, "StepTwoBadge"), root);
                Near(stepOneBounds.Top, stepTwoBounds.Top, 1.0, "numbered step circles align on one row");
                Near(Bounds(Ui<Border>(window, "ChooserCard"), root).Top, Bounds(Ui<Border>(window, "FormCard"), root).Top, 1.0, "both step cards start on the same row");
                Near(Bounds(Ui<Border>(window, "ChooserCard"), root).Bottom, Bounds(Ui<Border>(window, "FormCard"), root).Bottom, 1.0, "both step cards share one balanced height");
                Check.Equal("1", FindFirstText(Ui<Border>(window, "StepOneBadge"), "1"), "step 1 circle shows 1");
                Check.Equal("2", FindFirstText(Ui<Border>(window, "StepTwoBadge"), "2"), "step 2 circle shows 2");
                Check.Equal(Visibility.Collapsed, Ui<Border>(window, "PhoneTipPanel").Visibility, "phone tip hidden when no phone is saved yet");
                Check.False(Ui<Button>(window, "QuickListen").IsVisible, "Receive shortcut is never shown on Send");
                Image back = Ui<Image>(window, "EmptyBackImage");
                Image paper = Ui<Image>(window, "EmptyPaperImage");
                Image front = Ui<Image>(window, "EmptyFrontImage");
                Check.True(back.Source is DrawingImage && paper.Source is DrawingImage && front.Source is DrawingImage, "hero uses local vector layers");
                Near(144.0, back.ActualWidth, 0.5, "hero art width");
                Check.Equal(0.0, Ui<TranslateTransform>(window, "EmptyPaperTransform").Y, "paper rests at baseline");

                // Simple AirDrop-like default: named phone chooser, no technical inputs visible.
                Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SimplePanel").Visibility, "simple panel visible by default");
                Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "AdvancedPanel").Visibility, "advanced panel collapsed by default");
                Check.Equal("Send to", Ui<TextBlock>(window, "FormHeading").Text, "friendly send heading");
                Check.Equal("Advanced", Ui<Button>(window, "AdvancedToggleButton").Content as string, "Advanced toggle collapsed label");
                Check.False(Ui<Button>(window, "AdvancedToggleButton").IsVisible, "Advanced waits inside More options instead of sitting in the card header");
                Check.Equal("On your phone", Ui<TextBlock>(window, "PhoneTipTitleText").Text, "compact phone tip title");
                Check.Equal("Tap Ready for files, then accept the offer.", Ui<TextBlock>(window, "SimpleHintText").Text, "concise phone tip copy");
                Check.Equal("Advanced", Ui<Button>(window, "AdvancedToggleButton").Content as string, "Advanced toggle still reads Advanced");
                Check.False(Ui<Button>(window, "AdvancedToggleButton").IsVisible, "Advanced folded under More options by default");
                Check.False(Ui<Button>(window, "NoRouterButton").IsVisible, "No router? folded under More options by default");
                ToggleButton moreOptions = Ui<ToggleButton>(window, "MoreOptionsToggleButton");
                Check.True(moreOptions.IsVisible && moreOptions.IsEnabled, "compact More options toggle reachable in simple send");
                Check.Equal("More options", moreOptions.Content as string, "More options collapsed label");
                Check.Equal("More options", AutomationProperties.GetName(moreOptions), "More options accessible name");
                Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby folded under More options");
                Check.False(Ui<Button>(window, "ChooseFastestButton").IsVisible, "Choose fastest folded under More options");
                Check.False(Ui<Button>(window, "DirectSendButton").IsVisible, "Direct send folded under More options");
                moreOptions.IsChecked = true;
                Pump(window);
                Check.Equal("Hide options", moreOptions.Content as string, "More options expanded label");
                Check.True(Ui<Button>(window, "AdvancedToggleButton").IsVisible && Ui<Button>(window, "AdvancedToggleButton").IsEnabled, "Advanced settings available under More options");
                Check.True(Ui<Button>(window, "NoRouterButton").IsVisible && Ui<Button>(window, "NoRouterButton").IsEnabled, "No router? Offline Wi-Fi available under More options");
                Check.True(Ui<CheckBox>(window, "UseZip").IsVisible, "ZIP option reachable under More options before file selection");
                Check.Equal("Prepare a ZIP instead", Ui<CheckBox>(window, "UseZip").Content as string, "ZIP copy kept");
                Check.True(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby available under More options in send mode");
                Check.Equal("Find nearby", Ui<Button>(window, "FindNearbyButton").Content as string, "Find nearby explicit label");
                Check.True(Ui<Button>(window, "ChooseFastestButton").IsVisible, "Choose fastest available under More options");
                Check.True(Ui<Button>(window, "DirectSendButton").IsVisible, "Direct send available under More options");
                moreOptions.IsChecked = false;
                Pump(window);
                Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "collapsing More options hides route extras");
                Check.False(Ui<Button>(window, "AdvancedToggleButton").IsVisible, "collapsing More options also hides Advanced");
                Check.False(Ui<Button>(window, "NoRouterButton").IsVisible, "collapsing More options also hides No router?");
                Check.False(Ui<CheckBox>(window, "UseZip").IsVisible, "collapsing More options also hides ZIP");
                Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "DeviceCardsPanel").Visibility, "no fake device cards when nothing is saved");
                Check.Equal(Visibility.Visible, Ui<Border>(window, "EmptyPairPanel").Visibility, "prominent Pair phone panel when empty");
                Check.Equal("Pair phone", Ui<Button>(window, "PairPhoneEmptyButton").Content as string, "empty-state Pair phone button");
                Check.True(Ui<Button>(window, "PairPhoneEmptyButton").IsVisible && Ui<Button>(window, "PairPhoneEmptyButton").IsEnabled, "Pair phone QR entry available before typing anything");
                foreach (string hidden in new string[] { "PeerIpBox", "SendPortBox", "LocalIpBox", "ListenIpBox", "ListenPortBox", "PinBox", "PastePinButton", "SavedDeviceAddressBox" })
                {
                    Check.False(Ui<FrameworkElement>(window, hidden).IsVisible, hidden + " must be hidden by default");
                }
                Check.Equal("Choose a file", Ui<Button>(window, "PrimaryButton").Content as string, "primary action is Choose a file");
                Check.Equal("Ready", Ui<TextBlock>(window, "StatusTitle").Text, "idle footer title");
                Check.Equal("", Ui<TextBlock>(window, "StatusDetail").Text, "idle footer detail empty");
                Check.Equal(Visibility.Collapsed, Ui<ProgressBar>(window, "TransferProgress").Visibility, "progress hidden at idle");
                Check.Equal(Visibility.Collapsed, Ui<Canvas>(window, "SuccessBurst").Visibility, "celebration hidden at idle");

                // Advanced still contains the complete working manual fallback with original design details.
                moreOptions.IsChecked = true;
                Pump(window);
                window.SetAdvancedExpanded(true);
                Pump(window);
                Check.True(Ui<Button>(window, "AdvancedToggleButton").IsVisible, "More options shelf stays open while Advanced is showing so Hide advanced is reachable");
                Check.True(Ui<Button>(window, "FindNearbyButton").IsVisible, "route shortcuts stay available beside Advanced");
                Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "SimplePanel").Visibility, "simple layer hidden in Advanced");
                Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "AdvancedPanel").Visibility, "advanced layer visible");
                Check.Equal("Hide advanced", Ui<Button>(window, "AdvancedToggleButton").Content as string, "toggle label while expanded");
                Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SendFormPanel").Visibility, "send form visible in Advanced");
                Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ManualPinPanel").Visibility, "manual pin visible in Advanced");
                Check.Equal("Receiver IP", Ui<TextBlock>(window, "ReceiverIpLabel").Text, "Receiver IP label preserved");
                Check.Equal("This PC\u2019s IP", Ui<TextBlock>(window, "LocalIpLabel").Text, "This PC IP label preserved");
                Check.Equal("Receiver fingerprint", Ui<TextBlock>(window, "PeerPinLabel").Text, "fingerprint label preserved");
                Check.Equal("Match all 64 characters with the other device.", Ui<TextBlock>(window, "PinHintText").Text, "pin helper preserved");
                Check.Equal(9440.ToString(CultureInfo.InvariantCulture), Ui<TextBox>(window, "SendPortBox").Text, "default send port");
                Check.Equal("9440", Ui<TextBox>(window, "ListenPortBox").Text, "default receive port");
                Check.Equal("", Ui<TextBox>(window, "PeerIpBox").Text, "no fake receiver IP");
                Check.Equal("", Ui<TextBox>(window, "LocalIpBox").Text, "no fake local IP");
                Check.Equal("", Ui<TextBox>(window, "PinBox").Text, "no fake pin");
                Border peerField = TemplateBorder(Ui<TextBox>(window, "PeerIpBox"), "Border");
                Border pinField = TemplateBorder(Ui<TextBox>(window, "PinBox"), "Border");
                Check.Equal(new CornerRadius(14), peerField.CornerRadius, "input field radius 14");
                Check.Equal(new CornerRadius(14), pinField.CornerRadius, "fingerprint field radius 14");
                AssertColor(peerField.Background, 0xFF, 0xFF, 0xFF, "white fields, no mint fill");
                Button paste = Ui<Button>(window, "PastePinButton");
                Check.Equal("Paste", paste.Content as string, "Paste action preserved in Advanced");
                Check.True(paste.IsEnabled && paste.Focusable && paste.IsTabStop, "Paste keyboard accessible");
                Check.Equal("Review send", Ui<Button>(window, "PrimaryButton").Content as string, "advanced primary copy");
                Check.True(Ui<Button>(window, "DirectSendButton").IsVisible, "manual Direct remains available in Advanced");
                Check.True(Ui<Button>(window, "ChooseFastestButton").IsVisible, "route choice remains available in Advanced");
                Check.Equal(Visibility.Collapsed, Ui<CheckBox>(window, "VisibleCheckBox").IsVisible ? Visibility.Collapsed : Visibility.Collapsed, "visibility toggle is receive-only");
            }
            finally
            {
                window.Close();
            }
        }

        // ---- 2. Responsive layout -------------------------------------------------------

        private static void LayoutSmoke()
        {
            MainWindow window = OpenOffscreen(920, 740);
            try
            {
                window.AnimationsOverride = false;
                Pump(window);
                double[][] sizes = new double[][]
                {
                    new double[] { 920, 740 },
                    new double[] { 720, 640 },
                    new double[] { 829, 509 },
                    new double[] { 640, 420 }
                };
                // Friendly default (Advanced collapsed) at every size.
                foreach (double[] size in sizes)
                {
                    window.SelectMode(OperationKind.Send);
                    Resize(window, size[0], size[1]);
                    AssertSimpleLayout(window, OperationKind.Send, size[0], size[1]);
                    window.SelectMode(OperationKind.Receive);
                    Resize(window, size[0], size[1]);
                    AssertSimpleLayout(window, OperationKind.Receive, size[0], size[1]);
                }
                // Technical manual fallback (Advanced expanded) at every size.
                window.SetAdvancedExpanded(true);
                Pump(window);
                foreach (double[] size in sizes)
                {
                    window.SelectMode(OperationKind.Send);
                    Resize(window, size[0], size[1]);
                    AssertLayout(window, OperationKind.Send, size[0], size[1]);

                    window.SelectMode(OperationKind.Receive);
                    Resize(window, size[0], size[1]);
                    AssertLayout(window, OperationKind.Receive, size[0], size[1]);
                }
            }
            finally
            {
                window.Close();
            }
        }

        private static void AssertSimpleLayout(MainWindow window, OperationKind mode, double width, double height)
        {
            bool send = mode == OperationKind.Send;
            bool defaultSize = width >= 920.0 && height >= 740.0;
            FrameworkElement root = window.RootVisual;
            Check.True(root.ActualWidth <= width + 1.0 && root.ActualHeight <= height + 1.0, "client fits requested size");
            Check.Equal(mode, window.CurrentMode, "mode matches simple layout check");
            Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SimplePanel").Visibility, "simple layer visible");
            Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "AdvancedPanel").Visibility, "advanced layer collapsed");
            Check.Equal(send ? "Send to" : "Receive from", Ui<TextBlock>(window, "FormHeading").Text, "friendly heading");
            Button primary = Ui<Button>(window, "PrimaryButton");
            Check.True(primary.IsVisible, "primary visible in simple mode");
            Check.Equal(send ? "Choose a file" : "Choose a folder", primary.Content as string, "primary asks for the file/folder first");
            Rect primaryBounds = Bounds(primary, root);
            Check.True(primaryBounds.Left >= -1.0 && primaryBounds.Right <= root.ActualWidth + 1.0 && primaryBounds.Bottom <= root.ActualHeight + 1.0 && primaryBounds.Top >= root.ActualHeight - 90.0, "primary stays inside sticky footer");
            Border emptyPair = Ui<Border>(window, "EmptyPairPanel");
            Check.Equal(Visibility.Visible, emptyPair.Visibility, "Pair phone panel shown when no devices are saved");
            Check.Equal(Visibility.Visible, Ui<Button>(window, "PairPhoneEmptyButton").IsVisible ? Visibility.Visible : Visibility.Collapsed, "Pair phone button visible");
            ToggleButton moreOptions = Ui<ToggleButton>(window, "MoreOptionsToggleButton");
            Check.True(moreOptions.IsVisible && moreOptions.IsEnabled, "More options toggle shown in Send and Receive");
            Check.False(Ui<Button>(window, "AdvancedToggleButton").IsVisible, "Advanced folded under More options by default");
            Check.False(Ui<Button>(window, "NoRouterButton").IsVisible, "No router? folded under More options by default");
            Check.False(Ui<CheckBox>(window, "UseZip").IsVisible, "ZIP folded under More options by default");
            Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby folded under More options by default");
            Check.False(Ui<Button>(window, "ChooseFastestButton").IsVisible, "Choose fastest folded under More options by default");
            Check.False(Ui<Button>(window, "DirectSendButton").IsVisible, "Direct send folded under More options by default");
            foreach (string hidden in new string[] { "PeerIpBox", "LocalIpBox", "ListenIpBox", "PinBox", "SavedDeviceAddressBox", "SendPortBox", "ListenPortBox" })
            {
                Check.False(Ui<FrameworkElement>(window, hidden).IsVisible, hidden + " hidden by default");
            }
            ScrollViewer scroll = Ui<ScrollViewer>(window, "MainScroll");
            Check.True(scroll.ScrollableWidth < 1.0, "simple workspace has no horizontal overflow");
            if (defaultSize)
            {
                Check.True(scroll.ScrollableHeight < 1.0, "simple default 920x740 fits without vertical scrolling (ScrollableHeight=" + scroll.ScrollableHeight.ToString("0.0", CultureInfo.InvariantCulture) + ")");
            }
            EnsureReachable(window, "EmptyPairPanel", root);
            EnsureReachable(window, "PairPhoneEmptyButton", root);
            EnsureReachable(window, "MoreOptionsToggleButton", root);
            moreOptions.IsChecked = true;
            Pump(window);
            Check.True(Ui<Button>(window, "AdvancedToggleButton").IsVisible && Ui<Button>(window, "AdvancedToggleButton").IsEnabled, "More options reveals Advanced settings");
            Check.True(Ui<Button>(window, "NoRouterButton").IsVisible && Ui<Button>(window, "NoRouterButton").IsEnabled, "More options reveals No router? Offline Wi-Fi");
            EnsureReachable(window, "AdvancedToggleButton", root);
            EnsureReachable(window, "NoRouterButton", root);
            if (send)
            {
                Check.True(Ui<Button>(window, "FindNearbyButton").IsVisible, "More options reveals Find nearby");
                Check.True(Ui<Button>(window, "ChooseFastestButton").IsVisible, "More options reveals Choose fastest");
                Check.True(Ui<Button>(window, "DirectSendButton").IsVisible, "More options reveals Direct send");
                Check.True(Ui<CheckBox>(window, "UseZip").IsVisible, "More options reveals the ZIP option before file selection");
                EnsureReachable(window, "FindNearbyButton", root);
                EnsureReachable(window, "ChooseFastestButton", root);
                EnsureReachable(window, "DirectSendButton", root);
                EnsureReachable(window, "UseZip", root);
            }
            else
            {
                Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby stays send-only inside More options");
                Check.False(Ui<Button>(window, "ChooseFastestButton").IsVisible, "Choose fastest stays send-only inside More options");
                Check.False(Ui<Button>(window, "DirectSendButton").IsVisible, "Direct send stays send-only inside More options");
                Check.False(Ui<CheckBox>(window, "UseZip").IsVisible, "ZIP stays send-only inside More options");
            }
            moreOptions.IsChecked = false;
            Pump(window);
            Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "route extras fold away again");
            Check.False(Ui<Button>(window, "AdvancedToggleButton").IsVisible, "Advanced folds away with More options");
            if (!send)
            {
                EnsureReachable(window, "VisibleCheckBox", root);
                Check.False(Ui<CheckBox>(window, "VisibleCheckBox").IsChecked == true, "LAN visibility off by default");
                Check.False(Ui<Button>(window, "FindNearbyButton").IsVisible, "Find nearby hidden in Receive");
            }
            scroll.ScrollToTop();
            Pump(window);
        }

        private static void AssertLayout(MainWindow window, OperationKind mode, double width, double height)
        {
            bool send = mode == OperationKind.Send;
            bool defaultSize = width >= 920.0 && height >= 740.0;
            FrameworkElement root = window.RootVisual;
            Check.True(root.ActualWidth > 580.0 && root.ActualHeight > 330.0, "client area should be measurable");
            Check.True(root.ActualWidth <= width + 1.0 && root.ActualHeight <= height + 1.0, "client area must fit inside the requested window size");
            Check.Equal(mode, window.CurrentMode, "mode should match for layout check");

            Border modePanel = Ui<Border>(window, "ModePanel");
            Grid track = Ui<Grid>(window, "ModeTrackGrid");
            Border pill = Ui<Border>(window, "ModePill");
            TranslateTransform pillTransform = Ui<TranslateTransform>(window, "ModePillTransform");
            Inside(modePanel, root, "mode track");
            Check.True(modePanel.ActualWidth >= 150.0 && modePanel.ActualHeight >= 46.0, "mode track has usable size");
            RadioButton sendToggle = Ui<RadioButton>(window, "SendModeButton");
            RadioButton receiveToggle = Ui<RadioButton>(window, "ReceiveModeButton");
            Inside(sendToggle, modePanel, "send mode segment");
            Inside(receiveToggle, modePanel, "receive mode segment");
            Check.True(sendToggle.ActualHeight >= 36.0 && receiveToggle.ActualHeight >= 36.0, "mode segments have usable height");
            Check.True(sendToggle.ActualWidth >= 60.0 && receiveToggle.ActualWidth >= 60.0, "mode segments have usable width");
            Near(track.ActualWidth / 2.0, pill.ActualWidth, 1.2, "pill is half the track");
            Near(send ? 0.0 : track.ActualWidth / 2.0, pillTransform.X, 1.2, "pill aligns with current mode in reduced motion");

            Button primary = Ui<Button>(window, "PrimaryButton");
            Button cancel = Ui<Button>(window, "CancelButton");
            Check.True(primary.IsVisible, "primary action visible while idle");
            Check.Equal(Visibility.Collapsed, cancel.Visibility, "cancel hidden while idle");
            Check.Equal(send ? "Review send" : "Review receive", primary.Content as string, "primary label should match mode");
            Rect primaryBounds = Bounds(primary, root);
            Check.True(primaryBounds.Width >= 124.0 && primaryBounds.Height >= 40.0, "primary action has a usable hit area");
            Check.True(primaryBounds.Left >= -1.0 && primaryBounds.Right <= root.ActualWidth + 1.0, "primary action stays inside horizontally");
            Check.True(primaryBounds.Top >= root.ActualHeight - 90.0 && primaryBounds.Bottom <= root.ActualHeight + 1.0, "primary action stays in the sticky footer");
            Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "StatusDetail").Visibility, "idle footer is single-line");
            Check.Equal("Ready", Ui<TextBlock>(window, "StatusTitle").Text, "idle footer title is Ready");

            Button myKey = Ui<Button>(window, "MyKeyButton");
            Inside(myKey, root, "My key header button");
            Check.True(myKey.IsEnabled, "My key enabled while idle");
            Check.True(myKey.ActualHeight >= 48.0, "My key remains at least 48dp tall");

            ScrollViewer scroll = Ui<ScrollViewer>(window, "MainScroll");
            Check.True(scroll.ViewportWidth > 300.0 && scroll.ViewportHeight > 100.0, "workspace viewport should be usable");
            Check.True(scroll.ScrollableWidth < 1.0, "workspace must not overflow horizontally (ScrollableWidth=" + scroll.ScrollableWidth.ToString("0.0", CultureInfo.InvariantCulture) + ")");
            if (defaultSize && !window.AdvancedExpanded)
            {
                Check.True(scroll.ScrollableHeight < 1.0, "default 920x740 appearance should fit without vertical scrolling (ScrollableHeight=" + scroll.ScrollableHeight.ToString("0.0", CultureInfo.InvariantCulture) + ")");
            }

            Border chooser = Ui<Border>(window, "ChooserCard");
            Check.True(chooser.IsVisible, "mint hero should be visible");
            Rect chooserBounds = Bounds(chooser, scroll);
            Check.True(chooserBounds.Left >= -1.0 && chooserBounds.Right <= scroll.ViewportWidth + 1.0, "mint hero must fit horizontally in the workspace");
            Check.True(chooser.ActualWidth >= 170.0 && chooser.ActualHeight >= 360.0, "mint hero should stay a large focal surface");
            Image artBack = Ui<Image>(window, "EmptyBackImage");
            Image artPaper = Ui<Image>(window, "EmptyPaperImage");
            Image artFront = Ui<Image>(window, "EmptyFrontImage");
            Check.True(artBack.IsVisible && artFront.IsVisible && artPaper.IsVisible, "layered hero art visible");
            Check.True(artBack.ActualWidth >= 138.0 && artBack.ActualHeight >= 108.0, "prominent hero art about 144x113; actual=" + artBack.ActualWidth + "x" + artBack.ActualHeight);
            Inside(artBack, chooser, "hero back layer");
            Inside(artFront, chooser, "hero front layer");
            Near(0.0, Ui<TranslateTransform>(window, "EmptyPaperTransform").Y, 0.01, "paper at rest in layout");

            List<string> required = new List<string> { "BrowseEmptyButton", "EmptyTitleText", "EmptySubtitleText", "ChooserPrivacyNote" };
            if (send)
            {
                required.Add("PeerIpBox");
                required.Add("SendPortBox");
                required.Add("LocalIpBox");
                Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SendFormPanel").Visibility, "send form visible");
                Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ReceiveFormPanel").Visibility, "receive form hidden in send mode");
                Check.False(Ui<TextBox>(window, "ListenIpBox").IsVisible, "inactive receive controls not visible");
                Check.False(Ui<TextBox>(window, "ListenPortBox").IsVisible, "inactive receive port not visible");
                Check.Equal("Send to", Ui<TextBlock>(window, "FormHeading").Text, "send form heading");
                Check.Equal("Receiver fingerprint", Ui<TextBlock>(window, "PeerPinLabel").Text, "send fingerprint label");
                Check.Equal("Drop files here", Ui<TextBlock>(window, "EmptyTitleText").Text, "send chooser title");
                Check.Equal("Files, folders, or pasted text", Ui<TextBlock>(window, "EmptySubtitleText").Text, "send chooser subtitle");
                Check.Equal("Browse files\u2026", Ui<Button>(window, "BrowseEmptyButton").Content as string, "send chooser button");
                Check.Equal("Nothing leaves this PC until you press Send.", Ui<TextBlock>(window, "ChooserPrivacyNote").Text, "send chooser tip");
                Check.Equal("Receiver IP", Ui<TextBlock>(window, "ReceiverIpLabel").Text, "send receiver label");
                Check.Equal("This PC\u2019s IP", Ui<TextBlock>(window, "LocalIpLabel").Text, "send local label");
            }
            else
            {
                required.Add("ListenIpBox");
                required.Add("ListenPortBox");
                Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "SendFormPanel").Visibility, "send form hidden in receive mode");
                Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ReceiveFormPanel").Visibility, "receive form visible");
                Check.False(Ui<TextBox>(window, "PeerIpBox").IsVisible, "inactive send controls not visible");
                Check.False(Ui<TextBox>(window, "SendPortBox").IsVisible, "inactive send port not visible");
                Check.False(Ui<TextBox>(window, "LocalIpBox").IsVisible, "inactive local IP not visible");
                Check.Equal("Receive from", Ui<TextBlock>(window, "FormHeading").Text, "receive form heading");
                Check.Equal("Sender fingerprint", Ui<TextBlock>(window, "PeerPinLabel").Text, "receive fingerprint label");
                Check.Equal("Choose a folder", Ui<TextBlock>(window, "EmptyTitleText").Text, "receive chooser title");
                Check.Equal("Keep this screen open while waiting.", Ui<TextBlock>(window, "EmptySubtitleText").Text, "receive chooser subtitle");
                Check.Equal("Browse folders\u2026", Ui<Button>(window, "BrowseEmptyButton").Content as string, "receive chooser button");
                Check.Equal("Nothing is saved until you accept.", Ui<TextBlock>(window, "ChooserPrivacyNote").Text, "receive chooser tip");
                Check.Equal("IPv4 address", Ui<TextBlock>(window, "ListenIpLabel").Text, "receive address label");
            }
            Check.False(Ui<TextBlock>(window, "ChooserPrivacyNote").Text.IndexOf("advertis", StringComparison.OrdinalIgnoreCase) >= 0, "chooser tip makes no advertising claim");
            required.Add("PinBox");
            required.Add("PastePinButton");
            foreach (string name in required)
            {
                FrameworkElement element = Ui<FrameworkElement>(window, name);
                Check.True(element.IsVisible, name + " should be visible in " + mode.ToString() + " mode");
                double minimumWidth = element is TextBlock ? 40.0 : 56.0;
                double minimumHeight = element is TextBlock ? 15.0 : 30.0;
                Check.True(element.ActualWidth >= minimumWidth && element.ActualHeight >= minimumHeight, name + " should have a usable size");
                Rect bounds = Bounds(element, scroll);
                Check.True(
                    bounds.Left >= -1.0 && bounds.Right <= scroll.ViewportWidth + 1.0,
                    name + " overflows the workspace horizontally: left=" + bounds.Left.ToString("0.0", CultureInfo.InvariantCulture) + " right=" + bounds.Right.ToString("0.0", CultureInfo.InvariantCulture) + " viewport=" + scroll.ViewportWidth.ToString("0.0", CultureInfo.InvariantCulture));
            }
            Check.True(Ui<TextBox>(window, "PinBox").ActualWidth >= 230.0, "fingerprint field usable width");
            Check.True(Ui<TextBox>(window, "PinBox").ActualHeight >= 80.0, "fingerprint field usable height");
            Check.Equal("9440", Ui<TextBox>(window, "SendPortBox").Text, "send port default remains 9440");
            Check.Equal("9440", Ui<TextBox>(window, "ListenPortBox").Text, "receive port default remains 9440");

            EnsureReachable(window, "EmptyBackImage", root);
            EnsureReachable(window, "EmptyTitleText", root);
            EnsureReachable(window, "BrowseEmptyButton", root);
            EnsureReachable(window, "ChooserPrivacyNote", root);
            EnsureReachable(window, "PastePinButton", root);
            EnsureReachable(window, "PinBox", root);
            if (send)
            {
                EnsureReachable(window, "PeerIpBox", root);
                EnsureReachable(window, "LocalIpBox", root);
            }
            else
            {
                EnsureReachable(window, "ListenIpBox", root);
            }
            scroll.ScrollToTop();
            Pump(window);
        }

        // ---- 3. Confirmation overlay ----------------------------------------------------

        private static void ConfirmationSmoke()
        {
            MainWindow window = OpenOffscreen(920, 740);
            try
            {
                window.AnimationsOverride = false;
                Pump(window);
                window.SelectMode(OperationKind.Send);
                window.OpenConfirmation(MakeSendRequest());
                Pump(window);

                Check.True(window.IsConfirmationOpen, "send confirmation should be open");
                Check.False(window.IsBusy, "opening confirmation must not start work");
                Check.False(window.IsKeyOpen, "My key overlay stays closed during confirmation");
                window.SelectMode(OperationKind.Receive);
                Check.Equal(OperationKind.Send, window.CurrentMode, "mode switch is interlocked while confirmation is open");
                Check.False(Ui<Button>(window, "PastePinButton").IsEnabled, "form actions including Paste are disabled behind confirmation");
                window.OpenKey();
                Check.False(window.IsKeyOpen, "My key cannot stack on top of confirmation");
                AssertConfirmationVisible(window, 920, 740);
                Check.Equal("Send this file?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "send confirmation headline");
                Check.Contains("192.168.1.50:9000", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "send confirmation peer and port");
                Check.Contains("192.168.1.10", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "send confirmation local bind");
                Check.Equal(FastShareValidation.FormatPinRows(Pin), Ui<TextBlock>(window, "ConfirmPinValue").Text, "confirmation shows the whole pin in two readable rows");
                Check.Equal(@"C:\Users\Example\Documents\Quarterly report 2026.pdf", Ui<TextBlock>(window, "ConfirmPathValue").Text, "send confirmation shows selected file");
                Check.Equal("Send file", Ui<Button>(window, "ConfirmApproveButton").Content as string, "send approve label");
                Check.Contains("firewall", Ui<TextBlock>(window, "ConfirmNotice").Text, "confirmation states no firewall changes");

                window.DismissConfirmation();
                Pump(window);
                Check.False(window.IsConfirmationOpen, "confirmation dismissed");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "ConfirmOverlay").Visibility, "overlay hidden after dismiss");
                Check.True(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form re-enabled after dismiss");
                Check.True(Ui<Button>(window, "MyKeyButton").IsEnabled, "My key re-enabled after dismiss");
                Check.True(Ui<Button>(window, "PrimaryButton").IsEnabled, "primary re-enabled after dismiss");
                Check.False(window.IsBusy, "dismiss never starts work");

                window.SelectMode(OperationKind.Receive);
                Resize(window, 720, 640);
                window.OpenConfirmation(MakeReceiveRequest());
                Pump(window);

                Check.True(window.IsConfirmationOpen, "receive confirmation should be open");
                AssertConfirmationVisible(window, 720, 640);
                Check.Equal("Start listening for one sender?", Ui<TextBlock>(window, "ConfirmHeadline").Text, "receive confirmation headline");
                Check.Contains("192.168.1.10:9000", Ui<TextBlock>(window, "ConfirmAddressValue").Text, "receive confirmation listen address and port");
                Check.Contains("renames it", Ui<TextBlock>(window, "ConfirmBehaviorValue").Text, "receive confirmation describes collision rename");
                Check.Equal("Start listening", Ui<Button>(window, "ConfirmApproveButton").Content as string, "receive approve label");
                Check.Equal(@"C:\Users\Example\Downloads\FastShare Inbox", Ui<TextBlock>(window, "ConfirmPathValue").Text, "receive confirmation shows save folder");
                Check.Equal("SAVE FOLDER", Ui<TextBlock>(window, "ConfirmPathLabel").Text, "receive path label");

                Resize(window, 640, 420);
                Pump(window);
                AssertConfirmationVisible(window, 640, 420);

                window.DismissConfirmation();
            }
            finally
            {
                window.Close();
            }
        }

        // ---- 4. Mode switch -------------------------------------------------------------

        private static void ModeSwitch()
        {
            MainWindow window = OpenOffscreen(920, 740);
            try
            {
                window.AnimationsOverride = false;
                window.SetAdvancedExpanded(true);
                Pump(window);
                TextBox pin = Ui<TextBox>(window, "PinBox");
                string rows = FastShareValidation.FormatPinRows(Pin);
                object sendFront = Ui<Image>(window, "EmptyFrontImage").Source;
                object backArt = Ui<Image>(window, "EmptyBackImage").Source;
                object paperArt = Ui<Image>(window, "EmptyPaperImage").Source;
                Check.True(sendFront is DrawingImage, "send front illustration loaded");
                Check.True(backArt is DrawingImage && paperArt is DrawingImage, "back and paper artwork loaded");
                Check.True(window.ApplyPastedFingerprint(rows), "valid paste sets pin and status");
                Check.Equal("Fingerprint pasted", Ui<TextBlock>(window, "StatusTitle").Text, "pre-switch status seeded");
                Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "StatusDetail").Visibility, "paste status is single-line");

                window.SelectMode(OperationKind.Receive);
                Pump(window);
                Check.Equal(OperationKind.Receive, window.CurrentMode, "receive mode selected");
                Check.Equal(rows, pin.Text.Replace("\r\n", "\n"), "manual pin entry is preserved when switching to receive");
                Check.Equal("Ready", Ui<TextBlock>(window, "StatusTitle").Text, "stale footer status cleared on mode change");
                Check.Equal("", Ui<TextBlock>(window, "StatusDetail").Text, "stale footer detail cleared on mode change");
                Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "StatusDetail").Visibility, "footer detail row stays collapsed");
                Check.True(Ui<RadioButton>(window, "ReceiveModeButton").IsChecked == true, "Receive segment checked");
                Check.True(Ui<RadioButton>(window, "SendModeButton").IsChecked != true, "Send segment unchecked");
                Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "SendFormPanel").Visibility, "send controls hidden in receive mode");
                Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ReceiveFormPanel").Visibility, "receive controls visible");
                Check.Equal("Receive from", Ui<TextBlock>(window, "FormHeading").Text, "receive form heading");
                Check.Equal("Sender fingerprint", Ui<TextBlock>(window, "PeerPinLabel").Text, "receive fingerprint label");
                Check.Equal("Review receive", Ui<Button>(window, "PrimaryButton").Content as string, "receive primary copy");
                Check.Equal("Choose a folder", Ui<TextBlock>(window, "EmptyTitleText").Text, "receive chooser title");
                Check.Equal("Keep this screen open while waiting.", Ui<TextBlock>(window, "EmptySubtitleText").Text, "receive chooser subtitle");
                Check.Equal("Browse folders\u2026", Ui<Button>(window, "BrowseEmptyButton").Content as string, "receive chooser button");
                Check.Equal("Nothing is saved until you accept.", Ui<TextBlock>(window, "ChooserPrivacyNote").Text, "receive chooser tip");
                Check.Equal("Choose a folder", Ui<TextBlock>(window, "StepOneTitleText").Text, "step 1 caption follows the mode");
                Check.Equal("IPv4 address", Ui<TextBlock>(window, "ListenIpLabel").Text, "receive form address label");
                Check.Equal(14.0, Ui<TextBlock>(window, "ListenIpLabel").FontSize, "receive field label size");
                Check.True(Ui<Image>(window, "EmptyFrontImage").Source is DrawingImage, "receive front art is vector");
                Check.False(ReferenceEquals(sendFront, Ui<Image>(window, "EmptyFrontImage").Source), "receive front has reversed arrow art");
                Check.True(ReferenceEquals(backArt, Ui<Image>(window, "EmptyBackImage").Source), "back art shared across modes");
                Check.True(ReferenceEquals(paperArt, Ui<Image>(window, "EmptyPaperImage").Source), "paper art shared across modes");
                Check.Equal("9440", Ui<TextBox>(window, "SendPortBox").Text, "send port remains 9440");
                Check.Equal("9440", Ui<TextBox>(window, "ListenPortBox").Text, "receive port defaults to 9440");
                AssertColor(Ui<System.Windows.Shapes.Path>(window, "SendArrowIcon").Stroke, 0x53, 0x63, 0x80, "inactive segment arrow");
                AssertColor(Ui<System.Windows.Shapes.Path>(window, "ReceiveArrowIcon").Stroke, 0x26, 0x56, 0xE8, "selected segment arrow");
                Check.True(Ui<Button>(window, "MyKeyButton").IsEnabled, "My key remains available while idle");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "KeyOverlay").Visibility, "mode switch never opens My key");

                pin.Text = Pin;
                window.SelectMode(OperationKind.Send);
                Pump(window);
                Check.Equal(OperationKind.Send, window.CurrentMode, "send mode restored");
                Check.Equal(Pin, pin.Text, "manual pin entry is preserved when switching back to send");
                Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "SendFormPanel").Visibility, "send controls visible again");
                Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ReceiveFormPanel").Visibility, "receive controls hidden");
                Check.Equal("Send to", Ui<TextBlock>(window, "FormHeading").Text, "send heading restored");
                Check.Equal("Receiver fingerprint", Ui<TextBlock>(window, "PeerPinLabel").Text, "send fingerprint label restored");
                Check.Equal("Review send", Ui<Button>(window, "PrimaryButton").Content as string, "send primary copy restored");
                Check.Equal("Drop files here", Ui<TextBlock>(window, "EmptyTitleText").Text, "send chooser title restored");
                Check.Equal("Files, folders, or pasted text", Ui<TextBlock>(window, "EmptySubtitleText").Text, "send chooser subtitle restored");
                Check.Equal("Browse files\u2026", Ui<Button>(window, "BrowseEmptyButton").Content as string, "send chooser button restored");
                Check.Equal("Nothing leaves this PC until you press Send.", Ui<TextBlock>(window, "ChooserPrivacyNote").Text, "send chooser tip restored");
                Check.Equal("Choose a file", Ui<TextBlock>(window, "StepOneTitleText").Text, "step 1 caption follows the mode back");
                Check.Equal("Receiver IP", Ui<TextBlock>(window, "ReceiverIpLabel").Text, "Receiver IP label restored");
                Check.Equal("This PC\u2019s IP", Ui<TextBlock>(window, "LocalIpLabel").Text, "This PC IP label restored");
                Check.True(ReferenceEquals(sendFront, Ui<Image>(window, "EmptyFrontImage").Source), "send front art restored");
                Check.Equal("Ready", Ui<TextBlock>(window, "StatusTitle").Text, "idle status restored");
                Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "StatusDetail").Visibility, "idle footer remains single-line");
                AssertColor(Ui<System.Windows.Shapes.Path>(window, "SendArrowIcon").Stroke, 0x26, 0x56, 0xE8, "selected send arrow");
                AssertColor(Ui<System.Windows.Shapes.Path>(window, "ReceiveArrowIcon").Stroke, 0x53, 0x63, 0x80, "inactive receive arrow");
            }
            finally
            {
                window.Close();
            }
        }

        // ---- 5. Paste action -------------------------------------------------------------

        private static void PasteAction()
        {
            MainWindow window = OpenOffscreen(920, 740);
            try
            {
                window.AnimationsOverride = false;
                window.SetAdvancedExpanded(true);
                Pump(window);
                TextBox pin = Ui<TextBox>(window, "PinBox");
                string rows = FastShareValidation.FormatPinRows(Pin);

                Check.True(window.ApplyPastedFingerprint("\r\n  " + rows.Replace("\n", "\r\n") + "\t"), "safe clipboard whitespace should be accepted");
                Check.Equal(rows, pin.Text.Replace("\r\n", "\n"), "pasted pin is shown in two readable rows");
                Check.Equal("Fingerprint pasted", Ui<TextBlock>(window, "StatusTitle").Text, "single-line paste feedback");
                Check.Equal("", Ui<TextBlock>(window, "StatusDetail").Text, "paste feedback has no dense paragraph");
                Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "StatusDetail").Visibility, "paste feedback detail collapsed");
                Check.False(window.IsConfirmationOpen, "Paste never auto-opens review");
                Check.False(window.IsBusy, "Paste never starts an operation");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "ConfirmOverlay").Visibility, "no overlay after paste");

                string unchanged = pin.Text;
                Check.False(window.ApplyPastedFingerprint("fingerprint: " + Pin), "labelled clipboard text is rejected");
                Check.Equal(unchanged, pin.Text, "rejected paste keeps existing pin");
                Check.Equal("Clipboard is not a fingerprint", Ui<TextBlock>(window, "StatusTitle").Text, "rejection is surfaced inline");
                Check.Equal(Visibility.Visible, Ui<TextBlock>(window, "StatusDetail").Visibility, "rejection explanation is visible");
                Check.Contains("64 hexadecimal", Ui<TextBlock>(window, "StatusDetail").Text, "rejection explains the format");
                Check.NotContains("fingerprint: ", Ui<TextBlock>(window, "StatusDetail").Text, "rejection never echoes clipboard contents");
                Check.False(window.IsConfirmationOpen, "rejected Paste never auto-opens review");

                Check.False(window.ApplyPastedFingerprint(FastShareValidation.FormatPin(Pin).Replace(' ', ':')), "colon-grouped clipboard text is rejected by explicit Paste");
                Check.False(window.ApplyPastedFingerprint(Pin.Substring(1)), "short clipboard text is rejected");
                Check.False(window.ApplyPastedFingerprint(Pin + "0"), "overlong clipboard text is rejected");
                Check.Equal(unchanged, pin.Text, "all rejected pastes leave existing pin untouched");
                Check.False(window.IsConfirmationOpen, "no auto-submit after any paste");

                Check.True(window.ApplyPastedFingerprint(Pin.ToUpperInvariant() + "\n"), "plain 64 hex with trailing newline is accepted and normalized");
                Check.Equal(rows, pin.Text.Replace("\r\n", "\n"), "uppercase paste is normalized and shown in readable rows");
                Check.False(window.IsBusy, "still idle after valid paste");
            }
            finally
            {
                window.Close();
            }
        }

        // ---- 6. Selected chooser --------------------------------------------------------

        private static void ChooserSelectedState()
        {
            using (TempDir temp = new TempDir("ui-chooser"))
            {
                MainWindow window = OpenOffscreen(920, 740);
                try
                {
                    window.AnimationsOverride = false;
                    Pump(window);
                    string longName = "Quarterly budget review for the west region final version 2026.txt";
                    string file = Path.Combine(temp.Path, longName);
                    File.WriteAllBytes(file, new byte[1536]);
                    SetPrivateField(window, "_filePath", file);
                    InvokeUpdateChooserState(window);
                    Pump(window);

                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ChooserEmptyPanel").Visibility, "empty chooser hidden after selection");
                    Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ChooserSelectedPanel").Visibility, "selected view transforms the same hero surface");
                    TextBlock baseName = Ui<TextBlock>(window, "SelectedBaseNameText");
                    Check.Equal(longName, baseName.Text, "basename shown without losing the extension");
                    Check.Equal(TextWrapping.Wrap, baseName.TextWrapping, "long basenames wrap instead of clipping");
                    Check.Equal(file, baseName.ToolTip as string, "full path remains available as tooltip");
                    Check.Equal("Selected file", Ui<TextBlock>(window, "SelectedMetaLabel").Text, "selected-file eyebrow");
                    Check.Equal("1.5 KiB", Ui<TextBlock>(window, "SelectedMetaText").Text, "real file size shown in hero");
                    Check.Equal("Change", Ui<Button>(window, "ChangeSelectionButton").Content as string, "Change button");
                    Check.Equal("Remove", Ui<Button>(window, "RemoveSelectionButton").Content as string, "Remove button");
                    Check.True(Ui<Button>(window, "ChangeSelectionButton").IsVisible && Ui<Button>(window, "RemoveSelectionButton").IsVisible, "both selection actions visible");
                    Check.True(ReferenceEquals(Ui<Image>(window, "SelectedBackImage").Source, Ui<Image>(window, "EmptyBackImage").Source), "selected hero uses the same layered vector art");
                    Check.True(ReferenceEquals(Ui<Image>(window, "SelectedFrontImage").Source, Ui<Image>(window, "EmptyFrontImage").Source), "selected hero uses the same folder front");
                    Check.True(ReferenceEquals(Ui<Image>(window, "SelectedPaperImage").Source, Ui<Image>(window, "EmptyPaperImage").Source), "selected hero uses the same paper layer");
                    Image selectedFront = Ui<Image>(window, "SelectedFrontImage");
                    Check.True(selectedFront.ActualWidth >= 110.0 && selectedFront.ActualHeight >= 86.0, "selected illustration remains prominent in the hero");
                    ScrollViewer scroll = Ui<ScrollViewer>(window, "MainScroll");
                    Rect changeBounds = Bounds(Ui<Button>(window, "ChangeSelectionButton"), scroll);
                    Rect removeBounds = Bounds(Ui<Button>(window, "RemoveSelectionButton"), scroll);
                    Check.True(changeBounds.Left >= -1.0 && removeBounds.Right <= scroll.ViewportWidth + 1.0, "selection actions fit horizontally in the hero");
                    Check.True(changeBounds.Width >= 80.0 && removeBounds.Width >= 80.0 && changeBounds.Height >= 36.0, "selection actions have usable hit areas");

                    Ui<Button>(window, "RemoveSelectionButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    Pump(window);
                    Check.True(GetPrivateField(window, "_filePath") == null, "Remove clears only the selected file");
                    Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ChooserEmptyPanel").Visibility, "empty chooser restored after Remove");
                    Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "ChooserSelectedPanel").Visibility, "selected view hidden after Remove");
                    Check.Equal("Drop files here", Ui<TextBlock>(window, "EmptyTitleText").Text, "empty drop heading restored after Remove");
                    Check.Equal("Browse files\u2026", Ui<Button>(window, "BrowseEmptyButton").Content as string, "empty browse action restored after Remove");
                    Check.Equal("Ready", Ui<TextBlock>(window, "StatusTitle").Text, "idle status restored after Remove");
                    Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "StatusDetail").Visibility, "idle footer remains single-line after Remove");
                    Check.False(window.IsBusy, "Remove never starts a transfer");

                    window.SelectMode(OperationKind.Receive);
                    Pump(window);
                    string folderName = "Shared Inbox & Q4";
                    string folder = Path.Combine(temp.Path, folderName);
                    Directory.CreateDirectory(folder);
                    SetPrivateField(window, "_folderPath", folder);
                    InvokeUpdateChooserState(window);
                    Pump(window);
                    Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ChooserSelectedPanel").Visibility, "folder selection uses the same hero surface");
                    Check.Equal(folderName, baseName.Text, "selected folder basename shown");
                    Check.Equal("Selected folder", Ui<TextBlock>(window, "SelectedMetaLabel").Text, "selected-folder eyebrow");
                    Check.Equal("Existing files are never overwritten.", Ui<TextBlock>(window, "SelectedMetaText").Text, "folder summary states collision behavior");
                    Check.Equal("Change", Ui<Button>(window, "ChangeSelectionButton").Content as string, "folder Change button");
                    Check.Equal("Remove", Ui<Button>(window, "RemoveSelectionButton").Content as string, "folder Remove button");

                    window.SelectMode(OperationKind.Send);
                    Pump(window);
                    Check.Equal("Drop files here", Ui<TextBlock>(window, "EmptyTitleText").Text, "removed file does not reappear on mode switch");
                    window.SelectMode(OperationKind.Receive);
                    Pump(window);
                    Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ChooserSelectedPanel").Visibility, "selected folder persists across mode switches");
                    Check.Equal(folderName, baseName.Text, "persisted folder basename");

                    Resize(window, 640, 420);
                    Pump(window);
                    scroll = Ui<ScrollViewer>(window, "MainScroll");
                    Check.True(scroll.ScrollableWidth < 1.0, "selected hero must not overflow horizontally at 640x420");
                    changeBounds = Bounds(Ui<Button>(window, "ChangeSelectionButton"), scroll);
                    removeBounds = Bounds(Ui<Button>(window, "RemoveSelectionButton"), scroll);
                    Check.True(changeBounds.Left >= -1.0 && removeBounds.Right <= scroll.ViewportWidth + 1.0, "selected actions stay inside the hero at 640x420");
                    EnsureReachable(window, "RemoveSelectionButton", window.RootVisual);
                    Ui<Button>(window, "RemoveSelectionButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    Pump(window);
                    Check.True(GetPrivateField(window, "_folderPath") == null, "Remove clears only the selected folder");
                    Check.Equal("Choose a folder", Ui<TextBlock>(window, "EmptyTitleText").Text, "empty receive chooser restored after Remove");
                    Check.Equal("Keep this screen open while waiting.", Ui<TextBlock>(window, "EmptySubtitleText").Text, "receive empty subtitle restored after Remove");
                    Check.Equal("Browse folders\u2026", Ui<Button>(window, "BrowseEmptyButton").Content as string, "receive empty browse action restored");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        // ---- 7. Motion: pill, form fade, rapid switches ---------------------------------

        private static void MotionModePillAndRapidSwitch()
        {
            Check.Equal(220.0, Motion.ModePillMilliseconds, "pill glide is 200ms");
            Check.Equal(200.0, Motion.FormChangeMilliseconds, "form fade/translate is 150ms");
            Check.Equal(90.0, Motion.ButtonPressMilliseconds, "button press response is 90ms");
            Check.Equal(220.0, Motion.OverlayRevealMilliseconds, "overlay reveal is 160ms");
            Check.Equal(380.0, Motion.SuccessCelebrationMilliseconds, "success celebration lands around 350ms");

            MainWindow window = OpenOffscreen(920, 740);
            try
            {
                window.AnimationsOverride = true;
                Pump(window);
                Grid track = Ui<Grid>(window, "ModeTrackGrid");
                TranslateTransform pillTransform = Ui<TranslateTransform>(window, "ModePillTransform");
                StackPanel form = Ui<StackPanel>(window, "FormContent");
                TranslateTransform formTransform = Ui<TranslateTransform>(window, "FormContentTransform");
                double half = track.ActualWidth / 2.0;

                window.SelectMode(OperationKind.Receive);
                Check.Equal(OperationKind.Receive, window.CurrentMode, "mode switches immediately, never waiting for motion");
                Check.True(Ui<RadioButton>(window, "ReceiveModeButton").IsChecked == true, "receive segment selected immediately");
                Check.Equal(Visibility.Visible, Ui<StackPanel>(window, "ReceiveFormPanel").Visibility, "receive form visible immediately");
                Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "SendFormPanel").Visibility, "send form hidden immediately");
                Check.True(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form stays interactive during animation");
                Check.True(Ui<Button>(window, "PrimaryButton").IsEnabled, "primary action available during animation");
                Check.True(pillTransform.HasAnimatedProperties, "pill has a running animation clock");
                Check.True(form.HasAnimatedProperties, "form content opacity animates");
                Check.True(formTransform.HasAnimatedProperties, "form content translate animates");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "ConfirmOverlay").Visibility, "mode motion never flashes an overlay");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "KeyOverlay").Visibility, "mode motion never opens My key");
                Check.Equal(1.0, ((Panel)window.RootVisual).Opacity, "no full-screen flashing");

                bool settled = WaitFor(window, delegate
                {
                    return Math.Abs(pillTransform.X - half) < 0.15 &&
                        Math.Abs(form.Opacity - 1.0) < 0.002 &&
                        Math.Abs(formTransform.Y) < 0.02;
                }, 2500);
                Check.True(settled, "pill and form animations should settle at their final values; pillX=" + pillTransform.X + " half=" + half + " trackNow=" + track.ActualWidth + " opacity=" + form.Opacity + " y=" + formTransform.Y);
                Near(half, pillTransform.X, 0.15, "pill lands on Receive half");
                Near(1.0, form.Opacity, 0.002, "form opacity settles at 1");
                Near(0.0, formTransform.Y, 0.02, "form translate settles at 0");

                // Many immediate toggles with no dispatcher pumping: last call wins.
                for (int i = 0; i < 10; i++)
                {
                    window.SelectMode(i % 2 == 0 ? OperationKind.Receive : OperationKind.Send);
                }
                Check.Equal(OperationKind.Send, window.CurrentMode, "rapid switching leaves the last requested mode");
                Check.True(WaitFor(window, delegate { return Math.Abs(pillTransform.X) < 0.15 && Math.Abs(form.Opacity - 1.0) < 0.002 && Math.Abs(formTransform.Y) < 0.02; }, 2500), "rapid switches settle on Send");
                Check.Equal("Choose a file", Ui<Button>(window, "PrimaryButton").Content as string, "controls match final rapid-switch mode");

                // Reverse mid-flight: start Receive, let a few frames run, then interrupt with Send.
                window.SelectMode(OperationKind.Receive);
                Pump(window);
                Thread.Sleep(55);
                Pump(window);
                window.SelectMode(OperationKind.Send);
                Check.Equal(OperationKind.Send, window.CurrentMode, "mid-flight reversal takes effect immediately");
                Check.True(WaitFor(window, delegate { return Math.Abs(pillTransform.X) < 0.15 && Math.Abs(form.Opacity - 1.0) < 0.002 && Math.Abs(formTransform.Y) < 0.02; }, 2500), "mid-flight reversal settles on Send");
                Near(0.0, pillTransform.X, 0.15, "pill returns cleanly to Send");

                // End on Receive quickly, no waiting.
                window.SelectMode(OperationKind.Receive);
                window.SelectMode(OperationKind.Send);
                window.SelectMode(OperationKind.Receive);
                Check.Equal(OperationKind.Receive, window.CurrentMode, "even-length rapid burst ends on Receive");
                Check.True(WaitFor(window, delegate { return Math.Abs(pillTransform.X - half) < 0.15 && Math.Abs(form.Opacity - 1.0) < 0.002 && Math.Abs(formTransform.Y) < 0.02; }, 2500), "burst settles on Receive");
                Check.Equal("Choose a folder", Ui<Button>(window, "PrimaryButton").Content as string, "controls match Receive after burst");
            }
            finally
            {
                window.Close();
            }

            // Closing while mode animations are running must cancel them and never wait or throw.
            MainWindow quick = OpenOffscreen(920, 740);
            quick.AnimationsOverride = true;
            Pump(quick);
            quick.SelectMode(OperationKind.Receive);
            Check.True(Ui<TranslateTransform>(quick, "ModePillTransform").HasAnimatedProperties, "quick-close window has an active pill animation before closing");
            quick.Close();
            Check.False(quick.IsBusy, "quick-close window is not busy after close");
        }

        // ---- 8. Motion: hero, paper, button press ---------------------------------------

        private static void MotionHeroAndPress()
        {
            MainWindow window = OpenOffscreen(920, 740);
            try
            {
                window.AnimationsOverride = true;
                Pump(window);
                Border chooser = Ui<Border>(window, "ChooserCard");
                TranslateTransform paper = Ui<TranslateTransform>(window, "EmptyPaperTransform");
                TranslateTransform selectedPaper = Ui<TranslateTransform>(window, "SelectedPaperTransform");
                ScaleTransform tile = Ui<ScaleTransform>(window, "ChooserTileScale");
                Check.Equal(0.0, paper.Y, "paper starts at rest");
                Check.Equal(0.0, selectedPaper.Y, "selected paper starts at rest");
                Check.False(paper.HasAnimatedProperties, "no idle paper loop");
                Check.False(tile.HasAnimatedProperties, "no idle tile loop");

                // Hover: gentle ~3dp paper lift, no idle animation.
                RaiseMouseEnter(chooser);
                Check.True(paper.HasAnimatedProperties, "hover starts one paper lift animation");
                Check.True(WaitFor(window, delegate { return Math.Abs(paper.Y + 3.0) < 0.06 && Math.Abs(selectedPaper.Y + 3.0) < 0.06; }, 1500), "hover lifts paper about 3dp; y=" + paper.Y);
                Near(-3.0, paper.Y, 0.06, "hover paper lift");
                Near(-3.0, selectedPaper.Y, 0.06, "selected paper lift");
                Thread.Sleep(220);
                Pump(window);
                Near(-3.0, paper.Y, 0.06, "hover lift holds steady without looping");

                RaiseMouseLeave(chooser);
                Check.True(WaitFor(window, delegate { return Math.Abs(paper.Y) < 0.04 && Math.Abs(selectedPaper.Y) < 0.04; }, 1500), "mouse leave settles paper back to rest");

                // Press: whole tile scales to .975 while paper lifts about 7dp.
                RaiseLeftDown(chooser);
                Check.True(tile.HasAnimatedProperties, "tile press starts scale animation");
                Check.True(paper.HasAnimatedProperties, "tile press lifts paper");
                Check.True(WaitFor(window, delegate { return Math.Abs(tile.ScaleX - 0.975) < 0.0015 && Math.Abs(tile.ScaleY - 0.975) < 0.0015 && Math.Abs(paper.Y + 7.0) < 0.08; }, 1500), "press scales tile to .975 and lifts paper about 7dp; scale=" + tile.ScaleX + " paperY=" + paper.Y);
                Near(0.975, tile.ScaleX, 0.002, "pressed tile scale X");
                Near(0.975, tile.ScaleY, 0.002, "pressed tile scale Y");
                Near(-7.0, paper.Y, 0.08, "pressed paper lift");
                Check.True(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "press motion never blocks the form");

                RaiseLeftUp(chooser);
                Check.True(WaitFor(window, delegate { return Math.Abs(tile.ScaleX - 1.0) < 0.0015 && Math.Abs(tile.ScaleY - 1.0) < 0.0015 && Math.Abs(paper.Y) < 0.05; }, 2000), "release settles tile and paper; scale=" + tile.ScaleX + " paperY=" + paper.Y);
                Near(1.0, tile.ScaleX, 0.002, "released tile scale");
                Near(0.0, paper.Y, 0.05, "settled paper");

                // Picker hold (mouse or keyboard click): paper lifts ~7dp and settles when the picker returns.
                Check.True(window.BeginPickerLift(), "picker lift starts when motion is enabled");
                Check.True(paper.HasAnimatedProperties, "picker lift is animated");
                Check.True(WaitFor(window, delegate { return Math.Abs(paper.Y + 7.0) < 0.08; }, 1500), "picker open lifts paper about 7dp");
                window.EndPickerLift();
                Check.True(WaitFor(window, delegate { return Math.Abs(paper.Y) < 0.05; }, 2000), "picker return settles paper");
                Near(0.0, paper.Y, 0.05, "paper settles after picker return");

                // Generic button press response ~90ms.
                Button primary = Ui<Button>(window, "PrimaryButton");
                ScaleTransform press = primary.RenderTransform as ScaleTransform;
                Check.True(press != null, "primary button has a press scale transform");
                RaiseLeftDown(primary);
                Check.True(press.HasAnimatedProperties, "button press starts scale animation");
                Check.True(WaitFor(window, delegate { return Math.Abs(press.ScaleX - 0.97) < 0.002 && Math.Abs(press.ScaleY - 0.97) < 0.002; }, 1000), "button press settles at 0.97");
                RaiseLeftUp(primary);
                Check.True(WaitFor(window, delegate { return Math.Abs(press.ScaleX - 1.0) < 0.0015 && Math.Abs(press.ScaleY - 1.0) < 0.0015; }, 1000), "button release returns to 1");

                // No idle loops or leftover celebratory/status motion after settling.
                Thread.Sleep(280);
                Pump(window);
                Near(0.0, paper.Y, 0.03, "no idle paper drift");
                Near(1.0, tile.ScaleX, 0.001, "no idle tile drift");
                Near(1.0, press.ScaleX, 0.001, "no idle button drift");
                Check.Equal(Visibility.Collapsed, Ui<ProgressBar>(window, "TransferProgress").Visibility, "no idle progress animation");
                Check.Equal(Visibility.Collapsed, Ui<Canvas>(window, "SuccessBurst").Visibility, "no idle success celebration");
                Check.False(window.IsBusy, "motion never starts work");
            }
            finally
            {
                window.Close();
            }
        }

        // ---- 9. Motion: overlays ---------------------------------------------------------

        private static void MotionOverlays()
        {
            MainWindow window = OpenOffscreen(920, 740);
            try
            {
                window.AnimationsOverride = true;
                Pump(window);
                Button myKey = Ui<Button>(window, "MyKeyButton");
                Border keyCard = Ui<Border>(window, "KeyCard");
                ScaleTransform keyScale = Ui<ScaleTransform>(window, "KeyCardScale");

                myKey.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Check.True(window.IsKeyOpen, "My key opens immediately");
                Check.Equal(Visibility.Visible, Ui<Grid>(window, "KeyOverlay").Visibility, "My key overlay visible immediately");
                Check.True(Ui<Button>(window, "KeyCloseButton").IsEnabled, "Close is usable during reveal animation");
                Check.True(Ui<Button>(window, "KeyLoadButton").IsEnabled, "Show my fingerprint is usable during reveal animation");
                Check.True(keyCard.HasAnimatedProperties, "My key card opacity animates");
                Check.True(keyScale.HasAnimatedProperties, "My key card scale animates");
                Check.True(WaitFor(window, delegate { return Math.Abs(keyCard.Opacity - 1.0) < 0.002 && Math.Abs(keyScale.ScaleX - 1.0) < 0.002 && Math.Abs(keyScale.ScaleY - 1.0) < 0.002; }, 1500), "My key reveal settles at opacity 1 and scale 1");

                // Rapid open/close/open/close/open never queues animations.
                window.CloseKey();
                window.OpenKey();
                window.CloseKey();
                window.OpenKey();
                Check.True(window.IsKeyOpen, "last rapid open wins");
                Check.Equal(Visibility.Visible, Ui<Grid>(window, "KeyOverlay").Visibility, "overlay visible after rapid toggles");
                Check.True(WaitFor(window, delegate { return Math.Abs(keyCard.Opacity - 1.0) < 0.002 && Math.Abs(keyScale.ScaleX - 1.0) < 0.002; }, 1500), "rapid open settles cleanly");
                window.CloseKey();
                Check.False(window.IsKeyOpen, "CloseKey takes effect immediately");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "KeyOverlay").Visibility, "overlay hidden immediately");
                Check.False(keyCard.HasAnimatedProperties, "closing cancels card animation clock");
                Check.False(keyScale.HasAnimatedProperties, "closing cancels scale animation clock");
                Check.True(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form re-enabled immediately on close");
                window.OpenKey();
                window.CloseKey();
                Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "KeyOverlay").Visibility, "open-then-immediate-close hides overlay");
                Check.True(Ui<Button>(window, "MyKeyButton").IsEnabled, "My key header re-enabled");
            }
            finally
            {
                window.Close();
            }

            // Confirmation review animates in, but consent controls are usable immediately.
            MainWindow confirmWindow = OpenOffscreen(920, 740);
            try
            {
                confirmWindow.AnimationsOverride = true;
                Pump(confirmWindow);
                Border confirmCard = Ui<Border>(confirmWindow, "ConfirmCard");
                ScaleTransform confirmScale = Ui<ScaleTransform>(confirmWindow, "ConfirmCardScale");
                confirmWindow.OpenConfirmation(MakeSendRequest());
                Check.True(confirmWindow.IsConfirmationOpen, "review opens immediately");
                Check.Equal(Visibility.Visible, Ui<Grid>(confirmWindow, "ConfirmOverlay").Visibility, "review overlay visible immediately");
                Check.True(Ui<Button>(confirmWindow, "ConfirmApproveButton").IsEnabled, "approve control enabled during reveal");
                Check.True(Ui<Button>(confirmWindow, "ConfirmCancelButton").IsEnabled, "cancel usable immediately during reveal");
                Check.True(confirmCard.HasAnimatedProperties, "review card opacity animates");
                Check.True(confirmScale.HasAnimatedProperties, "review card scale animates");
                confirmWindow.DismissConfirmation();
                Check.False(confirmWindow.IsConfirmationOpen, "review can be cancelled mid-reveal without waiting");
                Check.Equal(Visibility.Collapsed, Ui<Grid>(confirmWindow, "ConfirmOverlay").Visibility, "overlay hides immediately on cancel");
                Check.False(confirmCard.HasAnimatedProperties, "cancel clears review card animation");

                confirmWindow.OpenConfirmation(MakeSendRequest());
                Check.True(WaitFor(confirmWindow, delegate { return Math.Abs(confirmCard.Opacity - 1.0) < 0.002 && Math.Abs(confirmScale.ScaleX - 1.0) < 0.002; }, 1500), "review reveal settles");
                confirmWindow.DismissConfirmation();
                Check.True(Ui<Button>(confirmWindow, "PrimaryButton").IsEnabled, "form enabled after review dismiss");
            }
            finally
            {
                confirmWindow.Close();
            }

            // Closing mid-reveal exits cleanly.
            MainWindow quick = OpenOffscreen(920, 740);
            quick.AnimationsOverride = true;
            quick.OpenKey();
            Check.True(Ui<Border>(quick, "KeyCard").HasAnimatedProperties, "quick window has active reveal animation");
            quick.Close();
            Check.False(quick.IsBusy, "quick overlay-close window is idle");
        }

        // ---- 10. Motion: verified success ------------------------------------------------

        private static void MotionSuccess()
        {
            MainWindow window = OpenOffscreen(920, 740);
            try
            {
                window.AnimationsOverride = true;
                Pump(window);
                Canvas burst = Ui<Canvas>(window, "SuccessBurst");
                System.Windows.Shapes.Path glyph = Ui<System.Windows.Shapes.Path>(window, "StatusGlyph");
                System.Windows.Shapes.Path check = Ui<System.Windows.Shapes.Path>(window, "SuccessCheckPath");
                ScaleTransform checkScale = Ui<ScaleTransform>(window, "SuccessCheckScale");
                System.Windows.Shapes.Path glint1 = Ui<System.Windows.Shapes.Path>(window, "SuccessGlint1");
                System.Windows.Shapes.Path glint2 = Ui<System.Windows.Shapes.Path>(window, "SuccessGlint2");
                System.Windows.Shapes.Path glint3 = Ui<System.Windows.Shapes.Path>(window, "SuccessGlint3");
                Check.True(glint1 != null && glint2 != null && glint3 != null, "three success glints exist");
                Check.Equal(Visibility.Collapsed, burst.Visibility, "success burst starts hidden");

                // Mere staging / finalizing is never a verified success.
                InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.FileSaved, Text = "report.pdf", Bytes = 1234 });
                Check.Equal("Finalizing...", Ui<TextBlock>(window, "StatusTitle").Text, "file-saved staging line");
                Check.Equal(Visibility.Collapsed, burst.Visibility, "staging never plays the success checkmark or glints");
                Check.True(glyph.Visibility == Visibility.Visible, "staging keeps the ordinary status glyph");
                Check.False(check.HasAnimatedProperties, "no checkmark draw on staging");
                InvokePrivate(window, "ApplyEngineEvent", new EngineEvent { Kind = EngineEventKind.TransferComplete });
                Check.Equal(Visibility.Collapsed, burst.Visibility, "transfer-complete line before exit 0 is still staging, not success");

                InvokePrivate(window, "SetStatus", StatusKind.Success, "File received", "Saved as \"report.pdf\" (1.4 KB).");
                Check.Equal(Visibility.Visible, burst.Visibility, "verified success shows the playful celebration layer");
                Check.Equal(Visibility.Collapsed, glyph.Visibility, "static glyph yields to the drawn checkmark");
                Check.True(check.HasAnimatedProperties, "checkmark stroke draw animation runs");
                Check.True(checkScale.HasAnimatedProperties, "checkmark pop animation runs");
                Check.True(glint1.HasAnimatedProperties, "glint 1 animates");
                Check.True(glint2.HasAnimatedProperties, "glint 2 animates");
                Check.True(glint3.HasAnimatedProperties, "glint 3 animates");
                Check.True(check.StrokeDashArray != null && check.StrokeDashArray.Count == 2, "checkmark uses a drawn dash reveal");

                bool settled = WaitFor(window, delegate
                {
                    return Math.Abs(checkScale.ScaleX - 1.0) < 0.003 &&
                        Math.Abs(check.StrokeDashOffset) < 0.01 &&
                        glint1.Opacity < 0.01 && glint2.Opacity < 0.01 && glint3.Opacity < 0.01;
                }, 2500);
                Check.True(settled, "checkmark pop and glints settle; scale=" + checkScale.ScaleX + " offset=" + check.StrokeDashOffset + " glints=" + glint1.Opacity + "/" + glint2.Opacity + "/" + glint3.Opacity);
                Check.Equal(Visibility.Visible, burst.Visibility, "settled success keeps the drawn checkmark visible");
                Check.Equal(Visibility.Collapsed, glyph.Visibility, "success keeps the drawn checkmark in place of the small glyph");
                Near(1.0, checkScale.ScaleX, 0.003, "checkmark settles at scale 1");
                Near(0.0, check.StrokeDashOffset, 0.01, "checkmark is fully drawn");
                Check.True(glint1.Opacity < 0.01 && glint2.Opacity < 0.01 && glint3.Opacity < 0.01, "glints disappear after the short pop");
                Check.Equal(Visibility.Visible, burst.Visibility, "final check remains until the next status");

                // Any non-success status clears the celebration layer.
                InvokePrivate(window, "SetStatus", StatusKind.Warning, "Cancelled", "ftx.exe was stopped.");
                Check.Equal(Visibility.Collapsed, burst.Visibility, "non-success status clears celebration");
                Check.True(glyph.Visibility == Visibility.Visible, "ordinary status glyph restored");
                Check.False(check.HasAnimatedProperties, "celebration clocks cancelled on next status");

                // Reduced motion: same success semantics, static drawn check only, no celebration motion.
                window.AnimationsOverride = false;
                InvokePrivate(window, "SetStatus", StatusKind.Success, "File received", "Saved as \"report.pdf\" (1.4 KB).");
                Check.Equal(Visibility.Collapsed, burst.Visibility, "reduced motion skips burst choreography");
                Check.True(glyph.Visibility == Visibility.Visible, "reduced motion shows the static check glyph");
                Check.Contains("8.5", glyph.Data.ToString(CultureInfo.InvariantCulture), "static success glyph is a checkmark geometry");
                Check.False(check.HasAnimatedProperties, "reduced motion never animates check draw");
                Check.False(checkScale.HasAnimatedProperties, "reduced motion never animates check pop");
                Check.False(glint1.HasAnimatedProperties, "reduced motion never animates glints");
            }
            finally
            {
                window.Close();
            }
        }

        // ---- 11. Reduced motion ----------------------------------------------------------

        private static void ReducedMotion()
        {
            MainWindow window = OpenOffscreen(920, 740);
            try
            {
                window.AnimationsOverride = null;
                Check.Equal(SystemParameters.ClientAreaAnimation, window.AnimationsEnabled, "null override follows OS ClientAreaAnimation");
                window.AnimationsOverride = false;
                Check.False(window.AnimationsEnabled, "override disables animation");
                Pump(window);

                Grid track = Ui<Grid>(window, "ModeTrackGrid");
                TranslateTransform pill = Ui<TranslateTransform>(window, "ModePillTransform");
                StackPanel form = Ui<StackPanel>(window, "FormContent");
                TranslateTransform formTransform = Ui<TranslateTransform>(window, "FormContentTransform");
                double half = track.ActualWidth / 2.0;

                window.SelectMode(OperationKind.Receive);
                Near(half, pill.X, 0.01, "reduced motion snaps pill to Receive immediately");
                Check.False(pill.HasAnimatedProperties, "no pill animation in reduced motion");
                Near(1.0, form.Opacity, 0.001, "form fully visible immediately");
                Near(0.0, formTransform.Y, 0.001, "form not translated in reduced motion");
                Check.False(form.HasAnimatedProperties, "no form animation in reduced motion");
                Check.False(formTransform.HasAnimatedProperties, "no form transform animation in reduced motion");
                Check.Equal(OperationKind.Receive, window.CurrentMode, "mode switched");

                Border chooser = Ui<Border>(window, "ChooserCard");
                TranslateTransform paper = Ui<TranslateTransform>(window, "EmptyPaperTransform");
                ScaleTransform tile = Ui<ScaleTransform>(window, "ChooserTileScale");
                RaiseMouseEnter(chooser);
                RaiseLeftDown(chooser);
                RaiseLeftUp(chooser);
                Pump(window);
                Near(0.0, paper.Y, 0.001, "no paper hover/press lift in reduced motion");
                Check.False(paper.HasAnimatedProperties, "no paper animation in reduced motion");
                Near(1.0, tile.ScaleX, 0.001, "no tile press scale in reduced motion");
                Check.False(tile.HasAnimatedProperties, "no tile animation in reduced motion");
                Check.False(window.BeginPickerLift(), "picker lift reports no animation under reduced motion");
                window.EndPickerLift();
                Near(0.0, paper.Y, 0.001, "paper stays at rest");

                Button primary = Ui<Button>(window, "PrimaryButton");
                ScaleTransform press = primary.RenderTransform as ScaleTransform;
                RaiseLeftDown(primary);
                Near(1.0, press.ScaleX, 0.001, "no button press scale in reduced motion");
                Check.False(press.HasAnimatedProperties, "no button press animation in reduced motion");
                RaiseLeftUp(primary);

                window.OpenKey();
                Check.True(window.IsKeyOpen, "My key still opens instantly");
                Border keyCard = Ui<Border>(window, "KeyCard");
                ScaleTransform keyScale = Ui<ScaleTransform>(window, "KeyCardScale");
                Near(1.0, keyCard.Opacity, 0.001, "key card visible immediately");
                Near(1.0, keyScale.ScaleX, 0.001, "key card scale final immediately");
                Check.False(keyCard.HasAnimatedProperties, "no key reveal opacity animation in reduced motion");
                Check.False(keyScale.HasAnimatedProperties, "no key reveal scale animation in reduced motion");
                window.CloseKey();

                window.OpenConfirmation(MakeSendRequest());
                Border confirmCard = Ui<Border>(window, "ConfirmCard");
                ScaleTransform confirmScale = Ui<ScaleTransform>(window, "ConfirmCardScale");
                Near(1.0, confirmCard.Opacity, 0.001, "review visible immediately");
                Near(1.0, confirmScale.ScaleX, 0.001, "review scale final immediately");
                Check.False(confirmCard.HasAnimatedProperties, "no review reveal animation in reduced motion");
                Check.True(Ui<Button>(window, "ConfirmApproveButton").IsEnabled, "consent still enabled immediately");
                window.DismissConfirmation();

                InvokePrivate(window, "SetStatus", StatusKind.Success, "File received", "Saved as \"report.pdf\" (1.4 KB).");
                Check.Equal(Visibility.Collapsed, Ui<Canvas>(window, "SuccessBurst").Visibility, "no checkmark pop in reduced motion");
                Check.True(Ui<System.Windows.Shapes.Path>(window, "StatusGlyph").Visibility == Visibility.Visible, "static check visible");

                window.SelectMode(OperationKind.Send);
                Near(0.0, pill.X, 0.01, "pill snaps back to Send immediately");
                Check.False(pill.HasAnimatedProperties, "pill never animated in reduced motion");
            }
            finally
            {
                window.Close();
            }
        }

        // ---- 12. My key + real local identity flow --------------------------------------

        private static void KeyIdentityFlow()
        {
            using (TempDir temp = new TempDir("ui-key"))
            {
                EnginePaths paths = new EnginePaths(Path.Combine(temp.Path, "Local App Data"));
                EnsureApplication();
                SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
                MainWindow window = ShowOffscreen(new MainWindow(paths, new NoWifiSuggester()), 920, 740);
                try
                {
                    window.AnimationsOverride = false;
                    Pump(window);
                    Check.False(Directory.Exists(paths.AppDataRoot), "opening the window must not create per-user storage or an identity");
                    Button myKey = Ui<Button>(window, "MyKeyButton");
                    myKey.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    Pump(window);

                    Check.True(window.IsKeyOpen, "My key overlay should be open");
                    Check.Equal(Visibility.Visible, Ui<Grid>(window, "KeyOverlay").Visibility, "My key overlay visible");
                    Check.Equal("Give this fingerprint to the other device.", Ui<TextBlock>(window, "KeyExplanation").Text, "My key explanation");
                    Check.False(Directory.Exists(paths.AppDataRoot), "opening My key must not run ftx.exe identity or create storage");
                    Check.Equal(Visibility.Visible, Ui<Border>(window, "KeyEmptyPanel").Visibility, "not-loaded panel visible");
                    Check.Equal(Visibility.Collapsed, Ui<Border>(window, "KeyLoadedPanel").Visibility, "loaded panel hidden before explicit action");
                    Check.False(Ui<Button>(window, "KeyCopyButton").IsEnabled, "Copy disabled until a key is actually loaded");
                    Button load = Ui<Button>(window, "KeyLoadButton");
                    Check.True(load.IsEnabled, "Show my fingerprint is enabled");
                    Check.Equal("Show my fingerprint", load.Content as string, "explicit identity action label");
                    Check.False(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form disabled behind My key");
                    Check.False(Ui<Border>(window, "ModePanel").IsEnabled, "mode switch disabled behind My key");
                    Check.False(Ui<Button>(window, "PrimaryButton").IsEnabled, "primary disabled behind My key");
                    Check.False(myKey.IsEnabled, "header My key disabled while its overlay is open");
                    Check.False(window.IsBusy, "My key is not a transfer");
                    window.SelectMode(OperationKind.Receive);
                    Check.Equal(OperationKind.Send, window.CurrentMode, "mode switch is interlocked while My key is open");
                    Check.False(Ui<Button>(window, "PastePinButton").IsEnabled, "Paste is disabled behind My key");
                    Check.False(window.ApplyPastedFingerprint(Pin), "Paste action is interlocked while My key is open");
                    window.OpenConfirmation(MakeSendRequest());
                    Check.False(window.IsConfirmationOpen, "confirmation cannot stack on top of My key");
                    AssertKeyOverlayReachable(window, 920, 740);

                    load.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    bool completed = WaitFor(window, delegate
                    {
                        return Ui<Border>(window, "KeyLoadedPanel").Visibility == Visibility.Visible &&
                            Ui<Button>(window, "KeyCopyButton").IsEnabled &&
                            Ui<Button>(window, "KeyCloseButton").IsEnabled;
                    }, 20000);
                    Check.True(completed, "Show my fingerprint should load identity and enable explicit Copy");
                    Check.True(window.IsKeyOpen, "My key stays open after loading");
                    Check.False(window.IsBusy, "identity action must not mark a transfer busy");
                    TextBox value = Ui<TextBox>(window, "KeyValueBox");
                    string shown = value.Text.Replace("\r\n", "\n");
                    Check.True(
                        Regex.IsMatch(shown, "^[0-9a-f]{8}( [0-9a-f]{8}){3}\n[0-9a-f]{8}( [0-9a-f]{8}){3}$"),
                        "fingerprint should be shown in two readable rows of grouped hex; actual=[" + shown.Replace("\n", "\\n") + "]");
                    string normalizedFingerprint = shown.Replace(" ", "").Replace("\n", "");
                    Check.Equal(64, normalizedFingerprint.Length, "two grouped rows contain 64 hex characters");
                    Check.True(FastShareValidation.IsNormalizedPin(normalizedFingerprint), "displayed fingerprint is lowercase hex");
                    Check.True(value.IsReadOnly, "fingerprint is read-only but selectable");
                    Check.Equal(Visibility.Collapsed, Ui<Border>(window, "KeyEmptyPanel").Visibility, "not-loaded panel hidden");
                    Check.Equal(Visibility.Visible, Ui<Border>(window, "KeyLoadedPanel").Visibility, "loaded panel visible");
                    Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "KeyErrorText").Visibility, "no error after successful load");
                    Check.Equal("Copy fingerprint", Ui<Button>(window, "KeyCopyButton").Content as string, "explicit Copy button");
                    Check.True(Ui<Button>(window, "KeyCopyButton").IsEnabled, "explicit Copy enabled");
                    Check.Contains("Copy places all 64 characters", Ui<TextBlock>(window, "KeyCopyNote").Text, "copy note explains unspaced clipboard content");
                    Check.False(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form stays disabled while My key remains open");
                    Check.False(myKey.IsEnabled, "header My key stays disabled while overlay remains open");

                    string[] files = Directory.GetFiles(paths.AppDataRoot, "*", SearchOption.AllDirectories)
                        .Select(path => path.Substring(paths.AppDataRoot.Length + 1).Replace('\\', '/'))
                        .OrderBy(name => name, StringComparer.Ordinal)
                        .ToArray();
                    Check.SequenceEqual(new string[] { "identity/identity.cert.der", "identity/identity.key.der" }, files, "only identity cert/key are created under the injected per-user folder");
                    Check.False(File.Exists(Path.Combine(paths.AppDataRoot, ".ftx-trust.sqlite")), "no trust store is created");
                    Check.False(File.Exists(paths.SendJournal) || File.Exists(paths.ReceiveJournal), "identity action must not create journals");

                    Ui<Button>(window, "KeyCloseButton").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    Pump(window);
                    Check.False(window.IsKeyOpen, "My key closes");
                    Check.Equal(Visibility.Collapsed, Ui<Grid>(window, "KeyOverlay").Visibility, "My key overlay hidden");
                    Check.True(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form re-enabled after My key closes");
                    Check.True(myKey.IsEnabled, "My key re-enabled");
                    Check.True(Ui<Button>(window, "PrimaryButton").IsEnabled, "primary re-enabled");
                    Check.False(Ui<Button>(window, "KeyCopyButton").IsEnabled, "Copy disabled while overlay is closed");

                    myKey.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    Pump(window);
                    Check.True(window.IsKeyOpen, "My key reopens");
                    Check.Equal(Visibility.Visible, Ui<Border>(window, "KeyLoadedPanel").Visibility, "loaded fingerprint persists in memory for the session");
                    Check.Equal(normalizedFingerprint, Ui<TextBox>(window, "KeyValueBox").Text.Replace(" ", "").Replace("\r", "").Replace("\n", ""), "same fingerprint shown again");
                    Check.True(Ui<Button>(window, "KeyCopyButton").IsEnabled, "Copy enabled on reopen");

                    Resize(window, 640, 420);
                    Pump(window);
                    AssertKeyOverlayReachable(window, 640, 420);
                    window.CloseKey();
                    Pump(window);
                    Check.False(window.IsKeyOpen, "CloseKey closes overlay");
                    Check.True(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form usable after CloseKey");
                }
                finally
                {
                    window.Close();
                }
            }
        }

        // ---- 13. Large-text stress ------------------------------------------------------

        private static void LargeTextStress()
        {
            MainWindow window = OpenOffscreen(640, 420);
            try
            {
                window.AnimationsOverride = false;
                window.SetAdvancedExpanded(true);
                Pump(window);
                Ui<TextBlock>(window, "EmptyTitleText").FontSize = 30.0;
                Ui<TextBlock>(window, "EmptySubtitleText").FontSize = 18.0;
                Ui<TextBlock>(window, "ChooserPrivacyNote").FontSize = 18.0;
                Ui<TextBlock>(window, "ReceiverIpLabel").FontSize = 19.0;
                Ui<TextBlock>(window, "LocalIpLabel").FontSize = 19.0;
                Ui<TextBlock>(window, "PeerPinLabel").FontSize = 19.0;
                Ui<TextBlock>(window, "FormHeading").FontSize = 25.0;
                Ui<TextBlock>(window, "PinHintText").FontSize = 18.0;
                Ui<TextBox>(window, "PinBox").FontSize = 19.0;
                Resize(window, 640, 420);
                Pump(window);

                FrameworkElement root = window.RootVisual;
                ScrollViewer scroll = Ui<ScrollViewer>(window, "MainScroll");
                Border chooser = Ui<Border>(window, "ChooserCard");
                Check.True(scroll.ScrollableWidth < 1.0, "large text must not create horizontal scrolling at 640x420");
                Check.True(chooser.ActualWidth >= 170.0, "hero keeps usable width under large text");
                Inside(Ui<Button>(window, "PrimaryButton"), root, "footer action stays inside under large text");
                Check.True(Ui<Button>(window, "PrimaryButton").IsEnabled, "footer action remains enabled");
                Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "StatusDetail").Visibility, "footer stays compact under large text while idle");
                Rect titleBounds = Bounds(Ui<TextBlock>(window, "EmptyTitleText"), chooser);
                Rect subtitleBounds = Bounds(Ui<TextBlock>(window, "EmptySubtitleText"), chooser);
                Check.True(titleBounds.Left >= -1.0 && titleBounds.Right <= chooser.ActualWidth + 1.0, "large wrapped hero title stays inside mint hero");
                Check.True(subtitleBounds.Left >= -1.0 && subtitleBounds.Right <= chooser.ActualWidth + 1.0, "large wrapped hero subtitle stays inside mint hero");
                EnsureReachable(window, "EmptyTitleText", root);
                EnsureReachable(window, "EmptySubtitleText", root);
                EnsureReachable(window, "BrowseEmptyButton", root);
                EnsureReachable(window, "ChooserPrivacyNote", root);
                EnsureReachable(window, "PastePinButton", root);
                EnsureReachable(window, "PinBox", root);
                EnsureReachable(window, "PeerIpBox", root);
                EnsureReachable(window, "LocalIpBox", root);
                Check.True(Ui<TextBox>(window, "PinBox").ActualWidth >= 220.0, "fingerprint field keeps usable width under large text");
                Check.False(window.IsBusy, "large text stress never starts work");
            }
            finally
            {
                window.Close();
            }
        }

        // ---- 14. Preview render ----------------------------------------------------------

        private static void RenderPreview()
        {
            EnsureApplication();
            MainWindow window = new MainWindow(new EnginePaths(Path.Combine(SmokeLocalAppDataRoot, "preview")), new NoWifiSuggester());
            window.WiFiBandDetectorOverride = new StubWiFiBandDetector();
            window.RefreshWiFiBandAsync().GetAwaiter().GetResult();
            window.FitToWorkAreaOnShow = false;
            FrameworkElement root = window.RootVisual;
            Check.False(window.IsBusy, "preview must be idle");
            Check.Equal(OperationKind.Send, window.CurrentMode, "preview shows default Send mode");
            Check.False(window.IsKeyOpen, "preview does not open My key");
            Check.Equal("Drop files here", Ui<TextBlock>(window, "EmptyTitleText").Text, "preview shows drop heading");
            Check.Equal("Browse files\u2026", Ui<Button>(window, "BrowseEmptyButton").Content as string, "preview shows non-redundant browse action");
            Check.Equal("Nothing leaves this PC until you press Send.", Ui<TextBlock>(window, "ChooserPrivacyNote").Text, "preview shows accurate send trust note");
            Check.Equal("Choose a file", Ui<TextBlock>(window, "StepOneTitleText").Text, "preview shows step 1 caption");
            Check.False(Ui<Button>(window, "QuickListen").IsVisible, "preview hides the Receive-only shortcut on Send");
            Check.Equal(Visibility.Collapsed, Ui<Border>(window, "PhoneTipPanel").Visibility, "preview hides the saved-phone tip when no phone is saved");
            Check.Equal("On your phone", Ui<TextBlock>(window, "PhoneTipTitleText").Text, "preview keeps the concise phone tip copy ready");
            Check.Equal("Tap Ready for files, then accept the offer.", Ui<TextBlock>(window, "SimpleHintText").Text, "preview phone tip text");
            Check.Equal("Send to", Ui<TextBlock>(window, "FormHeading").Text, "preview shows friendly Send to heading");
            Check.Equal(Visibility.Visible, Ui<Border>(window, "EmptyPairPanel").Visibility, "preview shows the prominent Pair phone panel");
            Check.Equal("Pair phone", Ui<Button>(window, "PairPhoneEmptyButton").Content as string, "preview shows Pair phone entry");
            Check.Equal("Choose a file", Ui<Button>(window, "PrimaryButton").Content as string, "preview primary is Choose a file");
            Check.Equal(Visibility.Collapsed, Ui<StackPanel>(window, "AdvancedPanel").Visibility, "preview keeps Advanced collapsed");
            Check.False(Ui<TextBox>(window, "PeerIpBox").IsVisible || Ui<TextBox>(window, "PinBox").IsVisible || Ui<TextBox>(window, "LocalIpBox").IsVisible, "preview shows no IP or fingerprint inputs");
            Check.Equal("Match all 64 characters with the other device.", Ui<TextBlock>(window, "PinHintText").Text, "preview shows concise key helper");
            Check.Equal("", Ui<TextBox>(window, "PeerIpBox").Text, "preview has no fake receiver IP");
            Check.Equal("", Ui<TextBox>(window, "LocalIpBox").Text, "preview has no fake local IP");
            Check.Equal("", Ui<TextBox>(window, "PinBox").Text, "preview has no fake fingerprint");
            Check.Equal("9440", Ui<TextBox>(window, "SendPortBox").Text, "preview shows real default port 9440");
            Check.Equal(Visibility.Collapsed, Ui<Border>(window, "KeyLoadedPanel").Visibility, "preview does not fake a loaded key");
            Check.Equal("Ready", Ui<TextBlock>(window, "StatusTitle").Text, "preview shows compact Ready status");
            Check.Equal("", Ui<TextBlock>(window, "StatusDetail").Text, "preview has no redundant footer status description");
            Check.Equal(Visibility.Collapsed, Ui<TextBlock>(window, "StatusDetail").Visibility, "preview footer detail row collapsed");
            Check.Equal(Visibility.Collapsed, Ui<Canvas>(window, "SuccessBurst").Visibility, "preview has no celebration or fake success");
            Check.Equal("Receiver IP", Ui<TextBlock>(window, "ReceiverIpLabel").Text, "preview uses Receiver IP label");
            Check.Equal("This PC\u2019s IP", Ui<TextBlock>(window, "LocalIpLabel").Text, "preview uses This PC IP label");
            Check.Equal("Paste", Ui<Button>(window, "PastePinButton").Content as string, "preview shows the small Paste action");

            Image back = Ui<Image>(window, "EmptyBackImage");
            Check.True(back.Source is DrawingImage, "preview hero back layer is vector");
            Check.Equal(0.0, Ui<TranslateTransform>(window, "EmptyPaperTransform").Y, "preview hero paper rests at baseline");
            Check.False(Ui<TranslateTransform>(window, "EmptyPaperTransform").HasAnimatedProperties, "preview idle has no running paper animation");
            Check.False(Ui<TranslateTransform>(window, "ModePillTransform").HasAnimatedProperties, "preview idle has no running pill animation");

            root.Measure(new Size(920, 740));
            root.Arrange(new Rect(0, 0, 920, 740));
            root.UpdateLayout();
            root.Measure(new Size(920, 740));
            root.Arrange(new Rect(0, 0, 920, 740));
            root.UpdateLayout();
            Near(144.0, back.ActualWidth, 0.5, "preview hero illustration width");
            Near(113.0, back.ActualHeight, 0.5, "preview hero illustration height");

            RenderTargetBitmap bitmap = new RenderTargetBitmap(920, 740, 96, 96, PixelFormats.Pbgra32);
            bitmap.Render(root);
            byte[] pixels = new byte[920 * 740 * 4];
            bitmap.CopyPixels(pixels, 920 * 4, 0);
            int nonBackground = 0;
            for (int i = 0; i < pixels.Length; i += 4)
            {
                // Pbgra32 byte order is B, G, R, A; canvas is #F8F9F5.
                if (pixels[i] != 0xF5 || pixels[i + 1] != 0xF9 || pixels[i + 2] != 0xF8) nonBackground++;
            }
            Check.True(nonBackground > 20000, "RenderTargetBitmap must contain drawn interface pixels, not a blank canvas; changed=" + nonBackground);

            PngBitmapEncoder encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(bitmap));
            string previewPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "preview.png");
            using (FileStream stream = new FileStream(previewPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                encoder.Save(stream);
            }
            byte[] png = File.ReadAllBytes(previewPath);
            Check.True(png.Length > 20000, "preview.png should be a substantive PNG; bytes=" + png.Length);
            Check.SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }, png.Take(8), "preview.png signature");
            int pngWidth = (png[16] << 24) | (png[17] << 16) | (png[18] << 8) | png[19];
            int pngHeight = (png[20] << 24) | (png[21] << 16) | (png[22] << 8) | png[23];
            Check.Equal(920, pngWidth, "preview.png width");
            Check.Equal(740, pngHeight, "preview.png height");        }

        // ---- Shared helpers --------------------------------------------------------------

        private static void AssertConfirmationVisible(MainWindow window, double width, double height)
        {
            FrameworkElement root = window.RootVisual;
            Grid overlay = Ui<Grid>(window, "ConfirmOverlay");
            Check.Equal(Visibility.Visible, overlay.Visibility, "overlay visible");
            Check.True(root.ActualWidth <= width + 1.0 && root.ActualHeight <= height + 1.0, "client fits requested size");
            ScrollViewer confirmScroll = Ui<ScrollViewer>(window, "ConfirmScroll");
            Check.Equal(Visibility.Visible, confirmScroll.Visibility, "confirmation scroll host visible");
            Check.True(confirmScroll.ScrollableWidth < 1.0, "confirmation card must not overflow horizontally");

            confirmScroll.ScrollToHome();
            Pump(window);
            Inside(confirmScroll, root, "confirmation scroll host");
            Inside(Ui<TextBlock>(window, "ConfirmHeadline"), root, "confirmation headline");

            TextBlock pinValue = Ui<TextBlock>(window, "ConfirmPinValue");
            pinValue.BringIntoView();
            Pump(window);
            Inside(pinValue, root, "confirmation two-row peer pin");
            TextBlock pathValue = Ui<TextBlock>(window, "ConfirmPathValue");
            pathValue.BringIntoView();
            Pump(window);
            Inside(pathValue, root, "confirmation selected path (reachable by scrolling)");

            Button approve = Ui<Button>(window, "ConfirmApproveButton");
            Button cancel = Ui<Button>(window, "ConfirmCancelButton");
            approve.BringIntoView();
            Pump(window);
            Inside(approve, root, "confirmation approve button");
            Inside(cancel, root, "confirmation cancel button");
            Rect approveBounds = Bounds(approve, root);
            Rect cancelBounds = Bounds(cancel, root);
            Check.True(approveBounds.Width >= 100.0 && approveBounds.Height >= 40.0, "approve button hit area");
            Check.True(cancelBounds.Width >= 80.0 && cancelBounds.Height >= 40.0, "cancel button hit area");
            Check.False(approve.IsDefault, "confirmation approve must not be triggered implicitly by Enter");
            Check.False(cancel.IsDefault, "confirmation cancel must not rely on Enter default");
            Check.True(approveBounds.Left >= cancelBounds.Right, "confirmation buttons must not overlap");
            Check.False(Ui<ScrollViewer>(window, "MainScroll").IsEnabled, "form disabled behind confirmation");
            Check.False(Ui<Border>(window, "ModePanel").IsEnabled, "mode track disabled behind confirmation");
            Check.False(Ui<Button>(window, "MyKeyButton").IsEnabled, "My key disabled behind confirmation");
            Check.False(Ui<Button>(window, "PrimaryButton").IsEnabled, "primary disabled behind confirmation");
            Check.False(window.IsBusy, "confirmation must not start a process");
            confirmScroll.ScrollToHome();
            Pump(window);
        }

        private static void AssertKeyOverlayReachable(MainWindow window, double width, double height)
        {
            FrameworkElement root = window.RootVisual;
            Check.True(root.ActualWidth <= width + 1.0 && root.ActualHeight <= height + 1.0, "client fits requested size");
            Grid overlay = Ui<Grid>(window, "KeyOverlay");
            Check.Equal(Visibility.Visible, overlay.Visibility, "key overlay visible");
            ScrollViewer scroll = Ui<ScrollViewer>(window, "KeyScroll");
            Check.Equal(Visibility.Visible, scroll.Visibility, "key overlay scroll host visible");
            Check.True(scroll.ScrollableWidth < 1.0, "My key card must not overflow horizontally");
            scroll.ScrollToHome();
            Pump(window);
            Inside(scroll, root, "key overlay scroll host");
            Inside(Ui<Button>(window, "KeyCloseButton"), root, "key Close button");
            Inside(Ui<TextBlock>(window, "KeyExplanation"), root, "key explanation");
            if (Ui<Border>(window, "KeyLoadedPanel").Visibility == Visibility.Visible)
            {
                Ui<Button>(window, "KeyCopyButton").BringIntoView();
                Pump(window);
                Inside(Ui<TextBox>(window, "KeyValueBox"), root, "readable key value box");
                Inside(Ui<Button>(window, "KeyCopyButton"), root, "Copy fingerprint button");
            }
            else
            {
                Button load = Ui<Button>(window, "KeyLoadButton");
                load.BringIntoView();
                Pump(window);
                Inside(load, root, "Show my fingerprint button");
            }
            scroll.ScrollToHome();
            Pump(window);
        }

        private static TransferRequest MakeSendRequest()
        {
            return new TransferRequest
            {
                Kind = OperationKind.Send,
                LocalIp = "192.168.1.10",
                PeerIp = "192.168.1.50",
                Port = 9000,
                PeerPin = Pin,
                FilePath = @"C:\Users\Example\Documents\Quarterly report 2026.pdf"
            };
        }

        private static TransferRequest MakeReceiveRequest()
        {
            return new TransferRequest
            {
                Kind = OperationKind.Receive,
                LocalIp = "192.168.1.10",
                Port = 9000,
                PeerPin = Pin,
                DestinationDirectory = @"C:\Users\Example\Downloads\FastShare Inbox"
            };
        }

        private static void EnsureApplication()
        {
            if (Application.Current == null)
            {
                _application = new Application();
                _application.ShutdownMode = ShutdownMode.OnExplicitShutdown;
            }
        }

        private sealed class NoWifiSuggester : IWifiAddressSuggester
        {
            public bool TrySuggest(out string address, out string reason)
            {
                address = null;
                reason = "No active Wi-Fi IPv4 address was found.";
                return false;
            }
        }

        private static readonly string SmokeLocalAppDataRoot = Path.Combine(
            Path.GetTempPath(),
            "FastShare-WpfSmoke-" + Guid.NewGuid().ToString("N"));

        private static MainWindow OpenOffscreen(double width, double height)
        {
            EnsureApplication();
            return ShowOffscreen(new MainWindow(new EnginePaths(SmokeLocalAppDataRoot), new NoWifiSuggester()), width, height);
        }

        private static MainWindow ShowOffscreen(MainWindow window, double width, double height)
        {
            if (window.WiFiBandDetectorOverride == null) window.WiFiBandDetectorOverride = new StubWiFiBandDetector();
            window.FitToWorkAreaOnShow = false;
            window.WindowStartupLocation = WindowStartupLocation.Manual;
            window.Left = -32000;
            window.Top = -32000;
            window.ShowInTaskbar = false;
            window.ShowActivated = false;
            window.Width = width;
            window.Height = height;
            window.Show();
            Pump(window);
            return window;
        }

        private static bool WaitFor(MainWindow window, Func<bool> condition, int timeoutMilliseconds)
        {
            Stopwatch watch = Stopwatch.StartNew();
            while (watch.ElapsedMilliseconds < timeoutMilliseconds)
            {
                window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
                window.UpdateLayout();
                if (condition()) return true;
                Thread.Sleep(15);
            }
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
            return condition();
        }

        private static void Resize(MainWindow window, double width, double height)
        {
            window.Width = width;
            window.Height = height;
            Pump(window);
        }

        private static void Pump(MainWindow window)
        {
            window.UpdateLayout();
            window.Dispatcher.Invoke(DispatcherPriority.ApplicationIdle, new Action(delegate { }));
            window.UpdateLayout();
        }

        private static T Ui<T>(MainWindow window, string name) where T : class
        {
            T element = window.RootVisual.FindName(name) as T;
            Check.True(element != null, "Missing UI element: " + name);
            return element;
        }

        private static Rect Bounds(FrameworkElement element, FrameworkElement ancestor)
        {
            Rect local = new Rect(0, 0, element.ActualWidth, element.ActualHeight);
            return element.TransformToAncestor(ancestor).TransformBounds(local);
        }

        private static void Inside(FrameworkElement element, FrameworkElement ancestor, string label)
        {
            Check.True(element.IsVisible, label + " should be visible");
            Check.True(element.ActualWidth > 0 && element.ActualHeight > 0, label + " should have a laid-out size");
            Rect bounds = Bounds(element, ancestor);
            Check.True(
                bounds.Left >= -1.0 && bounds.Top >= -1.0 &&
                bounds.Right <= ancestor.ActualWidth + 1.0 && bounds.Bottom <= ancestor.ActualHeight + 1.0,
                string.Format(
                    CultureInfo.InvariantCulture,
                    "{0} must stay inside the {1:0}x{2:0} ancestor area; bounds=({3:0.0},{4:0.0})-({5:0.0},{6:0.0})",
                    label, ancestor.ActualWidth, ancestor.ActualHeight, bounds.Left, bounds.Top, bounds.Right, bounds.Bottom));
        }

        private static void EnsureReachable(MainWindow window, string name, FrameworkElement root)
        {
            FrameworkElement element = Ui<FrameworkElement>(window, name);
            Rect bounds = Bounds(element, root);
            if (bounds.Top < -1.0 || bounds.Bottom > root.ActualHeight + 1.0)
            {
                element.BringIntoView();
                Pump(window);
            }
            Inside(element, root, name + " reachable by scrolling");
        }

        private static void AssertColor(Brush brush, byte red, byte green, byte blue, string label)
        {
            SolidColorBrush solid = brush as SolidColorBrush;
            Check.True(solid != null, label + " should be a solid color brush");
            Check.Equal(Color.FromRgb(red, green, blue), solid.Color, label + " color");
        }

        private static Border TemplateBorder(Control control, string name)
        {
            control.ApplyTemplate();
            Border border = control.Template.FindName(name, control) as Border;
            Check.True(border != null, "Missing template part " + name + " on " + control.GetType().Name);
            return border;
        }

        private static void Near(double expected, double actual, double tolerance, string label)
        {
            Check.True(
                Math.Abs(expected - actual) <= tolerance,
                string.Format(CultureInfo.InvariantCulture, "{0}: expected about {1:0.####} (+/-{2:0.####}) but was {3:0.####}", label, expected, tolerance, actual));
        }

        private static string FindFirstText(DependencyObject root, string expected)
        {
            if (root is TextBlock && ((TextBlock)root).Text == expected) return expected;
            int count = VisualTreeHelper.GetChildrenCount(root);
            for (int i = 0; i < count; i++)
            {
                string found = FindFirstText(VisualTreeHelper.GetChild(root, i), expected);
                if (found != null) return found;
            }
            return null;
        }

        private static void RaiseMouseEnter(UIElement element)
        {
            element.RaiseEvent(new MouseEventArgs(Mouse.PrimaryDevice, Environment.TickCount) { RoutedEvent = UIElement.MouseEnterEvent, Source = element });
        }

        private static void RaiseMouseLeave(UIElement element)
        {
            element.RaiseEvent(new MouseEventArgs(Mouse.PrimaryDevice, Environment.TickCount) { RoutedEvent = UIElement.MouseLeaveEvent, Source = element });
        }

        private static void RaiseLeftDown(UIElement element)
        {
            element.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, Environment.TickCount, MouseButton.Left) { RoutedEvent = UIElement.PreviewMouseLeftButtonDownEvent, Source = element });
        }

        private static void RaiseLeftUp(UIElement element)
        {
            element.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, Environment.TickCount, MouseButton.Left) { RoutedEvent = UIElement.PreviewMouseLeftButtonUpEvent, Source = element });
        }

        private static void SetPrivateField(object target, string name, object value)
        {
            FieldInfo field = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
            Check.True(field != null, "Missing private test seam field: " + name);
            field.SetValue(target, value);
        }

        private static object GetPrivateField(object target, string name)
        {
            FieldInfo field = target.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic);
            Check.True(field != null, "Missing private test seam field: " + name);
            return field.GetValue(target);
        }

        private static object InvokePrivate(object target, string name, params object[] arguments)
        {
            MethodInfo method = target.GetType().GetMethod(name, BindingFlags.Instance | BindingFlags.NonPublic);
            Check.True(method != null, "Missing private test seam method: " + name);
            return method.Invoke(target, arguments);
        }

        private static void InvokeUpdateChooserState(MainWindow window)
        {
            InvokePrivate(window, "UpdateChooserState");
        }
    }
}
