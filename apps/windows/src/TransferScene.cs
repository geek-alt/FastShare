using System;
using System.Diagnostics;
using System.Globalization;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;

namespace FastShare.Windows
{
    public enum TransferSceneMode
    {
        Hidden,
        Waiting,
        Active
    }

    /// <summary>
    /// Bespoke transfer scene: PC and phone vector endpoints with packet streaks tracing a curved path.
    /// Packets only move while real payload progress is flowing (Mode=Active, not stalled, not reduced motion).
    /// Before payload (waiting/checking/offer) only a subtle endpoint pulse is drawn. Stalled freezes packets.
    /// Hidden on finalizing/finish/error/cancel/decline. One bounded 30 fps timer exists only while visible.
    /// </summary>
    public sealed class TransferScene : FrameworkElement
    {
        private const double CycleSeconds = 1.9;
        private const int ActiveTickMs = 33;
        private const int WaitingTickMs = 60;
        private DispatcherTimer _timer;
        private Stopwatch _clock;
        private double _lastTick;
        private double _pulse;
        private bool _reducedMotion;

        public TransferScene()
        {
            IsHitTestVisible = false;
            SnapsToDevicePixels = true;
            ClipToBounds = false;
            Visibility = Visibility.Collapsed;
        }

        public TransferSceneMode Mode { get; private set; }
        public bool IsReceive { get; private set; }
        public bool IsStalled { get; private set; }
        public bool HasPayload { get; private set; }
        public double Phase { get; private set; }
        public bool TimerRunning { get { return _timer != null && _timer.IsEnabled; } }
        public double PulseValue { get { return _pulse; } }
        public bool IsPacketAnimating { get { return Mode == TransferSceneMode.Active && !IsStalled && !_reducedMotion; } }

        /// <summary>Selected accessible appearance: Blue/Amber, Teal/Raspberry or monochrome High contrast; shapes + direction text, never hue alone.</summary>
        public AppearanceMode Appearance { get; set; }

        public bool ColorBlind
        {
            get { return Appearance != AppearanceMode.Default; }
            set { Appearance = value ? AppearanceMode.RedGreen : AppearanceMode.Default; }
        }

        public bool ReducedMotion
        {
            get { return _reducedMotion; }
            set
            {
                if (_reducedMotion == value) return;
                _reducedMotion = value;
                EnsureTimer();
                InvalidateVisual();
            }
        }

        public void Hide()
        {
            Mode = TransferSceneMode.Hidden;
            IsStalled = false;
            HasPayload = false;
            _pulse = 0.0;
            StopTimer();
            Visibility = Visibility.Collapsed;
            InvalidateVisual();
        }

        public void SetWaiting(bool receive)
        {
            IsReceive = receive;
            IsStalled = false;
            HasPayload = false;
            Mode = TransferSceneMode.Waiting;
            Visibility = Visibility.Visible;
            EnsureTimer();
            InvalidateVisual();
        }

        public void SetActive(bool receive, bool stalled)
        {
            IsReceive = receive;
            HasPayload = true;
            IsStalled = stalled;
            if (Mode == TransferSceneMode.Hidden) Phase = 0.0;
            Mode = TransferSceneMode.Active;
            Visibility = Visibility.Visible;
            EnsureTimer();
            InvalidateVisual();
        }

        /// <summary>Deterministic clock pump used by tests; the real timer calls the same bounded step.</summary>
        internal void StepForTests(double seconds)
        {
            if (seconds <= 0.0) return;
            Advance(Math.Min(seconds, 0.1));
            InvalidateVisual();
        }

        private void Advance(double dt)
        {
            _pulse += dt;
            if (Mode == TransferSceneMode.Active && !IsStalled && !_reducedMotion)
            {
                Phase = (Phase + dt / CycleSeconds) % 1.0;
            }
        }

        private void EnsureTimer()
        {
            bool shouldRun = !_reducedMotion && Mode != TransferSceneMode.Hidden && (Mode == TransferSceneMode.Waiting || (Mode == TransferSceneMode.Active && !IsStalled));
            if (!shouldRun)
            {
                StopTimer();
                return;
            }
            if (_timer == null)
            {
                _timer = new DispatcherTimer(DispatcherPriority.Render);
                _timer.Tick += OnTick;
            }
            _timer.Interval = TimeSpan.FromMilliseconds(Mode == TransferSceneMode.Waiting ? WaitingTickMs : ActiveTickMs);
            if (!_timer.IsEnabled)
            {
                _clock = Stopwatch.StartNew();
                _lastTick = 0.0;
                _timer.Start();
            }
        }

        private void StopTimer()
        {
            if (_timer != null) _timer.Stop();
        }

        private void OnTick(object sender, EventArgs e)
        {
            if (Mode == TransferSceneMode.Hidden || _reducedMotion || (Mode == TransferSceneMode.Active && IsStalled))
            {
                StopTimer();
                return;
            }
            double now = _clock == null ? 0.0 : _clock.Elapsed.TotalSeconds;
            double dt = now - _lastTick;
            _lastTick = now;
            if (dt < 0.0) dt = 0.0;
            if (dt > 0.1) dt = 0.1;
            Advance(dt);
            InvalidateVisual();
        }

        private static readonly SolidColorBrush Ink = Freeze(Color.FromRgb(0x10, 0x1B, 0x38));
        private static readonly SolidColorBrush Slate = Freeze(Color.FromRgb(0x53, 0x63, 0x80));
        private static readonly SolidColorBrush Cobalt = Freeze(Color.FromRgb(0x26, 0x56, 0xE8));
        private static readonly SolidColorBrush Azure = Freeze(Color.FromRgb(0x65, 0xCF, 0xFF));
        private static readonly SolidColorBrush Soft = Freeze(Color.FromRgb(0xEA, 0xF0, 0xFF));
        private static readonly SolidColorBrush White = Freeze(Colors.White);
        private static readonly Pen PathPen = FreezePen(Color.FromRgb(0xB9, 0xC9, 0xF5), 1.7, true);
        private static readonly Pen IconPen = FreezePen(Color.FromRgb(0x26, 0x56, 0xE8), 1.8, false);
        private static readonly Pen SoftPen = FreezePen(Color.FromRgb(0xDF, 0xE5, 0xF0), 1.4, false);

        private static SolidColorBrush Freeze(Color color)
        {
            SolidColorBrush brush = new SolidColorBrush(color);
            brush.Freeze();
            return brush;
        }

        private static Pen FreezePen(Color color, double thickness, bool dashed)
        {
            Pen pen = new Pen(Freeze(color), thickness);
            pen.StartLineCap = PenLineCap.Round;
            pen.EndLineCap = PenLineCap.Round;
            if (dashed) pen.DashStyle = new DashStyle(new double[] { 2.0, 2.6 }, 0.0);
            pen.Freeze();
            return pen;
        }

        private static Point Bezier(double t, double width, double topY, double bottomY)
        {
            double x0 = 40.0, x3 = width - 40.0, x1 = width * 0.34, x2 = width * 0.66;
            double u = 1.0 - t;
            double x = u * u * u * x0 + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x3;
            double y = u * u * u * bottomY + 3 * u * u * t * topY + 3 * u * t * t * topY + t * t * t * bottomY;
            return new Point(x, y);
        }

        protected override void OnRender(DrawingContext dc)
        {
            double w = ActualWidth, h = ActualHeight;
            if (Mode == TransferSceneMode.Hidden || w < 80 || h < 30) return;
            double dpi = 1.0;
            try { dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip; } catch (Exception) { dpi = 1.0; }
            double midY = 34.0, topY = 2.0, bottomY = 36.0;
            Point left = new Point(24, midY), right = new Point(w - 24, midY);
            string leftLabel = IsReceive ? "Phone" : "This PC";
            string rightLabel = IsReceive ? "This PC" : "Phone";

            bool special = Appearance != AppearanceMode.Default;
            ThemePalette pal = ColorBlindTheme.GetPalette(Appearance);
            Color accentColor = special ? pal.Primary : Color.FromRgb(0x26, 0x56, 0xE8);
            Color secondColor = special ? pal.Accent2 : Color.FromRgb(0x65, 0xCF, 0xFF);
            Brush accent = Freeze(accentColor);
            Brush second = Freeze(secondColor);
            Brush discBrush = special ? Freeze(pal.Soft) : Soft;
            Brush labelBrush = special ? Freeze(pal.Ink) : Slate;
            Pen iconPen = special ? FreezePen(accentColor, 2.0, false) : IconPen;
            Pen routePen = special ? FreezePen(secondColor, 1.9, true) : PathPen;

            dc.DrawEllipse(discBrush, special ? FreezePen(accentColor, 1.3, false) : null, left, 18, 18);
            dc.DrawEllipse(discBrush, special ? FreezePen(IsReceive ? accentColor : secondColor, 1.3, false) : null, right, 18, 18);
            DrawPc(dc, IsReceive ? right : left, IsReceive, iconPen, accent, second, special);
            DrawPhone(dc, IsReceive ? left : right, IsReceive, iconPen, accent, second, special);
            DrawLabel(dc, leftLabel, left.X, 3.0, labelBrush, dpi, true);
            DrawLabel(dc, rightLabel, right.X, 3.0, labelBrush, dpi, true);
            if (IsReceive) DrawArrowHead(dc, left.X + 20, midY, false, iconPen);
            else DrawArrowHead(dc, right.X - 20, midY, true, iconPen);

            StreamGeometry geometry = new StreamGeometry();
            using (StreamGeometryContext ctx = geometry.Open())
            {
                ctx.BeginFigure(new Point(40, midY), false, false);
                ctx.BezierTo(new Point(w * 0.34, topY), new Point(w * 0.66, topY), new Point(w - 40, midY), true, true);
            }
            geometry.Freeze();
            dc.DrawGeometry(null, routePen, geometry);

            if (special)
            {
                string direction = IsReceive ? "\u2190 RECEIVING" : "SENDING \u2192";
                DrawLabel(dc, direction, w / 2.0, h - 13.0, IsReceive ? second : accent, dpi, true);
            }

            if (Mode == TransferSceneMode.Waiting && !HasPayload)
            {
                // Pre-payload: subtle destination pulse only; never byte travel before real progress.
                Point target = IsReceive ? left : right;
                double alpha = _reducedMotion ? 0.55 : 0.22 + 0.42 * (0.5 + 0.5 * Math.Sin(_pulse * 2.8));
                SolidColorBrush pulseBrush = new SolidColorBrush(accentColor);
                pulseBrush.Opacity = 0.20 + 0.55 * alpha;
                pulseBrush.Freeze();
                Pen pulsePen = new Pen(pulseBrush, 2.0);
                pulsePen.Freeze();
                dc.DrawEllipse(null, pulsePen, target, 21 + 2.0 * alpha, 21 + 2.0 * alpha);
                dc.DrawEllipse(special ? second : Azure, null, target, 4.0, 4.0);
                return;
            }

            double[] fixedPhases = new double[] { 0.24, 0.5, 0.76 };
            int count = 3;
            for (int i = 0; i < count; i++)
            {
                double t = (_reducedMotion || IsStalled) ? fixedPhases[i] : (Phase + i / (double)count) % 1.0;
                double directed = IsReceive ? 1.0 - t : t;
                Point p = Bezier(directed, w, topY, bottomY);
                double fade = Math.Sin(Math.PI * Math.Max(0.0, Math.Min(1.0, t)));
                double opacity = IsStalled ? 0.32 : (0.35 + 0.65 * fade);
                if (_reducedMotion) opacity = 0.95;
                Color packetColor = special
                    ? (IsReceive ? secondColor : accentColor)
                    : (i % 2 == 0 ? Color.FromRgb(0x26, 0x56, 0xE8) : Color.FromRgb(0x65, 0xCF, 0xFF));
                SolidColorBrush packetBrush = new SolidColorBrush(packetColor);
                packetBrush.Opacity = opacity;
                packetBrush.Freeze();
                double trailT = IsReceive ? Math.Min(1.0, directed + 0.09) : Math.Max(0.0, directed - 0.09);
                Point trail = Bezier(trailT, w, topY, bottomY);
                Pen trailPen = new Pen(packetBrush, 2.0) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
                trailPen.Freeze();
                dc.DrawLine(trailPen, trail, p);
                if (special && IsReceive)
                {
                    // Receive packets are diamonds (amber), Send packets are capsules (blue): shape + direction + text, never hue alone.
                    dc.PushTransform(new RotateTransform(45, p.X, p.Y));
                    dc.DrawRectangle(packetBrush, null, new Rect(p.X - 4.6, p.Y - 4.6, 9.2, 9.2));
                    dc.Pop();
                }
                else
                {
                    dc.DrawRoundedRectangle(packetBrush, null, new Rect(p.X - 6, p.Y - 3.2, 12, 6.4), 3.2, 3.2);
                }
            }
            if (IsStalled)
            {
                Brush pauseBrush = special ? second : Slate;
                dc.DrawRoundedRectangle(pauseBrush, null, new Rect(w / 2 - 6, midY - 5, 3.6, 10), 1.5, 1.5);
                dc.DrawRoundedRectangle(pauseBrush, null, new Rect(w / 2 + 2.4, midY - 5, 3.6, 10), 1.5, 1.5);
            }
        }

        private static void DrawArrowHead(DrawingContext dc, double x, double y, bool rightward, Pen pen = null)
        {
            StreamGeometry g = new StreamGeometry();
            using (StreamGeometryContext ctx = g.Open())
            {
                double d = rightward ? 1 : -1;
                ctx.BeginFigure(new Point(x, y), false, false);
                ctx.LineTo(new Point(x - 5 * d, y - 4), true, true);
                ctx.LineTo(new Point(x - 5 * d, y + 4), true, true);
            }
            g.Freeze();
            dc.DrawGeometry(null, pen ?? IconPen, g);
        }

        private static void DrawPc(DrawingContext dc, Point center, bool filled, Pen iconPen = null, Brush accent = null, Brush second = null, bool colorBlind = false)
        {
            double x = center.X, y = center.Y;
            Pen pen = iconPen ?? IconPen;
            Brush fill = filled ? (accent ?? Cobalt) : White;
            Rect screen = new Rect(x - 9, y - 7.5, 18, 11.5);
            dc.DrawRoundedRectangle(fill, pen, screen, 2.2, 2.2);
            dc.DrawLine(pen, new Point(x, y + 4), new Point(x, y + 7.5));
            dc.DrawLine(pen, new Point(x - 5.5, y + 7.5), new Point(x + 5.5, y + 7.5));
            if (filled) dc.DrawEllipse(second ?? Azure, null, new Point(x, y - 1.8), 2.0, 2.0);
        }

        private static void DrawPhone(DrawingContext dc, Point center, bool filled, Pen iconPen = null, Brush accent = null, Brush second = null, bool colorBlind = false)
        {
            double x = center.X, y = center.Y;
            Pen pen = iconPen ?? IconPen;
            Brush fill = filled ? (accent ?? Cobalt) : White;
            Rect body = new Rect(x - 5.5, y - 9, 11, 18);
            dc.DrawRoundedRectangle(fill, pen, body, 3.0, 3.0);
            dc.DrawEllipse(filled ? (second ?? Azure) : (accent ?? Cobalt), null, new Point(x, y + 5.6), 1.2, 1.2);
            if (filled) dc.DrawRoundedRectangle(second ?? Azure, null, new Rect(x - 3.2, y - 6.2, 6.4, 2.0), 1.0, 1.0);
        }

        private static void DrawLabel(DrawingContext dc, string text, double centerX, double top, Brush brush, double dpi, bool centered)
        {
            FormattedText formatted = new FormattedText(text, CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
                new Typeface(new FontFamily("Segoe UI Variable Text, Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal),
                11.0, brush, dpi);
            double x = centered ? centerX - formatted.Width / 2.0 : centerX;
            dc.DrawText(formatted, new Point(x, top));
        }
    }
}
