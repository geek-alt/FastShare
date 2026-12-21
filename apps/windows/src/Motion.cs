using System;
using System.Globalization;
using System.Windows;
using System.Windows.Media.Animation;

namespace FastShare.Windows
{
    /// <summary>
    /// Small, dependency-free wrapper around native WPF property animations.
    /// Every helper first cancels the property's prior animation clock, applies the final
    /// base value immediately, and then optionally starts one finite eased animation.
    /// No timers, loops, or blocking waits are used.
    /// </summary>
    internal static class Motion
    {
        public const double ModePillMilliseconds = 220;
        public const double FormChangeMilliseconds = 200;
        public const double ButtonPressMilliseconds = 90;
        public const double OverlayRevealMilliseconds = 220;
        public const double SuccessCelebrationMilliseconds = 380;

        private static readonly CubicEase EaseOutEasing = CreateEaseOut();

        private static CubicEase CreateEaseOut()
        {
            CubicEase easing = new CubicEase();
            easing.EasingMode = EasingMode.EaseOut;
            easing.Freeze();
            return easing;
        }

        public static IEasingFunction EaseOut
        {
            get { return EaseOutEasing; }
        }

        public static IEasingFunction CreateBackEaseOut(double amplitude)
        {
            BackEase easing = new BackEase();
            easing.EasingMode = EasingMode.EaseOut;
            easing.Amplitude = amplitude;
            easing.Freeze();
            return easing;
        }

        public static void AnimateTo(
            DependencyObject target,
            DependencyProperty property,
            double to,
            double milliseconds,
            IEasingFunction easing,
            bool animationsEnabled)
        {
            if (target == null || property == null) return;
            double from = Convert.ToDouble(target.GetValue(property), CultureInfo.InvariantCulture);
            AnimateFromTo(target, property, from, to, milliseconds, easing, animationsEnabled);
        }

        public static void AnimateFromTo(
            DependencyObject target,
            DependencyProperty property,
            double from,
            double to,
            double milliseconds,
            IEasingFunction easing,
            bool animationsEnabled)
        {
            if (target == null || property == null) return;
            IAnimatable animatable = target as IAnimatable;
            if (animatable == null)
            {
                target.SetValue(property, to);
                return;
            }

            animatable.BeginAnimation(property, null);
            target.SetValue(property, to);

            if (!animationsEnabled || milliseconds <= 0 || Math.Abs(from - to) < 0.0001)
            {
                return;
            }

            DoubleAnimation animation = new DoubleAnimation();
            animation.From = from;
            animation.To = to;
            animation.Duration = new Duration(TimeSpan.FromMilliseconds(milliseconds));
            animation.FillBehavior = FillBehavior.Stop;
            if (easing != null) animation.EasingFunction = easing;
            animatable.BeginAnimation(property, animation);
        }

        public static void SetFinal(DependencyObject target, DependencyProperty property, double value)
        {
            if (target == null || property == null) return;
            IAnimatable animatable = target as IAnimatable;
            if (animatable != null) animatable.BeginAnimation(property, null);
            target.SetValue(property, value);
        }
    }
}
