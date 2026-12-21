using System;
using System.Globalization;

namespace FastShare.Windows
{
    public enum ProgressPhase
    {
        None,
        Checking,
        Transfer
    }

    /// <summary>
    /// Turns real engine byte counters (FTX_PREPARING / FTX_PROGRESS) into a determinate
    /// percentage, measured throughput, ETA and stall state. Pure math: callers pass the
    /// monotonic timestamp for each observation, so it is deterministic in offline tests.
    /// </summary>
    public sealed class PhaseProgressTracker
    {
        public const double StallAfterSeconds = 2.5;
        public const double MinimumRateWindowSeconds = 0.2;
        public const double MaximumRateWindowSeconds = 2.0;
        /// <summary>Decimal megabyte for live transfer speed (1 MB = 1,000,000 bytes).</summary>
        public const double Megabyte = 1000000.0;
        /// <summary>Binary mebibyte for byte amounts (1 MiB = 1,048,576 bytes).</summary>
        public const double Mebibyte = 1024.0 * 1024.0;

        private static readonly string[] BinaryUnits = new string[] { "B", "KiB", "MiB", "GiB", "TiB" };

        private struct RateSample
        {
            public double TimeSeconds;
            public long Bytes;
        }

        private long _doneBytes;
        private long _totalBytes;
        private bool _hasSample;
        private double _lastSampleSeconds;
        private double _lastAdvanceSeconds;
        private double _rateBytesPerSecond;
        private bool _hasRate;
        private RateSample[] _rateSamples = new RateSample[16];
        private int _rateSampleHead;
        private int _rateSampleCount;

        public PhaseProgressTracker()
        {
            StallThresholdSeconds = StallAfterSeconds;
        }

        /// <summary>Normally 2.5 s; tests may lower it to exercise stall detection quickly.</summary>
        public double StallThresholdSeconds { get; set; }

        public ProgressPhase Phase { get; private set; }

        public bool HasSample { get { return _hasSample; } }

        public long DoneBytes { get { return _doneBytes; } }

        public long TotalBytes { get { return _totalBytes; } }

        public double LastSampleSeconds { get { return _lastSampleSeconds; } }

        public bool HasMeasuredRate { get { return _hasRate; } }

        public double RateBytesPerSecond { get { return _rateBytesPerSecond; } }

        public void Reset(ProgressPhase phase)
        {
            Phase = phase;
            _doneBytes = 0;
            _totalBytes = 0;
            _hasSample = false;
            _lastSampleSeconds = 0.0;
            _lastAdvanceSeconds = 0.0;
            _rateBytesPerSecond = 0.0;
            _hasRate = false;
            ClearRateSamples();
        }

        /// <summary>
        /// Records one real counter sample. Checking samples never carry throughput.
        /// For transfer samples, a gap longer than the stall threshold (or a counter that
        /// moves backwards) discards the old rate window, so speed is measured freshly and
        /// never shown stale after a stall. Otherwise the rate is the actual byte movement
        /// divided by elapsed time across the rolling window, capped at 2 seconds.
        /// </summary>
        public void Observe(long done, long total, double nowSeconds)
        {
            if (done < 0) done = 0;
            if (total < 0) total = 0;
            if (done > total && total > 0) done = total;
            if (Phase == ProgressPhase.None) Phase = ProgressPhase.Transfer;

            bool hadSample = _hasSample;
            double previousSampleSeconds = _lastSampleSeconds;
            long previousDone = _doneBytes;

            if (Phase == ProgressPhase.Transfer)
            {
                if (!hadSample)
                {
                    ClearRateSamples();
                    AddRateSample(nowSeconds, done);
                    _lastAdvanceSeconds = nowSeconds;
                    _hasRate = false;
                    _rateBytesPerSecond = 0.0;
                }
                else
                {
                    double gap = nowSeconds - previousSampleSeconds;
                    bool clockWentBack = gap < 0.0;
                    bool counterWentBack = done < previousDone;
                    bool stalledGap = gap > StallThresholdSeconds;
                    if (clockWentBack || counterWentBack || stalledGap)
                    {
                        // Stalled or reset: previous speed is no longer current.
                        ClearRateSamples();
                        AddRateSample(nowSeconds, done);
                        _lastAdvanceSeconds = nowSeconds;
                        _hasRate = false;
                        _rateBytesPerSecond = 0.0;
                    }
                    else
                    {
                        bool advanced = done > previousDone;
                        if (advanced && nowSeconds - _lastAdvanceSeconds >= StallThresholdSeconds)
                        {
                            // Resumed after a stall: start a fresh window from this byte.
                            ClearRateSamples();
                            AddRateSample(nowSeconds, done);
                            _lastAdvanceSeconds = nowSeconds;
                            _hasRate = false;
                            _rateBytesPerSecond = 0.0;
                        }
                        else
                        {
                            if (advanced) _lastAdvanceSeconds = nowSeconds;
                            AddRateSample(nowSeconds, done);
                            double cutoff = nowSeconds - MaximumRateWindowSeconds;
                            while (_rateSampleCount > 1 && GetRateSample(0).TimeSeconds < cutoff)
                            {
                                DropOldestRateSample();
                            }

                            if (nowSeconds - _lastAdvanceSeconds >= StallThresholdSeconds)
                            {
                                _hasRate = false;
                                _rateBytesPerSecond = 0.0;
                            }
                            else
                            {
                                RateSample first = GetRateSample(0);
                                RateSample last = GetRateSample(_rateSampleCount - 1);
                                double elapsed = last.TimeSeconds - first.TimeSeconds;
                                long moved = last.Bytes - first.Bytes;
                                if (elapsed >= MinimumRateWindowSeconds && moved > 0)
                                {
                                    double rate = moved / elapsed;
                                    if (!double.IsNaN(rate) && !double.IsInfinity(rate) && rate > 0.0)
                                    {
                                        _rateBytesPerSecond = rate;
                                        _hasRate = true;
                                    }
                                    else
                                    {
                                        _rateBytesPerSecond = 0.0;
                                        _hasRate = false;
                                    }
                                }
                                else
                                {
                                    _rateBytesPerSecond = 0.0;
                                    _hasRate = false;
                                }
                            }
                        }
                    }
                }
            }
            else
            {
                // Checking has real byte counts and stall state, but never throughput.
                if (!hadSample || done != previousDone)
                {
                    _lastAdvanceSeconds = nowSeconds;
                }
                _hasRate = false;
                _rateBytesPerSecond = 0.0;
            }

            _doneBytes = done;
            _totalBytes = total;
            _lastSampleSeconds = nowSeconds;
            _hasSample = true;
        }

        private void ClearRateSamples()
        {
            _rateSampleHead = 0;
            _rateSampleCount = 0;
        }

        private RateSample GetRateSample(int index)
        {
            int slot = _rateSampleHead + index;
            if (slot >= _rateSamples.Length) slot -= _rateSamples.Length;
            return _rateSamples[slot];
        }

        private void SetRateSample(int index, double timeSeconds, long bytes)
        {
            int slot = _rateSampleHead + index;
            if (slot >= _rateSamples.Length) slot -= _rateSamples.Length;
            _rateSamples[slot].TimeSeconds = timeSeconds;
            _rateSamples[slot].Bytes = bytes;
        }

        private void AddRateSample(double timeSeconds, long bytes)
        {
            if (_rateSampleCount > 0 && GetRateSample(_rateSampleCount - 1).TimeSeconds == timeSeconds)
            {
                SetRateSample(_rateSampleCount - 1, timeSeconds, bytes);
                return;
            }
            if (_rateSampleCount == _rateSamples.Length)
            {
                RateSample[] grown = new RateSample[_rateSamples.Length * 2];
                for (int i = 0; i < _rateSampleCount; i++) grown[i] = GetRateSample(i);
                _rateSamples = grown;
                _rateSampleHead = 0;
            }
            int tail = _rateSampleHead + _rateSampleCount;
            if (tail >= _rateSamples.Length) tail -= _rateSamples.Length;
            _rateSamples[tail].TimeSeconds = timeSeconds;
            _rateSamples[tail].Bytes = bytes;
            _rateSampleCount++;
        }

        private void DropOldestRateSample()
        {
            _rateSampleHead++;
            if (_rateSampleHead >= _rateSamples.Length) _rateSampleHead = 0;
            _rateSampleCount--;
        }

        public bool IsBytesComplete
        {
            get
            {
                if (!_hasSample) return false;
                if (_totalBytes <= 0) return _doneBytes == 0;
                return _doneBytes >= _totalBytes;
            }
        }

        public double Percent
        {
            get
            {
                if (!_hasSample) return 0.0;
                if (_totalBytes <= 0) return _doneBytes == 0 ? 100.0 : 0.0;
                double value = (_doneBytes / (double)_totalBytes) * 100.0;
                if (value < 0.0) value = 0.0;
                if (value > 100.0) value = 100.0;
                return value;
            }
        }

        public int PercentWhole
        {
            get
            {
                if (IsBytesComplete) return 100;
                int value = (int)Math.Floor(Percent);
                if (value > 99) value = 99;
                if (value < 0) value = 0;
                return value;
            }
        }

        public string PercentText
        {
            get { return PercentWhole.ToString(CultureInfo.InvariantCulture) + "%"; }
        }

        public bool IsStalled(double nowSeconds)
        {
            if (!_hasSample || IsBytesComplete) return false;
            return nowSeconds - _lastAdvanceSeconds >= StallThresholdSeconds;
        }

        public double StallSeconds(double nowSeconds)
        {
            double value = nowSeconds - _lastAdvanceSeconds;
            return value < 0.0 ? 0.0 : value;
        }

        public double EtaSeconds
        {
            get
            {
                if (!_hasSample) return double.NaN;
                if (IsBytesComplete) return 0.0;
                if (!_hasRate || _rateBytesPerSecond <= 0.0) return double.NaN;
                double remaining = _totalBytes - _doneBytes;
                if (remaining < 0.0) remaining = 0.0;
                return remaining / _rateBytesPerSecond;
            }
        }

        private static string FormatBinaryNumber(double value, int unitIndex)
        {
            string format = unitIndex == 0 || value >= 100.0 ? "0" : "0.0";
            return value.ToString(format, CultureInfo.InvariantCulture);
        }

        private static int ChooseBinaryUnit(long bytes, out double divisor)
        {
            if (bytes < 0) bytes = 0;
            int unit = 0;
            double value = bytes;
            divisor = 1.0;
            while (value >= 1024.0 && unit < BinaryUnits.Length - 1)
            {
                value /= 1024.0;
                divisor *= 1024.0;
                unit++;
            }
            return unit;
        }

        /// <summary>Binary byte size with explicit KiB/MiB/GiB/TiB units.</summary>
        public static string FormatByteCount(long bytes)
        {
            double divisor;
            int unit = ChooseBinaryUnit(bytes, out divisor);
            double value = (bytes < 0 ? 0 : bytes) / divisor;
            return FormatBinaryNumber(value, unit) + " " + BinaryUnits[unit];
        }

        /// <summary>Numeric size in binary mebibytes without a unit suffix.</summary>
        public static string FormatMegabytes(long bytes)
        {
            if (bytes < 0) bytes = 0;
            double value = bytes / Mebibyte;
            return value >= 100.0
                ? value.ToString("0", CultureInfo.InvariantCulture)
                : value.ToString("0.0", CultureInfo.InvariantCulture);
        }

        /// <summary>Alias with the unit-correct name for binary mebibytes.</summary>
        public static string FormatMebibytes(long bytes)
        {
            return FormatMegabytes(bytes);
        }

        public static string FormatRate(double bytesPerSecond)
        {
            if (double.IsNaN(bytesPerSecond) || double.IsInfinity(bytesPerSecond) || bytesPerSecond < 0.0) return "\u2014 MB/s";
            double value = bytesPerSecond / Megabyte;
            return value.ToString("0.0", CultureInfo.InvariantCulture) + " MB/s";
        }

        public static string FormatEta(double seconds)
        {
            if (double.IsNaN(seconds) || double.IsInfinity(seconds) || seconds < 0.0) return "ETA \u2014";
            long total = (long)Math.Ceiling(seconds);
            long hours = total / 3600;
            long minutes = (total % 3600) / 60;
            long secs = total % 60;
            if (hours > 0)
            {
                return string.Format(CultureInfo.InvariantCulture, "ETA {0}:{1:00}:{2:00}", hours, minutes, secs);
            }
            return string.Format(CultureInfo.InvariantCulture, "ETA {0}:{1:00}", minutes, secs);
        }

        /// <summary>Sending/receiving byte amounts in one consistent binary unit: "12.4 / 50.0 MiB".</summary>
        public string BytesText
        {
            get
            {
                long reference = _totalBytes >= _doneBytes ? _totalBytes : _doneBytes;
                double divisor;
                int unit = ChooseBinaryUnit(reference, out divisor);
                string doneText = FormatBinaryNumber(_doneBytes / divisor, unit);
                string totalText = FormatBinaryNumber(_totalBytes / divisor, unit);
                return doneText + " / " + totalText + " " + BinaryUnits[unit];
            }
        }

        public string RateText
        {
            get { return _hasRate ? FormatRate(_rateBytesPerSecond) : "\u2014 MB/s"; }
        }

        public string EtaText
        {
            get
            {
                if (IsBytesComplete) return "ETA 0:00";
                return _hasRate ? FormatEta(EtaSeconds) : "ETA \u2014";
            }
        }

        /// <summary>
        /// Stat line for sending/receiving. While stalled it shows only how long there has
        /// been no update and the last real byte counts: no stale speed and no stale ETA.
        /// </summary>
        public string TransferStatsLine(double nowSeconds)
        {
            if (!_hasSample) return string.Empty;
            if (IsStalled(nowSeconds))
            {
                return string.Format(
                    CultureInfo.InvariantCulture,
                    "No updates for {0:0.0}s \u00b7 last {1}",
                    StallSeconds(nowSeconds),
                    BytesText);
            }
            return BytesText + " \u00b7 " + RateText + " \u00b7 " + EtaText;
        }

        /// <summary>Stat line for sender prehashing: real checked bytes only, no transfer speed or ETA.</summary>
        public string CheckingStatsLine(double nowSeconds)
        {
            if (!_hasSample) return string.Empty;
            if (IsStalled(nowSeconds))
            {
                return string.Format(
                    CultureInfo.InvariantCulture,
                    "No updates for {0:0.0}s \u00b7 last checked {1} / {2}",
                    StallSeconds(nowSeconds),
                    FormatByteCount(_doneBytes),
                    FormatByteCount(_totalBytes));
            }
            return "Checked " + FormatByteCount(_doneBytes) + " / " + FormatByteCount(_totalBytes);
        }
    }
}
