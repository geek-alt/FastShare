using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace FastShare.Windows
{
    /// <summary>Decoded QR module matrix. true = black module. Includes the quiet zone from the CLI output.</summary>
    public sealed class QrModuleMatrix
    {
        public int Width { get; private set; }
        public int Height { get; private set; }
        private bool[,] _black;

        public QrModuleMatrix(int width, int height, bool[,] black)
        {
            Width = width;
            Height = height;
            _black = black;
        }

        public bool IsBlack(int x, int y)
        {
            return _black[x, y];
        }
    }

    /// <summary>
    /// Exact black/white QR module rasterizer. Decodes the CLI's Unicode half-block lines
    /// (space = white/white, U+2588 = black/black, U+2580 = black/white, U+2584 = white/black),
    /// keeps quiet-zone whitespace, gives the last line its natural bottom row (white where the
    /// lower half is empty), and expands every module to an integral pixel block with only
    /// opaque #FF000000 and #FFFFFFFF pixels. No anti-aliasing, no grayscale, no compositing.
    /// </summary>
    public static class QrBlockBitmap
    {
        public const char UpperHalf = '\u2580';
        public const char LowerHalf = '\u2584';
        public const char FullBlock = '\u2588';

        public static QrModuleMatrix DecodeLines(IList<string> lines)
        {
            if (lines == null || lines.Count == 0) return null;
            int width = 0;
            for (int i = 0; i < lines.Count; i++)
            {
                if (lines[i] != null && lines[i].Length > width) width = lines[i].Length;
            }
            if (width == 0) return null;
            int height = lines.Count * 2;
            bool[,] black = new bool[width, height];
            for (int lineIndex = 0; lineIndex < lines.Count; lineIndex++)
            {
                string line = lines[lineIndex] ?? string.Empty;
                for (int x = 0; x < width; x++)
                {
                    char c = x < line.Length ? line[x] : ' ';
                    bool top;
                    bool bottom;
                    switch (c)
                    {
                        case FullBlock: top = true; bottom = true; break;
                        case UpperHalf: top = true; bottom = false; break;
                        case LowerHalf: top = false; bottom = true; break;
                        default: top = false; bottom = false; break; // space and any padding stay white
                    }
                    black[x, lineIndex * 2] = top;
                    black[x, lineIndex * 2 + 1] = bottom;
                }
            }
            return new QrModuleMatrix(width, height, black);
        }

        /// <summary>Target ~5 DIP per module, rounded to whole device pixels for the current monitor DPI.</summary>
        public static int ModulePixelsForDpi(double dpi)
        {
            if (double.IsNaN(dpi) || dpi <= 0) dpi = 96.0;
            int pixels = (int)Math.Round(5.0 * dpi / 96.0);
            if (pixels < 4) pixels = 4;
            if (pixels > 12) pixels = 12;
            return pixels;
        }

        /// <summary>
        /// Renders an opaque Bgra32 bitmap where each module is an exact modulePixels x modulePixels
        /// block of pure black or pure white. Bitmap DPI is set to displayDpi so Stretch=None maps
        /// one bitmap pixel to one device pixel at the current monitor scale.
        /// </summary>
        public static BitmapSource Render(QrModuleMatrix matrix, int modulePixels, double displayDpi)
        {
            if (matrix == null) throw new ArgumentNullException("matrix");
            if (modulePixels < 1) throw new ArgumentOutOfRangeException("modulePixels");
            if (double.IsNaN(displayDpi) || displayDpi <= 0) displayDpi = 96.0;
            int pixelWidth = matrix.Width * modulePixels;
            int pixelHeight = matrix.Height * modulePixels;
            int stride = pixelWidth * 4;
            byte[] pixels = new byte[stride * pixelHeight];
            for (int i = 0; i < pixels.Length; i += 4)
            {
                pixels[i] = 0xFF;     // B
                pixels[i + 1] = 0xFF; // G
                pixels[i + 2] = 0xFF; // R
                pixels[i + 3] = 0xFF; // A (opaque white)
            }
            for (int my = 0; my < matrix.Height; my++)
            {
                for (int mx = 0; mx < matrix.Width; mx++)
                {
                    if (!matrix.IsBlack(mx, my)) continue;
                    int x0 = mx * modulePixels;
                    int y0 = my * modulePixels;
                    for (int y = y0; y < y0 + modulePixels; y++)
                    {
                        int row = y * stride;
                        for (int x = x0; x < x0 + modulePixels; x++)
                        {
                            int p = row + x * 4;
                            pixels[p] = 0x00;     // B
                            pixels[p + 1] = 0x00; // G
                            pixels[p + 2] = 0x00; // R
                            pixels[p + 3] = 0xFF; // A
                        }
                    }
                }
            }
            BitmapSource source = BitmapSource.Create(pixelWidth, pixelHeight, displayDpi, displayDpi, PixelFormats.Bgra32, null, pixels, stride);
            source.Freeze();
            return source;
        }
    }
}
