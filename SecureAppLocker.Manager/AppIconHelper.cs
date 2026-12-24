using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.WindowsRuntime;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Microsoft.Win32;
using SecureAppLocker.Core;

namespace SecureAppLocker.Manager
{
    public sealed record IconPixelData(int Width, int Height, byte[] PremultipliedBgra);

    public static class AppIconHelper
    {
        private const uint ShgfiIcon = 0x000000100;
        private const uint ShgfiLargeIcon = 0x000000000;
        private const uint BiRgb = 0;
        private const uint DibRgbColors = 0;
        private const uint ProcessQueryLimitedInformation = 0x1000;

        private static readonly ConcurrentDictionary<string, IconPixelData?> PixelCache = new(StringComparer.OrdinalIgnoreCase);
        private static readonly Dictionary<string, ImageSource> BitmapCache = new(StringComparer.OrdinalIgnoreCase);

        public static bool TryGetCachedImage(string? path, out ImageSource? image)
        {
            image = null;
            if (string.IsNullOrWhiteSpace(path))
                return false;

            return BitmapCache.TryGetValue(path, out image);
        }

        public static async Task<ImageSource?> GetIconAsync(string? executablePath, DispatcherQueue dispatcher, int preferredSize = 48)
        {
            if (string.IsNullOrWhiteSpace(executablePath))
                return null;

            string key = executablePath.Trim();
            if (BitmapCache.TryGetValue(key, out var cached))
                return cached;

            if (IsRasterImagePath(key))
            {
                return await LoadImageFileAsync(key, dispatcher, preferredSize);
            }

            IconPixelData? pixelData = await Task.Run(() => GetOrExtractPixels(key, preferredSize));
            if (pixelData == null)
                return null;

            var tcs = new TaskCompletionSource<ImageSource?>();
            bool enqueued = dispatcher.TryEnqueue(() =>
            {
                try
                {
                    if (BitmapCache.TryGetValue(key, out var existing))
                    {
                        tcs.SetResult(existing);
                        return;
                    }

                    var wb = new WriteableBitmap(pixelData.Width, pixelData.Height);
                    using (var stream = wb.PixelBuffer.AsStream())
                    {
                        stream.Write(pixelData.PremultipliedBgra, 0, pixelData.PremultipliedBgra.Length);
                    }
                    wb.Invalidate();

                    BitmapCache[key] = wb;
                    tcs.SetResult(wb);
                }
                catch
                {
                    tcs.SetResult(null);
                }
            });

            if (!enqueued)
                return null;

            return await tcs.Task;
        }

        public static Dictionary<string, string> SnapshotRunningProcessPaths()
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Process[] processes;
            try
            {
                processes = Process.GetProcesses();
            }
            catch
            {
                return map;
            }

            foreach (var proc in processes)
            {
                try
                {
                    string? fullPath = TryGetProcessImagePath(proc.Id);
                    if (!string.IsNullOrWhiteSpace(fullPath) && File.Exists(fullPath))
                    {
                        string fileName = Path.GetFileName(fullPath);
                        if (!string.IsNullOrWhiteSpace(fileName) && !map.ContainsKey(fileName))
                        {
                            map[fileName] = fullPath;
                        }
                    }
                }
                catch
                {
                }
                finally
                {
                    proc.Dispose();
                }
            }

            return map;
        }

        public static Dictionary<string, string> LoadCachedIconPaths()
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                string cachePath = Path.Combine(programData, "SecureAppLocker", "icon-paths.json");
                if (!File.Exists(cachePath))
                    return result;

                string json = File.ReadAllText(cachePath);
                var parsed = JsonSerializer.Deserialize<Dictionary<string, string>>(json, ConfigManager.JsonOptions);
                if (parsed == null)
                    return result;

                foreach (var kvp in parsed)
                {
                    if (!string.IsNullOrWhiteSpace(kvp.Key) && !string.IsNullOrWhiteSpace(kvp.Value))
                    {
                        result[kvp.Key] = kvp.Value;
                    }
                }
            }
            catch
            {
            }

            return result;
        }

        public static string? ResolveExecutablePath(
            AppLockRule rule,
            IReadOnlyDictionary<string, string>? startMenuByExe,
            IReadOnlyDictionary<string, string>? runningByExe,
            IReadOnlyDictionary<string, string>? cachedPathsByExe = null)
        {
            if (!string.IsNullOrWhiteSpace(rule.ExecutablePath) && File.Exists(rule.ExecutablePath))
                return rule.ExecutablePath;

            string[] candidateNames = BuildCandidateNames(rule);

            if (runningByExe != null)
            {
                foreach (string name in candidateNames)
                {
                    if (runningByExe.TryGetValue(name, out string? path) && File.Exists(path))
                        return path;
                }
            }

            if (startMenuByExe != null)
            {
                foreach (string name in candidateNames)
                {
                    if (startMenuByExe.TryGetValue(name, out string? path) && File.Exists(path))
                        return path;
                }
            }

            if (cachedPathsByExe != null)
            {
                foreach (string name in candidateNames)
                {
                    if (cachedPathsByExe.TryGetValue(name, out string? path) && File.Exists(path))
                        return path;
                }
            }

            foreach (string name in candidateNames)
            {
                string? systemPath = TryFindInSystemAndPath(name);
                if (!string.IsNullOrWhiteSpace(systemPath))
                    return systemPath;

                string? regPath = TryFindInAppPathsRegistry(name);
                if (!string.IsNullOrWhiteSpace(regPath))
                    return regPath;
            }

            return null;
        }

        private static string[] BuildCandidateNames(AppLockRule rule)
        {
            var list = new List<string>(2);
            if (!string.IsNullOrWhiteSpace(rule.Name))
                list.Add(Path.GetFileName(rule.Name.Trim()));

            if (!string.IsNullOrWhiteSpace(rule.OriginalFileName))
            {
                string orig = Path.GetFileName(rule.OriginalFileName.Trim());
                if (orig.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                    !list.Exists(x => x.Equals(orig, StringComparison.OrdinalIgnoreCase)))
                {
                    list.Add(orig);
                }
            }

            return list.ToArray();
        }

        private static string? TryFindInSystemAndPath(string exeName)
        {
            string[] systemDirs =
            {
                Environment.SystemDirectory,
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.SystemX86)
            };

            foreach (string dir in systemDirs)
            {
                if (string.IsNullOrWhiteSpace(dir))
                    continue;

                string candidate = Path.Combine(dir, exeName);
                if (File.Exists(candidate))
                    return candidate;
            }

            string? pathEnv = Environment.GetEnvironmentVariable("PATH");
            if (!string.IsNullOrWhiteSpace(pathEnv))
            {
                foreach (string rawDir in pathEnv.Split(';', StringSplitOptions.RemoveEmptyEntries))
                {
                    string dir = rawDir.Trim().Trim('"');
                    if (string.IsNullOrWhiteSpace(dir))
                        continue;

                    try
                    {
                        string candidate = Path.Combine(dir, exeName);
                        if (File.Exists(candidate))
                            return candidate;
                    }
                    catch
                    {
                    }
                }
            }

            return null;
        }

        private static string? TryFindInAppPathsRegistry(string exeName)
        {
            RegistryKey[] hives = { Registry.CurrentUser, Registry.LocalMachine };
            string subKeyPath = $@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exeName}";

            foreach (var hive in hives)
            {
                try
                {
                    using var key = hive.OpenSubKey(subKeyPath);
                    if (key == null)
                        continue;

                    if (key.GetValue(null) is string rawValue && !string.IsNullOrWhiteSpace(rawValue))
                    {
                        string expanded = Environment.ExpandEnvironmentVariables(rawValue.Trim().Trim('"'));
                        if (File.Exists(expanded))
                            return expanded;
                    }
                }
                catch
                {
                }
            }

            return null;
        }

        private static bool IsRasterImagePath(string path)
        {
            return path.EndsWith(".png", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".jpeg", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".bmp", StringComparison.OrdinalIgnoreCase);
        }

        private static async Task<ImageSource?> LoadImageFileAsync(string imagePath, DispatcherQueue dispatcher, int preferredSize)
        {
            if (!File.Exists(imagePath))
                return null;

            var tcs = new TaskCompletionSource<ImageSource?>();
            bool enqueued = dispatcher.TryEnqueue(() =>
            {
                try
                {
                    if (BitmapCache.TryGetValue(imagePath, out var existing))
                    {
                        tcs.SetResult(existing);
                        return;
                    }

                    var bmp = new BitmapImage
                    {
                        DecodePixelWidth = preferredSize,
                        UriSource = new Uri(imagePath, UriKind.Absolute)
                    };
                    BitmapCache[imagePath] = bmp;
                    tcs.SetResult(bmp);
                }
                catch
                {
                    tcs.SetResult(null);
                }
            });

            return enqueued ? await tcs.Task : null;
        }

        public static string? ResolvePackageLogoPath(string installPath, string? relativeLogoPath)
        {
            if (string.IsNullOrWhiteSpace(installPath) || string.IsNullOrWhiteSpace(relativeLogoPath))
                return null;

            try
            {
                string cleaned = relativeLogoPath.Trim().Replace('/', '\\').TrimStart('\\');
                string direct = Path.Combine(installPath, cleaned);
                if (File.Exists(direct))
                    return direct;

                string? dir = Path.GetDirectoryName(direct);
                string baseName = Path.GetFileNameWithoutExtension(direct);
                string ext = Path.GetExtension(direct);
                if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir) || string.IsNullOrWhiteSpace(baseName))
                    return null;

                string pattern = string.IsNullOrEmpty(ext) ? $"{baseName}.*" : $"{baseName}.*{ext}";
                string? bestPath = null;
                int bestScore = int.MinValue;

                foreach (string candidate in Directory.EnumerateFiles(dir, pattern))
                {
                    string name = Path.GetFileName(candidate);
                    int score = 0;

                    if (name.Contains("contrast-", StringComparison.OrdinalIgnoreCase))
                        score -= 100;
                    if (name.Contains("altform-unplated", StringComparison.OrdinalIgnoreCase))
                        score += 50;
                    if (name.Contains("altform-lightunplated", StringComparison.OrdinalIgnoreCase))
                        score += 20;
                    if (name.Contains("targetsize-48", StringComparison.OrdinalIgnoreCase))
                        score += 45;
                    else if (name.Contains("targetsize-64", StringComparison.OrdinalIgnoreCase) || name.Contains("targetsize-32", StringComparison.OrdinalIgnoreCase))
                        score += 35;
                    else if (name.Contains("scale-200", StringComparison.OrdinalIgnoreCase))
                        score += 40;
                    else if (name.Contains("scale-150", StringComparison.OrdinalIgnoreCase))
                        score += 30;
                    else if (name.Contains("scale-125", StringComparison.OrdinalIgnoreCase))
                        score += 25;
                    else if (name.Contains("scale-100", StringComparison.OrdinalIgnoreCase))
                        score += 20;

                    if (score > bestScore)
                    {
                        bestScore = score;
                        bestPath = candidate;
                    }
                }

                return bestPath;
            }
            catch
            {
                return null;
            }
        }

        internal static string? TryGetProcessImagePath(int processId)
        {
            IntPtr hProcess = OpenProcess(ProcessQueryLimitedInformation, false, processId);
            if (hProcess == IntPtr.Zero)
                return null;

            try
            {
                var sb = new StringBuilder(1024);
                int capacity = sb.Capacity;
                if (QueryFullProcessImageNameW(hProcess, 0, sb, ref capacity) && capacity > 0)
                    return sb.ToString();
            }
            finally
            {
                CloseHandle(hProcess);
            }

            return null;
        }

        internal static string? TryGetProcessPackageFamilyName(int processId)
        {
            IntPtr hProcess = OpenProcess(ProcessQueryLimitedInformation, false, processId);
            if (hProcess == IntPtr.Zero)
                return null;

            try
            {
                uint length = 0;
                int rc = GetPackageFamilyName(hProcess, ref length, null);
                if (rc != 122 || length <= 1)
                    return null;

                var sb = new StringBuilder((int)length);
                if (GetPackageFamilyName(hProcess, ref length, sb) == 0 && sb.Length > 0)
                    return sb.ToString();
            }
            finally
            {
                CloseHandle(hProcess);
            }

            return null;
        }

        private static IconPixelData? GetOrExtractPixels(string filePath, int preferredSize)
        {
            if (PixelCache.TryGetValue(filePath, out var cached))
                return cached;

            IconPixelData? extracted = null;
            if (File.Exists(filePath))
            {
                extracted = ExtractIconPixelsInternal(filePath, preferredSize);
            }

            PixelCache[filePath] = extracted;
            return extracted;
        }

        private static IconPixelData? ExtractIconPixelsInternal(string filePath, int preferredSize)
        {
            IntPtr hIcon = IntPtr.Zero;
            try
            {
                var icons = new IntPtr[1];
                var ids = new uint[1];
                uint count = PrivateExtractIconsW(filePath, 0, preferredSize, preferredSize, icons, ids, 1, 0);
                if (count > 0 && icons[0] != IntPtr.Zero)
                {
                    hIcon = icons[0];
                }
                else
                {
                    var shfi = new ShFileInfoW();
                    IntPtr res = SHGetFileInfoW(filePath, 0, ref shfi, (uint)Marshal.SizeOf<ShFileInfoW>(), ShgfiIcon | ShgfiLargeIcon);
                    if (res != IntPtr.Zero)
                        hIcon = shfi.hIcon;
                }

                if (hIcon == IntPtr.Zero)
                    return null;

                return ConvertHIconToBgra(hIcon);
            }
            catch
            {
                return null;
            }
            finally
            {
                if (hIcon != IntPtr.Zero)
                    DestroyIcon(hIcon);
            }
        }

        private static IconPixelData? ConvertHIconToBgra(IntPtr hIcon)
        {
            if (!GetIconInfo(hIcon, out var iconInfo))
                return null;

            IntPtr hdc = IntPtr.Zero;
            try
            {
                hdc = GetDC(IntPtr.Zero);
                if (hdc == IntPtr.Zero)
                    return null;

                if (iconInfo.hbmColor != IntPtr.Zero)
                {
                    if (GetObjectW(iconInfo.hbmColor, Marshal.SizeOf<BitmapInfoNative>(), out var bmp) == 0)
                        return null;

                    int width = bmp.bmWidth;
                    int height = Math.Abs(bmp.bmHeight);
                    if (width <= 0 || height <= 0 || width > 512 || height > 512)
                        return null;

                    byte[] pixels = new byte[width * height * 4];
                    var bmi = CreateTopDownBmi(width, height);
                    if (GetDIBits(hdc, iconInfo.hbmColor, 0, (uint)height, pixels, ref bmi, DibRgbColors) == 0)
                        return null;

                    bool hasAlpha = false;
                    for (int i = 3; i < pixels.Length; i += 4)
                    {
                        if (pixels[i] != 0)
                        {
                            hasAlpha = true;
                            break;
                        }
                    }

                    if (!hasAlpha && iconInfo.hbmMask != IntPtr.Zero)
                    {
                        byte[] maskPixels = new byte[width * height * 4];
                        var maskBmi = CreateTopDownBmi(width, height);
                        if (GetDIBits(hdc, iconInfo.hbmMask, 0, (uint)height, maskPixels, ref maskBmi, DibRgbColors) != 0)
                        {
                            for (int i = 0; i < pixels.Length; i += 4)
                            {
                                bool isTransparent = maskPixels[i] != 0;
                                if (isTransparent)
                                {
                                    pixels[i] = 0;
                                    pixels[i + 1] = 0;
                                    pixels[i + 2] = 0;
                                    pixels[i + 3] = 0;
                                }
                                else
                                {
                                    pixels[i + 3] = 255;
                                }
                            }
                        }
                        else
                        {
                            for (int i = 3; i < pixels.Length; i += 4)
                                pixels[i] = 255;
                        }
                    }
                    else if (hasAlpha)
                    {
                        for (int i = 0; i < pixels.Length; i += 4)
                        {
                            byte a = pixels[i + 3];
                            if (a == 0)
                            {
                                pixels[i] = 0;
                                pixels[i + 1] = 0;
                                pixels[i + 2] = 0;
                            }
                            else if (a < 255)
                            {
                                pixels[i] = (byte)((pixels[i] * a + 127) / 255);
                                pixels[i + 1] = (byte)((pixels[i + 1] * a + 127) / 255);
                                pixels[i + 2] = (byte)((pixels[i + 2] * a + 127) / 255);
                            }
                        }
                    }

                    return new IconPixelData(width, height, pixels);
                }

                if (iconInfo.hbmMask != IntPtr.Zero)
                {
                    if (GetObjectW(iconInfo.hbmMask, Marshal.SizeOf<BitmapInfoNative>(), out var bmp) == 0)
                        return null;

                    int width = bmp.bmWidth;
                    int fullHeight = Math.Abs(bmp.bmHeight);
                    int height = fullHeight / 2;
                    if (width <= 0 || height <= 0 || width > 512 || height > 512)
                        return null;

                    byte[] rawMask = new byte[width * fullHeight * 4];
                    var bmi = CreateTopDownBmi(width, fullHeight);
                    if (GetDIBits(hdc, iconInfo.hbmMask, 0, (uint)fullHeight, rawMask, ref bmi, DibRgbColors) == 0)
                        return null;

                    byte[] pixels = new byte[width * height * 4];
                    int halfBytes = width * height * 4;
                    for (int i = 0; i < halfBytes; i += 4)
                    {
                        bool andBit = rawMask[i] != 0;
                        bool xorBit = rawMask[halfBytes + i] != 0;
                        if (!andBit)
                        {
                            byte v = xorBit ? (byte)255 : (byte)0;
                            pixels[i] = v;
                            pixels[i + 1] = v;
                            pixels[i + 2] = v;
                            pixels[i + 3] = 255;
                        }
                    }

                    return new IconPixelData(width, height, pixels);
                }

                return null;
            }
            finally
            {
                if (hdc != IntPtr.Zero)
                    ReleaseDC(IntPtr.Zero, hdc);
                if (iconInfo.hbmColor != IntPtr.Zero)
                    DeleteObject(iconInfo.hbmColor);
                if (iconInfo.hbmMask != IntPtr.Zero)
                    DeleteObject(iconInfo.hbmMask);
            }
        }

        private static BitmapInfo CreateTopDownBmi(int width, int height) => new()
        {
            bmiHeader = new BitmapInfoHeader
            {
                biSize = (uint)Marshal.SizeOf<BitmapInfoHeader>(),
                biWidth = width,
                biHeight = -height,
                biPlanes = 1,
                biBitCount = 32,
                biCompression = BiRgb
            }
        };

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ShFileInfoW
        {
            public IntPtr hIcon;
            public int iIcon;
            public uint dwAttributes;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string szDisplayName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 80)]
            public string szTypeName;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IconInfo
        {
            [MarshalAs(UnmanagedType.Bool)]
            public bool fIcon;
            public int xHotspot;
            public int yHotspot;
            public IntPtr hbmMask;
            public IntPtr hbmColor;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BitmapInfoNative
        {
            public int bmType;
            public int bmWidth;
            public int bmHeight;
            public int bmWidthBytes;
            public ushort bmPlanes;
            public ushort bmBitsPixel;
            public IntPtr bmBits;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BitmapInfoHeader
        {
            public uint biSize;
            public int biWidth;
            public int biHeight;
            public ushort biPlanes;
            public ushort biBitCount;
            public uint biCompression;
            public uint biSizeImage;
            public int biXPelsPerMeter;
            public int biYPelsPerMeter;
            public uint biClrUsed;
            public uint biClrImportant;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BitmapInfo
        {
            public BitmapInfoHeader bmiHeader;
            public uint bmiColors;
        }

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern uint PrivateExtractIconsW(
            string szFileName,
            int nIconIndex,
            int cxIcon,
            int cyIcon,
            [Out] IntPtr[] phicon,
            [Out] uint[] piconid,
            uint nIcons,
            uint flags);

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr SHGetFileInfoW(
            string pszPath,
            uint dwFileAttributes,
            ref ShFileInfoW psfi,
            uint cbFileInfo,
            uint uFlags);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetIconInfo(IntPtr hIcon, out IconInfo piconinfo);

        [DllImport("user32.dll")]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("gdi32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeleteObject(IntPtr hObject);

        [DllImport("gdi32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetObjectW(IntPtr hgdiobj, int cbBuffer, out BitmapInfoNative lpvObject);

        [DllImport("gdi32.dll")]
        private static extern int GetDIBits(
            IntPtr hdc,
            IntPtr hbm,
            uint start,
            uint cLines,
            [Out] byte[] lpvBits,
            ref BitmapInfo lpbmi,
            uint usage);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageNameW(
            IntPtr hProcess,
            uint dwFlags,
            StringBuilder lpExeName,
            ref int lpdwSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetPackageFamilyName(IntPtr hProcess, ref uint packageFamilyNameLength, StringBuilder? packageFamilyName);
    }
}