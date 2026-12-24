using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using SecureAppLocker.Core;
using Windows.Management.Deployment;

namespace SecureAppLocker.Manager
{
    public sealed class StartMenuAppEntry
    {
        public string DisplayName { get; set; } = string.Empty;
        public string ExecutablePath { get; set; } = string.Empty;
        public string ExecutableName { get; set; } = string.Empty;
        public string Aumid { get; set; } = string.Empty;
        public string PackageFamilyName { get; set; } = string.Empty;
        public string IconPath { get; set; } = string.Empty;
        public string InstallPath { get; set; } = string.Empty;
        public bool IsStoreApp { get; set; }
        public bool IsUtility { get; set; }
        public bool IsFromStartMenu { get; set; } = true;
        public bool IsRunning { get; set; }
    }

    public static class StartMenuScanner
    {
        private const int MaxPath = 1024;
        private const uint SlgpRawPath = 0x4;
        private const int InstallStateLocal = 3;
        private const int InstallStateSource = 4;

        private static readonly HashSet<string> HardExcludedExecutables = new(StringComparer.OrdinalIgnoreCase)
        {
            "msiexec.exe",
            "chrome_proxy.exe",
            "msedge_proxy.exe",
            "update.exe"
        };

        private static readonly HashSet<string> UtilityExecutables = new(StringComparer.OrdinalIgnoreCase)
        {
            "uninstall.exe",
            "uninst.exe",
            "uninstaller.exe",
            "updater.exe",
            "maintenancetool.exe",
            "setup.exe"
        };

        private static readonly HashSet<string> ExcludedRunningShellExecutables = new(StringComparer.OrdinalIgnoreCase)
        {
            "explorer.exe",
            "applicationframehost.exe",
            "textinputhost.exe",
            "shellexperiencehost.exe",
            "startmenuexperiencehost.exe",
            "searchhost.exe",
            "searchapp.exe",
            "lockapp.exe",
            "systemsettings.exe",
            "runtimebroker.exe",
            "sihost.exe",
            "taskhostw.exe",
            "ctfmon.exe",
            "dwm.exe",
            "conhost.exe",
            "openconsole.exe",
            "dllhost.exe",
            "rundll32.exe",
            "svchost.exe",
            "smartscreen.exe",
            "securityhealthsystray.exe",
            "widgets.exe",
            "widgetservice.exe",
            "phoneexperiencehost.exe",
            "gamebar.exe"
        };

        private static readonly string[] ExcludedStorePackagePrefixes =
        {
            "Microsoft.Windows.ShellExperienceHost",
            "Microsoft.Windows.StartMenuExperienceHost",
            "Microsoft.LockApp",
            "Microsoft.Windows.Search",
            "Microsoft.Windows.ContentDeliveryManager",
            "Microsoft.Windows.CloudExperienceHost",
            "Microsoft.Windows.OOBENetwork",
            "Microsoft.Windows.SecHealthUI",
            "Microsoft.Windows.PeopleExperienceHost",
            "Microsoft.AccountsControl",
            "Microsoft.AsyncTextService",
            "Microsoft.BioEnrollment",
            "Microsoft.CredDialogHost",
            "Microsoft.ECApp",
            "Microsoft.Windows.AssignedAccessLockApp",
            "Microsoft.Windows.CapturePicker",
            "Microsoft.Windows.NarratorQuickStart",
            "Microsoft.Windows.PinningConfirmationDialog",
            "Microsoft.Windows.PrintQueueActionCenter",
            "Microsoft.Win32WebViewHost",
            "Microsoft.XboxGameCallableUI",
            "MicrosoftWindows.Client.",
            "MicrosoftWindows.UndockedDevKit",
            "windows.immersivecontrolpanel",
            "Windows.CBSPreview",
            "Windows.PrintDialog",
            "InputApp"
        };

        public static Task<List<StartMenuAppEntry>> ScanAllAsync(
            ISet<string> excludedFileNames,
            ISet<string>? excludedPackageFamilyNames = null)
        {
            var tcs = new TaskCompletionSource<List<StartMenuAppEntry>>();

            var thread = new Thread(() =>
            {
                try
                {
                    tcs.SetResult(ScanAllInternal(excludedFileNames, excludedPackageFamilyNames));
                }
                catch (Exception ex)
                {
                    tcs.SetException(ex);
                }
            });

            thread.SetApartmentState(ApartmentState.STA);
            thread.IsBackground = true;
            thread.Start();

            return tcs.Task;
        }

        public static Task<List<StartMenuAppEntry>> ScanStoreAppsAsync()
        {
            return Task.Run(() => ScanStorePackagesInternal(null, null));
        }

        public static Task<List<StartMenuAppEntry>> ScanAsync(ISet<string> excludedFileNames)
        {
            var tcs = new TaskCompletionSource<List<StartMenuAppEntry>>();

            var thread = new Thread(() =>
            {
                try
                {
                    tcs.SetResult(ScanInternal(excludedFileNames));
                }
                catch (Exception ex)
                {
                    tcs.SetException(ex);
                }
            });

            thread.SetApartmentState(ApartmentState.STA);
            thread.IsBackground = true;
            thread.Start();

            return tcs.Task;
        }

        private static List<StartMenuAppEntry> ScanAllInternal(
            ISet<string> excludedFileNames,
            ISet<string>? excludedPackageFamilyNames)
        {
            var startMenuEntries = ScanInternal(excludedFileNames);

            var runningExeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var runningPackageFamilyNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var runningGuiByExe = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            Process[] processes;
            try
            {
                processes = Process.GetProcesses();
            }
            catch
            {
                processes = Array.Empty<Process>();
            }

            foreach (var proc in processes)
            {
                try
                {
                    if (proc.SessionId == 0)
                        continue;

                    string? fullPath = AppIconHelper.TryGetProcessImagePath(proc.Id);
                    string exeName = !string.IsNullOrWhiteSpace(fullPath)
                        ? Path.GetFileName(fullPath)
                        : proc.ProcessName + ".exe";

                    if (!string.IsNullOrWhiteSpace(exeName))
                    {
                        runningExeNames.Add(exeName);
                    }

                    if (!string.IsNullOrWhiteSpace(fullPath) &&
                        fullPath.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase))
                    {
                        string? pfn = AppIconHelper.TryGetProcessPackageFamilyName(proc.Id);
                        if (!string.IsNullOrWhiteSpace(pfn))
                        {
                            runningPackageFamilyNames.Add(pfn);
                        }
                        continue;
                    }

                    if (string.IsNullOrWhiteSpace(fullPath) ||
                        !fullPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                        !File.Exists(fullPath))
                    {
                        continue;
                    }

                    if (fullPath.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase))
                        continue;

                    IntPtr mainHwnd = proc.MainWindowHandle;
                    if (mainHwnd == IntPtr.Zero || !IsWindowVisible(mainHwnd))
                        continue;

                    if (IsHardExcluded(exeName, excludedFileNames) ||
                        ExcludedRunningShellExecutables.Contains(exeName))
                    {
                        continue;
                    }

                    if (!runningGuiByExe.ContainsKey(exeName))
                    {
                        runningGuiByExe[exeName] = Path.GetFullPath(fullPath);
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

            var knownExeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var knownPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var entry in startMenuEntries)
            {
                entry.IsFromStartMenu = true;
                entry.IsRunning = runningExeNames.Contains(entry.ExecutableName);
                knownExeNames.Add(entry.ExecutableName);
                knownPaths.Add(entry.ExecutablePath);
            }

            foreach (var kvp in runningGuiByExe)
            {
                string exeName = kvp.Key;
                string fullPath = kvp.Value;

                if (knownExeNames.Contains(exeName) || knownPaths.Contains(fullPath))
                    continue;

                string displayName = GetFriendlyDisplayName(fullPath, exeName);

                startMenuEntries.Add(new StartMenuAppEntry
                {
                    DisplayName = displayName,
                    ExecutablePath = fullPath,
                    ExecutableName = exeName,
                    IsUtility = IsUtilityEntry(displayName, exeName),
                    IsFromStartMenu = false,
                    IsRunning = true
                });

                knownExeNames.Add(exeName);
                knownPaths.Add(fullPath);
            }

            var storeEntries = ScanStorePackagesInternal(excludedFileNames, excludedPackageFamilyNames);
            foreach (var storeEntry in storeEntries)
            {
                if (!string.IsNullOrWhiteSpace(storeEntry.ExecutablePath) &&
                    knownPaths.Contains(storeEntry.ExecutablePath))
                {
                    continue;
                }

                storeEntry.IsRunning = !string.IsNullOrWhiteSpace(storeEntry.PackageFamilyName) &&
                    runningPackageFamilyNames.Contains(storeEntry.PackageFamilyName);

                startMenuEntries.Add(storeEntry);
            }

            return startMenuEntries
                .OrderByDescending(x => x.IsRunning)
                .ThenBy(x => x.IsUtility)
                .ThenBy(x => x.DisplayName, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        private static List<StartMenuAppEntry> ScanStorePackagesInternal(
            ISet<string>? excludedWin32FileNames,
            ISet<string>? excludedPackageFamilyNames)
        {
            var results = new List<StartMenuAppEntry>();
            if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
                return results;

            var seenAumids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                var pm = new PackageManager();
                var packages = pm.FindPackagesForUser(string.Empty);

                foreach (var pkg in packages)
                {
                    try
                    {
                        if (pkg.IsFramework || pkg.IsResourcePackage || pkg.IsOptional)
                            continue;

                        string pfn = pkg.Id?.FamilyName ?? string.Empty;
                        if (string.IsNullOrWhiteSpace(pfn))
                            continue;

                        if (IsExcludedStorePackage(pfn))
                            continue;

                        if (excludedPackageFamilyNames != null && excludedPackageFamilyNames.Contains(pfn))
                            continue;

                        string installPath = string.Empty;
                        try
                        {
                            installPath = pkg.InstalledPath ?? string.Empty;
                        }
                        catch
                        {
                            try { installPath = pkg.InstalledLocation?.Path ?? string.Empty; } catch { }
                        }

                        var appEntries = pkg.GetAppListEntries();
                        if (appEntries == null || appEntries.Count == 0)
                            continue;

                        var manifestMeta = ParseAppxManifestApps(installPath);

                        foreach (var appEntry in appEntries)
                        {
                            try
                            {
                                string aumid = appEntry.AppUserModelId ?? string.Empty;
                                if (string.IsNullOrWhiteSpace(aumid) || !seenAumids.Add(aumid))
                                    continue;

                                string displayName = appEntry.DisplayInfo?.DisplayName?.Trim() ?? string.Empty;
                                if (string.IsNullOrWhiteSpace(displayName) ||
                                    displayName.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
                                {
                                    displayName = pkg.DisplayName?.Trim() ?? string.Empty;
                                }

                                if (string.IsNullOrWhiteSpace(displayName))
                                    continue;

                                string appId = string.Empty;
                                int bangIdx = aumid.IndexOf('!');
                                if (bangIdx >= 0 && bangIdx + 1 < aumid.Length)
                                    appId = aumid.Substring(bangIdx + 1);

                                manifestMeta.TryGetValue(appId, out var appMeta);

                                string exePath = string.Empty;
                                string exeName = string.Empty;
                                if (!string.IsNullOrWhiteSpace(appMeta.Executable) &&
                                    !appMeta.Executable.Contains('$') &&
                                    appMeta.Executable.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                                {
                                    exeName = Path.GetFileName(appMeta.Executable);
                                    if (!string.IsNullOrWhiteSpace(installPath))
                                    {
                                        string candidate = Path.Combine(installPath, appMeta.Executable.Replace('/', '\\').TrimStart('\\'));
                                        if (File.Exists(candidate))
                                            exePath = candidate;
                                    }
                                }

                                // Skip WindowsTerminal when System Hardening already manages it as a system tool.
                                if (!string.IsNullOrWhiteSpace(exeName) &&
                                    exeName.Equals("WindowsTerminal.exe", StringComparison.OrdinalIgnoreCase) &&
                                    excludedWin32FileNames != null &&
                                    excludedWin32FileNames.Contains(exeName))
                                {
                                    continue;
                                }

                                string? logoPath = AppIconHelper.ResolvePackageLogoPath(installPath, appMeta.LogoRelativePath);
                                if (string.IsNullOrWhiteSpace(logoPath))
                                {
                                    try
                                    {
                                        string? pkgLogo = pkg.Logo?.LocalPath;
                                        if (!string.IsNullOrWhiteSpace(pkgLogo) && File.Exists(pkgLogo))
                                            logoPath = pkgLogo;
                                    }
                                    catch
                                    {
                                    }
                                }

                                results.Add(new StartMenuAppEntry
                                {
                                    DisplayName = displayName,
                                    ExecutablePath = exePath,
                                    ExecutableName = string.IsNullOrWhiteSpace(exeName) ? pfn : exeName,
                                    Aumid = aumid,
                                    PackageFamilyName = pfn,
                                    IconPath = logoPath ?? string.Empty,
                                    InstallPath = installPath,
                                    IsStoreApp = true,
                                    IsUtility = false,
                                    IsFromStartMenu = true,
                                    IsRunning = false
                                });
                            }
                            catch
                            {
                            }
                        }
                    }
                    catch
                    {
                    }
                }
            }
            catch
            {
            }

            return results;
        }

        private static bool IsExcludedStorePackage(string packageFamilyName)
        {
            if (packageFamilyName.StartsWith("SecureAppLocker", StringComparison.OrdinalIgnoreCase))
                return true;

            foreach (string prefix in ExcludedStorePackagePrefixes)
            {
                if (packageFamilyName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        private static Dictionary<string, (string Executable, string LogoRelativePath)> ParseAppxManifestApps(string installPath)
        {
            var result = new Dictionary<string, (string Executable, string LogoRelativePath)>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrWhiteSpace(installPath))
                return result;

            try
            {
                string manifestPath = Path.Combine(installPath, "AppxManifest.xml");
                if (!File.Exists(manifestPath))
                    return result;

                var doc = XDocument.Load(manifestPath);
                var appElements = doc.Descendants().Where(e => e.Name.LocalName == "Application");

                foreach (var appEl in appElements)
                {
                    string id = appEl.Attribute("Id")?.Value?.Trim() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(id))
                        continue;

                    string executable = appEl.Attribute("Executable")?.Value?.Trim() ?? string.Empty;
                    var visEl = appEl.Elements().FirstOrDefault(e => e.Name.LocalName == "VisualElements");
                    string logo = visEl?.Attribute("Square44x44Logo")?.Value?.Trim()
                        ?? visEl?.Attribute("Square150x150Logo")?.Value?.Trim()
                        ?? string.Empty;

                    result[id] = (executable, logo);
                }
            }
            catch
            {
            }

            return result;
        }

        private static string GetFriendlyDisplayName(string fullPath, string exeName)
        {
            try
            {
                var vi = FileVersionInfo.GetVersionInfo(fullPath);

                string? desc = vi.FileDescription?.Trim();
                if (!string.IsNullOrWhiteSpace(desc) &&
                    !desc.Equals(exeName, StringComparison.OrdinalIgnoreCase))
                {
                    return desc;
                }

                string? prod = vi.ProductName?.Trim();
                if (!string.IsNullOrWhiteSpace(prod) &&
                    !(prod.Contains("Windows", StringComparison.OrdinalIgnoreCase) &&
                      prod.Contains("Operating System", StringComparison.OrdinalIgnoreCase)))
                {
                    return prod;
                }
            }
            catch
            {
            }

            return Path.GetFileNameWithoutExtension(exeName);
        }

        private static List<StartMenuAppEntry> ScanInternal(ISet<string> excludedFileNames)
        {
            var roots = new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms),
                Environment.GetFolderPath(Environment.SpecialFolder.Programs)
            }
            .Where(p => !string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
            .Distinct(StringComparer.OrdinalIgnoreCase);

            var enumOptions = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true
            };

            var byPath = new Dictionary<string, StartMenuAppEntry>(StringComparer.OrdinalIgnoreCase);

            foreach (string root in roots)
            {
                IEnumerable<string> shortcuts;
                try
                {
                    shortcuts = Directory.EnumerateFiles(root, "*.lnk", enumOptions);
                }
                catch
                {
                    continue;
                }

                foreach (string lnkPath in shortcuts)
                {
                    string displayName = Path.GetFileNameWithoutExtension(lnkPath).Trim();
                    if (string.IsNullOrWhiteSpace(displayName))
                        continue;

                    if (!TryResolveShortcut(lnkPath, out string targetPath, out string arguments))
                        continue;

                    if (!targetPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                        continue;

                    string fileName = Path.GetFileName(targetPath);

                    if (fileName.Equals("Update.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        string? squirrelTarget = ResolveSquirrelTarget(targetPath, arguments);
                        if (string.IsNullOrEmpty(squirrelTarget))
                            continue;

                        targetPath = squirrelTarget;
                        fileName = Path.GetFileName(targetPath);
                    }

                    if (!File.Exists(targetPath))
                        continue;

                    if (IsHardExcluded(fileName, excludedFileNames))
                        continue;

                    string fullPath;
                    try
                    {
                        fullPath = Path.GetFullPath(targetPath);
                    }
                    catch
                    {
                        continue;
                    }

                    bool isUtility = IsUtilityEntry(displayName, fileName);

                    if (byPath.TryGetValue(fullPath, out var existing))
                    {
                        if (existing.IsUtility && !isUtility)
                        {
                            existing.DisplayName = displayName;
                            existing.IsUtility = false;
                        }
                        else if (existing.IsUtility == isUtility && displayName.Length < existing.DisplayName.Length)
                        {
                            existing.DisplayName = displayName;
                        }
                    }
                    else
                    {
                        byPath[fullPath] = new StartMenuAppEntry
                        {
                            DisplayName = displayName,
                            ExecutablePath = fullPath,
                            ExecutableName = fileName,
                            IsUtility = isUtility
                        };
                    }
                }
            }

            return byPath.Values
            .OrderBy(x => x.IsUtility)
            .ThenBy(x => x.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        }

        private static bool IsHardExcluded(string fileName, ISet<string> excludedFileNames)
        {
            if (CriticalSystemProcesses.IsCritical(fileName))
                return true;

            if (HardExcludedExecutables.Contains(fileName))
                return true;

            return excludedFileNames.Contains(fileName);
        }

        private static bool IsUtilityEntry(string displayName, string fileName)
        {
            if (UtilityExecutables.Contains(fileName))
                return true;

            if (fileName.StartsWith("unins", StringComparison.OrdinalIgnoreCase))
                return true;

            if (displayName.StartsWith("Uninstall ", StringComparison.OrdinalIgnoreCase) ||
                displayName.StartsWith("Remove ", StringComparison.OrdinalIgnoreCase))
                return true;

            return false;
        }

        private static bool TryResolveShortcut(string lnkPath, out string targetPath, out string arguments)
        {
            targetPath = string.Empty;
            arguments = string.Empty;

            if (TryResolveMsiShortcut(lnkPath, out string msiTarget))
            {
                targetPath = msiTarget;
                return true;
            }

            object? linkObj = null;
            try
            {
                linkObj = new ShellLink();
                var link = (IShellLinkW)linkObj;
                var persistFile = (IPersistFile)linkObj;

                persistFile.Load(lnkPath, 0);

                var pathBuilder = new StringBuilder(MaxPath);
                int hr = link.GetPath(pathBuilder, pathBuilder.Capacity, IntPtr.Zero, 0);
                string resolved = hr == 0 ? Environment.ExpandEnvironmentVariables(pathBuilder.ToString().Trim()) : string.Empty;

                if (string.IsNullOrWhiteSpace(resolved) || !File.Exists(resolved))
                {
                    pathBuilder.Clear();
                    if (link.GetPath(pathBuilder, pathBuilder.Capacity, IntPtr.Zero, SlgpRawPath) == 0)
                    {
                        string rawResolved = Environment.ExpandEnvironmentVariables(pathBuilder.ToString().Trim());
                        if (!string.IsNullOrWhiteSpace(rawResolved))
                            resolved = rawResolved;
                    }
                }

                if (string.IsNullOrWhiteSpace(resolved))
                    return false;

                var argsBuilder = new StringBuilder(MaxPath);
                if (link.GetArguments(argsBuilder, argsBuilder.Capacity) == 0)
                    arguments = argsBuilder.ToString().Trim();

                targetPath = resolved;
                return true;
            }
            catch
            {
                return false;
            }
            finally
            {
                if (linkObj != null && Marshal.IsComObject(linkObj))
                    Marshal.FinalReleaseComObject(linkObj);
            }
        }

        private static bool TryResolveMsiShortcut(string lnkPath, out string targetPath)
        {
            targetPath = string.Empty;
            try
            {
                var productCode = new StringBuilder(39);
                var featureId = new StringBuilder(39);
                var componentCode = new StringBuilder(39);

                if (MsiGetShortcutTargetW(lnkPath, productCode, featureId, componentCode) != 0)
                    return false;

                var pathBuf = new StringBuilder(MaxPath);
                int pathLen = pathBuf.Capacity;
                int state = MsiGetComponentPathW(productCode.ToString(), componentCode.ToString(), pathBuf, ref pathLen);

                if (state == InstallStateLocal || state == InstallStateSource)
                {
                    string candidate = pathBuf.ToString().Trim();
                    if (candidate.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(candidate))
                    {
                        targetPath = candidate;
                        return true;
                    }
                }
            }
            catch
            {
            }

            return false;
        }

        private static string? ResolveSquirrelTarget(string updateExePath, string arguments)
        {
            if (string.IsNullOrWhiteSpace(arguments))
                return null;

            int idx = arguments.IndexOf("--processStart", StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
                return null;

            int pos = idx + "--processStart".Length;
            while (pos < arguments.Length && (arguments[pos] == ' ' || arguments[pos] == '='))
                pos++;

            if (pos >= arguments.Length)
                return null;

            string exeToken;
            if (arguments[pos] == '"')
            {
                pos++;
                int endQuote = arguments.IndexOf('"', pos);
                if (endQuote < 0)
                    return null;
                exeToken = arguments.Substring(pos, endQuote - pos);
            }
            else
            {
                int endSpace = arguments.IndexOf(' ', pos);
                exeToken = endSpace < 0 ? arguments.Substring(pos) : arguments.Substring(pos, endSpace - pos);
            }

            string exeFileName = Path.GetFileName(exeToken.Trim());
            if (!exeFileName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                exeFileName.Equals("Update.exe", StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }

            string? baseDir = Path.GetDirectoryName(updateExePath);
            if (string.IsNullOrEmpty(baseDir) || !Directory.Exists(baseDir))
                return null;

            try
            {
                var appDirs = Directory.EnumerateDirectories(baseDir, "app-*")
                .Select(dir => new
                {
                    DirPath = dir,
                    AppVersion = TryParseAppVersion(Path.GetFileName(dir)),
                        LastWrite = Directory.GetLastWriteTimeUtc(dir)
                })
                .OrderByDescending(x => x.AppVersion)
                .ThenByDescending(x => x.LastWrite);

                foreach (var dir in appDirs)
                {
                    string candidate = Path.Combine(dir.DirPath, exeFileName);
                    if (File.Exists(candidate))
                        return candidate;
                }

                string directCandidate = Path.Combine(baseDir, exeFileName);
                if (File.Exists(directCandidate))
                    return directCandidate;
            }
            catch
            {
            }

            return null;
        }

        private static Version? TryParseAppVersion(string folderName)
        {
            if (folderName.Length <= 4)
                return null;

            string raw = folderName.Substring(4);
            int suffixIdx = raw.IndexOf('-');
            if (suffixIdx > 0)
                raw = raw.Substring(0, suffixIdx);

            return Version.TryParse(raw, out var version) ? version : null;
        }

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("msi.dll", CharSet = CharSet.Unicode)]
        private static extern uint MsiGetShortcutTargetW(
            string szShortcutTarget,
            StringBuilder szProductCode,
            StringBuilder szFeatureId,
            StringBuilder szComponentCode);

        [DllImport("msi.dll", CharSet = CharSet.Unicode)]
        private static extern int MsiGetComponentPathW(
            string szProduct,
            string szComponent,
            StringBuilder lpPathBuf,
            ref int pcchBuf);

        [ComImport]
        [Guid("00021401-0000-0000-C000-000000000046")]
        private class ShellLink
        {
        }

        [ComImport]
        [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        [Guid("000214F9-0000-0000-C000-000000000046")]
        private interface IShellLinkW
        {
            [PreserveSig]
            int GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszFile, int cchMaxPath, IntPtr pfd, uint fFlags);
            [PreserveSig]
            int GetIDList(out IntPtr ppidl);
            [PreserveSig]
            int SetIDList(IntPtr pidl);
            [PreserveSig]
            int GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszName, int cchMaxName);
            [PreserveSig]
            int SetDescription([MarshalAs(UnmanagedType.LPWStr)] string pszName);
            [PreserveSig]
            int GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszDir, int cchMaxPath);
            [PreserveSig]
            int SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string pszDir);
            [PreserveSig]
            int GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszArgs, int cchMaxPath);
            [PreserveSig]
            int SetArguments([MarshalAs(UnmanagedType.LPWStr)] string pszArgs);
            [PreserveSig]
            int GetHotkey(out short pwHotkey);
            [PreserveSig]
            int SetHotkey(short wHotkey);
            [PreserveSig]
            int GetShowCmd(out int piShowCmd);
            [PreserveSig]
            int SetShowCmd(int iShowCmd);
            [PreserveSig]
            int GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder pszIconPath, int cchIconPath, out int piIcon);
            [PreserveSig]
            int SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string pszIconPath, int iIcon);
            [PreserveSig]
            int SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string pszPathRel, uint dwReserved);
            [PreserveSig]
            int Resolve(IntPtr hwnd, uint fFlags);
            [PreserveSig]
            int SetPath([MarshalAs(UnmanagedType.LPWStr)] string pszFile);
        }
    }
}
