using System;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Threading;
using System.Text.RegularExpressions;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Controls.Primitives;
using Microsoft.UI.Text;
using Microsoft.UI.Windowing;
using Windows.Graphics;
using WinRT.Interop;
using SecureAppLocker.Core;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Runtime.InteropServices;
using System.Reflection;

namespace SecureAppLocker.Manager
{
    public sealed partial class MainWindow : Window
    {
        private LockerConfig _config = new LockerConfig();
        private readonly DispatcherTimer _pauseTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        private string? _latestReleaseUrl;
        private bool _isCheckingUpdates;
        private UpdateCheckResult? _lastUpdateResult;
        private bool _isPopulatingLanguages;
        private bool _isPopulatingLockPolicies;
        private bool _isPopulatingLogRetention;
        private string _currentPageTag = "Apps";

        private sealed record PolicyOptionItem(string Value, string Label);
        private sealed record RetentionOptionItem(int Days, string Label);
        public ObservableCollection<AppLockRule> AppsList { get; set; } = new ObservableCollection<AppLockRule>();
        public ObservableCollection<AppLockListItem> FilteredAppsList { get; } = new ObservableCollection<AppLockListItem>();
        public ObservableCollection<AppLockRule> SystemAppsList { get; set; } = new ObservableCollection<AppLockRule>();
        public ObservableCollection<AppLockListItem> SystemAppItems { get; } = new ObservableCollection<AppLockListItem>();
        private readonly Dictionary<AppLockRule, AppLockListItem> _appItemMap = new();
        private Dictionary<string, string>? _startMenuPathCache;
        private List<StartMenuAppEntry>? _storeAppsCache;
        public ObservableCollection<AuditLogEntry> AuditLogs { get; set; } = new ObservableCollection<AuditLogEntry>();
        public ObservableCollection<string> TrustedParentsList { get; set; } = new ObservableCollection<string>();
        public ObservableCollection<TrustedCommandRule> TrustedCommandsList { get; set; } = new ObservableCollection<TrustedCommandRule>();
        public ObservableCollection<UsbKeyRule> UsbKeysList { get; set; } = new ObservableCollection<UsbKeyRule>();

        private readonly AppLockRule[] _systemTools = new AppLockRule[]
        {
            // Command Line & Terminals
            new AppLockRule { Name = "cmd.exe", OriginalFileName = "Cmd.Exe", IsEnabled = true },
            new AppLockRule { Name = "powershell.exe", OriginalFileName = "PowerShell.EXE", IsEnabled = true },
            new AppLockRule { Name = "pwsh.exe", OriginalFileName = "pwsh.dll", IsEnabled = true }, // PowerShell Core
            new AppLockRule { Name = "WindowsTerminal.exe", OriginalFileName = "WindowsTerminal.exe", IsEnabled = true },
            new AppLockRule { Name = "wt.exe", OriginalFileName = "wt.exe", IsEnabled = true }, // Windows Terminal Alias
            
            // Scripting Engines
            new AppLockRule { Name = "wscript.exe", OriginalFileName = "wscript.exe", IsEnabled = true },
            new AppLockRule { Name = "cscript.exe", OriginalFileName = "cscript.exe", IsEnabled = true },
            
            // System Management & Registry
            new AppLockRule { Name = "mmc.exe", OriginalFileName = "mmc.exe", IsEnabled = true },
            new AppLockRule { Name = "net.exe", OriginalFileName = "net.exe", IsEnabled = true },
            new AppLockRule { Name = "wmic.exe", OriginalFileName = "wmic.exe", IsEnabled = true }, // Legacy Support
            new AppLockRule { Name = "msconfig.exe", OriginalFileName = "msconfig.exe", IsEnabled = true },
            new AppLockRule { Name = "regedit.exe", OriginalFileName = "regedit.exe", IsEnabled = true },
            new AppLockRule { Name = "taskmgr.exe", OriginalFileName = "Taskmgr.exe", IsEnabled = true }
        };

        private const string PasswordRegex = @"^[\x21-\x7E]+$";

        public MainWindow()
        {
            this.InitializeComponent();
            Loc.RegisterRoot(this.Content);

            // Taskbar Icon Injection
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
            Microsoft.UI.WindowId windowId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(hwnd);
            Microsoft.UI.Windowing.AppWindow appWindow = Microsoft.UI.Windowing.AppWindow.GetFromWindowId(windowId);
            appWindow.SetIcon("Assets\\logo.ico");

            this.SystemBackdrop = new Microsoft.UI.Xaml.Media.MicaBackdrop();
            AppsListView.ItemsSource = FilteredAppsList;
            MainNavView.SelectedItem = NavAppsItem;
            ApplyNavigationIcons();
            
            CustomizeWindowStructure();

            _pauseTimer.Tick += PauseTimer_Tick;
            LocalizationManager.LanguageChanged += OnLanguageChanged;
            this.Closed += (s, e) => { _pauseTimer.Stop(); Environment.Exit(0); };
            _ = Task.Run(StartActivationPipeServerAsync);

            LoadConfiguration();
            this.Title = LocalizationManager.T("Window.Title", "SecureAppLocker Manager");
            UpdateAppsSearchLocalization();
            UpdatePageTitle();
            LoadAboutInfo();
            RefreshUpdateStatusText();

            if (this.Content is FrameworkElement rootElement)
            {
                rootElement.Loaded += MainWindow_Loaded;
            }
        }

        private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
        {
            if (this.Content is FrameworkElement rootElement)
            {
                rootElement.Loaded -= MainWindow_Loaded;
            }

            while (true)
            {
                var passwordBox = new PasswordBox { PlaceholderText = LocalizationManager.T("Auth.PasswordPlaceholder", "Enter Master Password") };
                var errorTextBlock = new TextBlock
                {
                    Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red),
                    Visibility = Visibility.Collapsed,
                    Margin = new Thickness(0, 8, 0, 0),
                    TextWrapping = TextWrapping.Wrap
                };
                var stackPanel = new StackPanel { Children = { passwordBox, errorTextBlock } };

                var dialog = new ContentDialog
                {
                    Title = LocalizationManager.T("Auth.Title", "Authentication Required"),
                    Content = stackPanel,
                    PrimaryButtonText = LocalizationManager.T("Auth.Login", "Login"),
                    SecondaryButtonText = LocalizationManager.T("Auth.Recover", "Recover"),
                    CloseButtonText = LocalizationManager.T("Common.Cancel", "Cancel"),
                    DefaultButton = ContentDialogButton.Primary,
                    XamlRoot = this.Content.XamlRoot
                };

                DateTime? dialogLockoutUntilUtc = null;
                var lockoutTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };

                void UpdateDialogLockoutUi()
                {
                    if (!dialogLockoutUntilUtc.HasValue || DateTime.UtcNow >= dialogLockoutUntilUtc.Value)
                    {
                        dialogLockoutUntilUtc = null;
                        lockoutTimer.Stop();
                        passwordBox.IsEnabled = true;
                        dialog.IsPrimaryButtonEnabled = true;
                        errorTextBlock.Visibility = Visibility.Collapsed;
                        return;
                    }

                    TimeSpan rem = dialogLockoutUntilUtc.Value - DateTime.UtcNow;
                    string formatted = rem.TotalHours >= 1
                        ? $"{(int)rem.TotalHours}:{rem.Minutes:D2}:{rem.Seconds:D2}"
                        : $"{(int)rem.TotalMinutes:D2}:{rem.Seconds:D2}";
                    passwordBox.IsEnabled = false;
                    dialog.IsPrimaryButtonEnabled = false;
                    errorTextBlock.Text = LocalizationManager.F("Auth.LockedOutCountdown", "Too many failed attempts. Try again in {0}.", formatted);
                    errorTextBlock.Visibility = Visibility.Visible;
                }

                void StartDialogLockout(int seconds)
                {
                    dialogLockoutUntilUtc = DateTime.UtcNow.AddSeconds(seconds);
                    passwordBox.Password = string.Empty;
                    UpdateDialogLockoutUi();
                    if (!lockoutTimer.IsEnabled)
                        lockoutTimer.Start();
                }

                lockoutTimer.Tick += (_, _) => UpdateDialogLockoutUi();

                string? statusReply = await SendCommandPipeRequestAsync("GET_LOCKOUT_STATUS");
                if (statusReply != null && statusReply.StartsWith("LOCKOUT_SEC=", StringComparison.OrdinalIgnoreCase) &&
                    int.TryParse(statusReply.Substring("LOCKOUT_SEC=".Length), out int initialLockoutSec) && initialLockoutSec > 0)
                {
                    StartDialogLockout(initialLockoutSec);
                }

                bool isAuthenticated = false;
                dialog.Closing += async (s, args) =>
                {
                    if (args.Result == ContentDialogResult.Primary && !isAuthenticated)
                    {
                        var deferral = args.GetDeferral();
                        try
                        {
                            if (dialogLockoutUntilUtc.HasValue && DateTime.UtcNow < dialogLockoutUntilUtc.Value)
                            {
                                args.Cancel = true;
                                return;
                            }

                            string enteredPassword = passwordBox.Password;
                            passwordBox.IsEnabled = false;
                            dialog.IsPrimaryButtonEnabled = false;

                            string? reply = await SendCommandPipeRequestAsync($"VERIFY_MASTER|{enteredPassword}");

                            if (reply == "SUCCESS")
                            {
                                isAuthenticated = true;
                            }
                            else if (reply != null && reply.StartsWith("LOCKED_OUT|", StringComparison.Ordinal) &&
                                int.TryParse(reply.Substring("LOCKED_OUT|".Length), out int lockoutSec) && lockoutSec > 0)
                            {
                                args.Cancel = true;
                                StartDialogLockout(lockoutSec);
                            }
                            else if (reply != null && reply.StartsWith("INVALID|", StringComparison.Ordinal) &&
                                int.TryParse(reply.Substring("INVALID|".Length), out int remaining) && remaining > 0)
                            {
                                args.Cancel = true;
                                passwordBox.IsEnabled = true;
                                dialog.IsPrimaryButtonEnabled = true;
                                passwordBox.Password = string.Empty;
                                errorTextBlock.Text = LocalizationManager.F("Auth.InvalidPasswordRemaining", "Invalid master password ({0} attempts left).", remaining);
                                errorTextBlock.Visibility = Visibility.Visible;
                            }
                            else if (reply == "INVALID")
                            {
                                args.Cancel = true;
                                passwordBox.IsEnabled = true;
                                dialog.IsPrimaryButtonEnabled = true;
                                passwordBox.Password = string.Empty;
                                errorTextBlock.Text = LocalizationManager.T("Auth.InvalidPassword", "Invalid master password. Please try again.");
                                errorTextBlock.Visibility = Visibility.Visible;
                            }
                            else
                            {
                                if (VerifyDPAPIPassword(enteredPassword, _config.MasterPasswordHash))
                                {
                                    isAuthenticated = true;
                                }
                                else
                                {
                                    args.Cancel = true;
                                    passwordBox.IsEnabled = true;
                                    dialog.IsPrimaryButtonEnabled = true;
                                    passwordBox.Password = string.Empty;
                                    errorTextBlock.Text = LocalizationManager.T("Auth.InvalidPassword", "Invalid master password. Please try again.");
                                    errorTextBlock.Visibility = Visibility.Visible;
                                }
                            }
                        }
                        finally
                        {
                            deferral.Complete();
                        }
                    }
                };

                var result = await dialog.ShowAsync();
                lockoutTimer.Stop();

                if (isAuthenticated)
                {
                    MainRootGrid.Visibility = Visibility.Visible;
                    _ = CheckForUpdatesAsync(silent: true);
                    return;
                }
                else if (result == ContentDialogResult.Secondary)
                {
                    bool recovered = await ShowRecoveryDialogAsync();
                    if (recovered)
                    {
                        MainRootGrid.Visibility = Visibility.Visible;
                        _ = CheckForUpdatesAsync(silent: true);
                        return;
                    }
                }
                else
                {
                    Application.Current.Exit();
                    return;
                }
            }
        }

        private async Task<bool> ShowRecoveryDialogAsync()
        {
            var recoveryCodeBox = new TextBox { PlaceholderText = LocalizationManager.T("Recovery.KeyPlaceholder", "Enter Recovery Key (SAL-XXXX...)"), Margin = new Thickness(0, 0, 0, 8) };
            var newPasswordBox = new PasswordBox { PlaceholderText = LocalizationManager.T("Recovery.NewPasswordPlaceholder", "Enter New Master Password"), Margin = new Thickness(0, 0, 0, 8) };
            var confirmPasswordBox = new PasswordBox { PlaceholderText = LocalizationManager.T("Recovery.ConfirmPasswordPlaceholder", "Confirm New Master Password") };
            var errorTextBlock = new TextBlock { Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red), Visibility = Visibility.Collapsed, Margin = new Thickness(0, 8, 0, 0) };
            var stackPanel = new StackPanel { Children = { recoveryCodeBox, newPasswordBox, confirmPasswordBox, errorTextBlock } };

            var dialog = new ContentDialog
            {
                Title = LocalizationManager.T("Recovery.Title", "Offline Master Password Recovery"),
                Content = stackPanel,
                PrimaryButtonText = LocalizationManager.T("Recovery.ResetButton", "Reset Password"),
                CloseButtonText = LocalizationManager.T("Recovery.BackToLogin", "Back to Login"),
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = this.Content.XamlRoot
            };

            bool isRecovered = false;
            dialog.Closing += async (s, args) =>
            {
                if (args.Result == ContentDialogResult.Primary && !isRecovered)
                {
                    var deferral = args.GetDeferral();
                    args.Cancel = true;

                    if (string.IsNullOrEmpty(_config.EncryptedRecoveryCode))
                    {
                        errorTextBlock.Text = LocalizationManager.T("Recovery.NoKeyGenerated", "No recovery key was ever generated.");
                        errorTextBlock.Visibility = Visibility.Visible;
                        deferral.Complete();
                        return;
                    }

                    if (!VerifyDPAPIPassword(recoveryCodeBox.Text.Trim(), _config.EncryptedRecoveryCode))
                    {
                        errorTextBlock.Text = LocalizationManager.T("Recovery.InvalidKey", "Invalid recovery key. Please check and try again.");
                        errorTextBlock.Visibility = Visibility.Visible;
                        deferral.Complete();
                        return;
                    }

                    if (string.IsNullOrEmpty(newPasswordBox.Password) || newPasswordBox.Password != confirmPasswordBox.Password)
                    {
                        errorTextBlock.Text = LocalizationManager.T("Recovery.PasswordMismatch", "New passwords do not match or are empty.");
                        errorTextBlock.Visibility = Visibility.Visible;
                        deferral.Complete();
                        return;
                    }

                    var tempConfig = ConfigManager.LoadConfig();
                    tempConfig.TimeoutMinutes = _config.TimeoutMinutes;
                    tempConfig.PollingIntervalMs = _config.PollingIntervalMs;
                    tempConfig.UnlockMode = _config.UnlockMode;
                    tempConfig.IsActive = _config.IsActive;
                    tempConfig.EnableLogging = _config.EnableLogging;
                    tempConfig.AutoUnlockOnMatch = _config.AutoUnlockOnMatch;
                    tempConfig.Language = _config.Language;
                    tempConfig.EnableFailedAttemptLockout = _config.EnableFailedAttemptLockout;
                    tempConfig.MaxFailedAttempts = _config.MaxFailedAttempts;
                    tempConfig.LockoutDurationMinutes = _config.LockoutDurationMinutes;
                    tempConfig.ShowMaskedNotificationAlerts = _config.ShowMaskedNotificationAlerts;
                    tempConfig.LockModeGuideDismissed = _config.LockModeGuideDismissed;
                    tempConfig.LockNowPolicy = StrictLockPolicy.Normalize(_config.LockNowPolicy);
                    tempConfig.SessionLockPolicy = StrictLockPolicy.Normalize(_config.SessionLockPolicy);
                    tempConfig.UsbRemovalPolicy = StrictLockPolicy.Normalize(_config.UsbRemovalPolicy);
                    tempConfig.LogRetentionDays = LogRetentionPolicy.Normalize(_config.LogRetentionDays);
                    tempConfig.ProtectedApps = _config.ProtectedApps.ToList();
                    tempConfig.TrustedParents = _config.TrustedParents.ToList();
                    tempConfig.TrustedCommands = _config.TrustedCommands.ToList();

                    tempConfig.MasterPasswordHash = HashDPAPIPassword(newPasswordBox.Password);

                    bool success = await ConfigManager.SaveConfigViaIPCAsync(tempConfig);
                    if (success)
                    {
                        _config = tempConfig;
                        isRecovered = true;
                        dialog.Hide();
                    }
                    else
                    {
                        errorTextBlock.Text = LocalizationManager.T("Common.SaveIpcFailed", "Failed to save configuration via IPC.");
                        errorTextBlock.Visibility = Visibility.Visible;
                    }
                    deferral.Complete();
                }
            };

            await dialog.ShowAsync();
            if (isRecovered)
            {
                ShowSuccess(LocalizationManager.T("Recovery.Success", "Master Password reset successfully via Recovery Key."));
            }
            return isRecovered;
        }

        private void CustomizeWindowStructure()
        {
            IntPtr hWnd = WindowNative.GetWindowHandle(this);
            WindowId wndId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(hWnd);
            AppWindow appWindow = AppWindow.GetFromWindowId(wndId);

            int width = 920;
            int height = 660;

            if (appWindow.Presenter is OverlappedPresenter presenter)
            {
                presenter.PreferredMinimumWidth = 540;
                presenter.PreferredMinimumHeight = 480;
            }

            var displayArea = Microsoft.UI.Windowing.DisplayArea.GetFromWindowId(wndId, Microsoft.UI.Windowing.DisplayAreaFallback.Primary);
            if (displayArea != null)
            {
                int x = (displayArea.WorkArea.Width - width) / 2;
                int y = (displayArea.WorkArea.Height - height) / 2;
                appWindow.MoveAndResize(new RectInt32(x, y, width, height));
            }
            else
            {
                appWindow.Resize(new SizeInt32 { Width = width, Height = height });
            }

            if (AppWindowTitleBar.IsCustomizationSupported())
            {
                var titleBar = appWindow.TitleBar;
                titleBar.ExtendsContentIntoTitleBar = true;
                titleBar.ButtonBackgroundColor = Microsoft.UI.Colors.Transparent;
                titleBar.ButtonInactiveBackgroundColor = Microsoft.UI.Colors.Transparent;
                this.SetTitleBar(AppTitleBar);
            }
        }

        private void LoadConfiguration()
        {
            _config = ConfigManager.LoadConfig();
            LocalizationManager.LoadLanguage(_config.Language);
            PopulateLanguagesComboBox();

            if (DeactivateSwitch != null)
            {
                DeactivateSwitch.Toggled -= DeactivateSwitch_Toggled;
                DeactivateSwitch.IsOn = _config.IsActive;
                DeactivateSwitch.Toggled += DeactivateSwitch_Toggled;
            }
            if (EnableLoggingSwitch != null)
            {
                EnableLoggingSwitch.Toggled -= EnableLoggingSwitch_Toggled;
                EnableLoggingSwitch.IsOn = _config.EnableLogging;
                EnableLoggingSwitch.Toggled += EnableLoggingSwitch_Toggled;
            }
            if (AutoUnlockSwitch != null)
            {
                AutoUnlockSwitch.Toggled -= AutoUnlockSwitch_Toggled;
                AutoUnlockSwitch.IsOn = _config.AutoUnlockOnMatch;
                AutoUnlockSwitch.Toggled += AutoUnlockSwitch_Toggled;
            }
            if (MaskedAlertsSwitch != null)
            {
                MaskedAlertsSwitch.Toggled -= MaskedAlertsSwitch_Toggled;
                MaskedAlertsSwitch.IsOn = _config.ShowMaskedNotificationAlerts;
                MaskedAlertsSwitch.Toggled += MaskedAlertsSwitch_Toggled;
            }
            if (LockModeGuideInfoBar != null)
            {
                LockModeGuideInfoBar.IsOpen = !_config.LockModeGuideDismissed;
            }
            if (LockoutSwitch != null)
            {
                LockoutSwitch.Toggled -= LockoutSwitch_Toggled;
                LockoutSwitch.IsOn = _config.EnableFailedAttemptLockout;
                LockoutSwitch.Toggled += LockoutSwitch_Toggled;
            }
            if (LockoutSettingsContainer != null)
            {
                LockoutSettingsContainer.Visibility = _config.EnableFailedAttemptLockout ? Visibility.Visible : Visibility.Collapsed;
            }
            if (MaxFailedAttemptsBox != null)
            {
                MaxFailedAttemptsBox.Value = Math.Clamp(_config.MaxFailedAttempts, 3, 20);
            }
            if (LockoutDurationBox != null)
            {
                LockoutDurationBox.Value = Math.Clamp(_config.LockoutDurationMinutes, 1, 60);
            }

            _config.LockNowPolicy = StrictLockPolicy.Normalize(_config.LockNowPolicy);
            _config.SessionLockPolicy = StrictLockPolicy.Normalize(_config.SessionLockPolicy);
            _config.UsbRemovalPolicy = StrictLockPolicy.Normalize(_config.UsbRemovalPolicy);
            _config.LogRetentionDays = LogRetentionPolicy.Normalize(_config.LogRetentionDays);
            PopulateLockPolicyComboBoxes();
            PopulateLogRetentionComboBox();

            if (_config.PausedUntilUtc.HasValue && DateTime.UtcNow >= _config.PausedUntilUtc.Value)
            {
                _config.PausedUntilUtc = null;
            }
            UpdatePauseUiState();

            AppsList.Clear();
            SystemAppsList.Clear();
            _appItemMap.Clear();

            foreach (var app in _config.ProtectedApps)
            {
                if (_systemTools.Any(st => st.Name.Equals(app.Name, StringComparison.OrdinalIgnoreCase)))
                    SystemAppsList.Add(app);
                else
                    AppsList.Add(app);
            }

            RebuildSystemAppItems();
            RefreshFilteredAppsList();
            _ = ResolveAndLoadAppIconsAsync(AppsList.Concat(SystemAppsList).ToList());

            TrustedParentsList.Clear();
            foreach (var p in _config.TrustedParents) TrustedParentsList.Add(p);

            TrustedCommandsList.Clear();
            foreach (var c in _config.TrustedCommands) TrustedCommandsList.Add(c);

            UsbKeysList.Clear();
            foreach (var k in _config.UsbKeys) UsbKeysList.Add(k);
            if (UsbKeysListView != null)
            {
                UsbKeysListView.Visibility = UsbKeysList.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            }
            RefreshUsbStatusAsync();

            if (HardeningSwitch != null)
            {
                bool allLocked = _systemTools.All(tool =>
                _config.ProtectedApps.Any(app => app.Name.Equals(tool.Name, StringComparison.OrdinalIgnoreCase)));

                HardeningSwitch.Toggled -= HardeningSwitch_Toggled;
                HardeningSwitch.IsOn = allLocked;

                if (SystemToolsContainer != null)
                    SystemToolsContainer.Visibility = allLocked ? Visibility.Visible : Visibility.Collapsed;

                HardeningSwitch.Toggled += HardeningSwitch_Toggled;
            }

            if (_config.UnlockMode == "Global")
                UnlockModeRadioButtons.SelectedIndex = 1;
            else
                UnlockModeRadioButtons.SelectedIndex = 0;

            TimeoutNumberBox.Value = _config.TimeoutMinutes >= 0 ? _config.TimeoutMinutes : 5;
            PollingIntervalBox.Value = _config.PollingIntervalMs > 0 ? _config.PollingIntervalMs : 300;

            bool isDefaultPassword = VerifyDPAPIPassword("1234", _config.MasterPasswordHash);
            if (isDefaultPassword)
            {
                OldPasswordBox.Visibility = Visibility.Collapsed;
                ShowInfo(LocalizationManager.T("Password.FirstTimeSetup", "First time setup: Please set a new Master Password."));
            }
            else
            {
                OldPasswordBox.Visibility = Visibility.Visible;
            }
        }

        private bool IsMatchWithWildcard(string pattern, string target)
        {
            if (string.IsNullOrWhiteSpace(pattern) || string.IsNullOrWhiteSpace(target)) return false;

            if (!pattern.Contains('*'))
            {
                return target.Equals(pattern, StringComparison.OrdinalIgnoreCase);
            }

            try
            {
                string regexPattern = "^" + Regex.Escape(pattern).Replace("\\*", ".*") + "$";
                return Regex.IsMatch(target, regexPattern, RegexOptions.IgnoreCase);
            }
            catch
            {
                return false;
            }
        }

        private void LoadAuditLogs()
        {
            AuditLogs.Clear();
            try
            {
                string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                string auditFile = System.IO.Path.Combine(programData, "SecureAppLocker", "AuditLog.json");
                if (System.IO.File.Exists(auditFile))
                {
                    string json = System.IO.File.ReadAllText(auditFile);
                    var logs = System.Text.Json.JsonSerializer.Deserialize<System.Collections.Generic.List<AuditLogEntry>>(json, ConfigManager.JsonOptions);
                    if (logs != null)
                    {
                        var filteredLogs = logs.Where(l =>
                        !_config.TrustedParents.Any(tp => IsMatchWithWildcard(tp, l.ParentProcess)) &&
                        !_config.TrustedCommands.Any(tc =>
                        (string.IsNullOrWhiteSpace(tc.ParentProcess) || IsMatchWithWildcard(tc.ParentProcess, l.ParentProcess)) &&
                        (!string.IsNullOrWhiteSpace(tc.CommandSnippet) && l.CommandLine.Contains(tc.CommandSnippet, StringComparison.OrdinalIgnoreCase)))
                        ).ToList();

                        var uniqueLogs = filteredLogs
                        .GroupBy(l => new { l.AppKey, l.ParentProcess, l.CommandLine })
                        .Select(g => g.OrderByDescending(x => x.Timestamp).First())
                        .OrderByDescending(l => l.Timestamp)
                        .ToList();

                        foreach (var log in uniqueLogs)
                        {
                            AuditLogs.Add(log);
                        }
                        
                        var listToSave = AuditLogs.ToList();
                        System.IO.File.WriteAllText(auditFile, System.Text.Json.JsonSerializer.Serialize(listToSave, ConfigManager.JsonOptions));
                    }
                }
            }
            catch { }
        }

        private void SaveAuditLogs()
        {
            try
            {
                string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                string auditFile = System.IO.Path.Combine(programData, "SecureAppLocker", "AuditLog.json");
                var listToSave = AuditLogs.ToList();
                System.IO.File.WriteAllText(auditFile, System.Text.Json.JsonSerializer.Serialize(listToSave, ConfigManager.JsonOptions));
            }
            catch { }
        }

        private void ClearAuditLogs_Click(object sender, RoutedEventArgs e)
        {
            AuditLogs.Clear();
            SaveAuditLogs();
            ShowInfo(LocalizationManager.T("Audit.Cleared", "All audit logs cleared successfully."));
        }

        private void IgnoreLog_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is AuditLogEntry logEntry)
            {
                AuditLogs.Remove(logEntry);
                SaveAuditLogs();
            }
        }

        private async void TrustParent_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is string parentProcess)
            {
                var textBox = new TextBox 
                { 
                    Text = parentProcess, 
                    Margin = new Thickness(0, 0, 0, 8) 
                };

                var stackPanel = new StackPanel { Spacing = 8 };
                stackPanel.Children.Add(new TextBlock { Text = LocalizationManager.T("Audit.TrustParentLabel", "Parent Process Name (Supports * wildcard):"), FontWeight = FontWeights.SemiBold });
                stackPanel.Children.Add(new TextBlock 
                { 
                    Text = LocalizationManager.T("Audit.TrustParentHint", "You can use the '*' wildcard to trust changing version numbers (e.g., 'VSCodeUserSetup-*.tmp')."), 
                    TextWrapping = TextWrapping.Wrap,
                    Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Gray),
                    FontSize = 12
                });
                stackPanel.Children.Add(textBox);

                var dialog = new ContentDialog
                {
                    Title = LocalizationManager.T("Audit.TrustParentTitle", "Trust Parent Process"),
                    Content = stackPanel,
                    PrimaryButtonText = LocalizationManager.T("Audit.TrustParent", "Trust Parent"),
                    CloseButtonText = LocalizationManager.T("Common.Cancel", "Cancel"),
                    DefaultButton = ContentDialogButton.Primary,
                    XamlRoot = this.Content.XamlRoot
                };

                var result = await dialog.ShowAsync();
                if (result == ContentDialogResult.Primary)
                {
                    string editedParent = textBox.Text.Trim();
                    if (!string.IsNullOrWhiteSpace(editedParent) && !_config.TrustedParents.Contains(editedParent, StringComparer.OrdinalIgnoreCase))
                    {
                        _config.TrustedParents.Add(editedParent);
                        TrustedParentsList.Add(editedParent);

                        var toRemove = AuditLogs.Where(l => IsMatchWithWildcard(editedParent, l.ParentProcess)).ToList();
                        foreach (var item in toRemove)
                        {
                            AuditLogs.Remove(item);
                        }
                        SaveAuditLogs();

                        await SaveConfigAndNotifyAsync(LocalizationManager.F("Audit.ParentAdded", "'{0}' added to trusted parents.", editedParent));
                    }
                    else if (_config.TrustedParents.Contains(editedParent, StringComparer.OrdinalIgnoreCase))
                    {
                        ShowInfo(LocalizationManager.F("Audit.ParentAlreadyTrusted", "'{0}' is already trusted.", editedParent));
                    }
                }
            }
        }

        private async void UntrustParent_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is string parentProcess)
            {
                var item = _config.TrustedParents.FirstOrDefault(x => x.Equals(parentProcess, StringComparison.OrdinalIgnoreCase));
                if (item != null)
                {
                    _config.TrustedParents.Remove(item);
                }
                
                var uiItem = TrustedParentsList.FirstOrDefault(x => x.Equals(parentProcess, StringComparison.OrdinalIgnoreCase));
                if (uiItem != null)
                {
                    TrustedParentsList.Remove(uiItem);
                }

                await SaveConfigAndNotifyAsync(LocalizationManager.F("Audit.ParentRemoved", "'{0}' removed from trusted parents.", parentProcess));
            }
        }

        private async void TrustCommand_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is AuditLogEntry logEntry)
            {
                var textBox = new TextBox 
                { 
                    Text = logEntry.CommandLine, 
                    TextWrapping = TextWrapping.Wrap, 
                    AcceptsReturn = true, 
                    Height = 100 
                };
                
                var parentTextBox = new TextBox
                {
                    Text = logEntry.ParentProcess,
                    Margin = new Thickness(0, 0, 0, 8)
                };

                var stackPanel = new StackPanel { Spacing = 8 };
                stackPanel.Children.Add(new TextBlock { Text = LocalizationManager.T("Audit.ParentProcessLabel", "Parent Process (Supports * wildcard):"), FontWeight = FontWeights.SemiBold });
                stackPanel.Children.Add(parentTextBox);
                
                stackPanel.Children.Add(new TextBlock { Text = LocalizationManager.T("Audit.CommandSnippetLabel", "Command Snippet:"), FontWeight = FontWeights.SemiBold });
                stackPanel.Children.Add(new TextBlock
                {
                    Text = LocalizationManager.T("Audit.TrustCommandHint", "Dynamic parameters like random session IDs or pipe names change on every launch. Please trim the command snippet below to a static, unique keyword (e.g. 'xdm-app-host.exe') so it can match future executions."),
                    TextWrapping = TextWrapping.Wrap,
                    Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Gray),
                    FontSize = 12
                });
                stackPanel.Children.Add(textBox);

                var dialog = new ContentDialog
                {
                    Title = LocalizationManager.T("Audit.TrustCommandTitle", "Trust Command Snippet"),
                    Content = stackPanel,
                    PrimaryButtonText = LocalizationManager.T("Audit.TrustSnippetButton", "Trust Snippet"),
                    CloseButtonText = LocalizationManager.T("Common.Cancel", "Cancel"),
                    DefaultButton = ContentDialogButton.Primary,
                    XamlRoot = this.Content.XamlRoot
                };

                var result = await dialog.ShowAsync();
                if (result == ContentDialogResult.Primary)
                {
                    string snippet = textBox.Text.Trim();
                    string parent = parentTextBox.Text.Trim();
                    
                    if (!string.IsNullOrWhiteSpace(snippet))
                    {
                        var rule = new TrustedCommandRule { ParentProcess = parent, CommandSnippet = snippet };
                        
                        if (!_config.TrustedCommands.Any(r => r.ParentProcess == rule.ParentProcess && r.CommandSnippet == rule.CommandSnippet))
                        {
                            _config.TrustedCommands.Add(rule);
                            TrustedCommandsList.Add(rule);
                            
                            var toRemove = AuditLogs.Where(l => IsMatchWithWildcard(rule.ParentProcess, l.ParentProcess) && l.CommandLine.Contains(rule.CommandSnippet, StringComparison.OrdinalIgnoreCase)).ToList();
                            foreach (var item in toRemove)
                            {
                                AuditLogs.Remove(item);
                            }
                            SaveAuditLogs();

                            await SaveConfigAndNotifyAsync(LocalizationManager.T("Audit.CommandAdded", "Command rule added to trusted list."));
                        }
                        else
                        {
                            ShowInfo(LocalizationManager.T("Audit.CommandAlreadyTrusted", "This command rule is already trusted."));
                        }
                    }
                }
            }
        }

        private async void EditCommand_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is TrustedCommandRule rule)
            {
                var textBox = new TextBox 
                { 
                    Text = rule.CommandSnippet, 
                    TextWrapping = TextWrapping.Wrap, 
                    AcceptsReturn = true, 
                    Height = 100 
                };
                
                var parentTextBox = new TextBox
                {
                    Text = rule.ParentProcess,
                    Margin = new Thickness(0, 0, 0, 8)
                };

                var stackPanel = new StackPanel { Spacing = 8 };
                stackPanel.Children.Add(new TextBlock { Text = LocalizationManager.T("Audit.ParentProcessLabel", "Parent Process (Supports * wildcard):"), FontWeight = FontWeights.SemiBold });
                stackPanel.Children.Add(parentTextBox);
                
                stackPanel.Children.Add(new TextBlock { Text = LocalizationManager.T("Audit.CommandSnippetLabel", "Command Snippet:"), FontWeight = FontWeights.SemiBold });
                stackPanel.Children.Add(new TextBlock 
                { 
                    Text = LocalizationManager.T("Audit.EditCommandHint", "Edit the command snippet. Keep only the static, unique keywords to match future executions."), 
                    TextWrapping = TextWrapping.Wrap,
                    Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Gray),
                    FontSize = 12
                });
                stackPanel.Children.Add(textBox);

                var dialog = new ContentDialog
                {
                    Title = LocalizationManager.T("Audit.EditCommandTitle", "Edit Trusted Rule"),
                    Content = stackPanel,
                    PrimaryButtonText = LocalizationManager.T("Common.SaveChanges", "Save Changes"),
                    CloseButtonText = LocalizationManager.T("Common.Cancel", "Cancel"),
                    DefaultButton = ContentDialogButton.Primary,
                    XamlRoot = this.Content.XamlRoot
                };

                var result = await dialog.ShowAsync();
                if (result == ContentDialogResult.Primary)
                {
                    string newSnippet = textBox.Text.Trim();
                    string newParent = parentTextBox.Text.Trim();
                    
                    if (!string.IsNullOrWhiteSpace(newSnippet))
                    {
                        var configItem = _config.TrustedCommands.FirstOrDefault(x => x.ParentProcess == rule.ParentProcess && x.CommandSnippet == rule.CommandSnippet);
                        if (configItem != null)
                        {
                            configItem.ParentProcess = newParent;
                            configItem.CommandSnippet = newSnippet;
                        }

                        var uiItem = TrustedCommandsList.FirstOrDefault(x => x.ParentProcess == rule.ParentProcess && x.CommandSnippet == rule.CommandSnippet);
                        if (uiItem != null)
                        {
                            int index = TrustedCommandsList.IndexOf(uiItem);
                            TrustedCommandsList[index] = new TrustedCommandRule { ParentProcess = newParent, CommandSnippet = newSnippet };
                        }

                        await SaveConfigAndNotifyAsync(LocalizationManager.T("Audit.CommandUpdated", "Command rule updated successfully."));
                        LoadAuditLogs();
                    }
                }
            }
        }

        private async void UntrustCommand_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is TrustedCommandRule rule)
            {
                var item = _config.TrustedCommands.FirstOrDefault(x => x.ParentProcess == rule.ParentProcess && x.CommandSnippet == rule.CommandSnippet);
                if (item != null)
                {
                    _config.TrustedCommands.Remove(item);
                }
                
                var uiItem = TrustedCommandsList.FirstOrDefault(x => x.ParentProcess == rule.ParentProcess && x.CommandSnippet == rule.CommandSnippet);
                if (uiItem != null)
                {
                    TrustedCommandsList.Remove(uiItem);
                }

                await SaveConfigAndNotifyAsync(LocalizationManager.T("Audit.CommandRemoved", "Command rule removed from trusted list."));
            }
        }
        
        private void RefreshAuditLogs_Click(object sender, RoutedEventArgs e)
        {
            LoadAuditLogs();
            ShowInfo(LocalizationManager.T("Audit.Refreshed", "Audit logs refreshed."));
        }

        private void TitleBarPaneToggleButton_Click(object sender, RoutedEventArgs e)
        {
            MainNavView.IsPaneOpen = !MainNavView.IsPaneOpen;
        }

        private void MainNavView_DisplayModeChanged(NavigationView sender, NavigationViewDisplayModeChangedEventArgs args)
        {
            bool isMinimal = args.DisplayMode == NavigationViewDisplayMode.Minimal;
            if (TitleBarPaneToggleButton != null)
            {
                TitleBarPaneToggleButton.Visibility = isMinimal ? Visibility.Visible : Visibility.Collapsed;
            }
            if (AppTitleBar != null)
            {
                AppTitleBar.Padding = isMinimal ? new Thickness(6, 0, 0, 0) : new Thickness(16, 0, 0, 0);
            }
        }

        private void MainNavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
        {
            if (AboutPage == null || args.SelectedItem is not NavigationViewItem selectedItem)
                return;

            AppsPage.Visibility = Visibility.Collapsed;
            ProtectionPage.Visibility = Visibility.Collapsed;
            UsbKeysPage.Visibility = Visibility.Collapsed;
            PasswordPage.Visibility = Visibility.Collapsed;
            BackupLogsPage.Visibility = Visibility.Collapsed;
            AuditPage.Visibility = Visibility.Collapsed;
            LanguagePage.Visibility = Visibility.Collapsed;
            AboutPage.Visibility = Visibility.Collapsed;

            StatusInfoBar.IsOpen = false;

            _currentPageTag = selectedItem.Tag?.ToString() ?? "Apps";
            UpdatePageTitle();

            switch (_currentPageTag)
            {
                case "Apps":
                    AppsPage.Visibility = Visibility.Visible;
                    break;
                case "Protection":
                    ProtectionPage.Visibility = Visibility.Visible;
                    break;
                case "UsbKeys":
                    UsbKeysPage.Visibility = Visibility.Visible;
                    RefreshUsbStatusAsync();
                    break;
                case "Password":
                    PasswordPage.Visibility = Visibility.Visible;
                    break;
                case "BackupLogs":
                    BackupLogsPage.Visibility = Visibility.Visible;
                    break;
                case "Audit":
                    LoadAuditLogs();
                    AuditPage.Visibility = Visibility.Visible;
                    break;
                case "Language":
                    PopulateLanguagesComboBox();
                    LanguagePage.Visibility = Visibility.Visible;
                    break;
                case "About":
                    AboutPage.Visibility = Visibility.Visible;
                    break;
            }

            ContentScrollViewer?.ChangeView(null, 0, null, true);
        }

        private void UpdatePageTitle()
        {
            if (PageTitleText == null) return;

            PageTitleText.Text = _currentPageTag switch
            {
                "Apps" => LocalizationManager.T("Nav.Apps", "Apps"),
                "Protection" => LocalizationManager.T("Nav.Protection", "Protection"),
                "UsbKeys" => LocalizationManager.T("Nav.UsbKeys", "USB Keys"),
                "Password" => LocalizationManager.T("Nav.Password", "Password"),
                "BackupLogs" => LocalizationManager.T("Nav.BackupLogs", "Backup & Logs"),
                "Audit" => LocalizationManager.T("Nav.Audit", "Audit Logs"),
                "Language" => LocalizationManager.T("Nav.Language", "Language"),
                "About" => LocalizationManager.T("Nav.About", "About"),
                _ => LocalizationManager.T("Nav.Apps", "Apps")
            };
        }

        private void ApplyNavigationIcons()
        {
            const double NavIconSize = 22;

            string navDir = Path.Combine(AppContext.BaseDirectory, "Assets", "Nav");
            if (!Directory.Exists(navDir))
                return;

            var items = MainNavView.MenuItems
                .Concat(MainNavView.FooterMenuItems)
                .OfType<NavigationViewItem>();

            foreach (var item in items)
            {
                string? tag = item.Tag?.ToString();
                if (string.IsNullOrWhiteSpace(tag))
                    continue;

                string baseName = $"nav_{tag.ToLowerInvariant()}";
                string? iconPath = FindNavIconFile(navDir, baseName);
                if (iconPath == null)
                    continue;

                try
                {
                    var uri = new Uri(iconPath, UriKind.Absolute);
                    Microsoft.UI.Xaml.Media.ImageSource source = iconPath.EndsWith(".svg", StringComparison.OrdinalIgnoreCase)
                        ? new Microsoft.UI.Xaml.Media.Imaging.SvgImageSource(uri)
                        : new Microsoft.UI.Xaml.Media.Imaging.BitmapImage(uri);

                    item.Icon = new ImageIcon
                    {
                        Source = source,
                        Width = NavIconSize,
                        Height = NavIconSize
                    };

                    item.Loaded += (_, _) => ResizeNavItemIcon(item, NavIconSize);
                    ResizeNavItemIcon(item, NavIconSize);
                }
                catch
                {
                }
            }
        }

        private static void ResizeNavItemIcon(NavigationViewItem item, double size)
        {
            var iconBox = FindVisualDescendant<Viewbox>(item, "IconBox");
            if (iconBox != null)
            {
                iconBox.Width = size;
                iconBox.Height = size;
                iconBox.MaxWidth = size;
                iconBox.MaxHeight = size;
            }
        }

        private static T? FindVisualDescendant<T>(DependencyObject root, string name) where T : FrameworkElement
        {
            int count = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetChildrenCount(root);
            for (int i = 0; i < count; i++)
            {
                DependencyObject child = Microsoft.UI.Xaml.Media.VisualTreeHelper.GetChild(root, i);
                if (child is T match && match.Name == name)
                    return match;

                var nested = FindVisualDescendant<T>(child, name);
                if (nested != null)
                    return nested;
            }

            return null;
        }

        private static string? FindNavIconFile(string navDir, string baseName)
        {
            string[] extensions = { ".png", ".svg", ".ico" };
            foreach (string ext in extensions)
            {
                string candidate = Path.Combine(navDir, baseName + ext);
                if (File.Exists(candidate))
                    return candidate;
            }

            return null;
        }

        private void OnLanguageChanged(object? sender, EventArgs e)
        {
            DispatcherQueue.TryEnqueue(() =>
            {
                this.Title = LocalizationManager.T("Window.Title", "SecureAppLocker Manager");
                UpdateAppsSearchLocalization();
                UpdatePageTitle();
                LoadAboutInfo();
                RefreshUpdateStatusText();
                UpdatePauseUiState();
                UpdateLanguageMetaText();
                PopulateLockPolicyComboBoxes();
                PopulateLogRetentionComboBox();
                RefreshUsbStatusAsync();
            });
        }

        private void PopulateLanguagesComboBox()
        {
            if (LanguageComboBox == null) return;

            _isPopulatingLanguages = true;
            try
            {
                var languages = LocalizationManager.GetAvailableLanguages();
                LanguageComboBox.ItemsSource = languages;

                string activeCode = LocalizationManager.CurrentLanguageCode;
                var selected = languages.FirstOrDefault(l => l.Code.Equals(activeCode, StringComparison.OrdinalIgnoreCase))
                    ?? languages.FirstOrDefault();

                LanguageComboBox.SelectedItem = selected;
                UpdateLanguageMetaText();
            }
            finally
            {
                _isPopulatingLanguages = false;
            }
        }

        private void UpdateLanguageMetaText()
        {
            if (LanguageMetaText == null) return;

            var current = LocalizationManager.CurrentLanguage;
            if (current.IsBuiltIn)
            {
                LanguageMetaText.Text = LocalizationManager.T("Language.BuiltInMeta", "Built-in English language (default fallback).");
                return;
            }

            var parts = new List<string> { current.Code };
            if (!string.IsNullOrWhiteSpace(current.Author))
                parts.Add(LocalizationManager.F("Language.MetaAuthor", "Author: {0}", current.Author));
            if (!string.IsNullOrWhiteSpace(current.Version))
                parts.Add(LocalizationManager.F("Language.MetaVersion", "Version: {0}", current.Version));

            LanguageMetaText.Text = string.Join("  •  ", parts);
        }

        private async void LanguageComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_isPopulatingLanguages || LanguageComboBox?.SelectedItem is not LanguageInfo selected)
                return;

            string newCode = LocalizationManager.NormalizeCode(selected.Code);
            if (newCode.Equals(_config.Language, StringComparison.OrdinalIgnoreCase) &&
                newCode.Equals(LocalizationManager.CurrentLanguageCode, StringComparison.OrdinalIgnoreCase))
                return;

            _config.Language = newCode;
            LocalizationManager.LoadLanguage(newCode, forceReload: true);
            UpdateLanguageMetaText();

            await SaveConfigAndNotifyAsync(LocalizationManager.F("Language.Saved", "Display language changed to {0}.", selected.DisplayName));
        }

        private void ReloadLanguages_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;
            LocalizationManager.LoadLanguage(_config.Language, forceReload: true);
            PopulateLanguagesComboBox();
            ShowInfo(LocalizationManager.T("Language.Reloaded", "Language files reloaded."));
        }

        private void OpenLanguagesFolder_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;
            try
            {
                string dir = LocalizationManager.EnsureLanguagesDirectory();
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = dir,
                    UseShellExecute = true
                });
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("Language.OpenFolderFailed", "Failed to open Languages folder: {0}", ex.Message));
            }
        }

        private static string GetCurrentAppVersion()
        {
            var assembly = Assembly.GetExecutingAssembly();
            string? infoVersion = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            if (!string.IsNullOrWhiteSpace(infoVersion))
            {
                int plusIndex = infoVersion.IndexOf('+');
                return plusIndex >= 0 ? infoVersion.Substring(0, plusIndex) : infoVersion;
            }

            Version? version = assembly.GetName().Version;
            return version != null ? $"{version.Major}.{version.Minor}.{version.Build}" : "1.0.0";
        }

        private void LoadAboutInfo()
        {
            if (AboutVersionText != null)
            {
                AboutVersionText.Text = LocalizationManager.F("About.VersionFormat", "Version {0}", GetCurrentAppVersion());
            }
        }

        private async void CopyVersion_Click(object sender, RoutedEventArgs e)
        {
            var dp = new Windows.ApplicationModel.DataTransfer.DataPackage();
            dp.SetText($"SecureAppLocker {GetCurrentAppVersion()}");
            Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(dp);

            if (CopyVersionButton != null)
            {
                CopyVersionButton.Content = LocalizationManager.T("Common.Copied", "Copied!");
                await Task.Delay(1500);
                CopyVersionButton.Content = LocalizationManager.T("About.CopyVersion", "Copy version");
            }
        }

        private async void CheckUpdates_Click(object sender, RoutedEventArgs e)
        {
            await CheckForUpdatesAsync(silent: false);
        }

        private void DownloadUpdate_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(_latestReleaseUrl))
                return;

            if (!Uri.TryCreate(_latestReleaseUrl, UriKind.Absolute, out var uri) ||
                !uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            try
            {
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = uri.AbsoluteUri,
                    UseShellExecute = true
                });
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("About.OpenReleaseFailed", "Failed to open release page: {0}", ex.Message));
            }
        }

        private void RefreshUpdateStatusText()
        {
            if (UpdateStatusText == null)
                return;

            if (_isCheckingUpdates)
            {
                UpdateStatusText.Text = LocalizationManager.T("About.CheckingUpdates", "Checking for updates...");
                UpdateStatusText.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
                return;
            }

            if (_lastUpdateResult == null)
            {
                UpdateStatusText.Text = LocalizationManager.T("About.UpdateDefault", "Check GitHub for the latest release.");
                UpdateStatusText.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
                return;
            }

            if (_lastUpdateResult.Success)
            {
                if (_lastUpdateResult.IsUpdateAvailable)
                {
                    UpdateStatusText.Text = LocalizationManager.F(
                        "About.UpdateAvailable",
                        "Update available: v{0} (current: v{1}).",
                        _lastUpdateResult.LatestVersion,
                        _lastUpdateResult.CurrentVersion);
                    UpdateStatusText.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorPrimaryBrush"];
                }
                else
                {
                    UpdateStatusText.Text = LocalizationManager.F(
                        "About.UpToDate",
                        "You're up to date (v{0}).",
                        _lastUpdateResult.CurrentVersion);
                    UpdateStatusText.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
                }
            }
            else
            {
                UpdateStatusText.Text = _lastUpdateResult.ErrorMessage;
                UpdateStatusText.Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Orange);
            }
        }

        private async Task CheckForUpdatesAsync(bool silent)
        {
            if (_isCheckingUpdates)
                return;

            _isCheckingUpdates = true;

            if (CheckUpdatesButton != null) CheckUpdatesButton.IsEnabled = false;
            if (!silent)
            {
                if (UpdateProgressRing != null)
                {
                    UpdateProgressRing.IsActive = true;
                    UpdateProgressRing.Visibility = Visibility.Visible;
                }
                RefreshUpdateStatusText();
            }

            try
            {
                var result = await UpdateChecker.CheckLatestReleaseAsync(GetCurrentAppVersion());

                if (result.Success)
                {
                    _lastUpdateResult = result;
                    if (result.IsUpdateAvailable)
                    {
                        _latestReleaseUrl = result.ReleaseUrl;
                        if (AboutUpdateBadge != null) AboutUpdateBadge.Visibility = Visibility.Visible;
                        if (DownloadUpdateButton != null) DownloadUpdateButton.Visibility = Visibility.Visible;
                    }
                    else
                    {
                        _latestReleaseUrl = null;
                        if (AboutUpdateBadge != null) AboutUpdateBadge.Visibility = Visibility.Collapsed;
                        if (DownloadUpdateButton != null) DownloadUpdateButton.Visibility = Visibility.Collapsed;
                    }
                }
                else if (!silent)
                {
                    _lastUpdateResult = result;
                }
            }
            finally
            {
                _isCheckingUpdates = false;
                if (CheckUpdatesButton != null) CheckUpdatesButton.IsEnabled = true;
                if (UpdateProgressRing != null)
                {
                    UpdateProgressRing.IsActive = false;
                    UpdateProgressRing.Visibility = Visibility.Collapsed;
                }
                RefreshUpdateStatusText();
            }
        }

        // Win32 Native File Dialog implementation to bypass WinUI 3 Elevation/Admin limits
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        public class OpenFileName
        {
            public int lStructSize = Marshal.SizeOf(typeof(OpenFileName));
            public IntPtr hwndOwner = IntPtr.Zero;
            public IntPtr hInstance = IntPtr.Zero;
            public string? lpstrFilter = null;
            public string? lpstrCustomFilter = null;
            public int nMaxCustFilter = 0;
            public int nFilterIndex = 0;
            public string? lpstrFile = null;
            public int nMaxFile = 0;
            public string? lpstrFileTitle = null;
            public int nMaxFileTitle = 0;
            public string? lpstrInitialDir = null;
            public string? lpstrTitle = null;
            public int Flags = 0;
            public short nFileOffset = 0;
            public short nFileExtension = 0;
            public string? lpstrDefExt = null;
            public IntPtr lCustData = IntPtr.Zero;
            public IntPtr lpfnHook = IntPtr.Zero;
            public string? lpTemplateName = null;
            public IntPtr pvReserved = IntPtr.Zero;
            public int dwReserved = 0;
            public int flagsEx = 0;
        }

        [DllImport("comdlg32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern bool GetOpenFileName([In, Out] OpenFileName ofn);

        [DllImport("comdlg32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        public static extern bool GetSaveFileName([In, Out] OpenFileName ofn);

        private void BrowseApp_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
                
                var ofn = new OpenFileName();
                ofn.hwndOwner = hwnd;
                
                // Native filters use \0 as separators and must end with \0\0
                string exeFilter = LocalizationManager.T("Apps.FileFilterExecutables", "Executables (*.exe)");
                string allFilter = LocalizationManager.T("Common.FileFilterAll", "All Files (*.*)");
                ofn.lpstrFilter = $"{exeFilter}\0*.exe\0{allFilter}\0*.*\0";
                
                // Pre-allocate buffer for the selected file path (2048 to prevent buffer overflow)
                ofn.lpstrFile = new string(new char[2048]);
                ofn.nMaxFile = ofn.lpstrFile.Length;
                ofn.lpstrTitle = LocalizationManager.T("Apps.BrowseDialogTitle", "Select Application to Lock");
                
                // OFN_EXPLORER (0x00080000) | OFN_FILEMUSTEXIST (0x00001000)
                ofn.Flags = 0x00081000; 

                if (GetOpenFileName(ofn))
                {
                    // Clean the returned string by stripping out the null terminators
                    string filePath = ofn.lpstrFile;
                    int nullIndex = filePath.IndexOf('\0');
                    if (nullIndex >= 0) 
                    {
                        filePath = filePath.Substring(0, nullIndex);
                    }

                    string fileName = System.IO.Path.GetFileName(filePath);

                    if (CriticalSystemProcesses.IsCritical(fileName))
                    {
                        ShowInfo(LocalizationManager.F("Apps.CriticalProcessBlocked", "{0} is a critical Windows system process and cannot be locked.", fileName));
                        return;
                    }

                    // File selected, extract metadata (OriginalFilename, ProductName)
                    var versionInfo = System.Diagnostics.FileVersionInfo.GetVersionInfo(filePath);
                    
                    string originalName = versionInfo.OriginalFilename ?? string.Empty;
                    string productName = versionInfo.ProductName ?? string.Empty;

                    if (productName.Contains("Windows", StringComparison.OrdinalIgnoreCase) && 
                        productName.Contains("Operating System", StringComparison.OrdinalIgnoreCase))
                    {
                        productName = string.Empty;
                    }
                    
                    // Fallback: If the developer left metadata empty, use the raw file name directly.
                    if (string.IsNullOrWhiteSpace(originalName) && string.IsNullOrWhiteSpace(productName))
                    {
                        originalName = fileName;
                    }

                    bool isDuplicate = AppsList.Any(x =>
                    x.Name.Equals(fileName, StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrEmpty(originalName) && !string.IsNullOrEmpty(x.OriginalFileName) && x.OriginalFileName.Equals(originalName, StringComparison.OrdinalIgnoreCase)))
                    ||
                    SystemAppsList.Any(x =>
                    x.Name.Equals(fileName, StringComparison.OrdinalIgnoreCase) ||
                    (!string.IsNullOrEmpty(originalName) && !string.IsNullOrEmpty(x.OriginalFileName) && x.OriginalFileName.Equals(originalName, StringComparison.OrdinalIgnoreCase)));

                    if (!isDuplicate)
                    {
                        var newRule = new AppLockRule
                        {
                            Name = fileName,
                            OriginalFileName = originalName,
                            ProductName = productName,
                            ExecutablePath = filePath,
                            IsEnabled = true
                        };
                        AppsList.Add(newRule);
                        if (AppsSearchBox != null && !string.IsNullOrEmpty(AppsSearchBox.Text))
                            AppsSearchBox.Text = string.Empty;
                        RefreshFilteredAppsList();
                        _ = ResolveAndLoadAppIconsAsync(new[] { newRule });
                    }
                    else
                    {
                        ShowInfo(LocalizationManager.F("Apps.AlreadyInList", "{0} is already in the protection list.", fileName));
                    }
                }
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("Apps.BrowseFailed", "Failed to open file picker or read metadata: {0}", ex.Message));
            }
        }

        private async void SelectStartMenu_Click(object sender, RoutedEventArgs e)
        {
            SelectStartMenuButton.IsEnabled = false;
            List<StartMenuAppEntry> scannedEntries;
            try
            {
                var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var excludedPfns = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var app in AppsList)
                {
                    if (app.IsStoreApp)
                        excludedPfns.Add(app.GetEffectivePackageFamilyName());
                    else
                        excluded.Add(app.Name);
                }
                foreach (var app in SystemAppsList) excluded.Add(app.Name);
                foreach (var tool in _systemTools) excluded.Add(tool.Name);

                scannedEntries = await StartMenuScanner.ScanAllAsync(excluded, excludedPfns);
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("Apps.StartMenuScanFailed", "Failed to scan Start Menu applications: {0}", ex.Message));
                return;
            }
            finally
            {
                SelectStartMenuButton.IsEnabled = true;
            }

            if (scannedEntries.Count == 0)
            {
                ShowInfo(LocalizationManager.T("Apps.PickerNoneFound", "No additional applications were found."));
                return;
            }

            var visibleItems = new ObservableCollection<StartMenuPickerItem>();
            var allItems = new List<StartMenuPickerItem>(scannedEntries.Count);
            string runningBadgeText = LocalizationManager.T("Apps.RunningBadge", "Running");
            string storeBadgeText = LocalizationManager.T("Apps.StoreBadge", "Store");

            int runningTotal = scannedEntries.Count(x => x.IsRunning);

            var searchBox = new AutoSuggestBox
            {
                QueryIcon = new SymbolIcon(Symbol.Find),
                PlaceholderText = LocalizationManager.T("Apps.SearchPlaceholder", "Search applications..."),
                Margin = new Thickness(0, 0, 0, 6)
            };

            var tabAll = new SelectorBarItem
            {
                Text = LocalizationManager.T("Apps.TabAllApps", "All Apps"),
                Tag = "All"
            };
            var tabRunning = new SelectorBarItem
            {
                Text = runningTotal > 0
                    ? $"{LocalizationManager.T("Apps.TabRunning", "Running")} ({runningTotal})"
                    : LocalizationManager.T("Apps.TabRunning", "Running"),
                Tag = "Running"
            };
            var tabStartMenu = new SelectorBarItem
            {
                Text = LocalizationManager.T("Apps.TabStartMenu", "Start Menu"),
                Tag = "StartMenu"
            };

            var categoryBar = new SelectorBar
            {
                Margin = new Thickness(0, 0, 0, 6)
            };
            categoryBar.Items.Add(tabAll);
            categoryBar.Items.Add(tabRunning);
            categoryBar.Items.Add(tabStartMenu);
            categoryBar.SelectedItem = tabAll;

            var listView = new ListView
            {
                ItemsSource = visibleItems,
                ItemTemplate = (DataTemplate)MainRootGrid.Resources["StartMenuItemTemplate"],
                SelectionMode = ListViewSelectionMode.None,
                BorderThickness = new Thickness(1),
                BorderBrush = AppsListView.BorderBrush,
                CornerRadius = new CornerRadius(8)
            };

            var emptyStateText = new TextBlock
            {
                FontSize = 13,
                Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.Wrap,
                TextAlignment = TextAlignment.Center,
                Margin = new Thickness(16)
            };

            var emptyStateBorder = new Border
            {
                Visibility = Visibility.Collapsed,
                BorderThickness = new Thickness(1),
                BorderBrush = AppsListView.BorderBrush,
                CornerRadius = new CornerRadius(8),
                Child = emptyStateText
            };

            var listHost = new Grid
            {
                Height = 380,
                Children = { listView, emptyStateBorder }
            };

            var container = new StackPanel
            {
                Width = 440,
                Children = { searchBox, categoryBar, listHost }
            };

            var dialog = new ContentDialog
            {
                Title = LocalizationManager.T("Apps.StartMenuDialogTitle", "Select from Start Menu"),
                Content = container,
                PrimaryButtonText = LocalizationManager.T("Apps.AddSelected", "Add Selected"),
                CloseButtonText = LocalizationManager.T("Common.Cancel", "Cancel"),
                DefaultButton = ContentDialogButton.Primary,
                IsPrimaryButtonEnabled = false,
                XamlRoot = this.Content.XamlRoot
            };

            void UpdatePrimaryButtonState()
            {
                int selectedCount = allItems.Count(x => x.IsSelected == true);
                dialog.IsPrimaryButtonEnabled = selectedCount > 0;
                dialog.PrimaryButtonText = selectedCount > 0
                    ? LocalizationManager.F("Apps.AddSelectedCount", "Add Selected ({0})", selectedCount)
                    : LocalizationManager.T("Apps.AddSelected", "Add Selected");
            }

            foreach (var entry in scannedEntries)
            {
                allItems.Add(new StartMenuPickerItem(entry, runningBadgeText, storeBadgeText, UpdatePrimaryButtonState));
            }

            string activeTab = "All";

            void RefreshFilteredList(string query)
            {
                visibleItems.Clear();
                string trimmed = query.Trim();

                bool MatchesQuery(StartMenuPickerItem item) =>
                    string.IsNullOrEmpty(trimmed) ||
                    item.DisplayName.Contains(trimmed, StringComparison.OrdinalIgnoreCase) ||
                    item.ExecutableName.Contains(trimmed, StringComparison.OrdinalIgnoreCase);

                if (activeTab == "Running")
                {
                    foreach (var item in allItems)
                    {
                        if (item.IsRunning && MatchesQuery(item))
                            visibleItems.Add(item);
                    }
                }
                else if (activeTab == "StartMenu")
                {
                    var matchingPrimary = new List<StartMenuPickerItem>();
                    var matchingUtilities = new List<StartMenuPickerItem>();

                    foreach (var item in allItems)
                    {
                        if (!item.IsFromStartMenu || !MatchesQuery(item))
                            continue;

                        if (item.IsUtility)
                            matchingUtilities.Add(item);
                        else
                            matchingPrimary.Add(item);
                    }

                    foreach (var item in matchingPrimary)
                        visibleItems.Add(item);

                    if (matchingUtilities.Count > 0)
                    {
                        visibleItems.Add(StartMenuPickerItem.CreateHeader(LocalizationManager.T("Apps.UninstallersHeader", "Uninstallers & Utilities")));
                        foreach (var item in matchingUtilities)
                            visibleItems.Add(item);
                    }
                }
                else
                {
                    var matchingRunning = new List<StartMenuPickerItem>();
                    var matchingInstalled = new List<StartMenuPickerItem>();
                    var matchingUtilities = new List<StartMenuPickerItem>();

                    foreach (var item in allItems)
                    {
                        if (!MatchesQuery(item))
                            continue;

                        if (item.IsRunning)
                            matchingRunning.Add(item);
                        else if (item.IsUtility)
                            matchingUtilities.Add(item);
                        else
                            matchingInstalled.Add(item);
                    }

                    if (matchingRunning.Count > 0)
                    {
                        visibleItems.Add(StartMenuPickerItem.CreateHeader(LocalizationManager.T("Apps.RunningNowHeader", "Running Now")));
                        foreach (var item in matchingRunning)
                            visibleItems.Add(item);
                    }

                    if (matchingInstalled.Count > 0)
                    {
                        if (matchingRunning.Count > 0)
                            visibleItems.Add(StartMenuPickerItem.CreateHeader(LocalizationManager.T("Apps.InstalledAppsHeader", "Start Menu Apps")));
                        foreach (var item in matchingInstalled)
                            visibleItems.Add(item);
                    }

                    if (matchingUtilities.Count > 0)
                    {
                        visibleItems.Add(StartMenuPickerItem.CreateHeader(LocalizationManager.T("Apps.UninstallersHeader", "Uninstallers & Utilities")));
                        foreach (var item in matchingUtilities)
                            visibleItems.Add(item);
                    }
                }

                bool isEmpty = visibleItems.Count == 0;
                listView.Visibility = isEmpty ? Visibility.Collapsed : Visibility.Visible;
                emptyStateBorder.Visibility = isEmpty ? Visibility.Visible : Visibility.Collapsed;
                if (isEmpty)
                {
                    emptyStateText.Text = (activeTab == "Running" && string.IsNullOrEmpty(trimmed))
                        ? LocalizationManager.T("Apps.NoRunningApps", "No unlisted running desktop applications detected.")
                        : LocalizationManager.T("Apps.NoSearchResults", "No matching applications found.");
                }
            }

            RefreshFilteredList(string.Empty);
            searchBox.TextChanged += (s, args) => RefreshFilteredList(searchBox.Text);
            categoryBar.SelectionChanged += (s, args) =>
            {
                activeTab = categoryBar.SelectedItem?.Tag?.ToString() ?? "All";
                RefreshFilteredList(searchBox.Text);
            };

            using var iconCts = new CancellationTokenSource();
            _ = LoadPickerIconsAsync(allItems, iconCts.Token);

            var result = await dialog.ShowAsync();
            iconCts.Cancel();
            if (result != ContentDialogResult.Primary)
                return;

            int addedCount = 0;
            int duplicateCount = 0;
            var addedRules = new List<AppLockRule>();

            foreach (var item in allItems.Where(x => x.IsSelected == true))
            {
                bool added = item.IsStoreApp
                    ? TryAddStoreAppToList(item, out var newRule)
                    : TryAddExecutableToList(item.ExecutablePath, out newRule);

                if (added && newRule != null)
                {
                    addedCount++;
                    addedRules.Add(newRule);
                }
                else
                {
                    duplicateCount++;
                }
            }

            if (addedCount > 0)
            {
                if (AppsSearchBox != null && !string.IsNullOrEmpty(AppsSearchBox.Text))
                    AppsSearchBox.Text = string.Empty;
                RefreshFilteredAppsList();
                _ = ResolveAndLoadAppIconsAsync(addedRules);

                string msg = addedCount == 1
                    ? LocalizationManager.T("Apps.AddedSingle", "1 application added. Click 'Save Configuration' to apply.")
                    : LocalizationManager.F("Apps.AddedMultiple", "{0} applications added. Click 'Save Configuration' to apply.", addedCount);
                ShowSuccess(msg);
            }
            else if (duplicateCount > 0)
            {
                ShowInfo(LocalizationManager.T("Apps.SelectedAlreadyInList", "Selected applications are already in the protection list."));
            }
        }

        private void UpdateAppsSearchLocalization()
        {
            if (AppsSearchBox != null)
            {
                AppsSearchBox.PlaceholderText = LocalizationManager.T("Apps.SearchBlockedPlaceholder", "Search blocked apps...");
            }
            if (AppsEmptySearchText != null)
            {
                AppsEmptySearchText.Text = LocalizationManager.T("Apps.NoSearchResults", "No matching applications found.");
            }
            if (LockModeGuideInfoBar != null)
            {
                LockModeGuideInfoBar.Title = LocalizationManager.T("Apps.LockModeGuideTitle", "Lock Modes: Strict vs. Background-Safe");
                LockModeGuideInfoBar.Message = LocalizationManager.T(
                    "Apps.LockModeGuideMessage",
                    "Strict (Process) terminates apps on launch for maximum privacy. Background-Safe (Window) keeps startup/tray apps running while hiding their windows and custom popups behind your password. For native Windows toast notifications (e.g. WhatsApp or Discord with OS alerts), disable message previews in the app's settings or use Strict mode.");
            }

            foreach (var item in _appItemMap.Values)
            {
                item.RefreshLocalization();
            }
        }

        private async void LockModeGuideInfoBar_CloseButtonClick(InfoBar sender, object args)
        {
            if (_config.LockModeGuideDismissed)
                return;

            _config.LockModeGuideDismissed = true;
            try
            {
                var freshConfig = ConfigManager.LoadConfig();
                freshConfig.LockModeGuideDismissed = true;
                await ConfigManager.SaveConfigViaIPCAsync(freshConfig);
            }
            catch
            {
            }
        }

        private void AppLockModeStrict_Click(object sender, RoutedEventArgs e)
        {
            if (sender is ToggleButton tb && tb.Tag is AppLockListItem item)
            {
                item.LockMode = "Process";
                if (tb.IsChecked != true)
                {
                    DispatcherQueue.TryEnqueue(item.NotifyLockModeChanged);
                }
            }
        }

        private void AppLockModeWindow_Click(object sender, RoutedEventArgs e)
        {
            if (sender is ToggleButton tb && tb.Tag is AppLockListItem item)
            {
                item.LockMode = "Window";
                if (tb.IsChecked != true)
                {
                    DispatcherQueue.TryEnqueue(item.NotifyLockModeChanged);
                }
            }
        }

        private void AppsSearchBox_TextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
        {
            RefreshFilteredAppsList();
        }

        private AppLockListItem GetOrCreateAppItem(AppLockRule rule)
        {
            if (!_appItemMap.TryGetValue(rule, out var item))
            {
                item = new AppLockListItem(rule);
                string cachedSource = !string.IsNullOrWhiteSpace(rule.IconPath) ? rule.IconPath : rule.ExecutablePath;
                if (AppIconHelper.TryGetCachedImage(cachedSource, out var cachedIcon) && cachedIcon != null)
                {
                    item.Icon = cachedIcon;
                }
                _appItemMap[rule] = item;
            }

            return item;
        }

        private void RebuildSystemAppItems()
        {
            SystemAppItems.Clear();
            foreach (var rule in SystemAppsList)
            {
                SystemAppItems.Add(GetOrCreateAppItem(rule));
            }
        }

        private void RefreshFilteredAppsList()
        {
            string query = AppsSearchBox?.Text?.Trim() ?? string.Empty;
            FilteredAppsList.Clear();

            foreach (var rule in AppsList)
            {
                if (!string.IsNullOrEmpty(query) &&
                    !rule.Name.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                    !rule.ProductName.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                    !rule.OriginalFileName.Contains(query, StringComparison.OrdinalIgnoreCase) &&
                    !rule.PackageFamilyName.Contains(query, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                FilteredAppsList.Add(GetOrCreateAppItem(rule));
            }

            bool showNoSearchResults = AppsList.Count > 0 && FilteredAppsList.Count == 0;
            if (AppsListView != null)
                AppsListView.Visibility = showNoSearchResults ? Visibility.Collapsed : Visibility.Visible;
            if (AppsEmptySearchBorder != null)
                AppsEmptySearchBorder.Visibility = showNoSearchResults ? Visibility.Visible : Visibility.Collapsed;
        }

        private async Task<List<StartMenuAppEntry>> GetStoreAppsCacheAsync()
        {
            if (_storeAppsCache == null)
            {
                try
                {
                    _storeAppsCache = await StartMenuScanner.ScanStoreAppsAsync();
                }
                catch
                {
                    _storeAppsCache = new List<StartMenuAppEntry>();
                }
            }

            return _storeAppsCache;
        }

        private async Task ResolveAndLoadAppIconsAsync(IReadOnlyList<AppLockRule> rules)
        {
            if (rules.Count == 0)
                return;

            bool needsFallbackLookup = rules.Any(r =>
                !r.IsStoreApp && (string.IsNullOrWhiteSpace(r.ExecutablePath) || !File.Exists(r.ExecutablePath)));

            Dictionary<string, string>? startMenuMap = _startMenuPathCache;
            Dictionary<string, string>? runningMap = null;
            Dictionary<string, string>? cachedPathsMap = null;

            if (needsFallbackLookup)
            {
                if (startMenuMap == null)
                {
                    try
                    {
                        var entries = await StartMenuScanner.ScanAsync(new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                        var built = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        foreach (var entry in entries)
                        {
                            if (!string.IsNullOrWhiteSpace(entry.ExecutableName) &&
                                !string.IsNullOrWhiteSpace(entry.ExecutablePath) &&
                                !built.ContainsKey(entry.ExecutableName))
                            {
                                built[entry.ExecutableName] = entry.ExecutablePath;
                            }
                        }
                        _startMenuPathCache = built;
                        startMenuMap = built;
                    }
                    catch
                    {
                    }
                }

                runningMap = await Task.Run(AppIconHelper.SnapshotRunningProcessPaths);
                cachedPathsMap = await Task.Run(AppIconHelper.LoadCachedIconPaths);
            }

            foreach (var rule in rules)
            {
                if (rule.IsStoreApp)
                {
                    string? iconSource = !string.IsNullOrWhiteSpace(rule.IconPath) && File.Exists(rule.IconPath)
                        ? rule.IconPath
                        : null;

                    if (iconSource == null)
                    {
                        var storeApps = await GetStoreAppsCacheAsync();
                        string pfn = rule.GetEffectivePackageFamilyName();
                        var match = storeApps.FirstOrDefault(s =>
                            (!string.IsNullOrWhiteSpace(rule.Aumid) && s.Aumid.Equals(rule.Aumid, StringComparison.OrdinalIgnoreCase)) ||
                            (!string.IsNullOrWhiteSpace(pfn) && s.PackageFamilyName.Equals(pfn, StringComparison.OrdinalIgnoreCase)));

                        if (match != null)
                        {
                            if (!string.IsNullOrWhiteSpace(match.IconPath) && File.Exists(match.IconPath))
                            {
                                rule.IconPath = match.IconPath;
                                iconSource = match.IconPath;
                            }
                            if (!string.IsNullOrWhiteSpace(match.ExecutablePath) && File.Exists(match.ExecutablePath))
                            {
                                rule.ExecutablePath = match.ExecutablePath;
                            }
                            if (string.IsNullOrWhiteSpace(rule.Aumid) && !string.IsNullOrWhiteSpace(match.Aumid))
                            {
                                rule.Aumid = match.Aumid;
                            }
                        }
                    }

                    iconSource ??= (!string.IsNullOrWhiteSpace(rule.ExecutablePath) && File.Exists(rule.ExecutablePath))
                        ? rule.ExecutablePath
                        : null;

                    if (!string.IsNullOrWhiteSpace(iconSource))
                    {
                        var storeIcon = await AppIconHelper.GetIconAsync(iconSource, DispatcherQueue);
                        if (storeIcon != null && _appItemMap.TryGetValue(rule, out var storeItem))
                        {
                            storeItem.Icon = storeIcon;
                        }
                    }
                    continue;
                }

                string? resolvedPath = await Task.Run(() => AppIconHelper.ResolveExecutablePath(rule, startMenuMap, runningMap, cachedPathsMap));
                if (string.IsNullOrWhiteSpace(resolvedPath))
                    continue;

                if (!string.Equals(rule.ExecutablePath, resolvedPath, StringComparison.OrdinalIgnoreCase))
                {
                    rule.ExecutablePath = resolvedPath;
                }

                // Safe migration: only auto-upgrade a legacy rule to Store when its verified path is inside WindowsApps.
                if (!IsSystemToolRule(rule) &&
                    resolvedPath.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase))
                {
                    var storeApps = await GetStoreAppsCacheAsync();
                    var matchedPkg = storeApps.FirstOrDefault(s =>
                        !string.IsNullOrWhiteSpace(s.InstallPath) &&
                        resolvedPath.StartsWith(s.InstallPath, StringComparison.OrdinalIgnoreCase));

                    if (matchedPkg != null)
                    {
                        rule.PackageFamilyName = matchedPkg.PackageFamilyName;
                        rule.Aumid = matchedPkg.Aumid;
                        if (string.IsNullOrWhiteSpace(rule.ProductName) && !string.IsNullOrWhiteSpace(matchedPkg.DisplayName))
                            rule.ProductName = matchedPkg.DisplayName;
                        if (!string.IsNullOrWhiteSpace(matchedPkg.IconPath) && File.Exists(matchedPkg.IconPath))
                            rule.IconPath = matchedPkg.IconPath;

                        if (_appItemMap.TryGetValue(rule, out var migratedItem))
                            migratedItem.RefreshLocalization();
                    }
                }

                string targetIconPath = !string.IsNullOrWhiteSpace(rule.IconPath) && File.Exists(rule.IconPath)
                    ? rule.IconPath
                    : resolvedPath;

                var icon = await AppIconHelper.GetIconAsync(targetIconPath, DispatcherQueue);
                if (icon != null && _appItemMap.TryGetValue(rule, out var item))
                {
                    item.Icon = icon;
                }
            }
        }

        private async Task LoadPickerIconsAsync(IReadOnlyList<StartMenuPickerItem> items, CancellationToken ct)
        {
            foreach (var item in items)
            {
                if (ct.IsCancellationRequested)
                    return;

                string iconSource = !string.IsNullOrWhiteSpace(item.IconPath) ? item.IconPath : item.ExecutablePath;
                if (item.IsHeader || string.IsNullOrWhiteSpace(iconSource))
                    continue;

                if (AppIconHelper.TryGetCachedImage(iconSource, out var cached) && cached != null)
                {
                    item.Icon = cached;
                    continue;
                }

                var icon = await AppIconHelper.GetIconAsync(iconSource, DispatcherQueue);
                if (ct.IsCancellationRequested)
                    return;

                if (icon != null)
                {
                    item.Icon = icon;
                }
            }
        }

        private bool TryAddStoreAppToList(StartMenuPickerItem item, out AppLockRule? addedRule)
        {
            addedRule = null;
            if (string.IsNullOrWhiteSpace(item.PackageFamilyName) && string.IsNullOrWhiteSpace(item.Aumid))
                return false;

            string pfn = item.PackageFamilyName.Trim();
            bool isDuplicate = AppsList.Any(x =>
                (!string.IsNullOrWhiteSpace(item.Aumid) && x.Aumid.Equals(item.Aumid, StringComparison.OrdinalIgnoreCase)) ||
                (!string.IsNullOrWhiteSpace(pfn) && x.GetEffectivePackageFamilyName().Equals(pfn, StringComparison.OrdinalIgnoreCase)));

            if (isDuplicate)
                return false;

            addedRule = new AppLockRule
            {
                Name = string.IsNullOrWhiteSpace(item.ExecutableName) ? item.DisplayName : item.ExecutableName,
                ProductName = item.DisplayName,
                ExecutablePath = item.ExecutablePath,
                Aumid = item.Aumid,
                PackageFamilyName = pfn,
                IconPath = item.IconPath,
                IsEnabled = true
            };
            AppsList.Add(addedRule);
            return true;
        }

        private bool TryAddExecutableToList(string filePath, out AppLockRule? addedRule)
        {
            addedRule = null;
            try
            {
                string fileName = System.IO.Path.GetFileName(filePath);
                if (CriticalSystemProcesses.IsCritical(fileName))
                    return false;

                var versionInfo = System.Diagnostics.FileVersionInfo.GetVersionInfo(filePath);

                string originalName = versionInfo.OriginalFilename ?? string.Empty;
                string productName = versionInfo.ProductName ?? string.Empty;

                if (productName.Contains("Windows", StringComparison.OrdinalIgnoreCase) &&
                    productName.Contains("Operating System", StringComparison.OrdinalIgnoreCase))
                {
                    productName = string.Empty;
                }

                if (string.IsNullOrWhiteSpace(originalName) && string.IsNullOrWhiteSpace(productName))
                {
                    originalName = fileName;
                }

                bool isDuplicate = AppsList.Any(x =>
                x.Name.Equals(fileName, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrEmpty(originalName) && !string.IsNullOrEmpty(x.OriginalFileName) && x.OriginalFileName.Equals(originalName, StringComparison.OrdinalIgnoreCase)))
                ||
                SystemAppsList.Any(x =>
                x.Name.Equals(fileName, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrEmpty(originalName) && !string.IsNullOrEmpty(x.OriginalFileName) && x.OriginalFileName.Equals(originalName, StringComparison.OrdinalIgnoreCase)));

                if (isDuplicate)
                    return false;

                addedRule = new AppLockRule
                {
                    Name = fileName,
                    OriginalFileName = originalName,
                    ProductName = productName,
                    ExecutablePath = filePath,
                    IsEnabled = true
                };
                AppsList.Add(addedRule);

                return true;
            }
            catch
            {
                return false;
            }
        }

        private void RemoveApp_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn)
            {
                AppLockRule? rule = btn.Tag switch
                {
                    AppLockListItem item => item.Rule,
                    AppLockRule r => r,
                    _ => null
                };

                if (rule != null)
                {
                    AppsList.Remove(rule);
                    _appItemMap.Remove(rule);
                    RefreshFilteredAppsList();
                }
            }
        }

        private async void SaveApps_Click(object sender, RoutedEventArgs e)
        {
            _config.ProtectedApps = AppsList.Concat(SystemAppsList)
            .GroupBy(x => x.GetAppKey(), StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();
            await SaveConfigAndNotifyAsync();
        }

        private async void HardeningSwitch_Toggled(object sender, RoutedEventArgs e)
        {
            if (_config == null || HardeningSwitch == null || SystemToolsContainer == null) return;

            bool isEnabled = HardeningSwitch.IsOn;
            foreach (var oldSys in SystemAppsList)
                _appItemMap.Remove(oldSys);
            SystemAppsList.Clear();

            if (isEnabled)
            {
                var duplicates = AppsList.Where(a => _systemTools.Any(st => st.Name.Equals(a.Name, StringComparison.OrdinalIgnoreCase))).ToList();
                foreach (var dup in duplicates)
                {
                    AppsList.Remove(dup);
                    _appItemMap.Remove(dup);
                }

                foreach (var tool in _systemTools)
                {
                    SystemAppsList.Add(new AppLockRule
                    {
                        Name = tool.Name,
                        OriginalFileName = tool.OriginalFileName,
                        IsEnabled = true
                    });
                }
            }

            RebuildSystemAppItems();
            RefreshFilteredAppsList();
            if (isEnabled)
                _ = ResolveAndLoadAppIconsAsync(SystemAppsList.ToList());

            SystemToolsContainer.Visibility = isEnabled ? Visibility.Visible : Visibility.Collapsed;

            _config.ProtectedApps = AppsList.Concat(SystemAppsList)
            .GroupBy(x => x.GetAppKey(), StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

            await SaveConfigAndNotifyAsync(isEnabled
                ? LocalizationManager.T("Protection.HardeningEnabledMsg", "System Hardening Enabled: OS tools are locked.")
                : LocalizationManager.T("Protection.HardeningDisabledMsg", "System Hardening Disabled."));
        }

        private async void SaveSettings_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;

            var selectedRadio = UnlockModeRadioButtons.SelectedItem as RadioButton;
            if (selectedRadio != null && selectedRadio.Tag != null)
                _config.UnlockMode = selectedRadio.Tag.ToString() ?? "AppSpecific";

            _config.TimeoutMinutes = (int)TimeoutNumberBox.Value;
            _config.PollingIntervalMs = (int)PollingIntervalBox.Value;
            await SaveConfigAndNotifyAsync(LocalizationManager.T("Protection.SettingsSaved", "Protection settings saved successfully."));
        }

        private async void EnableLoggingSwitch_Toggled(object sender, RoutedEventArgs e)
        {
            if (_config == null || EnableLoggingSwitch == null) return;

            if (_config.EnableLogging != EnableLoggingSwitch.IsOn)
            {
                _config.EnableLogging = EnableLoggingSwitch.IsOn;
                await SaveConfigAndNotifyAsync(_config.EnableLogging
                    ? LocalizationManager.T("BackupLogs.LoggingEnabledMsg", "File Activity Logging enabled.")
                    : LocalizationManager.T("BackupLogs.LoggingDisabledMsg", "File Activity Logging disabled."));
            }
        }

        private void OpenAuditLog_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;

            try
            {
                string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                string logPath = System.IO.Path.Combine(programData, "SecureAppLocker", "audit.log");

                if (!System.IO.File.Exists(logPath))
                {
                    ShowInfo(LocalizationManager.T("BackupLogs.LogNotCreated", "Log file has not been created yet."));
                    return;
                }

                try
                {
                    System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = logPath,
                        UseShellExecute = true
                    });
                }
                catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1155)
                {
                    System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = "notepad.exe",
                        Arguments = $"\"{logPath}\"",
                        UseShellExecute = true
                    });
                }
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("BackupLogs.OpenLogFailed", "Failed to open log file: {0}", ex.Message));
            }
        }

        private void PopulateLogRetentionComboBox()
        {
            if (LogRetentionComboBox == null) return;

            _isPopulatingLogRetention = true;
            try
            {
                var options = new List<RetentionOptionItem>
                {
                    new(0, LocalizationManager.T("BackupLogs.RetentionNever", "Never (Keep forever)")),
                    new(7, LocalizationManager.T("BackupLogs.Retention7Days", "Delete entries older than 7 days")),
                    new(14, LocalizationManager.T("BackupLogs.Retention14Days", "Delete entries older than 14 days")),
                    new(30, LocalizationManager.T("BackupLogs.Retention30Days", "Delete entries older than 30 days (Recommended)")),
                    new(90, LocalizationManager.T("BackupLogs.Retention90Days", "Delete entries older than 90 days"))
                };

                LogRetentionComboBox.ItemsSource = options;
                int normalized = LogRetentionPolicy.Normalize(_config.LogRetentionDays);
                LogRetentionComboBox.SelectedItem = options.FirstOrDefault(o => o.Days == normalized) ?? options[3];
            }
            finally
            {
                _isPopulatingLogRetention = false;
            }
        }

        private async void LogRetentionComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_isPopulatingLogRetention || _config == null || LogRetentionComboBox?.SelectedItem is not RetentionOptionItem selected)
                return;

            int normalized = LogRetentionPolicy.Normalize(selected.Days);
            if (_config.LogRetentionDays != normalized)
            {
                _config.LogRetentionDays = normalized;
                await SaveConfigAndNotifyAsync(LocalizationManager.T("BackupLogs.RetentionSaved", "Log retention period updated."));
            }
        }

        private async void ClearActivityLog_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;

            try
            {
                string logPath = LogManager.GetLogFilePath();
                if (!File.Exists(logPath))
                {
                    ShowInfo(LocalizationManager.T("BackupLogs.LogNotCreated", "Log file has not been created yet."));
                    return;
                }

                var dialog = new ContentDialog
                {
                    Title = LocalizationManager.T("BackupLogs.ClearLogDialogTitle", "Clear Activity Log"),
                    Content = new TextBlock
                    {
                        Text = LocalizationManager.T("BackupLogs.ClearLogConfirmMsg", "Permanently delete all entries in audit.log? This action cannot be undone."),
                        TextWrapping = TextWrapping.Wrap
                    },
                    PrimaryButtonText = LocalizationManager.T("BackupLogs.ClearLogAction", "Clear Log"),
                    CloseButtonText = LocalizationManager.T("Common.Cancel", "Cancel"),
                    DefaultButton = ContentDialogButton.Close,
                    XamlRoot = this.Content.XamlRoot
                };

                var result = await dialog.ShowAsync();
                if (result != ContentDialogResult.Primary)
                    return;

                string? reply = await SendCommandPipeRequestAsync("CLEAR_AUDIT_LOG");
                if (reply == "SUCCESS")
                {
                    ShowSuccess(LocalizationManager.T("BackupLogs.LogCleared", "Activity log cleared successfully."));
                }
                else if (reply == "EMPTY")
                {
                    ShowInfo(LocalizationManager.T("BackupLogs.LogNotCreated", "Log file has not been created yet."));
                }
                else
                {
                    bool cleared = LogManager.ClearLog();
                    if (cleared)
                        ShowSuccess(LocalizationManager.T("BackupLogs.LogCleared", "Activity log cleared successfully."));
                    else
                        ShowInfo(LocalizationManager.T("BackupLogs.LogNotCreated", "Log file has not been created yet."));
                }
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("BackupLogs.ClearLogFailed", "Failed to clear log file: {0}", ex.Message));
            }
        }

        private async void AutoUnlockSwitch_Toggled(object sender, RoutedEventArgs e)
        {
            if (_config == null || AutoUnlockSwitch == null) return;

            if (_config.AutoUnlockOnMatch != AutoUnlockSwitch.IsOn)
            {
                _config.AutoUnlockOnMatch = AutoUnlockSwitch.IsOn;
                await SaveConfigAndNotifyAsync(_config.AutoUnlockOnMatch
                    ? LocalizationManager.T("Protection.AutoUnlockEnabledMsg", "Auto-unlock on password match enabled.")
                    : LocalizationManager.T("Protection.AutoUnlockDisabledMsg", "Auto-unlock on password match disabled."));
            }
        }

        private async void MaskedAlertsSwitch_Toggled(object sender, RoutedEventArgs e)
        {
            if (_config == null || MaskedAlertsSwitch == null) return;

            if (_config.ShowMaskedNotificationAlerts != MaskedAlertsSwitch.IsOn)
            {
                _config.ShowMaskedNotificationAlerts = MaskedAlertsSwitch.IsOn;
                await SaveConfigAndNotifyAsync(_config.ShowMaskedNotificationAlerts
                    ? LocalizationManager.T("Protection.MaskedAlertsEnabledMsg", "Masked notification alerts enabled.")
                    : LocalizationManager.T("Protection.MaskedAlertsDisabledMsg", "Masked notification alerts disabled."));
            }
        }

        private List<PolicyOptionItem> BuildPolicyOptions()
        {
            return new List<PolicyOptionItem>
            {
                new(StrictLockPolicy.KeepOpen, LocalizationManager.T("Protection.PolicyKeepOpen", "Keep open apps (block new launches only)")),
                new(StrictLockPolicy.CloseHardeningOnly, LocalizationManager.T("Protection.PolicyCloseHardeningOnly", "Close System Hardening tools only (Recommended)")),
                new(StrictLockPolicy.CloseAllStrict, LocalizationManager.T("Protection.PolicyCloseAllStrict", "Close all Strict-mode apps"))
            };
        }

        private void PopulateLockPolicyComboBoxes()
        {
            _isPopulatingLockPolicies = true;
            try
            {
                void BindCombo(ComboBox? combo, string currentPolicy)
                {
                    if (combo == null) return;
                    var options = BuildPolicyOptions();
                    combo.ItemsSource = options;
                    string normalized = StrictLockPolicy.Normalize(currentPolicy);
                    combo.SelectedItem = options.FirstOrDefault(o => o.Value.Equals(normalized, StringComparison.OrdinalIgnoreCase))
                        ?? options[1];
                }

                BindCombo(LockNowPolicyComboBox, _config.LockNowPolicy);
                BindCombo(SessionLockPolicyComboBox, _config.SessionLockPolicy);
                BindCombo(UsbRemovalPolicyComboBox, _config.UsbRemovalPolicy);
            }
            finally
            {
                _isPopulatingLockPolicies = false;
            }
        }

        private async void LockNowPolicyComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_isPopulatingLockPolicies || _config == null || LockNowPolicyComboBox?.SelectedItem is not PolicyOptionItem selected)
                return;

            string normalized = StrictLockPolicy.Normalize(selected.Value);
            if (!string.Equals(_config.LockNowPolicy, normalized, StringComparison.OrdinalIgnoreCase))
            {
                _config.LockNowPolicy = normalized;
                await SaveConfigAndNotifyAsync(LocalizationManager.T("Protection.LockNowPolicySaved", "Lock Now policy updated."));
            }
        }

        private async void SessionLockPolicyComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_isPopulatingLockPolicies || _config == null || SessionLockPolicyComboBox?.SelectedItem is not PolicyOptionItem selected)
                return;

            string normalized = StrictLockPolicy.Normalize(selected.Value);
            if (!string.Equals(_config.SessionLockPolicy, normalized, StringComparison.OrdinalIgnoreCase))
            {
                _config.SessionLockPolicy = normalized;
                await SaveConfigAndNotifyAsync(LocalizationManager.T("Protection.SessionLockPolicySaved", "Lock Screen policy updated."));
            }
        }

        private async void UsbRemovalPolicyComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (_isPopulatingLockPolicies || _config == null || UsbRemovalPolicyComboBox?.SelectedItem is not PolicyOptionItem selected)
                return;

            string normalized = StrictLockPolicy.Normalize(selected.Value);
            if (!string.Equals(_config.UsbRemovalPolicy, normalized, StringComparison.OrdinalIgnoreCase))
            {
                _config.UsbRemovalPolicy = normalized;
                await SaveConfigAndNotifyAsync(LocalizationManager.T("UsbKeys.RemovalPolicySaved", "USB removal policy updated."));
            }
        }

        private async void LockoutSwitch_Toggled(object sender, RoutedEventArgs e)
        {
            if (_config == null || LockoutSwitch == null) return;

            if (LockoutSettingsContainer != null)
                LockoutSettingsContainer.Visibility = LockoutSwitch.IsOn ? Visibility.Visible : Visibility.Collapsed;

            if (_config.EnableFailedAttemptLockout != LockoutSwitch.IsOn)
            {
                _config.EnableFailedAttemptLockout = LockoutSwitch.IsOn;
                await SaveConfigAndNotifyAsync(_config.EnableFailedAttemptLockout
                    ? LocalizationManager.T("Protection.LockoutEnabledMsg", "Failed attempt lockout enabled.")
                    : LocalizationManager.T("Protection.LockoutDisabledMsg", "Failed attempt lockout disabled."));
            }
        }

        private async void SaveLockoutSettings_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;

            int maxAttempts = double.IsNaN(MaxFailedAttemptsBox.Value) ? 5 : Math.Clamp((int)MaxFailedAttemptsBox.Value, 3, 20);
            int durationMinutes = double.IsNaN(LockoutDurationBox.Value) ? 5 : Math.Clamp((int)LockoutDurationBox.Value, 1, 60);

            MaxFailedAttemptsBox.Value = maxAttempts;
            LockoutDurationBox.Value = durationMinutes;

            _config.MaxFailedAttempts = maxAttempts;
            _config.LockoutDurationMinutes = durationMinutes;

            await SaveConfigAndNotifyAsync(LocalizationManager.T("Protection.LockoutSettingsSaved", "Lockout settings saved successfully."));
        }

        private static readonly System.Text.Json.JsonSerializerOptions BackupJsonOptions = new()
        {
            TypeInfoResolver = new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver(),
            WriteIndented = true,
            PropertyNameCaseInsensitive = true
        };

        private string? ShowSaveJsonDialog(string defaultFileName)
        {
            string jsonFilter = LocalizationManager.T("BackupLogs.FileFilterJson", "JSON Files (*.json)");
            string allFilter = LocalizationManager.T("Common.FileFilterAll", "All Files (*.*)");

            var ofn = new OpenFileName
            {
                hwndOwner = WinRT.Interop.WindowNative.GetWindowHandle(this),
                lpstrFilter = $"{jsonFilter}\0*.json\0{allFilter}\0*.*\0",
                lpstrDefExt = "json",
                lpstrTitle = LocalizationManager.T("BackupLogs.ExportDialogTitle", "Export Configuration Backup"),
                // OFN_EXPLORER | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR
                Flags = 0x0008080A
            };

            char[] buffer = new char[2048];
            defaultFileName.CopyTo(0, buffer, 0, Math.Min(defaultFileName.Length, buffer.Length - 1));
            ofn.lpstrFile = new string(buffer);
            ofn.nMaxFile = buffer.Length;

            if (!GetSaveFileName(ofn))
                return null;

            int nullIndex = ofn.lpstrFile.IndexOf('\0');
            return nullIndex >= 0 ? ofn.lpstrFile.Substring(0, nullIndex) : ofn.lpstrFile;
        }

        private string? ShowOpenJsonDialog()
        {
            string jsonFilter = LocalizationManager.T("BackupLogs.FileFilterJson", "JSON Files (*.json)");
            string allFilter = LocalizationManager.T("Common.FileFilterAll", "All Files (*.*)");

            var ofn = new OpenFileName
            {
                hwndOwner = WinRT.Interop.WindowNative.GetWindowHandle(this),
                lpstrFilter = $"{jsonFilter}\0*.json\0{allFilter}\0*.*\0",
                lpstrFile = new string(new char[2048]),
                lpstrTitle = LocalizationManager.T("BackupLogs.ImportDialogTitle", "Import Configuration Backup"),
                // OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR
                Flags = 0x00081808
            };
            ofn.nMaxFile = ofn.lpstrFile.Length;

            if (!GetOpenFileName(ofn))
                return null;

            int nullIndex = ofn.lpstrFile.IndexOf('\0');
            return nullIndex >= 0 ? ofn.lpstrFile.Substring(0, nullIndex) : ofn.lpstrFile;
        }

        private bool IsSystemHardeningEnabled(LockerConfig config) =>
            _systemTools.All(tool => config.ProtectedApps.Any(app => app.Name.Equals(tool.Name, StringComparison.OrdinalIgnoreCase)));

        private bool IsSystemToolRule(AppLockRule rule) =>
            _systemTools.Any(st =>
                st.Name.Equals(rule.Name, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrWhiteSpace(rule.OriginalFileName) &&
                 st.OriginalFileName.Equals(rule.OriginalFileName, StringComparison.OrdinalIgnoreCase)));

        private static bool IsDuplicateRule(IEnumerable<AppLockRule> existingRules, AppLockRule candidate)
        {
            if (candidate.IsStoreApp)
            {
                string candPfn = candidate.GetEffectivePackageFamilyName();
                return existingRules.Any(x =>
                    x.IsStoreApp &&
                    ((!string.IsNullOrWhiteSpace(candidate.Aumid) && x.Aumid.Equals(candidate.Aumid, StringComparison.OrdinalIgnoreCase)) ||
                     (!string.IsNullOrWhiteSpace(candPfn) && x.GetEffectivePackageFamilyName().Equals(candPfn, StringComparison.OrdinalIgnoreCase))));
            }

            return existingRules.Any(x =>
                !x.IsStoreApp &&
                (x.Name.Equals(candidate.Name, StringComparison.OrdinalIgnoreCase) ||
                 (!string.IsNullOrWhiteSpace(candidate.OriginalFileName) &&
                  !string.IsNullOrWhiteSpace(x.OriginalFileName) &&
                  x.OriginalFileName.Equals(candidate.OriginalFileName, StringComparison.OrdinalIgnoreCase))));
        }

        private async void RefreshUsbStatusAsync()
        {
            if (UsbStatusText == null)
                return;

            var keysSnapshot = _config.UsbKeys.ToList();
            if (keysSnapshot.Count == 0)
            {
                UsbStatusText.Text = LocalizationManager.T("UsbKeys.StatusNoneRegistered", "No USB keys registered.");
                UsbStatusText.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
                return;
            }

            var match = await Task.Run(() =>
            {
                if (UsbKeyHelper.TryFindAuthorizedUsb(keysSnapshot, out var rule, out string keyPath) && rule != null)
                    return (rule, keyPath);
                return ((UsbKeyRule?)null, string.Empty);
            });

            if (match.Item1 != null)
            {
                string root = System.IO.Path.GetPathRoot(match.Item2) ?? string.Empty;
                UsbStatusText.Text = LocalizationManager.F("UsbKeys.StatusConnected", "Connected and active: {0} ({1})", match.Item1.Label, root.TrimEnd('\\'));
                UsbStatusText.Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.LimeGreen);
            }
            else
            {
                UsbStatusText.Text = LocalizationManager.T("UsbKeys.StatusNotConnected", "Registered USB key not connected.");
                UsbStatusText.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
            }
        }

        private void RefreshUsbStatus_Click(object sender, RoutedEventArgs e)
        {
            RefreshUsbStatusAsync();
        }

        private async void RegisterUsbKey_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;

            List<UsbDriveInfo> drives;
            try
            {
                drives = await Task.Run(UsbKeyHelper.GetConnectedUsbDrives);
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("UsbKeys.ScanFailed", "Failed to scan USB drives: {0}", ex.Message));
                return;
            }

            if (drives.Count == 0)
            {
                ShowInfo(LocalizationManager.T("UsbKeys.NoDrivesDetected", "No USB storage drives detected. Plug in a USB drive and try again."));
                return;
            }

            var driveCombo = new ComboBox
            {
                ItemsSource = drives,
                DisplayMemberPath = "DisplayName",
                SelectedIndex = 0,
                HorizontalAlignment = HorizontalAlignment.Stretch
            };

            var labelBox = new TextBox
            {
                Header = LocalizationManager.T("UsbKeys.KeyLabelHeader", "Key Label"),
                Text = drives[0].DisplayName,
                PlaceholderText = LocalizationManager.T("UsbKeys.KeyLabelPlaceholder", "e.g., Main USB Key")
            };

            var detailsText = new TextBlock
            {
                Text = LocalizationManager.F("UsbKeys.DriveDetailsFormat", "Volume GUID: {0}\nHardware ID: {1}", drives[0].VolumeGuid, drives[0].HardwareId),
                FontSize = 11,
                Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
                TextWrapping = TextWrapping.Wrap
            };

            driveCombo.SelectionChanged += (s, args) =>
            {
                if (driveCombo.SelectedItem is UsbDriveInfo selected)
                {
                    labelBox.Text = selected.DisplayName;
                    detailsText.Text = LocalizationManager.F("UsbKeys.DriveDetailsFormat", "Volume GUID: {0}\nHardware ID: {1}", selected.VolumeGuid, selected.HardwareId);
                }
            };

            var stackPanel = new StackPanel
            {
                Spacing = 10,
                Children =
                {
                    new TextBlock
                    {
                        Text = LocalizationManager.T("UsbKeys.RegisterDialogDesc", "A hidden 256-bit key entry (.salkeys) will be added to the selected USB drive and bound to this PC's hardware ID and Volume GUID. Existing keys for other PCs are preserved."),
                        TextWrapping = TextWrapping.Wrap,
                        FontSize = 12
                    },
                    driveCombo,
                    labelBox,
                    detailsText
                }
            };

            var dialog = new ContentDialog
            {
                Title = LocalizationManager.T("UsbKeys.RegisterDialogTitle", "Register Hardware USB Key"),
                Content = stackPanel,
                PrimaryButtonText = LocalizationManager.T("UsbKeys.RegisterAction", "Register"),
                CloseButtonText = LocalizationManager.T("Common.Cancel", "Cancel"),
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = this.Content.XamlRoot
            };

            var result = await dialog.ShowAsync();
            if (result != ContentDialogResult.Primary || driveCombo.SelectedItem is not UsbDriveInfo chosenDrive)
                return;

            try
            {
                var replacedIds = _config.UsbKeys
                    .Where(k => k.VolumeGuid.Equals(chosenDrive.VolumeGuid, StringComparison.OrdinalIgnoreCase))
                    .Select(k => k.Id)
                    .ToList();

                var newRule = UsbKeyHelper.ProvisionUsbKey(chosenDrive, labelBox.Text, replacedIds);

                _config.UsbKeys.RemoveAll(k => k.VolumeGuid.Equals(newRule.VolumeGuid, StringComparison.OrdinalIgnoreCase));
                _config.UsbKeys.Add(newRule);

                UsbKeysList.Clear();
                foreach (var k in _config.UsbKeys) UsbKeysList.Add(k);
                if (UsbKeysListView != null)
                    UsbKeysListView.Visibility = Visibility.Visible;

                await SaveConfigAndNotifyAsync(LocalizationManager.F("UsbKeys.RegisteredMsg", "USB key '{0}' registered.", newRule.Label));
                RefreshUsbStatusAsync();
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("UsbKeys.RegisterFailed", "Failed to register USB key: {0}", ex.Message));
            }
        }

        private async void RemoveUsbKey_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is UsbKeyRule keyRule)
            {
                bool deleteLegacyFile = false;
                bool hasLegacyFile = await Task.Run(() => UsbKeyHelper.HasLegacyKeyFileOnDrive(keyRule.VolumeGuid));

                if (hasLegacyFile)
                {
                    var deleteLegacyCheck = new CheckBox
                    {
                        Content = LocalizationManager.T("UsbKeys.DeleteLegacyCheck", "Also delete the legacy .salkey file from the USB drive"),
                        IsChecked = false
                    };

                    var stackPanel = new StackPanel
                    {
                        Spacing = 8,
                        Children =
                        {
                            new TextBlock
                            {
                                Text = LocalizationManager.F("UsbKeys.RevokeLegacyPrompt", "Revoke USB key '{0}' on this PC? Only delete the legacy .salkey file if no older SecureAppLocker installation uses it.", keyRule.Label),
                                TextWrapping = TextWrapping.Wrap
                            },
                            deleteLegacyCheck
                        }
                    };

                    var dialog = new ContentDialog
                    {
                        Title = LocalizationManager.T("UsbKeys.RevokeDialogTitle", "Revoke USB Key"),
                        Content = stackPanel,
                        PrimaryButtonText = LocalizationManager.T("UsbKeys.RevokeAction", "Revoke"),
                        CloseButtonText = LocalizationManager.T("Common.Cancel", "Cancel"),
                        DefaultButton = ContentDialogButton.Primary,
                        XamlRoot = this.Content.XamlRoot
                    };

                    var result = await dialog.ShowAsync();
                    if (result != ContentDialogResult.Primary)
                        return;

                    deleteLegacyFile = deleteLegacyCheck.IsChecked == true;
                }

                _config.UsbKeys.RemoveAll(k => k.Id == keyRule.Id || k.VolumeGuid.Equals(keyRule.VolumeGuid, StringComparison.OrdinalIgnoreCase));
                UsbKeysList.Remove(keyRule);

                if (UsbKeysListView != null)
                    UsbKeysListView.Visibility = UsbKeysList.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

                await Task.Run(() => UsbKeyHelper.TryRemoveKeyEntryFromDrive(keyRule.VolumeGuid, keyRule.Id, deleteLegacyFile));
                await SaveConfigAndNotifyAsync(LocalizationManager.F("UsbKeys.RevokedMsg", "USB key '{0}' revoked.", keyRule.Label));
                RefreshUsbStatusAsync();
            }
        }

        private void ExportConfig_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;

            try
            {
                string defaultName = $"SecureAppLocker_Backup_{DateTime.Now:yyyy-MM-dd}.json";
                string? filePath = ShowSaveJsonDialog(defaultName);
                if (string.IsNullOrWhiteSpace(filePath))
                    return;

                var activeConfig = ConfigManager.LoadConfig();
                bool isHardeningEnabled = IsSystemHardeningEnabled(activeConfig);

                var exportedApps = new List<AppLockRule>();
                foreach (var app in activeConfig.ProtectedApps)
                {
                    if (app == null || string.IsNullOrWhiteSpace(app.Name))
                        continue;

                    if (isHardeningEnabled && IsSystemToolRule(app))
                        continue;

                    if (!IsDuplicateRule(exportedApps, app))
                        exportedApps.Add(app);
                }

                var backup = new ConfigBackup
                {
                    SchemaVersion = 1,
                    ExportedAtUtc = DateTime.UtcNow,
                    SystemHardeningEnabled = isHardeningEnabled,
                    ProtectedApps = exportedApps,
                    TrustedParents = activeConfig.TrustedParents
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .ToList(),
                    TrustedCommands = activeConfig.TrustedCommands
                        .Where(c => c != null && !string.IsNullOrWhiteSpace(c.CommandSnippet))
                        .ToList(),
                    UnlockMode = activeConfig.UnlockMode,
                    TimeoutMinutes = activeConfig.TimeoutMinutes,
                    PollingIntervalMs = activeConfig.PollingIntervalMs,
                    EnableLogging = activeConfig.EnableLogging,
                    AutoUnlockOnMatch = activeConfig.AutoUnlockOnMatch,
                    Language = activeConfig.Language,
                    EnableFailedAttemptLockout = activeConfig.EnableFailedAttemptLockout,
                    MaxFailedAttempts = Math.Clamp(activeConfig.MaxFailedAttempts, 3, 20),
                    LockoutDurationMinutes = Math.Clamp(activeConfig.LockoutDurationMinutes, 1, 60),
                    ShowMaskedNotificationAlerts = activeConfig.ShowMaskedNotificationAlerts,
                    LockNowPolicy = StrictLockPolicy.Normalize(activeConfig.LockNowPolicy),
                    SessionLockPolicy = StrictLockPolicy.Normalize(activeConfig.SessionLockPolicy),
                    UsbRemovalPolicy = StrictLockPolicy.Normalize(activeConfig.UsbRemovalPolicy),
                    LogRetentionDays = LogRetentionPolicy.Normalize(activeConfig.LogRetentionDays)
                };

                string json = System.Text.Json.JsonSerializer.Serialize(backup, BackupJsonOptions);
                System.IO.File.WriteAllText(filePath, json, System.Text.Encoding.UTF8);

                ShowSuccess(LocalizationManager.F("BackupLogs.ExportSuccess", "Configuration exported to {0}.", System.IO.Path.GetFileName(filePath)));
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("BackupLogs.ExportFailed", "Failed to export configuration: {0}", ex.Message));
            }
        }

        private async void ImportConfig_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;

            try
            {
                string? filePath = ShowOpenJsonDialog();
                if (string.IsNullOrWhiteSpace(filePath))
                    return;

                string json = System.IO.File.ReadAllText(filePath, System.Text.Encoding.UTF8);
                if (!TryValidateBackupJson(json))
                {
                    ShowError(LocalizationManager.T("BackupLogs.InvalidBackup", "The selected file is not a valid SecureAppLocker backup."));
                    return;
                }

                var backup = System.Text.Json.JsonSerializer.Deserialize<ConfigBackup>(json, BackupJsonOptions);
                if (backup == null)
                {
                    ShowError(LocalizationManager.T("BackupLogs.ParseBackupFailed", "Failed to parse the selected backup file."));
                    return;
                }

                var importedApps = new List<AppLockRule>();
                foreach (var app in backup.ProtectedApps ?? Enumerable.Empty<AppLockRule>())
                {
                    if (app == null || string.IsNullOrWhiteSpace(app.Name))
                        continue;

                    string name = app.Name.Trim();
                    bool isStoreRule = !string.IsNullOrWhiteSpace(app.PackageFamilyName) || !string.IsNullOrWhiteSpace(app.Aumid);
                    if (!isStoreRule && CriticalSystemProcesses.IsCritical(name))
                        continue;

                    var clean = new AppLockRule
                    {
                        Name = name,
                        IsEnabled = app.IsEnabled,
                        OriginalFileName = (app.OriginalFileName ?? string.Empty).Trim(),
                        ProductName = (app.ProductName ?? string.Empty).Trim(),
                        ExecutablePath = (app.ExecutablePath ?? string.Empty).Trim(),
                        LockMode = string.Equals(app.LockMode, "Window", StringComparison.OrdinalIgnoreCase) ? "Window" : "Process",
                        Aumid = (app.Aumid ?? string.Empty).Trim(),
                        PackageFamilyName = (app.PackageFamilyName ?? string.Empty).Trim(),
                        IconPath = (app.IconPath ?? string.Empty).Trim()
                    };

                    if (backup.SystemHardeningEnabled && IsSystemToolRule(clean))
                        continue;

                    if (!IsDuplicateRule(importedApps, clean))
                        importedApps.Add(clean);
                }

                var importedParents = (backup.TrustedParents ?? new List<string>())
                    .Where(p => !string.IsNullOrWhiteSpace(p))
                    .Select(p => p.Trim())
                    .Distinct(StringComparer.OrdinalIgnoreCase)
                    .ToList();

                var importedCommands = (backup.TrustedCommands ?? new List<TrustedCommandRule>())
                    .Where(c => c != null && !string.IsNullOrWhiteSpace(c.CommandSnippet))
                    .Select(c => new TrustedCommandRule
                    {
                        ParentProcess = (c.ParentProcess ?? string.Empty).Trim(),
                        CommandSnippet = c.CommandSnippet.Trim()
                    })
                    .GroupBy(c => $"{c.ParentProcess.ToLowerInvariant()}\0{c.CommandSnippet.ToLowerInvariant()}")
                    .Select(g => g.First())
                    .ToList();

                string unlockMode = string.Equals(backup.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase)
                    ? "Global"
                    : "AppSpecific";
                int timeoutMinutes = Math.Clamp(backup.TimeoutMinutes, 0, 1440);
                int pollingIntervalMs = Math.Clamp(backup.PollingIntervalMs, 50, 2000);

                string hardeningStateText = backup.SystemHardeningEnabled
                    ? LocalizationManager.T("Common.Enabled", "Enabled")
                    : LocalizationManager.T("Common.Disabled", "Disabled");

                string unlockModeDisplay = unlockMode == "Global"
                    ? LocalizationManager.T("Protection.UnlockModeGlobal", "Global (Unlock All)")
                    : LocalizationManager.T("Protection.UnlockModeAppSpecific", "App Specific");

                var summaryText = new TextBlock
                {
                    Text = LocalizationManager.F(
                        "BackupLogs.ImportSummaryFormat",
                        "Protected Apps: {0}\nSystem Hardening: {1}\nTrusted Parents: {2}\nTrusted Commands: {3}\nUnlock Mode: {4} ({5} min, {6} ms)\n\nMerge adds missing rules while keeping your current settings. Replace All overwrites your current rules and settings. Your master password and recovery key are never modified.",
                        importedApps.Count,
                        hardeningStateText,
                        importedParents.Count,
                        importedCommands.Count,
                        unlockModeDisplay,
                        timeoutMinutes,
                        pollingIntervalMs),
                    TextWrapping = TextWrapping.Wrap
                };

                var dialog = new ContentDialog
                {
                    Title = LocalizationManager.T("BackupLogs.ImportDialogTitle", "Import Configuration Backup"),
                    Content = summaryText,
                    PrimaryButtonText = LocalizationManager.T("BackupLogs.MergeAction", "Merge"),
                    SecondaryButtonText = LocalizationManager.T("BackupLogs.ReplaceAllAction", "Replace All"),
                    CloseButtonText = LocalizationManager.T("Common.Cancel", "Cancel"),
                    DefaultButton = ContentDialogButton.Primary,
                    XamlRoot = this.Content.XamlRoot
                };

                var result = await dialog.ShowAsync();
                if (result != ContentDialogResult.Primary && result != ContentDialogResult.Secondary)
                    return;

                var freshConfig = ConfigManager.LoadConfig();
                bool finalHardening = result == ContentDialogResult.Secondary
                    ? backup.SystemHardeningEnabled
                    : (IsSystemHardeningEnabled(freshConfig) || backup.SystemHardeningEnabled);

                var finalApps = new List<AppLockRule>();
                void AddRule(AppLockRule? rule)
                {
                    if (rule == null || string.IsNullOrWhiteSpace(rule.Name))
                        return;
                    if (!rule.IsStoreApp && CriticalSystemProcesses.IsCritical(rule.Name))
                        return;
                    if (finalHardening && IsSystemToolRule(rule))
                        return;
                    if (!IsDuplicateRule(finalApps, rule))
                        finalApps.Add(rule);
                }

                if (result == ContentDialogResult.Primary)
                {
                    foreach (var existing in freshConfig.ProtectedApps)
                        AddRule(existing);
                }

                foreach (var app in importedApps)
                    AddRule(app);

                if (finalHardening)
                {
                    foreach (var tool in _systemTools)
                    {
                        finalApps.Add(new AppLockRule
                        {
                            Name = tool.Name,
                            OriginalFileName = tool.OriginalFileName,
                            IsEnabled = true
                        });
                    }
                }

                freshConfig.ProtectedApps = finalApps;

                if (result == ContentDialogResult.Secondary)
                {
                    freshConfig.TrustedParents = importedParents;
                    freshConfig.TrustedCommands = importedCommands;
                    freshConfig.UnlockMode = unlockMode;
                    freshConfig.TimeoutMinutes = timeoutMinutes;
                    freshConfig.PollingIntervalMs = pollingIntervalMs;
                    freshConfig.EnableLogging = backup.EnableLogging;
                    freshConfig.AutoUnlockOnMatch = backup.AutoUnlockOnMatch;
                    freshConfig.Language = LocalizationManager.NormalizeCode(backup.Language);
                    freshConfig.EnableFailedAttemptLockout = backup.EnableFailedAttemptLockout;
                    freshConfig.MaxFailedAttempts = Math.Clamp(backup.MaxFailedAttempts, 3, 20);
                    freshConfig.LockoutDurationMinutes = Math.Clamp(backup.LockoutDurationMinutes, 1, 60);
                    freshConfig.ShowMaskedNotificationAlerts = backup.ShowMaskedNotificationAlerts;
                    freshConfig.LockNowPolicy = StrictLockPolicy.Normalize(backup.LockNowPolicy);
                    freshConfig.SessionLockPolicy = StrictLockPolicy.Normalize(backup.SessionLockPolicy);
                    freshConfig.UsbRemovalPolicy = StrictLockPolicy.Normalize(backup.UsbRemovalPolicy);
                    freshConfig.LogRetentionDays = LogRetentionPolicy.Normalize(backup.LogRetentionDays);
                }
                else
                {
                    foreach (var parent in importedParents)
                    {
                        if (!freshConfig.TrustedParents.Contains(parent, StringComparer.OrdinalIgnoreCase))
                            freshConfig.TrustedParents.Add(parent);
                    }

                    foreach (var cmd in importedCommands)
                    {
                        bool exists = freshConfig.TrustedCommands.Any(x =>
                            x.ParentProcess.Equals(cmd.ParentProcess, StringComparison.OrdinalIgnoreCase) &&
                            x.CommandSnippet.Equals(cmd.CommandSnippet, StringComparison.OrdinalIgnoreCase));
                        if (!exists)
                            freshConfig.TrustedCommands.Add(cmd);
                    }
                }

                bool success = await ConfigManager.SaveConfigViaIPCAsync(freshConfig);
                if (!success)
                {
                    ShowError(LocalizationManager.T("BackupLogs.ImportSaveFailed", "Failed to save imported configuration via IPC."));
                    return;
                }

                LoadConfiguration();
                ShowSuccess(result == ContentDialogResult.Secondary
                    ? LocalizationManager.T("BackupLogs.ImportRestored", "Configuration restored from backup.")
                    : LocalizationManager.T("BackupLogs.ImportMerged", "Backup rules merged into current configuration."));
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("BackupLogs.ImportFailed", "Failed to import configuration: {0}", ex.Message));
            }
        }

        private static bool TryValidateBackupJson(string json)
        {
            try
            {
                using var doc = System.Text.Json.JsonDocument.Parse(json);
                return doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object &&
                       doc.RootElement.TryGetProperty("SchemaVersion", out var version) &&
                       version.ValueKind == System.Text.Json.JsonValueKind.Number;
            }
            catch
            {
                return false;
            }
        }

        private async void UpdatePassword_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;

            string oldPass = OldPasswordBox.Password;
            string newPass = NewPasswordBox.Password;
            string confirmPass = ConfirmPasswordBox.Password;

            if (string.IsNullOrEmpty(newPass))
            {
                ShowError(LocalizationManager.T("Password.EmptyError", "New password cannot be empty."));
                return;
            }

            if (newPass != confirmPass)
            {
                ShowError(LocalizationManager.T("Password.MismatchError", "New passwords do not match."));
                return;
            }

            if (!Regex.IsMatch(newPass, PasswordRegex))
            {
                ShowError(LocalizationManager.T("Password.InvalidCharsError", "Password contains invalid characters. Use only English letters, numbers, and standard punctuation."));
                return;
            }

            bool isDefaultPassword = VerifyDPAPIPassword("1234", _config.MasterPasswordHash);
            if (!isDefaultPassword && !VerifyDPAPIPassword(oldPass, _config.MasterPasswordHash))
            {
                ShowError(LocalizationManager.T("Password.IncorrectCurrentError", "Incorrect current password."));
                return;
            }

            var tempConfig = ConfigManager.LoadConfig();
            tempConfig.TimeoutMinutes = _config.TimeoutMinutes;
            tempConfig.PollingIntervalMs = _config.PollingIntervalMs;
            tempConfig.UnlockMode = _config.UnlockMode;
            tempConfig.IsActive = _config.IsActive;
            tempConfig.EnableLogging = _config.EnableLogging;
            tempConfig.AutoUnlockOnMatch = _config.AutoUnlockOnMatch;
            tempConfig.Language = _config.Language;
            tempConfig.EnableFailedAttemptLockout = _config.EnableFailedAttemptLockout;
            tempConfig.MaxFailedAttempts = _config.MaxFailedAttempts;
            tempConfig.LockoutDurationMinutes = _config.LockoutDurationMinutes;
            tempConfig.ShowMaskedNotificationAlerts = _config.ShowMaskedNotificationAlerts;
            tempConfig.LockModeGuideDismissed = _config.LockModeGuideDismissed;
            tempConfig.LockNowPolicy = StrictLockPolicy.Normalize(_config.LockNowPolicy);
            tempConfig.SessionLockPolicy = StrictLockPolicy.Normalize(_config.SessionLockPolicy);
            tempConfig.UsbRemovalPolicy = StrictLockPolicy.Normalize(_config.UsbRemovalPolicy);
            tempConfig.LogRetentionDays = LogRetentionPolicy.Normalize(_config.LogRetentionDays);
            tempConfig.ProtectedApps = _config.ProtectedApps.ToList();
            tempConfig.TrustedParents = _config.TrustedParents.ToList();
            tempConfig.TrustedCommands = _config.TrustedCommands.ToList();

            tempConfig.MasterPasswordHash = HashDPAPIPassword(newPass);

            string recoveryCode = GenerateRecoveryCode();
            tempConfig.EncryptedRecoveryCode = HashDPAPIPassword(recoveryCode);

            try
            {
                bool success = await ConfigManager.SaveConfigViaIPCAsync(tempConfig);
                if (!success) throw new Exception("Service IPC returned failure.");

                _config = tempConfig;

                OldPasswordBox.Password = string.Empty;
                NewPasswordBox.Password = string.Empty;
                ConfirmPasswordBox.Password = string.Empty;
                LoadConfiguration();

                await ShowRecoveryKeyDialogAsync(
                    LocalizationManager.T("Password.RecoveryGeneratedTitle", "Recovery Code Generated"),
                    recoveryCode,
                    LocalizationManager.T("Password.RecoveryGeneratedSubtitle", "Your offline recovery code is:"));
                ShowSuccess(LocalizationManager.T("Password.UpdatedSuccess", "Master Password updated successfully."));
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("Common.SaveFailed", "Failed to save configuration: {0}", ex.Message));
            }
        }

        private async Task ShowRecoveryKeyDialogAsync(string title, string recoveryCode, string subtitle)
        {
            var codeTextBox = new TextBox { Text = recoveryCode, IsReadOnly = true, Margin = new Thickness(0, 8, 8, 0), HorizontalAlignment = HorizontalAlignment.Stretch };
            var copyBtn = new Button { Content = LocalizationManager.T("Password.CopyToClipboard", "Copy to Clipboard"), Margin = new Thickness(0, 8, 0, 0) };
            copyBtn.Click += (s, e) =>
            {
                var dp = new Windows.ApplicationModel.DataTransfer.DataPackage();
                dp.SetText(recoveryCode);
                Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(dp);
                copyBtn.Content = LocalizationManager.T("Common.Copied", "Copied!");
            };
            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            Grid.SetColumn(codeTextBox, 0);
            Grid.SetColumn(copyBtn, 1);
            grid.Children.Add(codeTextBox);
            grid.Children.Add(copyBtn);

            var stackPanel = new StackPanel 
            { 
                Children = 
                { 
                    new TextBlock
                    {
                        Text = LocalizationManager.F(
                            "Password.RecoverySaveNotice",
                            "{0}\n\nPlease save this securely offline. You will need it to reset your password if you forget it.",
                            subtitle),
                        TextWrapping = TextWrapping.Wrap
                    }, 
                    grid 
                } 
            };

            ContentDialog dialog = new ContentDialog
            {
                Title = title,
                Content = stackPanel,
                CloseButtonText = LocalizationManager.T("Password.RecoverySavedButton", "I have saved it"),
                XamlRoot = this.Content.XamlRoot
            };
            await dialog.ShowAsync();
        }

        private async void ViewRecovery_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(_config.EncryptedRecoveryCode))
            {
                ShowError(LocalizationManager.T("Password.NoRecoveryAvailable", "No recovery key available to view. Please change your master password to generate one."));
                return;
            }

            var passwordBox = new PasswordBox { PlaceholderText = LocalizationManager.T("Auth.PasswordPlaceholder", "Enter Master Password") };
            var errorTextBlock = new TextBlock { Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red), Visibility = Visibility.Collapsed, Margin = new Thickness(0, 8, 0, 0) };
            var stackPanel = new StackPanel
            {
                Children =
                {
                    new TextBlock { Text = LocalizationManager.T("Password.VerifyToViewPrompt", "Verify your Master Password to view your recovery key."), Margin = new Thickness(0, 0, 0, 8) },
                    passwordBox,
                    errorTextBlock
                }
            };

            var dialog = new ContentDialog
            {
                Title = LocalizationManager.T("Password.VerifyTitle", "Verify Password"),
                Content = stackPanel,
                PrimaryButtonText = LocalizationManager.T("Password.VerifyAction", "Verify"),
                CloseButtonText = LocalizationManager.T("Common.Cancel", "Cancel"),
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = this.Content.XamlRoot
            };

            bool isValid = false;
            dialog.Closing += (s, args) =>
            {
                if (args.Result == ContentDialogResult.Primary && !isValid)
                {
                    if (VerifyDPAPIPassword(passwordBox.Password, _config.MasterPasswordHash))
                    {
                        isValid = true;
                    }
                    else
                    {
                        args.Cancel = true;
                        passwordBox.Password = string.Empty;
                        errorTextBlock.Text = LocalizationManager.T("Password.IncorrectTryAgain", "Incorrect password. Please try again.");
                        errorTextBlock.Visibility = Visibility.Visible;
                    }
                }
            };

            var result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary && isValid)
            {
                try
                {
                    byte[] encryptedBytes = Convert.FromBase64String(_config.EncryptedRecoveryCode);
                    string recoveryCode = CryptoHelper.UnprotectLocalData(encryptedBytes);
                    
                    await ShowRecoveryKeyDialogAsync(
                        LocalizationManager.T("Password.RecoveryBackupTitle", "Recovery Key Backup"),
                        recoveryCode,
                        LocalizationManager.T("Password.RecoveryCurrentSubtitle", "Your current recovery code is:"));
                }
                catch (Exception ex)
                {
                    ShowError(LocalizationManager.F("Password.DecryptRecoveryFailed", "Failed to decrypt recovery key: {0}", ex.Message));
                }
            }
        }

        private string GenerateRecoveryCode()
        {
            const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            return RandomNumberGenerator.GetString(chars, 16);
        }

        private async System.Threading.Tasks.Task SaveConfigAndNotifyAsync(string? message = null)
        {
            try
            {
                var freshConfig = ConfigManager.LoadConfig();
                freshConfig.TimeoutMinutes = _config.TimeoutMinutes;
                freshConfig.PollingIntervalMs = _config.PollingIntervalMs;
                freshConfig.UnlockMode = _config.UnlockMode;
                freshConfig.IsActive = _config.IsActive;
                if (_config.PausedUntilUtc.HasValue && DateTime.UtcNow >= _config.PausedUntilUtc.Value)
                {
                    _config.PausedUntilUtc = null;
                }
                freshConfig.PausedUntilUtc = _config.PausedUntilUtc;
                freshConfig.EnableLogging = _config.EnableLogging;
                freshConfig.AutoUnlockOnMatch = _config.AutoUnlockOnMatch;
                freshConfig.Language = LocalizationManager.NormalizeCode(_config.Language);
                freshConfig.EnableFailedAttemptLockout = _config.EnableFailedAttemptLockout;
                freshConfig.MaxFailedAttempts = Math.Clamp(_config.MaxFailedAttempts, 3, 20);
                freshConfig.LockoutDurationMinutes = Math.Clamp(_config.LockoutDurationMinutes, 1, 60);
                freshConfig.ShowMaskedNotificationAlerts = _config.ShowMaskedNotificationAlerts;
                freshConfig.LockModeGuideDismissed = _config.LockModeGuideDismissed;
                freshConfig.LockNowPolicy = StrictLockPolicy.Normalize(_config.LockNowPolicy);
                freshConfig.SessionLockPolicy = StrictLockPolicy.Normalize(_config.SessionLockPolicy);
                freshConfig.UsbRemovalPolicy = StrictLockPolicy.Normalize(_config.UsbRemovalPolicy);
                freshConfig.LogRetentionDays = LogRetentionPolicy.Normalize(_config.LogRetentionDays);
                freshConfig.ProtectedApps = _config.ProtectedApps.ToList();
                freshConfig.TrustedParents = _config.TrustedParents.ToList();
                freshConfig.TrustedCommands = _config.TrustedCommands.ToList();
                freshConfig.UsbKeys = _config.UsbKeys.ToList();

                bool success = await ConfigManager.SaveConfigViaIPCAsync(freshConfig);
                if (success)
                    ShowSuccess(message ?? LocalizationManager.T("Common.ConfigSaved", "Configuration saved successfully."));
                else
                    ShowError(LocalizationManager.T("Common.SaveIpcUnavailable", "Failed to save configuration via IPC. Service might be unavailable."));
            }
            catch (Exception ex)
            {
                ShowError(LocalizationManager.F("Common.SaveFailed", "Failed to save configuration: {0}", ex.Message));
            }
        }

        private void ShowError(string message)
        {
            StatusInfoBar.Severity = InfoBarSeverity.Error;
            StatusInfoBar.Message = message;
            StatusInfoBar.IsOpen = true;
        }

        private void ShowSuccess(string message)
        {
            StatusInfoBar.Severity = InfoBarSeverity.Success;
            StatusInfoBar.Message = message;
            StatusInfoBar.IsOpen = true;
        }

        private void ShowInfo(string message)
        {
            StatusInfoBar.Severity = InfoBarSeverity.Warning; 
            StatusInfoBar.Message = message;
            StatusInfoBar.IsOpen = true;
        }

        private async void DeactivateSwitch_Toggled(object sender, RoutedEventArgs e)
        {
            if (_config == null || DeactivateSwitch == null) return;
            
            if (_config.IsActive != DeactivateSwitch.IsOn)
            {
                _config.IsActive = DeactivateSwitch.IsOn;
                _config.PausedUntilUtc = null;
                UpdatePauseUiState();
                await SaveConfigAndNotifyAsync(_config.IsActive
                    ? LocalizationManager.T("Protection.ActivatedMsg", "Protection Activated.")
                    : LocalizationManager.T("Protection.DeactivatedMsg", "Protection Deactivated."));
            }
        }

        private async void PauseProtection_Click(object sender, RoutedEventArgs e)
        {
            if (_config == null || !_config.IsActive) return;

            if (sender is Button btn && btn.Tag is string tag && int.TryParse(tag, out int minutes) && minutes > 0)
            {
                _config.PausedUntilUtc = DateTime.UtcNow.AddMinutes(minutes);
                UpdatePauseUiState();
                await SaveConfigAndNotifyAsync(LocalizationManager.F("Protection.PausedMsg", "Protection paused for {0} minutes. It will auto-rearm automatically.", minutes));
            }
        }

        private async void ResumeProtection_Click(object sender, RoutedEventArgs e)
        {
            if (_config == null) return;

            _config.PausedUntilUtc = null;
            UpdatePauseUiState();
            await SaveConfigAndNotifyAsync(LocalizationManager.T("Protection.ResumedMsg", "Protection resumed."));
        }

        private void PauseTimer_Tick(object? sender, object e)
        {
            if (_config.PausedUntilUtc.HasValue && DateTime.UtcNow >= _config.PausedUntilUtc.Value)
            {
                _config.PausedUntilUtc = null;
                UpdatePauseUiState();
                ShowSuccess(LocalizationManager.T("Protection.PauseExpiredMsg", "Timed pause expired. Protection is active again."));
                return;
            }

            UpdatePauseUiState();
        }

        private void UpdatePauseUiState()
        {
            if (TimedPauseContainer == null || PauseStatusPanel == null || PauseStatusText == null)
                return;

            TimedPauseContainer.Visibility = _config.IsActive ? Visibility.Visible : Visibility.Collapsed;

            if (_config.IsActive && _config.PausedUntilUtc.HasValue)
            {
                TimeSpan remaining = _config.PausedUntilUtc.Value - DateTime.UtcNow;
                if (remaining > TimeSpan.Zero)
                {
                    int mins = (int)remaining.TotalMinutes;
                    int secs = remaining.Seconds;
                    string localEndTime = _config.PausedUntilUtc.Value.ToLocalTime().ToString("HH:mm");
                    PauseStatusText.Text = LocalizationManager.F("Protection.PausedCountdown", "Paused. Auto-rearms in {0}m {1:D2}s (at {2}).", mins, secs, localEndTime);
                    PauseStatusPanel.Visibility = Visibility.Visible;

                    if (!_pauseTimer.IsEnabled)
                        _pauseTimer.Start();
                    return;
                }

                _config.PausedUntilUtc = null;
            }

            PauseStatusPanel.Visibility = Visibility.Collapsed;
            if (_pauseTimer.IsEnabled)
                _pauseTimer.Stop();
        }

        // --- DPAPI Helper Methods ---
        private bool VerifyDPAPIPassword(string input, string base64Hash)
        {
            if (string.IsNullOrEmpty(base64Hash)) return false;
            try
            {
                byte[] encryptedBytes = Convert.FromBase64String(base64Hash);
                string decrypted = CryptoHelper.UnprotectLocalData(encryptedBytes);
                return input == decrypted;
            }
            catch
            {
                return false;
            }
        }

        private string HashDPAPIPassword(string input)
        {
            byte[] encryptedBytes = CryptoHelper.ProtectLocalData(input);
            return Convert.ToBase64String(encryptedBytes);
        }

        private static async Task<string?> SendCommandPipeRequestAsync(string request)
        {
            try
            {
                using var client = new NamedPipeClientStream(".", "SecureAppLocker_CommandPipe", PipeDirection.InOut, PipeOptions.Asynchronous);
                await client.ConnectAsync(1500);

                using var writer = new StreamWriter(client, leaveOpen: true) { AutoFlush = true };
                using var reader = new StreamReader(client, leaveOpen: true);

                await writer.WriteLineAsync(request);
                return await reader.ReadLineAsync();
            }
            catch
            {
                return null;
            }
        }

        private const int SW_RESTORE = 9;
        private const int SW_SHOW = 5;

        [DllImport("user32.dll")]
        private static extern bool IsIconic(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool BringWindowToTop(IntPtr hWnd);

        private void BringToFront()
        {
            IntPtr hWnd = WindowNative.GetWindowHandle(this);
            if (hWnd != IntPtr.Zero)
            {
                ShowWindow(hWnd, IsIconic(hWnd) ? SW_RESTORE : SW_SHOW);
                BringWindowToTop(hWnd);
                SetForegroundWindow(hWnd);
            }

            this.Activate();
        }

        private async Task StartActivationPipeServerAsync()
        {
            var pipeSecurity = new PipeSecurity();
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Deny));
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));
            pipeSecurity.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));

            while (true)
            {
                try
                {
                    using var server = NamedPipeServerStreamAcl.Create(
                        "SecureAppLocker_ManagerPipe",
                        PipeDirection.In,
                        NamedPipeServerStream.MaxAllowedServerInstances,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        0, 0, pipeSecurity);

                    await server.WaitForConnectionAsync();

                    using var reader = new StreamReader(server);
                    string? message = await reader.ReadLineAsync();
                    if (message == "ACTIVATE")
                    {
                        DispatcherQueue.TryEnqueue(BringToFront);
                    }
                    else if (message == "PAUSE_CLEARED")
                    {
                        DispatcherQueue.TryEnqueue(() =>
                        {
                            _config.PausedUntilUtc = null;
                            UpdatePauseUiState();
                        });
                    }
                }
                catch
                {
                    await Task.Delay(500);
                }
            }
        }
    }

    public sealed class AppLockListItem : INotifyPropertyChanged
    {
        private Microsoft.UI.Xaml.Media.ImageSource? _icon;

        public event PropertyChangedEventHandler? PropertyChanged;

        public AppLockRule Rule { get; }
        public string Name => Rule.Name;
        public bool IsStoreApp => Rule.IsStoreApp;

        public string DisplayTitle =>
            (Rule.IsStoreApp && !string.IsNullOrWhiteSpace(Rule.ProductName))
                ? Rule.ProductName
                : Rule.Name;

        public string StoreBadgeText => LocalizationManager.T("Apps.StoreBadge", "Store");
        public Visibility StoreBadgeVisibility => Rule.IsStoreApp ? Visibility.Visible : Visibility.Collapsed;

        public string Subtitle
        {
            get
            {
                if (Rule.IsStoreApp)
                {
                    if (!string.IsNullOrWhiteSpace(Rule.Name) &&
                        !Rule.Name.Equals(DisplayTitle, StringComparison.OrdinalIgnoreCase))
                        return Rule.Name;

                    return Rule.GetEffectivePackageFamilyName();
                }

                if (string.IsNullOrWhiteSpace(Rule.ProductName))
                    return string.Empty;

                string bareName = Path.GetFileNameWithoutExtension(Rule.Name);
                return Rule.ProductName.Equals(bareName, StringComparison.OrdinalIgnoreCase)
                    ? string.Empty
                    : Rule.ProductName;
            }
        }

        public Visibility SubtitleVisibility => string.IsNullOrWhiteSpace(Subtitle) ? Visibility.Collapsed : Visibility.Visible;

        public bool IsEnabled
        {
            get => Rule.IsEnabled;
            set
            {
                if (Rule.IsEnabled != value)
                {
                    Rule.IsEnabled = value;
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsEnabled)));
                }
            }
        }

        public string LockMode
        {
            get => string.Equals(Rule.LockMode, "Window", StringComparison.OrdinalIgnoreCase) ? "Window" : "Process";
            set
            {
                string normalized = string.Equals(value, "Window", StringComparison.OrdinalIgnoreCase) ? "Window" : "Process";
                if (!string.Equals(Rule.LockMode, normalized, StringComparison.OrdinalIgnoreCase))
                {
                    Rule.LockMode = normalized;
                    NotifyLockModeChanged();
                }
            }
        }

        public bool IsStrictMode
        {
            get => !IsWindowMode;
            set
            {
                if (value) LockMode = "Process";
            }
        }

        public bool IsWindowMode
        {
            get => string.Equals(Rule.LockMode, "Window", StringComparison.OrdinalIgnoreCase);
            set
            {
                if (value) LockMode = "Window";
            }
        }

        public void NotifyLockModeChanged()
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(LockMode)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsStrictMode)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsWindowMode)));
        }

        public string StrictModeLabel => LocalizationManager.T("Apps.LockModeStrict", "Strict");
        public string WindowModeLabel => LocalizationManager.T("Apps.LockModeBackground", "Background-Safe");

        public string StrictModeTooltip => LocalizationManager.T(
            "Apps.LockModeStrictTooltip",
            "Strict (Process): Terminates the application immediately on launch until unlocked. Best for browsers, games, and maximum privacy.");

        public string WindowModeTooltip => LocalizationManager.T(
            "Apps.LockModeBackgroundTooltip",
            "Background-Safe (Window): Keeps startup and tray apps running in the background while hiding their windows and custom popups behind your password. For native Windows toast notifications, disable message previews in the app's settings or use Strict mode.");

        public void RefreshLocalization()
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(DisplayTitle)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Subtitle)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(SubtitleVisibility)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(StoreBadgeText)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(StoreBadgeVisibility)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(StrictModeLabel)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(WindowModeLabel)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(StrictModeTooltip)));
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(WindowModeTooltip)));
        }

        public Microsoft.UI.Xaml.Media.ImageSource? Icon
        {
            get => _icon;
            set
            {
                if (!ReferenceEquals(_icon, value))
                {
                    _icon = value;
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Icon)));
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IconVisibility)));
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(FallbackIconVisibility)));
                }
            }
        }

        public Visibility IconVisibility => _icon != null ? Visibility.Visible : Visibility.Collapsed;
        public Visibility FallbackIconVisibility => _icon == null ? Visibility.Visible : Visibility.Collapsed;

        public AppLockListItem(AppLockRule rule)
        {
            Rule = rule;
        }
    }

    public sealed class StartMenuPickerItem : INotifyPropertyChanged
    {
        private readonly Action? _onSelectionChanged;
        private bool? _isSelected = false;
        private Microsoft.UI.Xaml.Media.ImageSource? _icon;

        public event PropertyChangedEventHandler? PropertyChanged;

        public bool IsHeader { get; }
        public bool IsUtility { get; }
        public bool IsFromStartMenu { get; }
        public bool IsRunning { get; }
        public bool IsStoreApp { get; }
        public string RunningBadgeText { get; }
        public string StoreBadgeText { get; }
        public string DisplayName { get; }
        public string ExecutableName { get; }
        public string ExecutablePath { get; }
        public string Aumid { get; }
        public string PackageFamilyName { get; }
        public string IconPath { get; }

        public Visibility HeaderVisibility => IsHeader ? Visibility.Visible : Visibility.Collapsed;
        public Visibility ItemVisibility => IsHeader ? Visibility.Collapsed : Visibility.Visible;
        public Visibility RunningBadgeVisibility => (!IsHeader && IsRunning) ? Visibility.Visible : Visibility.Collapsed;
        public Visibility StoreBadgeVisibility => (!IsHeader && IsStoreApp) ? Visibility.Visible : Visibility.Collapsed;

        public Microsoft.UI.Xaml.Media.ImageSource? Icon
        {
            get => _icon;
            set
            {
                if (!ReferenceEquals(_icon, value))
                {
                    _icon = value;
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Icon)));
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IconVisibility)));
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(FallbackIconVisibility)));
                }
            }
        }

        public Visibility IconVisibility => _icon != null ? Visibility.Visible : Visibility.Collapsed;
        public Visibility FallbackIconVisibility => _icon == null ? Visibility.Visible : Visibility.Collapsed;

        public bool? IsSelected
        {
            get => _isSelected;
            set
            {
                if (_isSelected != value)
                {
                    _isSelected = value;
                    PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsSelected)));
                    _onSelectionChanged?.Invoke();
                }
            }
        }

        public StartMenuPickerItem(StartMenuAppEntry entry, string runningBadgeText, string storeBadgeText, Action onSelectionChanged)
        {
            IsHeader = false;
            IsUtility = entry.IsUtility;
            IsFromStartMenu = entry.IsFromStartMenu;
            IsRunning = entry.IsRunning;
            IsStoreApp = entry.IsStoreApp;
            RunningBadgeText = runningBadgeText;
            StoreBadgeText = storeBadgeText;
            DisplayName = entry.DisplayName;
            ExecutableName = entry.ExecutableName;
            ExecutablePath = entry.ExecutablePath;
            Aumid = entry.Aumid;
            PackageFamilyName = entry.PackageFamilyName;
            IconPath = entry.IconPath;
            _onSelectionChanged = onSelectionChanged;
        }

        private StartMenuPickerItem(string headerText)
        {
            IsHeader = true;
            RunningBadgeText = string.Empty;
            StoreBadgeText = string.Empty;
            DisplayName = headerText;
            ExecutableName = string.Empty;
            ExecutablePath = string.Empty;
            Aumid = string.Empty;
            PackageFamilyName = string.Empty;
            IconPath = string.Empty;
        }

        public static StartMenuPickerItem CreateHeader(string headerText) => new(headerText);
    }

    public sealed class ConfigBackup
    {
        public int SchemaVersion { get; set; } = 1;
        public DateTime ExportedAtUtc { get; set; } = DateTime.UtcNow;
        public bool SystemHardeningEnabled { get; set; }
        public List<AppLockRule> ProtectedApps { get; set; } = new();
        public List<string> TrustedParents { get; set; } = new();
        public List<TrustedCommandRule> TrustedCommands { get; set; } = new();
        public string UnlockMode { get; set; } = "AppSpecific";
        public int TimeoutMinutes { get; set; } = 5;
        public int PollingIntervalMs { get; set; } = 300;
        public bool EnableLogging { get; set; } = true;
        public bool AutoUnlockOnMatch { get; set; } = false;
        public string Language { get; set; } = "en";
        public bool EnableFailedAttemptLockout { get; set; } = true;
        public int MaxFailedAttempts { get; set; } = 5;
        public int LockoutDurationMinutes { get; set; } = 5;
        public bool ShowMaskedNotificationAlerts { get; set; } = true;
        public string LockNowPolicy { get; set; } = StrictLockPolicy.CloseHardeningOnly;
        public string SessionLockPolicy { get; set; } = StrictLockPolicy.CloseHardeningOnly;
        public string UsbRemovalPolicy { get; set; } = StrictLockPolicy.CloseHardeningOnly;
        public int LogRetentionDays { get; set; } = LogRetentionPolicy.DefaultDays;
    }
}