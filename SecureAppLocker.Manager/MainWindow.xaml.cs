using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.UI;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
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
        public ObservableCollection<AppLockRule> AppsList { get; set; } = new ObservableCollection<AppLockRule>();
        public ObservableCollection<AppLockRule> SystemAppsList { get; set; } = new ObservableCollection<AppLockRule>();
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

            // Taskbar Icon Injection
            var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
            Microsoft.UI.WindowId windowId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(hwnd);
            Microsoft.UI.Windowing.AppWindow appWindow = Microsoft.UI.Windowing.AppWindow.GetFromWindowId(windowId);
            appWindow.SetIcon("Assets\\logo.ico");

            this.SystemBackdrop = new Microsoft.UI.Xaml.Media.MicaBackdrop();
            AppsListView.ItemsSource = AppsList;
            MainNavView.SelectedItem = NavAppsItem;
            
            CustomizeWindowStructure();

            _pauseTimer.Tick += PauseTimer_Tick;
            this.Closed += (s, e) => { _pauseTimer.Stop(); Environment.Exit(0); };

            LoadConfiguration();
            LoadAboutInfo();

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
                var passwordBox = new PasswordBox { PlaceholderText = "Enter Master Password" };
                var errorTextBlock = new TextBlock { Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red), Visibility = Visibility.Collapsed, Margin = new Thickness(0, 8, 0, 0) };
                var stackPanel = new StackPanel { Children = { passwordBox, errorTextBlock } };

                var dialog = new ContentDialog
                {
                    Title = "Authentication Required",
                    Content = stackPanel,
                    PrimaryButtonText = "Login",
                    SecondaryButtonText = "Recover",
                    CloseButtonText = "Cancel",
                    DefaultButton = ContentDialogButton.Primary,
                    XamlRoot = this.Content.XamlRoot
                };

                bool isAuthenticated = false;
                dialog.Closing += (s, args) =>
                {
                    if (args.Result == ContentDialogResult.Primary && !isAuthenticated)
                    {
                        if (VerifyDPAPIPassword(passwordBox.Password, _config.MasterPasswordHash))
                        {
                            isAuthenticated = true;
                        }
                        else
                        {
                            args.Cancel = true;
                            passwordBox.Password = string.Empty;
                            errorTextBlock.Text = "Invalid master password. Please try again.";
                            errorTextBlock.Visibility = Visibility.Visible;
                        }
                    }
                };

                var result = await dialog.ShowAsync();
                
                if (result == ContentDialogResult.Primary && isAuthenticated)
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
            var recoveryCodeBox = new TextBox { PlaceholderText = "Enter Recovery Key (SAL-XXXX...)", Margin = new Thickness(0, 0, 0, 8) };
            var newPasswordBox = new PasswordBox { PlaceholderText = "Enter New Master Password", Margin = new Thickness(0, 0, 0, 8) };
            var confirmPasswordBox = new PasswordBox { PlaceholderText = "Confirm New Master Password" };
            var errorTextBlock = new TextBlock { Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red), Visibility = Visibility.Collapsed, Margin = new Thickness(0, 8, 0, 0) };
            var stackPanel = new StackPanel { Children = { recoveryCodeBox, newPasswordBox, confirmPasswordBox, errorTextBlock } };

            var dialog = new ContentDialog
            {
                Title = "Offline Master Password Recovery",
                Content = stackPanel,
                PrimaryButtonText = "Reset Password",
                CloseButtonText = "Back to Login",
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
                        errorTextBlock.Text = "No recovery key was ever generated.";
                        errorTextBlock.Visibility = Visibility.Visible;
                        deferral.Complete();
                        return;
                    }

                    if (!VerifyDPAPIPassword(recoveryCodeBox.Text.Trim(), _config.EncryptedRecoveryCode))
                    {
                        errorTextBlock.Text = "Invalid recovery key. Please check and try again.";
                        errorTextBlock.Visibility = Visibility.Visible;
                        deferral.Complete();
                        return;
                    }

                    if (string.IsNullOrEmpty(newPasswordBox.Password) || newPasswordBox.Password != confirmPasswordBox.Password)
                    {
                        errorTextBlock.Text = "New passwords do not match or are empty.";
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
                        errorTextBlock.Text = "Failed to save configuration via IPC.";
                        errorTextBlock.Visibility = Visibility.Visible;
                    }
                    deferral.Complete();
                }
            };

            await dialog.ShowAsync();
            if (isRecovered)
            {
                ShowSuccess("Master Password reset successfully via Recovery Key.");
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
                presenter.PreferredMinimumWidth = 760;
                presenter.PreferredMinimumHeight = 520;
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

            if (_config.PausedUntilUtc.HasValue && DateTime.UtcNow >= _config.PausedUntilUtc.Value)
            {
                _config.PausedUntilUtc = null;
            }
            UpdatePauseUiState();

            AppsList.Clear();
            SystemAppsList.Clear();

            foreach (var app in _config.ProtectedApps)
            {
                if (_systemTools.Any(st => st.Name.Equals(app.Name, StringComparison.OrdinalIgnoreCase)))
                    SystemAppsList.Add(app);
                else
                    AppsList.Add(app);
            }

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
                ShowInfo("First time setup: Please set a new Master Password.");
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

        // NEW: Handles the "Clear All" button click
        private void ClearAuditLogs_Click(object sender, RoutedEventArgs e)
        {
            AuditLogs.Clear();
            SaveAuditLogs();
            ShowInfo("All audit logs cleared successfully.");
        }

        // NEW: Handles individual "Ignore" button clicks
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
                stackPanel.Children.Add(new TextBlock { Text = "Parent Process Name (Supports * wildcard):", FontWeight = FontWeights.SemiBold });
                stackPanel.Children.Add(new TextBlock 
                { 
                    Text = "You can use the '*' wildcard to trust changing version numbers (e.g., 'VSCodeUserSetup-*.tmp').", 
                    TextWrapping = TextWrapping.Wrap,
                    Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Gray),
                    FontSize = 12
                });
                stackPanel.Children.Add(textBox);

                var dialog = new ContentDialog
                {
                    Title = "Trust Parent Process",
                    Content = stackPanel,
                    PrimaryButtonText = "Trust Parent",
                    CloseButtonText = "Cancel",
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

                        await SaveConfigAndNotifyAsync($"'{editedParent}' added to trusted parents.");
                    }
                    else if (_config.TrustedParents.Contains(editedParent, StringComparer.OrdinalIgnoreCase))
                    {
                        ShowInfo($"'{editedParent}' is already trusted.");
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

                await SaveConfigAndNotifyAsync($"'{parentProcess}' removed from trusted parents.");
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
                stackPanel.Children.Add(new TextBlock { Text = "Parent Process (Supports * wildcard):", FontWeight = FontWeights.SemiBold });
                stackPanel.Children.Add(parentTextBox);
                
                stackPanel.Children.Add(new TextBlock { Text = "Command Snippet:", FontWeight = FontWeights.SemiBold });
                stackPanel.Children.Add(new TextBlock
                {
                    Text = "Dynamic parameters like random session IDs or pipe names change on every launch. Please trim the command snippet below to a static, unique keyword (e.g. 'xdm-app-host.exe') so it can match future executions.",
                                        TextWrapping = TextWrapping.Wrap,
                                        Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Gray),
                                        FontSize = 12
                });
                stackPanel.Children.Add(textBox);

                var dialog = new ContentDialog
                {
                    Title = "Trust Command Snippet",
                    Content = stackPanel,
                    PrimaryButtonText = "Trust Snippet",
                    CloseButtonText = "Cancel",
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

                            await SaveConfigAndNotifyAsync("Command rule added to trusted list.");
                        }
                        else
                        {
                            ShowInfo("This command rule is already trusted.");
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
                stackPanel.Children.Add(new TextBlock { Text = "Parent Process (Supports * wildcard):", FontWeight = FontWeights.SemiBold });
                stackPanel.Children.Add(parentTextBox);
                
                stackPanel.Children.Add(new TextBlock { Text = "Command Snippet:", FontWeight = FontWeights.SemiBold });
                stackPanel.Children.Add(new TextBlock 
                { 
                    Text = "Edit the command snippet. Keep only the static, unique keywords to match future executions.", 
                    TextWrapping = TextWrapping.Wrap,
                    Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Gray),
                                        FontSize = 12
                });
                stackPanel.Children.Add(textBox);

                var dialog = new ContentDialog
                {
                    Title = "Edit Trusted Rule",
                    Content = stackPanel,
                    PrimaryButtonText = "Save Changes",
                    CloseButtonText = "Cancel",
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

                        await SaveConfigAndNotifyAsync("Command rule updated successfully.");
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

                await SaveConfigAndNotifyAsync("Command rule removed from trusted list.");
            }
        }
        
        private void RefreshAuditLogs_Click(object sender, RoutedEventArgs e)
        {
            LoadAuditLogs();
            ShowInfo("Audit logs refreshed.");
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
            AboutPage.Visibility = Visibility.Collapsed;

            StatusInfoBar.IsOpen = false;

            switch (selectedItem.Tag?.ToString())
            {
                case "Apps":
                    PageTitleText.Text = "Apps";
                    AppsPage.Visibility = Visibility.Visible;
                    break;
                case "Protection":
                    PageTitleText.Text = "Protection";
                    ProtectionPage.Visibility = Visibility.Visible;
                    break;
                case "UsbKeys":
                    PageTitleText.Text = "USB Keys";
                    UsbKeysPage.Visibility = Visibility.Visible;
                    RefreshUsbStatusAsync();
                    break;
                case "Password":
                    PageTitleText.Text = "Password";
                    PasswordPage.Visibility = Visibility.Visible;
                    break;
                case "BackupLogs":
                    PageTitleText.Text = "Backup & Logs";
                    BackupLogsPage.Visibility = Visibility.Visible;
                    break;
                case "Audit":
                    PageTitleText.Text = "Audit Logs";
                    LoadAuditLogs();
                    AuditPage.Visibility = Visibility.Visible;
                    break;
                case "About":
                    PageTitleText.Text = "About";
                    AboutPage.Visibility = Visibility.Visible;
                    break;
            }

            ContentScrollViewer?.ChangeView(null, 0, null, true);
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
                AboutVersionText.Text = $"Version {GetCurrentAppVersion()}";
            }
        }

        private async void CopyVersion_Click(object sender, RoutedEventArgs e)
        {
            var dp = new Windows.ApplicationModel.DataTransfer.DataPackage();
            dp.SetText($"SecureAppLocker {GetCurrentAppVersion()}");
            Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(dp);

            if (CopyVersionButton != null)
            {
                CopyVersionButton.Content = "Copied!";
                await Task.Delay(1500);
                CopyVersionButton.Content = "Copy version";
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
                ShowError($"Failed to open release page: {ex.Message}");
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
                if (UpdateStatusText != null)
                {
                    UpdateStatusText.Text = "Checking for updates...";
                    UpdateStatusText.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
                }
            }

            try
            {
                var result = await UpdateChecker.CheckLatestReleaseAsync(GetCurrentAppVersion());

                if (result.Success)
                {
                    if (result.IsUpdateAvailable)
                    {
                        _latestReleaseUrl = result.ReleaseUrl;
                        if (AboutUpdateBadge != null) AboutUpdateBadge.Visibility = Visibility.Visible;
                        if (DownloadUpdateButton != null) DownloadUpdateButton.Visibility = Visibility.Visible;
                        if (UpdateStatusText != null)
                        {
                            UpdateStatusText.Text = $"Update available: v{result.LatestVersion} (current: v{result.CurrentVersion}).";
                            UpdateStatusText.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorPrimaryBrush"];
                        }
                    }
                    else
                    {
                        _latestReleaseUrl = null;
                        if (AboutUpdateBadge != null) AboutUpdateBadge.Visibility = Visibility.Collapsed;
                        if (DownloadUpdateButton != null) DownloadUpdateButton.Visibility = Visibility.Collapsed;
                        if (UpdateStatusText != null)
                        {
                            UpdateStatusText.Text = $"You're up to date (v{result.CurrentVersion}).";
                            UpdateStatusText.Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"];
                        }
                    }
                }
                else if (!silent)
                {
                    if (UpdateStatusText != null)
                    {
                        UpdateStatusText.Text = result.ErrorMessage;
                        UpdateStatusText.Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Orange);
                    }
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
                ofn.lpstrFilter = "Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0";
                
                // Pre-allocate buffer for the selected file path (2048 to prevent buffer overflow)
                ofn.lpstrFile = new string(new char[2048]);
                ofn.nMaxFile = ofn.lpstrFile.Length;
                ofn.lpstrTitle = "Select Application to Lock";
                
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
                        AppsList.Add(new AppLockRule 
                        { 
                            Name = fileName, 
                            OriginalFileName = originalName, 
                            ProductName = productName, 
                            IsEnabled = true 
                        });
                    }
                    else
                    {
                        ShowInfo($"{fileName} is already in the protection list.");
                    }
                }
            }
            catch (Exception ex)
            {
                ShowError($"Failed to open file picker or read metadata: {ex.Message}");
            }
        }

        private async void SelectStartMenu_Click(object sender, RoutedEventArgs e)
        {
            SelectStartMenuButton.IsEnabled = false;
            List<StartMenuAppEntry> scannedEntries;
            try
            {
                var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var app in AppsList) excluded.Add(app.Name);
                foreach (var app in SystemAppsList) excluded.Add(app.Name);
                foreach (var tool in _systemTools) excluded.Add(tool.Name);

                scannedEntries = await StartMenuScanner.ScanAsync(excluded);
            }
            catch (Exception ex)
            {
                ShowError($"Failed to scan Start Menu applications: {ex.Message}");
                return;
            }
            finally
            {
                SelectStartMenuButton.IsEnabled = true;
            }

            if (scannedEntries.Count == 0)
            {
                ShowInfo("No additional Win32 applications were found in the Start Menu.");
                return;
            }

            var visibleItems = new ObservableCollection<StartMenuPickerItem>();
            var allItems = new List<StartMenuPickerItem>(scannedEntries.Count);

            var searchBox = new TextBox
            {
                PlaceholderText = "Search applications...",
                Margin = new Thickness(0, 0, 0, 8)
            };

            var listView = new ListView
            {
                ItemsSource = visibleItems,
                ItemTemplate = (DataTemplate)MainRootGrid.Resources["StartMenuItemTemplate"],
                SelectionMode = ListViewSelectionMode.None,
                Height = 360,
                BorderThickness = new Thickness(1),
                BorderBrush = AppsListView.BorderBrush,
                CornerRadius = new CornerRadius(8)
            };

            var container = new StackPanel
            {
                Width = 340,
                Children = { searchBox, listView }
            };

            var dialog = new ContentDialog
            {
                Title = "Select from Start Menu",
                Content = container,
                PrimaryButtonText = "Add Selected",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
                IsPrimaryButtonEnabled = false,
                XamlRoot = this.Content.XamlRoot
            };

            void UpdatePrimaryButtonState()
            {
                int selectedCount = allItems.Count(x => x.IsSelected == true);
                dialog.IsPrimaryButtonEnabled = selectedCount > 0;
                dialog.PrimaryButtonText = selectedCount > 0 ? $"Add Selected ({selectedCount})" : "Add Selected";
            }

            foreach (var entry in scannedEntries)
            {
                allItems.Add(new StartMenuPickerItem(entry, UpdatePrimaryButtonState));
            }

            void RefreshFilteredList(string query)
            {
                visibleItems.Clear();
                string trimmed = query.Trim();

                var matchingPrimary = new List<StartMenuPickerItem>();
                var matchingUtilities = new List<StartMenuPickerItem>();

                foreach (var item in allItems)
                {
                    if (!string.IsNullOrEmpty(trimmed) &&
                        !item.DisplayName.Contains(trimmed, StringComparison.OrdinalIgnoreCase) &&
                        !item.ExecutableName.Contains(trimmed, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (item.IsUtility)
                        matchingUtilities.Add(item);
                    else
                        matchingPrimary.Add(item);
                }

                foreach (var item in matchingPrimary)
                    visibleItems.Add(item);

                if (matchingUtilities.Count > 0)
                {
                    visibleItems.Add(StartMenuPickerItem.CreateHeader("Uninstallers & Utilities"));
                    foreach (var item in matchingUtilities)
                        visibleItems.Add(item);
                }
            }

            RefreshFilteredList(string.Empty);
            searchBox.TextChanged += (s, args) => RefreshFilteredList(searchBox.Text);

            var result = await dialog.ShowAsync();
            if (result != ContentDialogResult.Primary)
                return;

            int addedCount = 0;
            int duplicateCount = 0;

            foreach (var item in allItems.Where(x => x.IsSelected == true))
            {
                if (TryAddExecutableToList(item.ExecutablePath))
                    addedCount++;
                else
                    duplicateCount++;
            }

            if (addedCount > 0)
            {
                string msg = addedCount == 1
                ? "1 application added. Click 'Save Configuration' to apply."
                : $"{addedCount} applications added. Click 'Save Configuration' to apply.";
                ShowSuccess(msg);
            }
            else if (duplicateCount > 0)
            {
                ShowInfo("Selected applications are already in the protection list.");
            }
        }

        private bool TryAddExecutableToList(string filePath)
        {
            try
            {
                string fileName = System.IO.Path.GetFileName(filePath);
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

                AppsList.Add(new AppLockRule
                {
                    Name = fileName,
                    OriginalFileName = originalName,
                    ProductName = productName,
                    IsEnabled = true
                });

                return true;
            }
            catch
            {
                return false;
            }
        }

        private void RemoveApp_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is AppLockRule appRule)
            {
                AppsList.Remove(appRule);
            }
        }

        private async void SaveApps_Click(object sender, RoutedEventArgs e)
        {
            _config.ProtectedApps = AppsList.Concat(SystemAppsList)
            .GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();
            await SaveConfigAndNotifyAsync();
        }

        private async void HardeningSwitch_Toggled(object sender, RoutedEventArgs e)
        {
            if (_config == null || HardeningSwitch == null || SystemToolsContainer == null) return;

            bool isEnabled = HardeningSwitch.IsOn;
            SystemAppsList.Clear();

            if (isEnabled)
            {
                var duplicates = AppsList.Where(a => _systemTools.Any(st => st.Name.Equals(a.Name, StringComparison.OrdinalIgnoreCase))).ToList();
                foreach (var dup in duplicates)
                {
                    AppsList.Remove(dup);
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

            SystemToolsContainer.Visibility = isEnabled ? Visibility.Visible : Visibility.Collapsed;

            _config.ProtectedApps = AppsList.Concat(SystemAppsList)
            .GroupBy(x => x.Name, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First())
            .ToList();

            await SaveConfigAndNotifyAsync(isEnabled ? "System Hardening Enabled: OS tools are locked." : "System Hardening Disabled.");
        }

        private async void SaveSettings_Click(object sender, RoutedEventArgs e)
        {
            StatusInfoBar.IsOpen = false;

            var selectedRadio = UnlockModeRadioButtons.SelectedItem as RadioButton;
            if (selectedRadio != null && selectedRadio.Tag != null)
                _config.UnlockMode = selectedRadio.Tag.ToString() ?? "AppSpecific";

            _config.TimeoutMinutes = (int)TimeoutNumberBox.Value;
            _config.PollingIntervalMs = (int)PollingIntervalBox.Value;
            await SaveConfigAndNotifyAsync("Protection settings saved successfully.");
        }

        private async void EnableLoggingSwitch_Toggled(object sender, RoutedEventArgs e)
        {
            if (_config == null || EnableLoggingSwitch == null) return;

            if (_config.EnableLogging != EnableLoggingSwitch.IsOn)
            {
                _config.EnableLogging = EnableLoggingSwitch.IsOn;
                await SaveConfigAndNotifyAsync(_config.EnableLogging ? "File Activity Logging enabled." : "File Activity Logging disabled.");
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
                    ShowInfo("Log file has not been created yet.");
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
                ShowError($"Failed to open log file: {ex.Message}");
            }
        }

        private async void AutoUnlockSwitch_Toggled(object sender, RoutedEventArgs e)
        {
            if (_config == null || AutoUnlockSwitch == null) return;

            if (_config.AutoUnlockOnMatch != AutoUnlockSwitch.IsOn)
            {
                _config.AutoUnlockOnMatch = AutoUnlockSwitch.IsOn;
                await SaveConfigAndNotifyAsync(_config.AutoUnlockOnMatch
                    ? "Auto-unlock on password match enabled."
                    : "Auto-unlock on password match disabled.");
            }
        }

        private static readonly System.Text.Json.JsonSerializerOptions BackupJsonOptions = new()
        {
            TypeInfoResolver = new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver(),
            WriteIndented = true,
            PropertyNameCaseInsensitive = true
        };

        private string? ShowSaveJsonDialog(string defaultFileName)
        {
            var ofn = new OpenFileName
            {
                hwndOwner = WinRT.Interop.WindowNative.GetWindowHandle(this),
                lpstrFilter = "JSON Files (*.json)\0*.json\0All Files (*.*)\0*.*\0",
                lpstrDefExt = "json",
                lpstrTitle = "Export Configuration Backup",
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
            var ofn = new OpenFileName
            {
                hwndOwner = WinRT.Interop.WindowNative.GetWindowHandle(this),
                lpstrFilter = "JSON Files (*.json)\0*.json\0All Files (*.*)\0*.*\0",
                lpstrFile = new string(new char[2048]),
                lpstrTitle = "Import Configuration Backup",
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

        private static bool IsDuplicateRule(IEnumerable<AppLockRule> existingRules, AppLockRule candidate) =>
            existingRules.Any(x =>
                x.Name.Equals(candidate.Name, StringComparison.OrdinalIgnoreCase) ||
                (!string.IsNullOrWhiteSpace(candidate.OriginalFileName) &&
                 !string.IsNullOrWhiteSpace(x.OriginalFileName) &&
                 x.OriginalFileName.Equals(candidate.OriginalFileName, StringComparison.OrdinalIgnoreCase)));

        private async void RefreshUsbStatusAsync()
        {
            if (UsbStatusText == null)
                return;

            var keysSnapshot = _config.UsbKeys.ToList();
            if (keysSnapshot.Count == 0)
            {
                UsbStatusText.Text = "No USB keys registered.";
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
                UsbStatusText.Text = $"Connected and active: {match.Item1.Label} ({root.TrimEnd('\\')})";
                UsbStatusText.Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.LimeGreen);
            }
            else
            {
                UsbStatusText.Text = "Registered USB key not connected.";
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
                ShowError($"Failed to scan USB drives: {ex.Message}");
                return;
            }

            if (drives.Count == 0)
            {
                ShowInfo("No USB storage drives detected. Plug in a USB drive and try again.");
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
                Header = "Key Label",
                Text = drives[0].DisplayName,
                PlaceholderText = "e.g., Main USB Key"
            };

            var detailsText = new TextBlock
            {
                Text = $"Volume GUID: {drives[0].VolumeGuid}\nHardware ID: {drives[0].HardwareId}",
                FontSize = 11,
                Foreground = (Microsoft.UI.Xaml.Media.Brush)Application.Current.Resources["TextFillColorSecondaryBrush"],
                TextWrapping = TextWrapping.Wrap
            };

            driveCombo.SelectionChanged += (s, args) =>
            {
                if (driveCombo.SelectedItem is UsbDriveInfo selected)
                {
                    labelBox.Text = selected.DisplayName;
                    detailsText.Text = $"Volume GUID: {selected.VolumeGuid}\nHardware ID: {selected.HardwareId}";
                }
            };

            var stackPanel = new StackPanel
            {
                Spacing = 10,
                Children =
                {
                    new TextBlock
                    {
                        Text = "A hidden 256-bit key file (.salkey) will be written to the selected USB drive and bound to its hardware ID and Volume GUID.",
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
                Title = "Register Hardware USB Key",
                Content = stackPanel,
                PrimaryButtonText = "Register",
                CloseButtonText = "Cancel",
                DefaultButton = ContentDialogButton.Primary,
                XamlRoot = this.Content.XamlRoot
            };

            var result = await dialog.ShowAsync();
            if (result != ContentDialogResult.Primary || driveCombo.SelectedItem is not UsbDriveInfo chosenDrive)
                return;

            try
            {
                var newRule = UsbKeyHelper.ProvisionUsbKey(chosenDrive, labelBox.Text);

                _config.UsbKeys.RemoveAll(k => k.VolumeGuid.Equals(newRule.VolumeGuid, StringComparison.OrdinalIgnoreCase));
                _config.UsbKeys.Add(newRule);

                UsbKeysList.Clear();
                foreach (var k in _config.UsbKeys) UsbKeysList.Add(k);
                if (UsbKeysListView != null)
                    UsbKeysListView.Visibility = Visibility.Visible;

                await SaveConfigAndNotifyAsync($"USB key '{newRule.Label}' registered.");
                RefreshUsbStatusAsync();
            }
            catch (Exception ex)
            {
                ShowError($"Failed to register USB key: {ex.Message}");
            }
        }

        private async void RemoveUsbKey_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is UsbKeyRule keyRule)
            {
                _config.UsbKeys.RemoveAll(k => k.Id == keyRule.Id || k.VolumeGuid.Equals(keyRule.VolumeGuid, StringComparison.OrdinalIgnoreCase));
                UsbKeysList.Remove(keyRule);

                if (UsbKeysListView != null)
                    UsbKeysListView.Visibility = UsbKeysList.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

                await Task.Run(() => UsbKeyHelper.TryRemoveKeyFileFromDrive(keyRule.VolumeGuid));
                await SaveConfigAndNotifyAsync($"USB key '{keyRule.Label}' revoked.");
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
                    AutoUnlockOnMatch = activeConfig.AutoUnlockOnMatch
                };

                string json = System.Text.Json.JsonSerializer.Serialize(backup, BackupJsonOptions);
                System.IO.File.WriteAllText(filePath, json, System.Text.Encoding.UTF8);

                ShowSuccess($"Configuration exported to {System.IO.Path.GetFileName(filePath)}.");
            }
            catch (Exception ex)
            {
                ShowError($"Failed to export configuration: {ex.Message}");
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
                    ShowError("The selected file is not a valid SecureAppLocker backup.");
                    return;
                }

                var backup = System.Text.Json.JsonSerializer.Deserialize<ConfigBackup>(json, BackupJsonOptions);
                if (backup == null)
                {
                    ShowError("Failed to parse the selected backup file.");
                    return;
                }

                var importedApps = new List<AppLockRule>();
                foreach (var app in backup.ProtectedApps ?? Enumerable.Empty<AppLockRule>())
                {
                    if (app == null || string.IsNullOrWhiteSpace(app.Name))
                        continue;

                    string name = app.Name.Trim();
                    if (name.StartsWith("SecureAppLocker", StringComparison.OrdinalIgnoreCase))
                        continue;

                    var clean = new AppLockRule
                    {
                        Name = name,
                        IsEnabled = app.IsEnabled,
                        OriginalFileName = (app.OriginalFileName ?? string.Empty).Trim(),
                        ProductName = (app.ProductName ?? string.Empty).Trim()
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

                var summaryText = new TextBlock
                {
                    Text =
                        $"Protected Apps: {importedApps.Count}\n" +
                        $"System Hardening: {(backup.SystemHardeningEnabled ? "Enabled" : "Disabled")}\n" +
                        $"Trusted Parents: {importedParents.Count}\n" +
                        $"Trusted Commands: {importedCommands.Count}\n" +
                        $"Unlock Mode: {unlockMode} ({timeoutMinutes} min, {pollingIntervalMs} ms)\n\n" +
                        "Merge adds missing rules while keeping your current settings. Replace All overwrites your current rules and settings. Your master password and recovery key are never modified.",
                    TextWrapping = TextWrapping.Wrap
                };

                var dialog = new ContentDialog
                {
                    Title = "Import Configuration Backup",
                    Content = summaryText,
                    PrimaryButtonText = "Merge",
                    SecondaryButtonText = "Replace All",
                    CloseButtonText = "Cancel",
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
                    ShowError("Failed to save imported configuration via IPC.");
                    return;
                }

                LoadConfiguration();
                ShowSuccess(result == ContentDialogResult.Secondary
                    ? "Configuration restored from backup."
                    : "Backup rules merged into current configuration.");
            }
            catch (Exception ex)
            {
                ShowError($"Failed to import configuration: {ex.Message}");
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
                ShowError("New password cannot be empty.");
                return;
            }

            if (newPass != confirmPass)
            {
                ShowError("New passwords do not match.");
                return;
            }

            if (!Regex.IsMatch(newPass, PasswordRegex))
            {
                ShowError("Password contains invalid characters. Use only English letters, numbers, and standard punctuation.");
                return;
            }

            bool isDefaultPassword = VerifyDPAPIPassword("1234", _config.MasterPasswordHash);
            if (!isDefaultPassword && !VerifyDPAPIPassword(oldPass, _config.MasterPasswordHash))
            {
                ShowError("Incorrect current password.");
                return;
            }

            var tempConfig = ConfigManager.LoadConfig();
            tempConfig.TimeoutMinutes = _config.TimeoutMinutes;
            tempConfig.PollingIntervalMs = _config.PollingIntervalMs;
            tempConfig.UnlockMode = _config.UnlockMode;
            tempConfig.IsActive = _config.IsActive;
            tempConfig.EnableLogging = _config.EnableLogging;
            tempConfig.AutoUnlockOnMatch = _config.AutoUnlockOnMatch;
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

                await ShowRecoveryKeyDialogAsync("Recovery Code Generated", recoveryCode, "Your offline recovery code is:");
                ShowSuccess("Master Password updated successfully.");
            }
            catch (Exception ex)
            {
                ShowError($"Failed to save configuration: {ex.Message}");
            }
        }

        private async Task ShowRecoveryKeyDialogAsync(string title, string recoveryCode, string subtitle)
        {
            var codeTextBox = new TextBox { Text = recoveryCode, IsReadOnly = true, Margin = new Thickness(0, 8, 8, 0), HorizontalAlignment = HorizontalAlignment.Stretch };
            var copyBtn = new Button { Content = "Copy to Clipboard", Margin = new Thickness(0, 8, 0, 0) };
            copyBtn.Click += (s, e) =>
            {
                var dp = new Windows.ApplicationModel.DataTransfer.DataPackage();
                dp.SetText(recoveryCode);
                Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(dp);
                copyBtn.Content = "Copied!";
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
                    new TextBlock { Text = $"{subtitle}\n\nPlease save this securely offline. You will need it to reset your password if you forget it.", TextWrapping = TextWrapping.Wrap }, 
                    grid 
                } 
            };

            ContentDialog dialog = new ContentDialog
            {
                Title = title,
                Content = stackPanel,
                CloseButtonText = "I have saved it",
                XamlRoot = this.Content.XamlRoot
            };
            await dialog.ShowAsync();
        }

        private async void ViewRecovery_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrEmpty(_config.EncryptedRecoveryCode))
            {
                ShowError("No recovery key available to view. Please change your master password to generate one.");
                return;
            }

            var passwordBox = new PasswordBox { PlaceholderText = "Enter Master Password" };
            var errorTextBlock = new TextBlock { Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red), Visibility = Visibility.Collapsed, Margin = new Thickness(0, 8, 0, 0) };
            var stackPanel = new StackPanel { Children = { new TextBlock { Text = "Verify your Master Password to view your recovery key.", Margin = new Thickness(0, 0, 0, 8) }, passwordBox, errorTextBlock } };

            var dialog = new ContentDialog
            {
                Title = "Verify Password",
                Content = stackPanel,
                PrimaryButtonText = "Verify",
                CloseButtonText = "Cancel",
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
                        errorTextBlock.Text = "Incorrect password. Please try again.";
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
                    
                    await ShowRecoveryKeyDialogAsync("Recovery Key Backup", recoveryCode, "Your current recovery code is:");
                }
                catch (Exception ex)
                {
                    ShowError($"Failed to decrypt recovery key: {ex.Message}");
                }
            }
        }

        private string GenerateRecoveryCode()
        {
            const string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            return RandomNumberGenerator.GetString(chars, 16);
        }

        private async System.Threading.Tasks.Task SaveConfigAndNotifyAsync(string message = "Configuration saved successfully.")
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
                freshConfig.ProtectedApps = _config.ProtectedApps.ToList();
                freshConfig.TrustedParents = _config.TrustedParents.ToList();
                freshConfig.TrustedCommands = _config.TrustedCommands.ToList();
                freshConfig.UsbKeys = _config.UsbKeys.ToList();

                bool success = await ConfigManager.SaveConfigViaIPCAsync(freshConfig);
                if (success)
                    ShowSuccess(message);
                else
                    ShowError("Failed to save configuration via IPC. Service might be unavailable.");
            }
            catch (Exception ex)
            {
                ShowError($"Failed to save configuration: {ex.Message}");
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
                await SaveConfigAndNotifyAsync(_config.IsActive ? "Protection Activated." : "Protection Deactivated.");
            }
        }

        private async void PauseProtection_Click(object sender, RoutedEventArgs e)
        {
            if (_config == null || !_config.IsActive) return;

            if (sender is Button btn && btn.Tag is string tag && int.TryParse(tag, out int minutes) && minutes > 0)
            {
                _config.PausedUntilUtc = DateTime.UtcNow.AddMinutes(minutes);
                UpdatePauseUiState();
                await SaveConfigAndNotifyAsync($"Protection paused for {minutes} minutes. It will auto-rearm automatically.");
            }
        }

        private async void ResumeProtection_Click(object sender, RoutedEventArgs e)
        {
            if (_config == null) return;

            _config.PausedUntilUtc = null;
            UpdatePauseUiState();
            await SaveConfigAndNotifyAsync("Protection resumed.");
        }

        private void PauseTimer_Tick(object? sender, object e)
        {
            if (_config.PausedUntilUtc.HasValue && DateTime.UtcNow >= _config.PausedUntilUtc.Value)
            {
                _config.PausedUntilUtc = null;
                UpdatePauseUiState();
                ShowSuccess("Timed pause expired. Protection is active again.");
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
                    PauseStatusText.Text = $"Paused. Auto-rearms in {mins}m {secs:D2}s (at {localEndTime}).";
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
    }

    public sealed class StartMenuPickerItem
    {
        private readonly Action? _onSelectionChanged;
        private bool? _isSelected = false;

        public bool IsHeader { get; }
        public bool IsUtility { get; }
        public string DisplayName { get; }
        public string ExecutableName { get; }
        public string ExecutablePath { get; }

        public Visibility HeaderVisibility => IsHeader ? Visibility.Visible : Visibility.Collapsed;
        public Visibility ItemVisibility => IsHeader ? Visibility.Collapsed : Visibility.Visible;

        public bool? IsSelected
        {
            get => _isSelected;
            set
            {
                if (_isSelected != value)
                {
                    _isSelected = value;
                    _onSelectionChanged?.Invoke();
                }
            }
        }

        public StartMenuPickerItem(StartMenuAppEntry entry, Action onSelectionChanged)
        {
            IsHeader = false;
            IsUtility = entry.IsUtility;
            DisplayName = entry.DisplayName;
            ExecutableName = entry.ExecutableName;
            ExecutablePath = entry.ExecutablePath;
            _onSelectionChanged = onSelectionChanged;
        }

        private StartMenuPickerItem(string headerText)
        {
            IsHeader = true;
            DisplayName = headerText;
            ExecutableName = string.Empty;
            ExecutablePath = string.Empty;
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
    }
}
