using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using SecureAppLocker.Core;
using WinRT.Interop;

namespace SecureAppLocker.UI
{
	public sealed partial class MainWindow : Window
	{
		private string _appKey = string.Empty;
		private string _targetPath = string.Empty;
		private string _displayName = string.Empty;
		private string _aumid = string.Empty;
		private string _iconPath = string.Empty;
		
		private bool _isTrustedRun = false;
		private bool _isElevated = false;
		private bool _isWindowModePrompt = false;
		private bool _autoUnlockOnMatch = false;

		public event Action<string>? WindowModeUnlocked;
		public event Action<string>? WindowModeCancelled;
		private bool _isVerifying = false;
		private bool _isPromptActive = false;
		private CancellationTokenSource? _autoUnlockCts;
		private int _promptSessionId = 0;
		private readonly DispatcherTimer _lockoutTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
		private DateTime? _lockoutUntilUtc;

		private static readonly IntPtr HWND_TOPMOST = new IntPtr(-1);
		private const uint SWP_NOSIZE = 0x0001;
		private const uint SWP_NOMOVE = 0x0002;
		private const uint SWP_SHOWWINDOW = 0x0040;
		private const int SW_SHOW = 5;
		private const byte VK_MENU = 0x12;
		private const uint KEYEVENTF_EXTENDEDKEY = 0x0001;
		private const uint KEYEVENTF_KEYUP = 0x0002;

		[DllImport("user32.dll")]
		private static extern IntPtr GetForegroundWindow();

		[DllImport("user32.dll")]
		private static extern IntPtr GetShellWindow();

		[DllImport("user32.dll")]
		private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

		[DllImport("user32.dll")]
		private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

		[DllImport("user32.dll")]
		private static extern bool BringWindowToTop(IntPtr hWnd);

		[DllImport("user32.dll")]
		private static extern bool SetForegroundWindow(IntPtr hWnd);

		[DllImport("user32.dll")]
		private static extern IntPtr SetFocus(IntPtr hWnd);

		[DllImport("user32.dll")]
		private static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

		public bool IsPersistentInstance { get; set; } = false;

		public MainWindow()
		{
			this.InitializeComponent();
			
			// Taskbar Icon Injection
			var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
			Microsoft.UI.WindowId windowId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(hwnd);
			Microsoft.UI.Windowing.AppWindow appWindow = Microsoft.UI.Windowing.AppWindow.GetFromWindowId(windowId);
			appWindow.SetIcon("Assets\\logo.ico");

			this.SystemBackdrop = new Microsoft.UI.Xaml.Media.MicaBackdrop();
			CustomizeWindowStructure();
			this.Closed += MainWindow_Closed;
			this.Activated += MainWindow_Activated;
			_lockoutTimer.Tick += LockoutTimer_Tick;
			ApplyLocalization();
			UpdateCapsLockIndicator();

			ParseCommandLineArguments();
		}

		private void ParseCommandLineArguments()
		{
			string[] args = Environment.GetCommandLineArgs();
			string? trustedRunTarget = null;

			for (int i = 0; i < args.Length; i++)
			{
				if (args[i].Equals("--elevated", StringComparison.OrdinalIgnoreCase))
				{
					_isElevated = true;
				}
				else if (args[i].Equals("--trusted-run", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
				{
					_isTrustedRun = true;
					trustedRunTarget = args[i + 1];
				}
			}

			if (_isTrustedRun && !string.IsNullOrEmpty(trustedRunTarget))
			{
				UpdatePrompt("TRUSTED_RUN_MODE", Path.GetFileName(trustedRunTarget), trustedRunTarget);
			}
		}

		public void UpdatePrompt(string appKey, string displayName, string targetPath, bool isWindowMode = false, string aumid = "", string iconPath = "")
		{
			CancelAutoUnlockCheck();
			int sessionId = ++_promptSessionId;
			_isVerifying = false;
			_isPromptActive = false;
			_autoUnlockOnMatch = false;

			_appKey = appKey;
			_targetPath = targetPath;
			_displayName = displayName;
			_aumid = aumid ?? string.Empty;
			_iconPath = iconPath ?? string.Empty;
			_isWindowModePrompt = isWindowMode;

			UpdateAppPathText();

			bool hideElevationOption = isWindowMode || !string.IsNullOrWhiteSpace(_aumid);
			PasswordInput.Password = string.Empty;
			RunAsAdminCheckBox.Visibility = hideElevationOption ? Visibility.Collapsed : Visibility.Visible;
			RunAsAdminCheckBox.IsChecked = !hideElevationOption && _isElevated;
			_isPromptActive = true;

			if (IsLockedOut())
			{
				SetInputsLocked(true);
				UpdateLockoutHeader();
				if (!_lockoutTimer.IsEnabled)
					_lockoutTimer.Start();
			}
			else
			{
				ClearLockoutCountdown(focusInput: false);
				PasswordInput.Header = string.Empty;
			}

			ExtractAndDisplayIcon(targetPath, _iconPath);
			_ = RefreshUiSettingsAsync(sessionId);
		}

		private void UpdateAppPathText()
		{
			if (string.IsNullOrEmpty(_displayName))
				return;

			if (_isTrustedRun && _isElevated)
			{
				AppPathText.Text = LocalizationManager.F("Prompt.ElevatedTarget", "🛡️ [Elevated] {0}", _displayName);
			}
			else
			{
				AppPathText.Text = _displayName;
			}
		}

		private void ApplyLocalization()
		{
			this.Title = LocalizationManager.T("Prompt.WindowTitle", "Windows Security");
			PromptTitleText.Text = LocalizationManager.T("Prompt.Title", "First, verify the master password.");
			PasswordLabelText.Text = LocalizationManager.T("Prompt.PasswordLabel", "Password");
			CapsLockWarningText.Text = LocalizationManager.T("Prompt.CapsLockOn", "Caps Lock is on");
			PasswordInput.PlaceholderText = LocalizationManager.T("Prompt.PasswordPlaceholder", "Enter master password");
			RunAsAdminCheckBox.Content = LocalizationManager.T("Prompt.RunAsAdmin", "Run as Administrator");
			SubmitButton.Content = LocalizationManager.T("Common.OK", "OK");
			CancelButton.Content = LocalizationManager.T("Common.Cancel", "Cancel");
			UpdateAppPathText();

			if (IsLockedOut())
			{
				UpdateLockoutHeader();
			}
		}

		private async void ExtractAndDisplayIcon(string targetPath, string iconPath = "")
		{
			try
			{
				if (!string.IsNullOrWhiteSpace(iconPath) &&
					System.IO.File.Exists(iconPath) &&
					(iconPath.EndsWith(".png", StringComparison.OrdinalIgnoreCase) ||
					 iconPath.EndsWith(".jpg", StringComparison.OrdinalIgnoreCase) ||
					 iconPath.EndsWith(".jpeg", StringComparison.OrdinalIgnoreCase) ||
					 iconPath.EndsWith(".bmp", StringComparison.OrdinalIgnoreCase)))
				{
					var bmpImage = new Microsoft.UI.Xaml.Media.Imaging.BitmapImage
					{
						DecodePixelWidth = 64,
						UriSource = new Uri(iconPath, UriKind.Absolute)
					};
					AppIconImage.Source = bmpImage;
					AppIconImage.Visibility = Visibility.Visible;
					DefaultLockIcon.Visibility = Visibility.Collapsed;
					return;
				}

				if (System.IO.File.Exists(targetPath))
				{
					using var sysIcon = System.Drawing.Icon.ExtractAssociatedIcon(targetPath);
					if (sysIcon != null)
					{
						using var bmp = sysIcon.ToBitmap();
						using var ms = new System.IO.MemoryStream();
						bmp.Save(ms, System.Drawing.Imaging.ImageFormat.Png);

						using var memStream = new Windows.Storage.Streams.InMemoryRandomAccessStream();
						using var dataWriter = new Windows.Storage.Streams.DataWriter(memStream);
						dataWriter.WriteBytes(ms.ToArray());
						await dataWriter.StoreAsync();
						memStream.Seek(0);

						var bitmapImage = new Microsoft.UI.Xaml.Media.Imaging.BitmapImage();
						await bitmapImage.SetSourceAsync(memStream);

						AppIconImage.Source = bitmapImage;
						AppIconImage.Visibility = Visibility.Visible;
						DefaultLockIcon.Visibility = Visibility.Collapsed;
						return;
					}
				}
			}
			catch (Exception)
			{
				// Ignore and fallback to default lock icon
			}

			AppIconImage.Visibility = Visibility.Collapsed;
			DefaultLockIcon.Visibility = Visibility.Visible;
		}

		private void CustomizeWindowStructure()
		{
			IntPtr hWnd = WindowNative.GetWindowHandle(this);
			WindowId wndId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(hWnd);
			AppWindow appWindow = AppWindow.GetFromWindowId(wndId);

			int width = 460;
			int height = 320;

			if (appWindow.Presenter is OverlappedPresenter presenter)
			{
				presenter.IsAlwaysOnTop = true;
			}

			var displayArea = Microsoft.UI.Windowing.DisplayArea.GetFromWindowId(wndId, Microsoft.UI.Windowing.DisplayAreaFallback.Primary);
			if (displayArea != null)
			{
				int x = (displayArea.WorkArea.Width - width) / 2;
				int y = (displayArea.WorkArea.Height - height) / 2;
				appWindow.MoveAndResize(new Windows.Graphics.RectInt32(x, y, width, height));
			}
			else
			{
				appWindow.Resize(new Windows.Graphics.SizeInt32 { Width = width, Height = height });
			}

			if (AppWindowTitleBar.IsCustomizationSupported())
			{
				var titleBar = appWindow.TitleBar;
				titleBar.ExtendsContentIntoTitleBar = true;
				titleBar.ButtonBackgroundColor = Microsoft.UI.Colors.Transparent;
			}
		}

		public void ShowAndFocus()
		{
			this.AppWindow.Show(true);
			ForceForegroundWindow();
			this.Activate();
			UpdateCapsLockIndicator();
			if (!IsLockedOut())
			{
				FocusPasswordInput();
			}
		}

		private void ForceForegroundWindow()
		{
			IntPtr hWnd = WindowNative.GetWindowHandle(this);
			if (hWnd == IntPtr.Zero) return;

			ShowWindow(hWnd, SW_SHOW);
			SetWindowPos(hWnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);

			BringWindowToTop(hWnd);
			SetForegroundWindow(hWnd);

			if (GetForegroundWindow() != hWnd)
			{
				keybd_event(VK_MENU, 0, KEYEVENTF_EXTENDEDKEY, UIntPtr.Zero);
				keybd_event(VK_MENU, 0, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP, UIntPtr.Zero);
				BringWindowToTop(hWnd);
				SetForegroundWindow(hWnd);
			}

			SetFocus(hWnd);
		}

		private async void FocusPasswordInput()
		{
			DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, () =>
			{
				PasswordInput.Focus(FocusState.Programmatic);
			});

			await Task.Delay(60);

			if (this.AppWindow.IsVisible && PasswordInput.FocusState == FocusState.Unfocused)
			{
				this.Activate();
				PasswordInput.Focus(FocusState.Programmatic);
			}
		}

		private void ExitOrHide()
		{
			CancelAutoUnlockCheck();
			_lockoutTimer.Stop();
			_isPromptActive = false;
			_isVerifying = false;
			PasswordInput.Password = string.Empty;

			IntPtr shell = GetShellWindow();
			if (shell != IntPtr.Zero)
			{
				SetForegroundWindow(shell);
			}

			this.AppWindow.Hide();
			
			if (!IsPersistentInstance)
			{
				Environment.Exit(0);
			}
		}

		private void MainWindow_Closed(object sender, WindowEventArgs args)
		{
			args.Handled = true;
			bool wasWindowMode = _isWindowModePrompt;
			string appKey = _appKey;
			_isWindowModePrompt = false;
			SendIpcCommand($"CANCEL|{appKey}");
			ExitOrHide();
			if (wasWindowMode)
				WindowModeCancelled?.Invoke(appKey);
		}

		private async void SubmitButton_Click(object sender, RoutedEventArgs e)
		{
			await VerifyPasswordAsync();
		}

		private void MainWindow_Activated(object sender, WindowActivatedEventArgs args)
		{
			UpdateCapsLockIndicator();
		}

		private void PasswordInput_GotFocus(object sender, RoutedEventArgs e)
		{
			UpdateCapsLockIndicator();
		}

		private async void PasswordInput_KeyDown(object sender, KeyRoutedEventArgs e)
		{
			UpdateCapsLockIndicator();

			if (e.Key == Windows.System.VirtualKey.Enter)
			{
				await VerifyPasswordAsync();
			}
		}

		private void PasswordInput_KeyUp(object sender, KeyRoutedEventArgs e)
		{
			UpdateCapsLockIndicator();
		}

		private void UpdateCapsLockIndicator()
		{
			var state = Microsoft.UI.Input.InputKeyboardSource.GetKeyStateForCurrentThread(Windows.System.VirtualKey.CapitalLock);
			bool isCapsLockOn = (state & Windows.UI.Core.CoreVirtualKeyStates.Locked) == Windows.UI.Core.CoreVirtualKeyStates.Locked;
			CapsLockWarningPanel.Visibility = isCapsLockOn ? Visibility.Visible : Visibility.Collapsed;
		}

		private void PasswordInput_PasswordChanged(object sender, RoutedEventArgs e)
		{
			if (!_autoUnlockOnMatch || !_isPromptActive || _isVerifying || IsLockedOut())
				return;

			ScheduleAutoUnlockCheck();
		}

		private void CancelButton_Click(object sender, RoutedEventArgs e)
		{
			bool wasWindowMode = _isWindowModePrompt;
			string appKey = _appKey;
			_isWindowModePrompt = false;
			SendIpcCommand($"CANCEL|{appKey}");
			ExitOrHide();
			if (wasWindowMode)
				WindowModeCancelled?.Invoke(appKey);
		}

		private async Task RefreshUiSettingsAsync(int sessionId)
		{
			string? response = await SendVerificationRequestAsync("GET_UI_SETTINGS");
			if (sessionId != _promptSessionId || !_isPromptActive)
				return;

			bool autoUnlock = false;
			string langCode = LocalizationManager.DefaultLanguageCode;
			int lockoutSeconds = 0;

			if (!string.IsNullOrWhiteSpace(response))
			{
				foreach (string part in response.Split(';', StringSplitOptions.RemoveEmptyEntries))
				{
					int eq = part.IndexOf('=');
					if (eq <= 0) continue;

					string key = part.Substring(0, eq).Trim();
					string val = part.Substring(eq + 1).Trim();

					if (key.Equals("AUTO_UNLOCK", StringComparison.OrdinalIgnoreCase))
					{
						autoUnlock = val == "1";
					}
					else if (key.Equals("LANG", StringComparison.OrdinalIgnoreCase))
					{
						langCode = val;
					}
					else if (key.Equals("LOCKOUT_SEC", StringComparison.OrdinalIgnoreCase))
					{
						int.TryParse(val, out lockoutSeconds);
					}
				}
			}

			_autoUnlockOnMatch = autoUnlock;
			LocalizationManager.LoadLanguage(langCode);
			ApplyLocalization();

			if (lockoutSeconds > 0)
			{
				StartLockoutCountdown(lockoutSeconds);
				return;
			}

			ClearLockoutCountdown(focusInput: false);

			if (_autoUnlockOnMatch && !_isVerifying && !string.IsNullOrEmpty(PasswordInput.Password))
			{
				ScheduleAutoUnlockCheck();
			}
		}

		private void ScheduleAutoUnlockCheck()
		{
			CancelAutoUnlockCheck();

			string currentPassword = PasswordInput.Password;
			if (string.IsNullOrEmpty(currentPassword))
				return;

			var cts = new CancellationTokenSource();
			_autoUnlockCts = cts;
			int sessionId = _promptSessionId;

			_ = RunAutoUnlockCheckAsync(currentPassword, sessionId, cts.Token);
		}

		private void CancelAutoUnlockCheck()
		{
			if (_autoUnlockCts != null)
			{
				try { _autoUnlockCts.Cancel(); } catch { }
				_autoUnlockCts.Dispose();
				_autoUnlockCts = null;
			}
		}

		private async Task RunAutoUnlockCheckAsync(string candidatePassword, int sessionId, CancellationToken token)
		{
			try
			{
				await Task.Delay(120, token);
			}
			catch (TaskCanceledException)
			{
				return;
			}

			if (token.IsCancellationRequested || sessionId != _promptSessionId || !_isPromptActive || _isVerifying)
				return;

			if (!string.Equals(PasswordInput.Password, candidatePassword, StringComparison.Ordinal))
				return;

			string command = _isTrustedRun
				? $"TRUSTED_RUN_SILENT|{_targetPath}|{candidatePassword}"
				: $"UNLOCK_SILENT|{_appKey}|{candidatePassword}";

			string? response = await SendVerificationRequestAsync(command, token);

			if (token.IsCancellationRequested || sessionId != _promptSessionId || !_isPromptActive || _isVerifying)
				return;

			if (response == "SUCCESS")
			{
				_isVerifying = true;
				CompleteUnlock();
			}
			else if (response != null && response.StartsWith("LOCKED_OUT|", StringComparison.Ordinal) &&
				int.TryParse(response.Substring("LOCKED_OUT|".Length), out int lockoutSec) && lockoutSec > 0)
			{
				StartLockoutCountdown(lockoutSec);
			}
		}

		private static async Task<string?> SendVerificationRequestAsync(string request, CancellationToken cancellationToken = default)
		{
			string? response = null;
			try
			{
				using var client = new NamedPipeClientStream(".", "SecureAppLocker_CommandPipe", PipeDirection.InOut, PipeOptions.Asynchronous);
				await client.ConnectAsync(2000, cancellationToken);

				using var writer = new StreamWriter(client, leaveOpen: true) { AutoFlush = true };
				using var reader = new StreamReader(client, leaveOpen: true);

				await writer.WriteLineAsync(request);
				response = await reader.ReadLineAsync(cancellationToken);
			}
			catch
			{
			}

			return response;
		}

		private void CompleteUnlock()
		{
			CancelAutoUnlockCheck();
			_isPromptActive = false;
			_isVerifying = false;

			bool wasWindowMode = _isWindowModePrompt;
			string appKey = _appKey;
			string aumid = _aumid;
			_isWindowModePrompt = false;

			bool runAsAdmin = RunAsAdminCheckBox.IsChecked == true;
			var (launchTarget, workingDir) = (wasWindowMode || !string.IsNullOrWhiteSpace(aumid))
				? (null, string.Empty)
				: ResolveLaunchTarget();

			PasswordInput.Password = string.Empty;
			this.AppWindow.Hide();

			if (wasWindowMode)
			{
				WindowModeUnlocked?.Invoke(appKey);
			}
			else if (!string.IsNullOrWhiteSpace(aumid))
			{
				try
				{
					System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
					{
						FileName = "explorer.exe",
						Arguments = $"shell:AppsFolder\\{aumid}",
						UseShellExecute = true
					});
				}
				catch { }
			}
			else if (!string.IsNullOrEmpty(launchTarget))
			{
				try
				{
					var psi = new System.Diagnostics.ProcessStartInfo
					{
						FileName = launchTarget,
						UseShellExecute = true,
						WorkingDirectory = workingDir
					};

					if (runAsAdmin)
					{
						psi.Verb = "runas";
					}

					System.Diagnostics.Process.Start(psi);
				}
				catch { }
			}

			if (!IsPersistentInstance)
			{
				Environment.Exit(0);
			}
		}

		private async Task VerifyPasswordAsync()
		{
			if (_isVerifying || !_isPromptActive || IsLockedOut()) return;

			string enteredPassword = PasswordInput.Password;
			if (string.IsNullOrEmpty(enteredPassword)) return;

			CancelAutoUnlockCheck();
			int sessionId = _promptSessionId;
			_isVerifying = true;
			SetInputsLocked(true);
			PasswordInput.Header = LocalizationManager.T("Prompt.Verifying", "Verifying...");

			string command = _isTrustedRun
				? $"TRUSTED_RUN|{_targetPath}|{enteredPassword}"
				: $"UNLOCK|{_appKey}|{enteredPassword}";

			string? response = await SendVerificationRequestAsync(command);

			if (sessionId != _promptSessionId || !_isPromptActive)
			{
				SetInputsLocked(IsLockedOut());
				return;
			}

			if (response == "SUCCESS")
			{
				ClearLockoutCountdown(focusInput: false);
				CompleteUnlock();
			}
			else if (response != null && response.StartsWith("LOCKED_OUT|", StringComparison.Ordinal) &&
				int.TryParse(response.Substring("LOCKED_OUT|".Length), out int lockoutSec) && lockoutSec > 0)
			{
				_isVerifying = false;
				StartLockoutCountdown(lockoutSec);
			}
			else if (response != null && response.StartsWith("INVALID|", StringComparison.Ordinal) &&
				int.TryParse(response.Substring("INVALID|".Length), out int remainingAttempts) && remainingAttempts > 0)
			{
				SetInputsLocked(false);
				PasswordInput.Password = string.Empty;
				PasswordInput.Header = new Microsoft.UI.Xaml.Controls.TextBlock
				{
					Text = LocalizationManager.F("Prompt.IncorrectPasswordRemaining", "Incorrect password ({0} left).", remainingAttempts),
					Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red),
					TextWrapping = TextWrapping.Wrap
				};
				_isVerifying = false;
				FocusPasswordInput();
			}
			else if (response == "INVALID" || response == "FAIL")
			{
				SetInputsLocked(false);
				PasswordInput.Password = string.Empty;
				PasswordInput.Header = new Microsoft.UI.Xaml.Controls.TextBlock
				{
					Text = LocalizationManager.T("Prompt.IncorrectPassword", "Incorrect password."),
					Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red),
					TextWrapping = TextWrapping.Wrap
				};
				_isVerifying = false;
				FocusPasswordInput();
			}
			else
			{
				SetInputsLocked(false);
				PasswordInput.Password = string.Empty;
				PasswordInput.Header = new Microsoft.UI.Xaml.Controls.TextBlock
				{
					Text = LocalizationManager.T("Prompt.ErrorContactingService", "Error contacting Service."),
					Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red),
					TextWrapping = TextWrapping.Wrap
				};
				_isVerifying = false;
				FocusPasswordInput();
			}
		}

		private bool IsLockedOut()
		{
			return _lockoutUntilUtc.HasValue && _lockoutUntilUtc.Value > DateTime.UtcNow;
		}

		private void SetInputsLocked(bool locked)
		{
			PasswordInput.IsEnabled = !locked;
			RunAsAdminCheckBox.IsEnabled = !locked;
			SubmitButton.IsEnabled = !locked;
		}

		private void StartLockoutCountdown(int seconds)
		{
			CancelAutoUnlockCheck();
			_lockoutUntilUtc = DateTime.UtcNow.AddSeconds(seconds);
			PasswordInput.Password = string.Empty;
			SetInputsLocked(true);
			UpdateLockoutHeader();

			if (!_lockoutTimer.IsEnabled)
				_lockoutTimer.Start();
		}

		private void ClearLockoutCountdown(bool focusInput)
		{
			bool wasLocked = _lockoutUntilUtc.HasValue;
			_lockoutUntilUtc = null;
			_lockoutTimer.Stop();
			SetInputsLocked(false);

			if (wasLocked)
			{
				PasswordInput.Header = string.Empty;
				if (focusInput && this.AppWindow.IsVisible)
				{
					FocusPasswordInput();
				}
			}
		}

		private void LockoutTimer_Tick(object? sender, object e)
		{
			if (!IsLockedOut())
			{
				ClearLockoutCountdown(focusInput: true);
				return;
			}

			UpdateLockoutHeader();
		}

		private void UpdateLockoutHeader()
		{
			if (!_lockoutUntilUtc.HasValue)
				return;

			TimeSpan remaining = _lockoutUntilUtc.Value - DateTime.UtcNow;
			if (remaining < TimeSpan.Zero)
				remaining = TimeSpan.Zero;

			PasswordInput.Header = new Microsoft.UI.Xaml.Controls.TextBlock
			{
				Text = LocalizationManager.F("Prompt.LockedOutCountdown", "Too many attempts. Try again in {0}.", FormatCountdown(remaining)),
				Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red),
				TextWrapping = TextWrapping.Wrap
			};
		}

		private static string FormatCountdown(TimeSpan remaining)
		{
			if (remaining.TotalHours >= 1)
				return $"{(int)remaining.TotalHours}:{remaining.Minutes:D2}:{remaining.Seconds:D2}";

			return $"{(int)remaining.TotalMinutes:D2}:{remaining.Seconds:D2}";
		}

		private (string? FileName, string WorkingDirectory) ResolveLaunchTarget()
		{
			string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
			string aliasDir = Path.Combine(
				Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
										   "Microsoft",
								  "WindowsApps");

			string appKey = _appKey.Trim().ToLowerInvariant();
			bool isTerminal = appKey == "windowsterminal" || appKey == "wt" ||
			appKey == "powershell" || appKey == "pwsh" || appKey == "cmd";
			bool isWindowsAppsPath = _targetPath.Contains("\\WindowsApps\\", StringComparison.OrdinalIgnoreCase);

			if (appKey == "windowsterminal" || appKey == "wt")
			{
				string wtAlias = Path.Combine(aliasDir, "wt.exe");
				return (File.Exists(wtAlias) ? wtAlias : "wt.exe", userProfile);
			}

			if (isWindowsAppsPath)
			{
				string exeName = Path.GetFileName(_targetPath);
				if (!string.IsNullOrEmpty(exeName))
				{
					string aliasPath = Path.Combine(aliasDir, exeName);
					if (File.Exists(aliasPath))
					{
						return (aliasPath, userProfile);
					}

					if (appKey == "pwsh")
					{
						return ("pwsh.exe", userProfile);
					}
				}
			}

			if (string.IsNullOrEmpty(_targetPath) || !File.Exists(_targetPath))
			{
				return (null, string.Empty);
			}

			string workingDir = isTerminal
			? userProfile
			: (Path.GetDirectoryName(_targetPath) ?? userProfile);

			return (_targetPath, workingDir);
		}

		private void SendIpcCommand(string command)
		{
			if (string.IsNullOrEmpty(_appKey)) return;

			Task.Run(async () =>
			{
				try
				{
					using var client = new NamedPipeClientStream(".", "SecureAppLocker_CommandPipe", PipeDirection.Out);
					// Fast connection attempt, fails gracefully
					await client.ConnectAsync(2000);

					using var writer = new StreamWriter(client);
					writer.AutoFlush = true;
					await writer.WriteLineAsync(command);
				}
				catch (Exception) { }
			});
		}
	}
}
