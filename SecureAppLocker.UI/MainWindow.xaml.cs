using System;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Input;
using WinRT.Interop;

namespace SecureAppLocker.UI
{
	public sealed partial class MainWindow : Window
	{
		private string _appKey = string.Empty;
		private string _targetPath = string.Empty;
		
		private bool _isTrustedRun = false;
		private bool _isElevated = false;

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
		private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

		[DllImport("kernel32.dll")]
		private static extern uint GetCurrentThreadId();

		[DllImport("user32.dll")]
		private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);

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

		public void UpdatePrompt(string appKey, string displayName, string targetPath)
		{
			_appKey = appKey;
			_targetPath = targetPath;
			
			if (_isTrustedRun && _isElevated)
			{
				AppPathText.Text = $"🛡️ [Elevated] {displayName}";
			}
			else
			{
				AppPathText.Text = displayName;
			}
			
			PasswordInput.Password = string.Empty;
			PasswordInput.Header = string.Empty;
			RunAsAdminCheckBox.IsChecked = _isElevated;

			ExtractAndDisplayIcon(targetPath);
		}

		private async void ExtractAndDisplayIcon(string targetPath)
		{
			try
			{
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
			FocusPasswordInput();
		}

		private void ForceForegroundWindow()
		{
			IntPtr hWnd = WindowNative.GetWindowHandle(this);
			if (hWnd == IntPtr.Zero) return;

			ShowWindow(hWnd, SW_SHOW);
			SetWindowPos(hWnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);

			IntPtr fgHwnd = GetForegroundWindow();
			uint currentThreadId = GetCurrentThreadId();
			uint fgThreadId = fgHwnd != IntPtr.Zero ? GetWindowThreadProcessId(fgHwnd, out _) : 0;

			bool attached = false;
			if (fgThreadId != 0 && fgThreadId != currentThreadId)
			{
				attached = AttachThreadInput(fgThreadId, currentThreadId, true);
			}

			try
			{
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
			finally
			{
				if (attached)
				{
					AttachThreadInput(fgThreadId, currentThreadId, false);
				}
			}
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
			this.AppWindow.Hide();
			
			if (!IsPersistentInstance)
			{
				Environment.Exit(0);
			}
		}

		private void MainWindow_Closed(object sender, WindowEventArgs args)
		{
			args.Handled = true;
			SendIpcCommand($"CANCEL|{_appKey}");
			ExitOrHide();
		}

		private async void SubmitButton_Click(object sender, RoutedEventArgs e)
		{
			await VerifyPasswordAsync();
		}

		private async void PasswordInput_KeyDown(object sender, KeyRoutedEventArgs e)
		{
			if (e.Key == Windows.System.VirtualKey.Enter)
			{
				await VerifyPasswordAsync();
			}
		}

		private void CancelButton_Click(object sender, RoutedEventArgs e)
		{
			SendIpcCommand($"CANCEL|{_appKey}");
			ExitOrHide();
		}

		private async Task VerifyPasswordAsync()
		{
			string enteredPassword = PasswordInput.Password;
			if (string.IsNullOrEmpty(enteredPassword)) return;

			PasswordInput.IsEnabled = false;
			RunAsAdminCheckBox.IsEnabled = false;
			PasswordInput.Header = "Verifying...";
			
			string? response = null;

			try
			{
				using var client = new NamedPipeClientStream(".", "SecureAppLocker_CommandPipe", PipeDirection.InOut);
				await client.ConnectAsync(2000);

				using var writer = new StreamWriter(client) { AutoFlush = true };
				using var reader = new StreamReader(client);

				if (_isTrustedRun)
				{
					await writer.WriteLineAsync($"TRUSTED_RUN|{_targetPath}|{enteredPassword}");
				}
				else
				{
					await writer.WriteLineAsync($"UNLOCK|{_appKey}|{enteredPassword}");
				}
				
				response = await reader.ReadLineAsync();
			}
			catch (Exception)
			{
				// Network transport failed or pipe broke during dispose.
				// We ignore it here because we will evaluate the 'response' variable below.
			}

			// Handle the UI logic safely OUTSIDE the try-catch block
			PasswordInput.IsEnabled = true;
			RunAsAdminCheckBox.IsEnabled = true;

			if (response == "SUCCESS")
			{
				bool runAsAdmin = RunAsAdminCheckBox.IsChecked == true;
				var (launchTarget, workingDir) = ResolveLaunchTarget();
				if (!string.IsNullOrEmpty(launchTarget))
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
				
				ExitOrHide();
			}
			else if (response == "INVALID" || response == "FAIL")
			{
				PasswordInput.Password = string.Empty;
				PasswordInput.Header = new Microsoft.UI.Xaml.Controls.TextBlock { Text = "Incorrect password.", Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red) };
				FocusPasswordInput();
			}
			else
			{
				// Covers TimeoutException, IOException, or completely null responses
				PasswordInput.Password = string.Empty;
				PasswordInput.Header = new Microsoft.UI.Xaml.Controls.TextBlock { Text = "Error contacting Service.", Foreground = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.Red) };
				FocusPasswordInput();
			}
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
