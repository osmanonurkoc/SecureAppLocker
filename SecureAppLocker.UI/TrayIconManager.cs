using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.UI.Dispatching;
using SecureAppLocker.Core;

namespace SecureAppLocker.UI
{
	public sealed class TrayIconManager : IDisposable
	{
		private enum TrayState
		{
			Active,
			Disabled,
			Paused,
			GlobalUnlocked,
			UsbUnlocked
		}

		private const uint WM_USER = 0x0400;
		private const uint WM_TRAYICON = WM_USER + 1;
		private const uint WM_NULL = 0x0000;
		private const uint WM_LBUTTONDBLCLK = 0x0203;
		private const uint WM_RBUTTONUP = 0x0205;

		private const uint NIM_ADD = 0x00000000;
		private const uint NIM_MODIFY = 0x00000001;
		private const uint NIM_DELETE = 0x00000002;

		private const uint NIF_MESSAGE = 0x00000001;
		private const uint NIF_ICON = 0x00000002;
		private const uint NIF_TIP = 0x00000004;
		private const uint NIF_INFO = 0x00000010;

		private const uint NIIF_USER = 0x00000004;
		private const uint NIIF_LARGE_ICON = 0x00000020;
		private const uint NIIF_RESPECT_QUIET_TIME = 0x00000080;

		private const uint NIN_BALLOONUSERCLICK = WM_USER + 5;

		private const uint MF_STRING = 0x00000000;
		private const uint MF_GRAYED = 0x00000001;
		private const uint MF_DISABLED = 0x00000002;
		private const uint MF_SEPARATOR = 0x00000800;

		private const uint TPM_RIGHTBUTTON = 0x0002;
		private const uint TPM_RETURNCMD = 0x0100;

		private const uint IMAGE_ICON = 1;
		private const uint LR_LOADFROMFILE = 0x0010;
		private const int SM_CXSMICON = 49;
		private const int SM_CYSMICON = 50;

		private const uint CMD_STATUS = 1000;
		private const uint CMD_OPEN_MANAGER = 1001;
		private const uint CMD_LOCK_NOW = 1002;

		private const string WindowClassName = "SecureAppLocker_TrayWindowClass";

		[UnmanagedFunctionPointer(CallingConvention.StdCall)]
		private delegate IntPtr WndProcDelegate(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

		[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
		private struct WNDCLASSEX
		{
			public uint cbSize;
			public uint style;
			public IntPtr lpfnWndProc;
			public int cbClsExtra;
			public int cbWndExtra;
			public IntPtr hInstance;
			public IntPtr hIcon;
			public IntPtr hCursor;
			public IntPtr hbrBackground;
			public string? lpszMenuName;
			public string lpszClassName;
			public IntPtr hIconSm;
		}

		[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
		private struct NOTIFYICONDATA
		{
			public uint cbSize;
			public IntPtr hWnd;
			public uint uID;
			public uint uFlags;
			public uint uCallbackMessage;
			public IntPtr hIcon;
			[MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
			public string szTip;
			public uint dwState;
			public uint dwStateMask;
			[MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
			public string szInfo;
			public uint uTimeoutOrVersion;
			[MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
			public string szInfoTitle;
			public uint dwInfoFlags;
			public Guid guidItem;
			public IntPtr hBalloonIcon;
		}

		[StructLayout(LayoutKind.Sequential)]
		private struct POINT
		{
			public int X;
			public int Y;
		}

		[DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
		private static extern IntPtr GetModuleHandleW(string? lpModuleName);

		[DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		private static extern ushort RegisterClassExW(ref WNDCLASSEX lpwcx);

		[DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		private static extern bool UnregisterClassW(string lpClassName, IntPtr hInstance);

		[DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		private static extern IntPtr CreateWindowExW(
			uint dwExStyle, string lpClassName, string lpWindowName, uint dwStyle,
			int x, int y, int nWidth, int nHeight,
			IntPtr hWndParent, IntPtr hMenu, IntPtr hInstance, IntPtr lpParam);

		[DllImport("user32.dll", SetLastError = true)]
		private static extern bool DestroyWindow(IntPtr hWnd);

		[DllImport("user32.dll", CharSet = CharSet.Unicode)]
		private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

		[DllImport("user32.dll", CharSet = CharSet.Unicode)]
		private static extern uint RegisterWindowMessageW(string lpString);

		[DllImport("shell32.dll", CharSet = CharSet.Unicode)]
		private static extern bool Shell_NotifyIconW(uint dwMessage, ref NOTIFYICONDATA lpData);

		[DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		private static extern IntPtr LoadImageW(IntPtr hInst, string lpszName, uint uType, int cxDesired, int cyDesired, uint fuLoad);

		[DllImport("user32.dll", SetLastError = true)]
		private static extern bool DestroyIcon(IntPtr hIcon);

		[DllImport("user32.dll")]
		private static extern int GetSystemMetrics(int nIndex);

		[DllImport("user32.dll")]
		private static extern IntPtr CreatePopupMenu();

		[DllImport("user32.dll", CharSet = CharSet.Unicode)]
		private static extern bool AppendMenuW(IntPtr hMenu, uint uFlags, UIntPtr uIDNewItem, string? lpNewItem);

		[DllImport("user32.dll")]
		private static extern bool SetMenuDefaultItem(IntPtr hMenu, uint uItem, uint fByPos);

		[DllImport("user32.dll")]
		private static extern uint TrackPopupMenuEx(IntPtr hMenu, uint uFlags, int x, int y, IntPtr hWnd, IntPtr lptpm);

		[DllImport("user32.dll")]
		private static extern bool DestroyMenu(IntPtr hMenu);

		[DllImport("user32.dll")]
		private static extern bool GetCursorPos(out POINT lpPoint);

		[DllImport("user32.dll")]
		private static extern bool SetForegroundWindow(IntPtr hWnd);

		[DllImport("user32.dll")]
		private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

		private readonly DispatcherQueue _dispatcherQueue;
		private readonly DispatcherQueueTimer _countdownTimer;
		private readonly DispatcherQueueTimer _syncTimer;
		private readonly WndProcDelegate _wndProcDelegate;
		private readonly Dictionary<TrayState, IntPtr> _iconCache = new();
		private readonly uint _taskbarCreatedMsg;

		private IntPtr _hwnd;
		private bool _iconAdded;
		private bool _disposed;

		private bool _isActive = true;
		private DateTime? _pausedUntilUtc;
		private DateTime? _globalUnlockUntilUtc;
		private bool _isUsbUnlocked;
		private bool _hasActiveUnlocks;
		private string _usbLabel = string.Empty;

		private TrayState _currentState = TrayState.Active;
		private string _lastTooltip = string.Empty;

		private readonly Dictionary<string, IntPtr> _appBalloonIconCache = new(StringComparer.OrdinalIgnoreCase);
		private readonly Dictionary<string, int> _pendingMaskedCounts = new(StringComparer.OrdinalIgnoreCase);
		private readonly DispatcherQueueTimer _maskedReplaceTimer;
		private DateTime _lastBalloonShownUtc = DateTime.MinValue;
		private string _lastBalloonAppKey = string.Empty;
		private string _lastBalloonDisplayName = string.Empty;
		private string _lastBalloonExePath = string.Empty;

		public event Action<string, string, string>? MaskedNotificationClicked;

		public TrayIconManager(DispatcherQueue dispatcherQueue)
		{
			_dispatcherQueue = dispatcherQueue;
			_wndProcDelegate = WndProc;
			_taskbarCreatedMsg = RegisterWindowMessageW("TaskbarCreated");

			CreateMessageWindow();
			AddTrayIcon();

			_countdownTimer = _dispatcherQueue.CreateTimer();
			_countdownTimer.Interval = TimeSpan.FromSeconds(1);
			_countdownTimer.IsRepeating = true;
			_countdownTimer.Tick += (_, _) => OnCountdownTick();

			_maskedReplaceTimer = _dispatcherQueue.CreateTimer();
			_maskedReplaceTimer.Interval = TimeSpan.FromMilliseconds(160);
			_maskedReplaceTimer.IsRepeating = false;
			_maskedReplaceTimer.Tick += (_, _) => FlushPendingMaskedBalloon();

			_syncTimer = _dispatcherQueue.CreateTimer();
			_syncTimer.Interval = TimeSpan.FromSeconds(15);
			_syncTimer.IsRepeating = true;
			_syncTimer.Tick += (_, _) => _ = SyncStatusFromServiceAsync();
			_syncTimer.Start();

			_ = InitialSyncAsync();
		}

		private async Task InitialSyncAsync()
		{
			for (int i = 0; i < 5 && !_disposed; i++)
			{
				if (await SyncStatusFromServiceAsync())
					return;

				await Task.Delay(1500);
			}
		}

		private async Task<bool> SyncStatusFromServiceAsync()
		{
			try
			{
				using var client = new NamedPipeClientStream(".", "SecureAppLocker_CommandPipe", PipeDirection.InOut, PipeOptions.Asynchronous);
				await client.ConnectAsync(1500);

				using var writer = new StreamWriter(client, leaveOpen: true) { AutoFlush = true };
				using var reader = new StreamReader(client, leaveOpen: true);

				await writer.WriteLineAsync("GET_TRAY_STATUS");
				string? payload = await reader.ReadLineAsync();

				if (!string.IsNullOrWhiteSpace(payload))
				{
					_dispatcherQueue.TryEnqueue(() => ApplyStatusPayload(payload));
					return true;
				}
			}
			catch
			{
			}

			return false;
		}

		public void ApplyStatusPayload(string payload)
		{
			if (_disposed || string.IsNullOrWhiteSpace(payload))
				return;

			bool isActive = true;
			long pausedUntilMs = 0;
			long globalUntilMs = 0;
			bool usbActive = false;
			bool hasActiveUnlocks = false;
			string usbLabel = string.Empty;
			string? langCode = null;

			foreach (string part in payload.Split(';', StringSplitOptions.RemoveEmptyEntries))
			{
				int eq = part.IndexOf('=');
				if (eq <= 0) continue;

				string key = part.Substring(0, eq).Trim();
				string val = part.Substring(eq + 1).Trim();

				if (key.Equals("ACTIVE", StringComparison.OrdinalIgnoreCase))
					isActive = val == "1";
				else if (key.Equals("PAUSED_UNTIL", StringComparison.OrdinalIgnoreCase))
					long.TryParse(val, out pausedUntilMs);
				else if (key.Equals("GLOBAL_UNTIL", StringComparison.OrdinalIgnoreCase))
					long.TryParse(val, out globalUntilMs);
				else if (key.Equals("USB", StringComparison.OrdinalIgnoreCase))
					usbActive = val == "1";
				else if (key.Equals("USB_LABEL", StringComparison.OrdinalIgnoreCase))
					usbLabel = Uri.UnescapeDataString(val);
				else if (key.Equals("LANG", StringComparison.OrdinalIgnoreCase))
					langCode = val;
				else if (key.Equals("HAS_UNLOCKS", StringComparison.OrdinalIgnoreCase))
					hasActiveUnlocks = val == "1";
			}

			if (!string.IsNullOrWhiteSpace(langCode))
			{
				string normalized = LocalizationManager.NormalizeCode(langCode);
				if (!normalized.Equals(LocalizationManager.CurrentLanguageCode, StringComparison.OrdinalIgnoreCase))
				{
					LocalizationManager.LoadLanguage(normalized);
				}
			}

			_isActive = isActive;
			_pausedUntilUtc = pausedUntilMs > 0
				? DateTimeOffset.FromUnixTimeMilliseconds(pausedUntilMs).UtcDateTime
				: null;
			_globalUnlockUntilUtc = globalUntilMs > 0
				? DateTimeOffset.FromUnixTimeMilliseconds(globalUntilMs).UtcDateTime
				: null;
			_isUsbUnlocked = usbActive;
			_hasActiveUnlocks = hasActiveUnlocks;
			_usbLabel = usbLabel;

			RefreshTrayVisuals(force: false);
			UpdateCountdownTimerState();
		}

		private void OnCountdownTick()
		{
			if (_disposed)
				return;

			DateTime now = DateTime.UtcNow;
			bool expired = false;

			if (_pausedUntilUtc.HasValue && now >= _pausedUntilUtc.Value)
			{
				_pausedUntilUtc = null;
				expired = true;
			}

			if (_globalUnlockUntilUtc.HasValue && now >= _globalUnlockUntilUtc.Value)
			{
				_globalUnlockUntilUtc = null;
				expired = true;
			}

			RefreshTrayVisuals(force: false);
			UpdateCountdownTimerState();

			if (expired)
			{
				_ = SyncStatusFromServiceAsync();
			}
		}

		private void UpdateCountdownTimerState()
		{
			DateTime now = DateTime.UtcNow;
			bool needsTick = _isActive && (
				(_pausedUntilUtc.HasValue && _pausedUntilUtc.Value > now) ||
				(_globalUnlockUntilUtc.HasValue && _globalUnlockUntilUtc.Value > now));

			if (needsTick && !_countdownTimer.IsRunning)
				_countdownTimer.Start();
			else if (!needsTick && _countdownTimer.IsRunning)
				_countdownTimer.Stop();
		}

		private TrayState ResolveCurrentState()
		{
			DateTime now = DateTime.UtcNow;

			if (!_isActive)
				return TrayState.Disabled;

			if (_pausedUntilUtc.HasValue && _pausedUntilUtc.Value > now)
				return TrayState.Paused;

			if (_globalUnlockUntilUtc.HasValue && _globalUnlockUntilUtc.Value > now)
				return TrayState.GlobalUnlocked;

			if (_isUsbUnlocked)
				return TrayState.UsbUnlocked;

			return TrayState.Active;
		}

		private string BuildStatusLabel(TrayState state)
		{
			DateTime now = DateTime.UtcNow;

			switch (state)
			{
				case TrayState.Disabled:
					return LocalizationManager.T("Tray.StatusDisabled", "Protection disabled");

				case TrayState.Paused:
				{
					TimeSpan rem = _pausedUntilUtc.HasValue ? _pausedUntilUtc.Value - now : TimeSpan.Zero;
					return LocalizationManager.F("Tray.StatusPaused", "Paused ({0})", FormatRemaining(rem));
				}

				case TrayState.GlobalUnlocked:
				{
					TimeSpan rem = _globalUnlockUntilUtc.HasValue ? _globalUnlockUntilUtc.Value - now : TimeSpan.Zero;
					return LocalizationManager.F("Tray.StatusGlobalUnlocked", "Unlocked ({0})", FormatRemaining(rem));
				}

				case TrayState.UsbUnlocked:
					return string.IsNullOrWhiteSpace(_usbLabel)
						? LocalizationManager.T("Tray.StatusUsbActive", "USB Key active")
						: LocalizationManager.F("Tray.StatusUsbActiveNamed", "USB Key: {0}", _usbLabel);

				default:
					return LocalizationManager.T("Tray.StatusActive", "Protection active");
			}
		}

		private static string FormatRemaining(TimeSpan remaining)
		{
			if (remaining < TimeSpan.Zero)
				remaining = TimeSpan.Zero;

			if (remaining.TotalHours >= 1)
				return $"{(int)remaining.TotalHours}:{remaining.Minutes:D2}:{remaining.Seconds:D2}";

			return $"{(int)remaining.TotalMinutes:D2}:{remaining.Seconds:D2}";
		}

		private static string TruncateTooltip(string text)
		{
			return text.Length <= 127 ? text : text.Substring(0, 124) + "...";
		}

		private void RefreshTrayVisuals(bool force)
		{
			if (_disposed || _hwnd == IntPtr.Zero || !_iconAdded)
				return;

			TrayState nextState = ResolveCurrentState();
			string tooltip = TruncateTooltip($"SecureAppLocker — {BuildStatusLabel(nextState)}");

			if (!force && nextState == _currentState && string.Equals(tooltip, _lastTooltip, StringComparison.Ordinal))
				return;

			_currentState = nextState;
			_lastTooltip = tooltip;

			var nid = new NOTIFYICONDATA
			{
				cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATA>(),
				hWnd = _hwnd,
				uID = 1,
				uFlags = NIF_ICON | NIF_TIP,
				hIcon = GetOrCreateIcon(nextState),
				szTip = tooltip
			};

			Shell_NotifyIconW(NIM_MODIFY, ref nid);
		}

		private void CreateMessageWindow()
		{
			IntPtr hInstance = GetModuleHandleW(null);
			var wc = new WNDCLASSEX
			{
				cbSize = (uint)Marshal.SizeOf<WNDCLASSEX>(),
				lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProcDelegate),
				hInstance = hInstance,
				lpszClassName = WindowClassName
			};

			RegisterClassExW(ref wc);

			_hwnd = CreateWindowExW(
				0, WindowClassName, string.Empty, 0,
				0, 0, 0, 0,
				IntPtr.Zero, IntPtr.Zero, hInstance, IntPtr.Zero);
		}

		private void AddTrayIcon()
		{
			if (_hwnd == IntPtr.Zero)
				return;

			_currentState = ResolveCurrentState();
			_lastTooltip = TruncateTooltip($"SecureAppLocker — {BuildStatusLabel(_currentState)}");

			var nid = new NOTIFYICONDATA
			{
				cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATA>(),
				hWnd = _hwnd,
				uID = 1,
				uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP,
				uCallbackMessage = WM_TRAYICON,
				hIcon = GetOrCreateIcon(_currentState),
				szTip = _lastTooltip
			};

			_iconAdded = Shell_NotifyIconW(NIM_ADD, ref nid);
		}

		private IntPtr WndProc(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam)
		{
			if (_taskbarCreatedMsg != 0 && msg == _taskbarCreatedMsg)
			{
				_iconAdded = false;
				AddTrayIcon();
				return IntPtr.Zero;
			}

			if (msg == WM_TRAYICON)
			{
				uint mouseMsg = (uint)(lParam.ToInt64() & 0xFFFF);

				if (mouseMsg == WM_LBUTTONDBLCLK)
				{
					OpenManager();
					return IntPtr.Zero;
				}

				if (mouseMsg == WM_RBUTTONUP)
				{
					ShowContextMenu();
					return IntPtr.Zero;
				}

				if (mouseMsg == NIN_BALLOONUSERCLICK && !string.IsNullOrEmpty(_lastBalloonAppKey))
				{
					string appKey = _lastBalloonAppKey;
					string displayName = _lastBalloonDisplayName;
					string exePath = _lastBalloonExePath;
					_dispatcherQueue.TryEnqueue(() => MaskedNotificationClicked?.Invoke(appKey, displayName, exePath));
					return IntPtr.Zero;
				}
			}

			return DefWindowProcW(hWnd, msg, wParam, lParam);
		}

		private void ShowContextMenu()
		{
			IntPtr hMenu = CreatePopupMenu();
			if (hMenu == IntPtr.Zero)
				return;

			try
			{
				TrayState state = ResolveCurrentState();
				string statusText = BuildStatusLabel(state);
				string openManagerText = LocalizationManager.T("Tray.OpenManager", "Open Manager");
				string lockNowText = LocalizationManager.T("Tray.LockNow", "Lock Now");

				AppendMenuW(hMenu, MF_STRING | MF_DISABLED | MF_GRAYED, new UIntPtr(CMD_STATUS), statusText);
				AppendMenuW(hMenu, MF_SEPARATOR, UIntPtr.Zero, null);
				AppendMenuW(hMenu, MF_STRING, new UIntPtr(CMD_OPEN_MANAGER), openManagerText);
				SetMenuDefaultItem(hMenu, CMD_OPEN_MANAGER, 0);

				bool canLockNow = _isActive && !_isUsbUnlocked && (state == TrayState.Paused || state == TrayState.GlobalUnlocked || _hasActiveUnlocks);
				if (canLockNow)
				{
					AppendMenuW(hMenu, MF_STRING, new UIntPtr(CMD_LOCK_NOW), lockNowText);
				}

				GetCursorPos(out POINT pt);
				SetForegroundWindow(_hwnd);

				uint cmd = TrackPopupMenuEx(hMenu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.X, pt.Y, _hwnd, IntPtr.Zero);
				PostMessageW(_hwnd, WM_NULL, IntPtr.Zero, IntPtr.Zero);

				if (cmd == CMD_OPEN_MANAGER)
				{
					OpenManager();
				}
				else if (cmd == CMD_LOCK_NOW)
				{
					_ = LockNowAsync();
				}
			}
			finally
			{
				DestroyMenu(hMenu);
			}
		}

		private async Task LockNowAsync()
		{
			try
			{
				using var client = new NamedPipeClientStream(".", "SecureAppLocker_CommandPipe", PipeDirection.InOut, PipeOptions.Asynchronous);
				await client.ConnectAsync(2000);

				using var writer = new StreamWriter(client, leaveOpen: true) { AutoFlush = true };
				using var reader = new StreamReader(client, leaveOpen: true);

				await writer.WriteLineAsync("LOCK_NOW");
				string? response = await reader.ReadLineAsync();

				if (response == "SUCCESS")
				{
					await SyncStatusFromServiceAsync();
				}
			}
			catch
			{
			}
		}

		private void OpenManager()
		{
			_ = Task.Run(async () =>
			{
				if (await TryActivateExistingManagerAsync())
					return;

				string managerPath = Path.Combine(AppContext.BaseDirectory, "SecureAppLocker.Manager.exe");
				if (!File.Exists(managerPath))
					return;

				try
				{
					Process.Start(new ProcessStartInfo
					{
						FileName = managerPath,
						UseShellExecute = true,
						WorkingDirectory = AppContext.BaseDirectory
					});
				}
				catch (Win32Exception)
				{
				}
				catch
				{
				}
			});
		}

		private static async Task<bool> TryActivateExistingManagerAsync()
		{
			try
			{
				using var client = new NamedPipeClientStream(".", "SecureAppLocker_ManagerPipe", PipeDirection.Out, PipeOptions.Asynchronous);
				await client.ConnectAsync(150);
				using var writer = new StreamWriter(client) { AutoFlush = true };
				await writer.WriteLineAsync("ACTIVATE");
				return true;
			}
			catch
			{
				return false;
			}
		}

		private IntPtr GetOrCreateIcon(TrayState state)
		{
			if (_iconCache.TryGetValue(state, out IntPtr cached) && cached != IntPtr.Zero)
				return cached;

			int cx = GetSystemMetrics(SM_CXSMICON);
			int cy = GetSystemMetrics(SM_CYSMICON);
			if (cx <= 0) cx = 16;
			if (cy <= 0) cy = 16;

			string customFileName = state switch
			{
				TrayState.Active => "tray_active.ico",
				TrayState.Disabled => "tray_disabled.ico",
				TrayState.Paused => "tray_paused.ico",
				TrayState.GlobalUnlocked => "tray_unlocked.ico",
				TrayState.UsbUnlocked => "tray_usb.ico",
				_ => "tray_active.ico"
			};

			string customPath = Path.Combine(AppContext.BaseDirectory, "Assets", "Tray", customFileName);
			if (File.Exists(customPath))
			{
				IntPtr loaded = LoadImageW(IntPtr.Zero, customPath, IMAGE_ICON, cx, cy, LR_LOADFROMFILE);
				if (loaded != IntPtr.Zero)
				{
					_iconCache[state] = loaded;
					return loaded;
				}
			}

			IntPtr fallback = CreateBadgedFallbackIcon(state, cx, cy);
			_iconCache[state] = fallback;
			return fallback;
		}

		private static IntPtr CreateBadgedFallbackIcon(TrayState state, int width, int height)
		{
			Color badgeColor = state switch
			{
				TrayState.Active => Color.FromArgb(255, 34, 197, 94),
				TrayState.Disabled => Color.FromArgb(255, 239, 68, 68),
				TrayState.Paused => Color.FromArgb(255, 245, 158, 11),
				TrayState.GlobalUnlocked => Color.FromArgb(255, 59, 130, 246),
				TrayState.UsbUnlocked => Color.FromArgb(255, 6, 182, 212),
				_ => Color.FromArgb(255, 34, 197, 94)
			};

			using var bitmap = new Bitmap(width, height, PixelFormat.Format32bppArgb);
			using (var g = Graphics.FromImage(bitmap))
			{
				g.SmoothingMode = SmoothingMode.AntiAlias;
				g.Clear(Color.Transparent);

				string baseLogoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "logo.ico");
				if (File.Exists(baseLogoPath))
				{
					using var baseIcon = new Icon(baseLogoPath, width, height);
					g.DrawIcon(baseIcon, new Rectangle(0, 0, width, height));
				}
				else
				{
					using var baseBrush = new SolidBrush(Color.FromArgb(255, 60, 60, 60));
					g.FillEllipse(baseBrush, 1, 1, width - 3, height - 3);
				}

				float dotSize = Math.Max(6f, width * 0.42f);
				float x = width - dotSize - 0.5f;
				float y = height - dotSize - 0.5f;

				using var borderBrush = new SolidBrush(Color.FromArgb(230, 20, 20, 20));
				g.FillEllipse(borderBrush, x - 1f, y - 1f, dotSize + 2f, dotSize + 2f);

				using var dotBrush = new SolidBrush(badgeColor);
				g.FillEllipse(dotBrush, x, y, dotSize, dotSize);
			}

			return bitmap.GetHicon();
		}

		public void ResetMaskedNotificationCount(string appKey)
		{
			if (string.IsNullOrWhiteSpace(appKey))
				return;

			_pendingMaskedCounts.Remove(appKey);
		}

		public void ShowMaskedNotification(string appKey, string displayName, string exePath)
		{
			if (_disposed || _hwnd == IntPtr.Zero || !_iconAdded || string.IsNullOrWhiteSpace(appKey))
				return;

			DateTime now = DateTime.UtcNow;
			int count = _pendingMaskedCounts.TryGetValue(appKey, out int existing) ? existing + 1 : 1;
			_pendingMaskedCounts[appKey] = count;

			_lastBalloonAppKey = appKey;
			_lastBalloonDisplayName = string.IsNullOrWhiteSpace(displayName) ? appKey : displayName;
			_lastBalloonExePath = exePath ?? string.Empty;

			// First alert fires immediately; consecutive alerts while a toast is active clear the queue first
			bool previousToastLikelyActive = (now - _lastBalloonShownUtc).TotalSeconds < 6.0;
			if (!previousToastLikelyActive && !_maskedReplaceTimer.IsRunning)
			{
				FlushPendingMaskedBalloon();
				return;
			}

			ClearActiveBalloon();
			_maskedReplaceTimer.Stop();
			_maskedReplaceTimer.Start();
		}

		private void ClearActiveBalloon()
		{
			if (_disposed || _hwnd == IntPtr.Zero || !_iconAdded)
				return;

			var clearNid = new NOTIFYICONDATA
			{
				cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATA>(),
				hWnd = _hwnd,
				uID = 1,
				uFlags = NIF_INFO,
				szInfoTitle = string.Empty,
				szInfo = string.Empty
			};
			Shell_NotifyIconW(NIM_MODIFY, ref clearNid);
		}

		private void FlushPendingMaskedBalloon()
		{
			if (_disposed || _hwnd == IntPtr.Zero || !_iconAdded || string.IsNullOrEmpty(_lastBalloonAppKey))
				return;

			int count = _pendingMaskedCounts.TryGetValue(_lastBalloonAppKey, out int c) && c > 0 ? c : 1;
			IntPtr balloonIcon = GetOrCreateAppBalloonIcon(_lastBalloonExePath);

			string title = _lastBalloonDisplayName.Length <= 63
				? _lastBalloonDisplayName
				: _lastBalloonDisplayName.Substring(0, 60) + "...";

			string body = count <= 1
				? LocalizationManager.T("Tray.MaskedNotificationBody", "New notification (content locked). Click to unlock.")
				: LocalizationManager.F("Tray.MaskedNotificationBodyCount", "{0} new notifications (content locked). Click to unlock.", count);

			if (body.Length > 255)
				body = body.Substring(0, 252) + "...";

			var nid = new NOTIFYICONDATA
			{
				cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATA>(),
				hWnd = _hwnd,
				uID = 1,
				uFlags = NIF_INFO,
				szInfoTitle = title,
				szInfo = body,
				dwInfoFlags = NIIF_USER | NIIF_LARGE_ICON | NIIF_RESPECT_QUIET_TIME,
				hBalloonIcon = balloonIcon
			};

			_lastBalloonShownUtc = DateTime.UtcNow;
			Shell_NotifyIconW(NIM_MODIFY, ref nid);
		}

		private IntPtr GetOrCreateAppBalloonIcon(string exePath)
		{
			if (!string.IsNullOrWhiteSpace(exePath))
			{
				if (_appBalloonIconCache.TryGetValue(exePath, out IntPtr cached))
					return cached != IntPtr.Zero ? cached : GetOrCreateIcon(_currentState);

				IntPtr extractedHandle = IntPtr.Zero;
				try
				{
					if (File.Exists(exePath))
					{
						using var extracted = Icon.ExtractAssociatedIcon(exePath);
						if (extracted != null)
						{
							using var bmp = extracted.ToBitmap();
							extractedHandle = bmp.GetHicon();
						}
					}
				}
				catch
				{
				}

				_appBalloonIconCache[exePath] = extractedHandle;
				if (extractedHandle != IntPtr.Zero)
					return extractedHandle;
			}

			return GetOrCreateIcon(_currentState);
		}

		public void Dispose()
		{
			if (_disposed)
				return;

			_disposed = true;
			_countdownTimer.Stop();
			_syncTimer.Stop();
			_maskedReplaceTimer.Stop();

			if (_iconAdded && _hwnd != IntPtr.Zero)
			{
				var nid = new NOTIFYICONDATA
				{
					cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATA>(),
					hWnd = _hwnd,
					uID = 1
				};
				Shell_NotifyIconW(NIM_DELETE, ref nid);
				_iconAdded = false;
			}

			foreach (IntPtr hIcon in _appBalloonIconCache.Values)
			{
				if (hIcon != IntPtr.Zero)
					DestroyIcon(hIcon);
			}
			_appBalloonIconCache.Clear();

			foreach (IntPtr hIcon in _iconCache.Values)
			{
				if (hIcon != IntPtr.Zero)
					DestroyIcon(hIcon);
			}
			_iconCache.Clear();

			if (_hwnd != IntPtr.Zero)
			{
				DestroyWindow(_hwnd);
				_hwnd = IntPtr.Zero;
				UnregisterClassW(WindowClassName, GetModuleHandleW(null));
			}
		}
	}
}