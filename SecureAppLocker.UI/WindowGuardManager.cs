using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.UI.Dispatching;
using SecureAppLocker.Core;

namespace SecureAppLocker.UI
{
	public sealed class WindowGuardManager : IDisposable
	{
		private sealed class WindowGuardRuleDto
		{
			public string AppKey { get; set; } = string.Empty;
			public string Name { get; set; } = string.Empty;
			public string OriginalFileName { get; set; } = string.Empty;
			public string ProductName { get; set; } = string.Empty;
			public string ExecutablePath { get; set; } = string.Empty;
			public string Aumid { get; set; } = string.Empty;
			public string PackageFamilyName { get; set; } = string.Empty;
			public string IconPath { get; set; } = string.Empty;
		}

		private sealed class WindowGuardConfigDto
		{
			public long ConfigRevision { get; set; }
			public bool IsActive { get; set; }
			public bool IsPaused { get; set; }
			public long PausedUntilUtcMs { get; set; }
			public bool IsUsbUnlocked { get; set; }
			public string UnlockMode { get; set; } = "AppSpecific";
			public int TimeoutMinutes { get; set; } = 5;
			public bool ShowMaskedNotificationAlerts { get; set; } = true;
			public long GlobalUnlockUntilUtcMs { get; set; }
			public Dictionary<string, long> AppUnlocksUtcMs { get; set; } = new();
			public List<WindowGuardRuleDto> Rules { get; set; } = new();
		}

		private sealed record FileMetadataCacheEntry(string OriginalFileName, string ProductName, string DisplayName, long LastWriteTicksUtc, long FileLength);
		private sealed record ProcessMatchInfo(WindowGuardRuleDto? Rule, string ExePath, string DisplayName, uint TargetPid, string Aumid = "", string IconPath = "");
		private sealed record TrackedAppMeta(string DisplayName, string ExePath, string Aumid = "", string IconPath = "");
		private sealed record LockedWindowState(string AppKey, long OriginalExStyle, bool WasIconic);
		private sealed record ReRegisterState(DateTime ExpiresUtc, bool RevealPosted);

		private sealed class PersistedCloakedWindowDto
		{
			public long Hwnd { get; set; }
			public uint Pid { get; set; }
			public string AppKey { get; set; } = string.Empty;
			public long OriginalExStyle { get; set; }
			public bool WasIconic { get; set; }
		}

		private const uint EVENT_OBJECT_DESTROY = 0x8001;
		private const uint EVENT_OBJECT_SHOW = 0x8002;
		private const uint EVENT_OBJECT_HIDE = 0x8003;
		private const uint EVENT_OBJECT_UNCLOAKED = 0x8018;
		private const uint EVENT_SYSTEM_FOREGROUND = 0x0003;
		private const uint EVENT_SYSTEM_MINIMIZEEND = 0x0017;

		private const uint WINEVENT_OUTOFCONTEXT = 0x0000;
		private const uint WINEVENT_SKIPOWNPROCESS = 0x0002;
		private const int OBJID_WINDOW = 0;

		private const uint GA_ROOT = 2;
		private const int GWL_STYLE = -16;
		private const int GWL_EXSTYLE = -20;

		private const uint WS_CAPTION = 0x00C00000;
		private const uint WS_THICKFRAME = 0x00040000;
		private const uint WS_MAXIMIZEBOX = 0x00010000;
		private const uint WS_EX_TOPMOST = 0x00000008;
		private const uint WS_EX_TRANSPARENT = 0x00000020;
		private const uint WS_EX_TOOLWINDOW = 0x00000080;
		private const uint WS_EX_APPWINDOW = 0x00040000;
		private const uint WS_EX_LAYERED = 0x00080000;
		private const uint WS_EX_NOACTIVATE = 0x08000000;

		private const uint LWA_ALPHA = 0x00000002;

		private static readonly IntPtr HWND_BOTTOM = new IntPtr(1);
		private const uint SWP_NOSIZE = 0x0001;
		private const uint SWP_NOMOVE = 0x0002;
		private const uint SWP_NOZORDER = 0x0004;
		private const uint SWP_NOACTIVATE = 0x0010;
		private const uint SWP_FRAMECHANGED = 0x0020;
		private const uint SWP_ASYNCWINDOWPOS = 0x4000;

		private const uint WM_NULL = 0x0000;
		private const uint WM_GETTEXTLENGTH = 0x000E;
		private const uint SMTO_ABORTIFHUNG = 0x0002;

		private const int SW_HIDE = 0;
		private const int SW_SHOW = 5;
		private const int SW_RESTORE = 9;
		private const int DWMWA_CLOAKED = 14;
		private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

		private static readonly HashSet<string> IgnoredWindowClasses = new(StringComparer.OrdinalIgnoreCase)
		{
			"#32768",
			"tooltips_class32",
			"IME",
			"MSCTFIME UI",
			"Shell_TrayWnd",
			"NotifyIconOverflowWindow",
			"TopLevelWindowForOverflowXamlIsland",
			"Windows.UI.Core.CoreWindow",
			"Progman",
			"WorkerW"
		};

		[ComImport]
		[Guid("56FDF344-FD6D-11d0-958A-006097C9A090")]
		private class TaskbarListCom
		{
		}

		[ComImport]
		[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
		[Guid("56FDF342-FD6D-11d0-958A-006097C9A090")]
		private interface ITaskbarList
		{
			[PreserveSig] int HrInit();
			[PreserveSig] int AddTab(IntPtr hwnd);
			[PreserveSig] int DeleteTab(IntPtr hwnd);
			[PreserveSig] int ActivateTab(IntPtr hwnd);
			[PreserveSig] int SetActiveAlt(IntPtr hwnd);
		}

		[UnmanagedFunctionPointer(CallingConvention.StdCall)]
		private delegate void WinEventDelegate(
			IntPtr hWinEventHook,
			uint eventType,
			IntPtr hwnd,
			int idObject,
			int idChild,
			uint dwEventThread,
			uint dwmsEventTime);

		private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

		[StructLayout(LayoutKind.Sequential)]
		private struct RECT
		{
			public int Left;
			public int Top;
			public int Right;
			public int Bottom;
		}

		[StructLayout(LayoutKind.Sequential)]
		private struct POINT
		{
			public int X;
			public int Y;
		}

		[DllImport("user32.dll")]
		private static extern IntPtr SetWinEventHook(
			uint eventMin,
			uint eventMax,
			IntPtr hmodWinEventProc,
			WinEventDelegate lpfnWinEventProc,
			uint idProcess,
			uint idThread,
			uint dwFlags);

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool UnhookWinEvent(IntPtr hWinEventHook);

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool IsWindow(IntPtr hWnd);

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool IsWindowVisible(IntPtr hWnd);

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool IsIconic(IntPtr hWnd);

		[DllImport("user32.dll", SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool ShowWindowAsync(IntPtr hWnd, int nCmdShow);

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

		[DllImport("user32.dll", SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool SetLayeredWindowAttributes(IntPtr hwnd, uint crKey, byte bAlpha, uint dwFlags);

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool GetLayeredWindowAttributes(IntPtr hwnd, out uint pcrKey, out byte pbAlpha, out uint pdwFlags);

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool SetForegroundWindow(IntPtr hWnd);

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool BringWindowToTop(IntPtr hWnd);

		[DllImport("user32.dll")]
		private static extern IntPtr GetForegroundWindow();

		[DllImport("user32.dll")]
		private static extern IntPtr GetShellWindow();

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool GetCursorPos(out POINT lpPoint);

		[DllImport("user32.dll")]
		private static extern IntPtr GetAncestor(IntPtr hwnd, uint gaFlags);

		[DllImport("user32.dll")]
		private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

		[DllImport("user32.dll", EntryPoint = "GetWindowLongW")]
		private static extern int GetWindowLong32(IntPtr hWnd, int nIndex);

		[DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
		private static extern IntPtr GetWindowLongPtr64(IntPtr hWnd, int nIndex);

		[DllImport("user32.dll", EntryPoint = "SetWindowLongW", SetLastError = true)]
		private static extern int SetWindowLong32(IntPtr hWnd, int nIndex, int dwNewLong);

		[DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", SetLastError = true)]
		private static extern IntPtr SetWindowLongPtr64(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

		private static long GetWindowLongCompat(IntPtr hWnd, int nIndex)
		{
			return IntPtr.Size == 8 ? GetWindowLongPtr64(hWnd, nIndex).ToInt64() : GetWindowLong32(hWnd, nIndex);
		}

		private static void SetWindowLongCompat(IntPtr hWnd, int nIndex, long dwNewLong)
		{
			if (IntPtr.Size == 8)
				SetWindowLongPtr64(hWnd, nIndex, new IntPtr(dwNewLong));
			else
				SetWindowLong32(hWnd, nIndex, unchecked((int)dwNewLong));
		}

		[DllImport("user32.dll")]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

		[DllImport("user32.dll", CharSet = CharSet.Unicode)]
		private static extern int GetClassNameW(IntPtr hWnd, StringBuilder lpClassName, int nMaxCount);

		[DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
		private static extern IntPtr SendMessageTimeoutW(
			IntPtr hWnd,
			uint Msg,
			UIntPtr wParam,
			IntPtr lParam,
			uint fuFlags,
			uint uTimeout,
			out IntPtr lpdwResult);

		[DllImport("dwmapi.dll")]
		private static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out int pvAttribute, int cbAttribute);

		[DllImport("kernel32.dll", SetLastError = true)]
		private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

		[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref int lpdwSize);

		[DllImport("kernel32.dll", SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool CloseHandle(IntPtr hObject);

		[DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
		private static extern int GetPackageFamilyName(IntPtr hProcess, ref uint packageFamilyNameLength, StringBuilder? packageFamilyName);

		public event Action<string, string, string>? WindowUnlockRequested;
		public event Action<string, string, string>? MaskedNotificationRequested;

		private readonly DispatcherQueue _dispatcherQueue;
		private readonly DispatcherQueueTimer _sweepTimer;
		private readonly DispatcherQueueTimer _syncTimer;
		private readonly WinEventDelegate _winEventDelegate;
		private readonly List<IntPtr> _hooks = new();
		private readonly DateTime _startedAtUtc = DateTime.UtcNow;
		private readonly int _ownPid = Environment.ProcessId;
		private ITaskbarList? _taskbarList;

		private WindowGuardConfigDto _config = new();
		private long _lastConfigRevision = -1;
		private DateTime? _pausedUntilUtc;
		private DateTime? _globalUnlockUntilUtc;
		private readonly Dictionary<string, DateTime> _appUnlockUntilUtc = new(StringComparer.OrdinalIgnoreCase);
		private readonly Dictionary<string, DateTime> _localZeroTimeoutGraceUntilUtc = new(StringComparer.OrdinalIgnoreCase);

		private readonly Dictionary<string, FileMetadataCacheEntry> _fileMetadataCache = new(StringComparer.OrdinalIgnoreCase);
		private readonly Dictionary<uint, ProcessMatchInfo> _pidCache = new();
		private readonly Dictionary<IntPtr, string> _activeUnlockedWindows = new();
		private readonly Dictionary<IntPtr, LockedWindowState> _cloakedLockedWindows = new();
		private readonly Dictionary<IntPtr, ReRegisterState> _reRegisteringWindows = new();
		private readonly Dictionary<IntPtr, long> _pendingPopupHides = new();
		private long _popupHideSeq = 0;
		private readonly HashSet<IntPtr> _knownContextMenus = new();
		private readonly Dictionary<string, TrackedAppMeta> _appMeta = new(StringComparer.OrdinalIgnoreCase);
		private readonly Dictionary<string, DateTime> _startupSilentBurstUntilUtc = new(StringComparer.OrdinalIgnoreCase);
		private readonly HashSet<string> _startupSilentlyHiddenOnce = new(StringComparer.OrdinalIgnoreCase);
		private readonly Dictionary<string, DateTime> _activePromptCooldownUtc = new(StringComparer.OrdinalIgnoreCase);
		private DateTime _globalReboundSuppressUntilUtc = DateTime.MinValue;
		private readonly Dictionary<uint, DateTime> _hideFailedSentUtc = new();
		private readonly Dictionary<string, DateTime> _diagRateLimitUtc = new(StringComparer.OrdinalIgnoreCase);

		private bool _syncInProgress;
		private bool _syncPending;
		private bool _disposed;

		public WindowGuardManager(DispatcherQueue dispatcherQueue)
		{
			_dispatcherQueue = dispatcherQueue;
			_winEventDelegate = OnWinEvent;

			try
			{
				_taskbarList = (ITaskbarList)new TaskbarListCom();
				_taskbarList.HrInit();
			}
			catch
			{
				_taskbarList = null;
			}

			InstallHooks();
			AdoptOrphanedCloakedWindows();

			_sweepTimer = _dispatcherQueue.CreateTimer();
			_sweepTimer.Interval = TimeSpan.FromMilliseconds(250);
			_sweepTimer.IsRepeating = true;
			_sweepTimer.Tick += (_, _) => RunPeriodicSweep();
			_sweepTimer.Start();

			_syncTimer = _dispatcherQueue.CreateTimer();
			_syncTimer.Interval = TimeSpan.FromSeconds(15);
			_syncTimer.IsRepeating = true;
			_syncTimer.Tick += (_, _) => _ = SyncConfigFromServiceAsync();
			_syncTimer.Start();

			_ = InitialSyncAsync();
		}

		private void InstallHooks()
		{
			uint flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS;

			AddHook(EVENT_OBJECT_DESTROY, EVENT_OBJECT_HIDE, flags);
			AddHook(EVENT_OBJECT_UNCLOAKED, EVENT_OBJECT_UNCLOAKED, flags);
			AddHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, flags);
			AddHook(EVENT_SYSTEM_MINIMIZEEND, EVENT_SYSTEM_MINIMIZEEND, flags);
		}

		private void AddHook(uint eventMin, uint eventMax, uint flags)
		{
			IntPtr hook = SetWinEventHook(eventMin, eventMax, IntPtr.Zero, _winEventDelegate, 0, 0, flags);
			if (hook != IntPtr.Zero)
			{
				_hooks.Add(hook);
			}
			else
			{
				LogDiag($"SetWinEventHook failed for 0x{eventMin:X}-0x{eventMax:X} (Win32={Marshal.GetLastWin32Error()})");
			}
		}

		private async Task InitialSyncAsync()
		{
			for (int i = 0; i < 6 && !_disposed; i++)
			{
				if (await SyncConfigFromServiceAsync())
					return;

				await Task.Delay(1500);
			}

			LogDiag("InitialSyncAsync failed after 6 attempts.");
		}

		public void RequestConfigSync()
		{
			if (_disposed)
				return;

			_ = SyncConfigFromServiceAsync();
		}

		private async Task<bool> SyncConfigFromServiceAsync()
		{
			if (_disposed)
				return false;

			if (_syncInProgress)
			{
				_syncPending = true;
				return false;
			}

			_syncInProgress = true;
			try
			{
				using var client = new NamedPipeClientStream(".", "SecureAppLocker_CommandPipe", PipeDirection.InOut, PipeOptions.Asynchronous);
				await client.ConnectAsync(1500);

				using var writer = new StreamWriter(client, leaveOpen: true) { AutoFlush = true };
				using var reader = new StreamReader(client, leaveOpen: true);

				await writer.WriteLineAsync("GET_WINDOW_GUARD_CONFIG");
				string? json = await reader.ReadLineAsync();

				if (string.IsNullOrWhiteSpace(json))
					return false;

				var dto = JsonSerializer.Deserialize<WindowGuardConfigDto>(json, ConfigManager.JsonOptions);
				if (dto == null)
					return false;

				_dispatcherQueue.TryEnqueue(() => ApplyConfigOnUiThread(dto));
				return true;
			}
			catch (Exception ex)
			{
				LogDiagRateLimited("sync_err", $"SyncConfigFromServiceAsync failed: {ex.Message}", 15);
				return false;
			}
			finally
			{
				_syncInProgress = false;
				if (_syncPending && !_disposed)
				{
					_syncPending = false;
					_ = SyncConfigFromServiceAsync();
				}
			}
		}

		private void ApplyConfigOnUiThread(WindowGuardConfigDto dto)
		{
			if (_disposed)
				return;

			bool revisionChanged = _lastConfigRevision != -1 && dto.ConfigRevision != _lastConfigRevision;
			bool firstSync = _lastConfigRevision == -1;
			_lastConfigRevision = dto.ConfigRevision;

			_config = dto;
			_pidCache.Clear();

			if (revisionChanged)
			{
				_activeUnlockedWindows.Clear();
				_localZeroTimeoutGraceUntilUtc.Clear();
				_activePromptCooldownUtc.Clear();
			}

			if (firstSync || revisionChanged)
			{
				string ruleList = string.Join(",", dto.Rules.Select(r => r.AppKey));
				LogDiag($"Config applied: rev={dto.ConfigRevision}, active={dto.IsActive}, paused={dto.IsPaused}, usb={dto.IsUsbUnlocked}, timeout={dto.TimeoutMinutes}, rules=[{ruleList}]");
			}

			_pausedUntilUtc = dto.PausedUntilUtcMs > 0
				? DateTimeOffset.FromUnixTimeMilliseconds(dto.PausedUntilUtcMs).UtcDateTime
				: null;

			_globalUnlockUntilUtc = dto.GlobalUnlockUntilUtcMs > 0
				? DateTimeOffset.FromUnixTimeMilliseconds(dto.GlobalUnlockUntilUtcMs).UtcDateTime
				: null;

			_appUnlockUntilUtc.Clear();
			if (dto.TimeoutMinutes > 0)
			{
				foreach (var kvp in dto.AppUnlocksUtcMs)
				{
					_appUnlockUntilUtc[kvp.Key] = DateTimeOffset.FromUnixTimeMilliseconds(kvp.Value).UtcDateTime;
				}
			}

			PreWarmRuleMetadata();

			if (!IsProtectionEnforced())
				return;

			EnforceCloakAllVisibleLockedWindows();
		}

		private void PreWarmRuleMetadata()
		{
			foreach (var rule in _config.Rules)
			{
				if (!string.IsNullOrWhiteSpace(rule.ExecutablePath))
				{
					GetCachedFileMetadata(rule.ExecutablePath, Path.GetFileName(rule.ExecutablePath));
				}
			}
		}

		public void LockAllNow()
		{
			if (_disposed)
				return;

			_dispatcherQueue.TryEnqueue(() =>
			{
				if (_disposed)
					return;

				_pausedUntilUtc = null;
				_config.IsPaused = false;
				_globalUnlockUntilUtc = null;
				_appUnlockUntilUtc.Clear();
				_localZeroTimeoutGraceUntilUtc.Clear();
				_activeUnlockedWindows.Clear();
				_activePromptCooldownUtc.Clear();

				_ = SyncConfigFromServiceAsync();
				EnforceCloakAllVisibleLockedWindows();
			});
		}

		public void OnAppUnlocked(string appKey)
		{
			if (_disposed || string.IsNullOrWhiteSpace(appKey))
				return;

			string normalizedKey = appKey.Trim().ToLowerInvariant();
			_dispatcherQueue.TryEnqueue(() =>
			{
				if (_disposed)
					return;

				_activePromptCooldownUtc.Remove(normalizedKey);
				_globalReboundSuppressUntilUtc = DateTime.UtcNow.AddMilliseconds(400);

				if (string.Equals(_config.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase))
				{
					_globalUnlockUntilUtc = _config.TimeoutMinutes > 0
						? DateTime.UtcNow.AddMinutes(_config.TimeoutMinutes)
						: DateTime.UtcNow.AddSeconds(5);
				}
				else if (_config.TimeoutMinutes > 0)
				{
					_appUnlockUntilUtc[normalizedKey] = DateTime.UtcNow.AddMinutes(_config.TimeoutMinutes);
				}
				else
				{
					_localZeroTimeoutGraceUntilUtc[normalizedKey] = DateTime.UtcNow.AddSeconds(5);
				}

				RestoreOrActivateApp(normalizedKey);
			});
		}

		public void OnPromptCancelled(string appKey)
		{
			if (_disposed || string.IsNullOrWhiteSpace(appKey))
				return;

			string normalizedKey = appKey.Trim().ToLowerInvariant();
			_dispatcherQueue.TryEnqueue(() =>
			{
				if (_disposed)
					return;

				_activePromptCooldownUtc.Remove(normalizedKey);
				_globalReboundSuppressUntilUtc = DateTime.UtcNow.AddMilliseconds(450);

				foreach (var kvp in _cloakedLockedWindows.ToList())
				{
					EnsureCloakedAlphaZero(kvp.Key);
					DefocusCloakedWindow(kvp.Key);
				}
			});
		}

		public bool TryGetAppInfo(string appKey, out string displayName, out string exePath, out string aumid, out string iconPath)
		{
			displayName = appKey;
			exePath = string.Empty;
			aumid = string.Empty;
			iconPath = string.Empty;

			if (_appMeta.TryGetValue(appKey, out var meta))
			{
				displayName = meta.DisplayName;
				exePath = meta.ExePath;
				aumid = meta.Aumid;
				iconPath = meta.IconPath;
				return true;
			}

			var rule = _config.Rules.FirstOrDefault(r => r.AppKey.Equals(appKey, StringComparison.OrdinalIgnoreCase));
			if (rule != null)
			{
				displayName = !string.IsNullOrWhiteSpace(rule.ProductName) ? rule.ProductName : Path.GetFileNameWithoutExtension(rule.Name);
				exePath = rule.ExecutablePath;
				aumid = rule.Aumid;
				iconPath = rule.IconPath;
				return true;
			}

			return false;
		}

		private bool IsCurrentlyPaused()
		{
			if (_pausedUntilUtc.HasValue)
				return DateTime.UtcNow < _pausedUntilUtc.Value;

			return _config.IsPaused;
		}

		private bool IsProtectionEnforced()
		{
			return _config.IsActive && !IsCurrentlyPaused() && !_config.IsUsbUnlocked && _config.Rules.Count > 0;
		}

		private bool IsRuleActive(string appKey)
		{
			return _config.Rules.Any(r => r.AppKey.Equals(appKey, StringComparison.OrdinalIgnoreCase));
		}

		private bool HasActiveUnlockedWindowForApp(string appKey)
		{
			if (_activeUnlockedWindows.Count == 0)
				return false;

			List<IntPtr>? stale = null;
			bool hasActive = false;

			foreach (var kvp in _activeUnlockedWindows)
			{
				if (!kvp.Value.Equals(appKey, StringComparison.OrdinalIgnoreCase))
					continue;

				if (IsWindow(kvp.Key) && (IsWindowVisible(kvp.Key) || IsReRegistering(kvp.Key)))
				{
					hasActive = true;
					break;
				}

				stale ??= new List<IntPtr>();
				stale.Add(kvp.Key);
			}

			if (stale != null)
			{
				foreach (var staleHwnd in stale)
				{
					_activeUnlockedWindows.Remove(staleHwnd);
				}
			}

			return hasActive;
		}

		private bool IsAppCurrentlyUnlocked(string appKey, IntPtr hwnd)
		{
			if (!IsProtectionEnforced())
				return true;

			if (_activeUnlockedWindows.ContainsKey(hwnd))
				return true;

			if (HasActiveUnlockedWindowForApp(appKey))
				return true;

			DateTime now = DateTime.UtcNow;

			if (string.Equals(_config.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase) &&
				_globalUnlockUntilUtc.HasValue &&
				now < _globalUnlockUntilUtc.Value)
			{
				return true;
			}

			if (_appUnlockUntilUtc.TryGetValue(appKey, out DateTime expiry) && now < expiry)
			{
				return true;
			}

			if (_localZeroTimeoutGraceUntilUtc.TryGetValue(appKey, out DateTime graceExpiry) && now < graceExpiry)
			{
				return true;
			}

			return false;
		}

		private void OnWinEvent(
			IntPtr hWinEventHook,
			uint eventType,
			IntPtr hwnd,
			int idObject,
			int idChild,
			uint dwEventThread,
			uint dwmsEventTime)
		{
			if (_disposed || hwnd == IntPtr.Zero || idObject != OBJID_WINDOW || idChild != 0)
				return;

			if (eventType == EVENT_OBJECT_HIDE)
			{
				if (IsReRegistering(hwnd))
					return;

				_activeUnlockedWindows.Remove(hwnd);
				_knownContextMenus.Remove(hwnd);
				_pendingPopupHides.Remove(hwnd);
				if (_cloakedLockedWindows.ContainsKey(hwnd))
				{
					UncloakMainWindow(hwnd, activate: false);
				}
				return;
			}

			if (eventType == EVENT_OBJECT_DESTROY)
			{
				_reRegisteringWindows.Remove(hwnd);
				_activeUnlockedWindows.Remove(hwnd);
				_knownContextMenus.Remove(hwnd);
				_pendingPopupHides.Remove(hwnd);
				if (_cloakedLockedWindows.Remove(hwnd))
				{
					PersistCloakedState();
				}
				return;
			}

			if (eventType == EVENT_OBJECT_SHOW &&
				_reRegisteringWindows.TryGetValue(hwnd, out var regState) &&
				regState.RevealPosted)
			{
				_reRegisteringWindows.Remove(hwnd);
			}

			if (_cloakedLockedWindows.TryGetValue(hwnd, out var cloakedState) &&
				_lastConfigRevision != -1 &&
				(!IsProtectionEnforced() || !IsRuleActive(cloakedState.AppKey)))
			{
				bool isUserActivationEvent =
					eventType == EVENT_SYSTEM_FOREGROUND ||
					eventType == EVENT_OBJECT_SHOW ||
					eventType == EVENT_SYSTEM_MINIMIZEEND ||
					eventType == EVENT_OBJECT_UNCLOAKED;

				if (isUserActivationEvent)
				{
					UncloakMainWindow(hwnd, activate: true);
				}
				return;
			}

			if (!IsProtectionEnforced())
				return;

			InspectAndGuardWindow(hwnd, eventType, allowPrompt: true);
		}

		private void RunPeriodicSweep()
		{
			if (_disposed)
				return;

			try
			{
				if (_pausedUntilUtc.HasValue && DateTime.UtcNow >= _pausedUntilUtc.Value)
				{
					_pausedUntilUtc = null;
					_config.IsPaused = false;
					_globalUnlockUntilUtc = null;
					_appUnlockUntilUtc.Clear();
					_localZeroTimeoutGraceUntilUtc.Clear();
					_activeUnlockedWindows.Clear();
					_activePromptCooldownUtc.Clear();
					_ = SyncConfigFromServiceAsync();
				}

				if (_knownContextMenus.Count > 0)
				{
					foreach (var hwnd in _knownContextMenus.ToList())
					{
						if (!IsWindow(hwnd) || !IsWindowVisible(hwnd))
						{
							_knownContextMenus.Remove(hwnd);
						}
					}
				}

				if (_reRegisteringWindows.Count > 0)
				{
					DateTime nowUtc = DateTime.UtcNow;
					foreach (var kvp in _reRegisteringWindows.ToList())
					{
						if (nowUtc >= kvp.Value.ExpiresUtc || !IsWindow(kvp.Key))
						{
							_reRegisteringWindows.Remove(kvp.Key);
						}
					}
				}

				if (_activeUnlockedWindows.Count > 0)
				{
					foreach (var hwnd in _activeUnlockedWindows.Keys.ToList())
					{
						if (!IsWindow(hwnd) || (!IsWindowVisible(hwnd) && !IsReRegistering(hwnd)))
						{
							_activeUnlockedWindows.Remove(hwnd);
						}
					}
				}

				if (_cloakedLockedWindows.Count > 0)
				{
					bool cloakedRemoved = false;

					foreach (var kvp in _cloakedLockedWindows.ToList())
					{
						IntPtr hwnd = kvp.Key;
						if (!IsWindow(hwnd))
						{
							_cloakedLockedWindows.Remove(hwnd);
							cloakedRemoved = true;
							continue;
						}

						if (!IsWindowVisible(hwnd))
						{
							UncloakMainWindow(hwnd, activate: false);
							continue;
						}

						if (_lastConfigRevision != -1 && (!IsProtectionEnforced() || !IsRuleActive(kvp.Value.AppKey)))
						{
							if (GetForegroundWindow() == hwnd)
							{
								UncloakMainWindow(hwnd, activate: true);
							}
							else
							{
								EnsureCloakedAlphaZero(hwnd);
							}
							continue;
						}

						EnsureCloakedAlphaZero(hwnd);
						if (GetForegroundWindow() == hwnd)
						{
							DefocusCloakedWindow(hwnd);
						}
					}

					if (cloakedRemoved)
					{
						PersistCloakedState();
					}
				}

				if (!IsProtectionEnforced())
					return;

				EnumWindows((hwnd, _) =>
				{
					if (IsWindowVisible(hwnd) && !_cloakedLockedWindows.ContainsKey(hwnd) && !_knownContextMenus.Contains(hwnd))
					{
						InspectAndGuardWindow(hwnd, 0, allowPrompt: false);
					}
					return true;
				}, IntPtr.Zero);
			}
			catch (Exception ex)
			{
				LogDiagRateLimited("sweep_err", $"RunPeriodicSweep exception: {ex.Message}", 10);
			}
		}

		private void EnforceCloakAllVisibleLockedWindows()
		{
			if (!IsProtectionEnforced())
				return;

			EnumWindows((hwnd, _) =>
			{
				if (IsWindowVisible(hwnd) && !_cloakedLockedWindows.ContainsKey(hwnd) && !_knownContextMenus.Contains(hwnd))
				{
					InspectAndGuardWindow(hwnd, 0, allowPrompt: false);
				}
				return true;
			}, IntPtr.Zero);
		}

		private void InspectAndGuardWindow(IntPtr hwnd, uint eventType, bool allowPrompt)
		{
			try
			{
				if (!IsWindow(hwnd) || !IsWindowVisible(hwnd))
					return;

				if (_knownContextMenus.Contains(hwnd))
					return;

				if (GetAncestor(hwnd, GA_ROOT) != hwnd)
					return;

				GetWindowThreadProcessId(hwnd, out uint pid);
				if (pid == 0 || pid == (uint)_ownPid)
					return;

				var match = ResolveWindowProcessMatch(hwnd, pid);
				if (match.Rule == null)
					return;

				uint targetPid = match.TargetPid != 0 ? match.TargetPid : pid;
				string appKey = match.Rule.AppKey;
				if (IsWindowCloaked(hwnd))
				{
					LogDiagRateLimited($"dwmcloak_{appKey}_{hwnd}", $"Skipped DWM-cloaked window for {appKey}: HWND=0x{hwnd.ToInt64():X} PID={targetPid} ev=0x{eventType:X}", 10);
					return;
				}

				string className = GetWindowClassName(hwnd);
				if (IgnoredWindowClasses.Contains(className))
					return;

				_appMeta[appKey] = new TrackedAppMeta(match.DisplayName, match.ExePath, match.Aumid, match.IconPath);

				if (_cloakedLockedWindows.ContainsKey(hwnd))
				{
					if (IsAppCurrentlyUnlocked(appKey, hwnd))
					{
						UncloakMainWindow(hwnd, activate: true);
						return;
					}

					EnsureCloakedAlphaZero(hwnd);
					DefocusCloakedWindow(hwnd);

					if (!allowPrompt)
						return;

					bool isUserActivationEvent =
						eventType == EVENT_SYSTEM_FOREGROUND ||
						eventType == EVENT_OBJECT_SHOW ||
						eventType == EVENT_SYSTEM_MINIMIZEEND ||
						eventType == EVENT_OBJECT_UNCLOAKED;

					if (!isUserActivationEvent)
						return;

					TriggerPromptIfEligible(appKey, match.DisplayName, match.ExePath, isAlreadyCloakedReopen: true);
					return;
				}

				if (!GetWindowRect(hwnd, out RECT rect))
					return;

				int width = rect.Right - rect.Left;
				int height = rect.Bottom - rect.Top;

				if (IsContextMenuWindow(className, hwnd, rect, width, height))
				{
					_knownContextMenus.Add(hwnd);
					return;
				}

				if (IsAppCurrentlyUnlocked(appKey, hwnd))
				{
					bool isTiny = !IsIconic(hwnd) && (width < 40 || height < 20);
					if (!isTiny &&
						!IsNotificationPopupWindow(className, hwnd, width, height) &&
						!IsMinorToolWindow(hwnd, width, height))
					{
						_activeUnlockedWindows[hwnd] = appKey;
					}
					return;
				}

				if (!IsIconic(hwnd) && (width < 40 || height < 20))
					return;

				bool isPopup = !IsIconic(hwnd) && IsNotificationPopupWindow(className, hwnd, width, height);
				bool isMinorHelper = !isPopup && !IsIconic(hwnd) && IsMinorToolWindow(hwnd, width, height);

				if (isPopup || isMinorHelper)
				{
					if (_pendingPopupHides.ContainsKey(hwnd))
						return;

					bool hidePosted = ShowWindowAsync(hwnd, SW_HIDE);
					if (!hidePosted && IsWindow(hwnd) && IsWindowVisible(hwnd))
					{
						LogDiagRateLimited($"popuphidefail_{appKey}_{targetPid}", $"ShowWindowAsync(SW_HIDE) failed for {appKey} HWND=0x{hwnd.ToInt64():X} PID={targetPid} (Win32={Marshal.GetLastWin32Error()})", 5);
						ReportHideFailedToService(appKey, targetPid);
						return;
					}

					long seq = ++_popupHideSeq;
					_pendingPopupHides[hwnd] = seq;

					if (isPopup && _config.ShowMaskedNotificationAlerts)
					{
						string displayName = match.DisplayName;
						string exePath = match.ExePath;
						_dispatcherQueue.TryEnqueue(() => MaskedNotificationRequested?.Invoke(appKey, displayName, exePath));
					}

					_ = VerifyPopupHiddenAfterDelayAsync(hwnd, seq, appKey, targetPid);
					return;
				}

				if (!CloakMainWindow(appKey, hwnd))
				{
					LogDiagRateLimited($"cloakfail_{appKey}_{targetPid}", $"CloakMainWindow failed for {appKey} HWND=0x{hwnd.ToInt64():X} PID={targetPid} (Win32={Marshal.GetLastWin32Error()})", 5);
					ReportHideFailedToService(appKey, targetPid);
					return;
				}

				DefocusCloakedWindow(hwnd);

				if (!allowPrompt)
					return;

				DateTime now = DateTime.UtcNow;
				bool isWindowsBootWindow = Environment.TickCount64 < 120_000 && (now - _startedAtUtc).TotalSeconds < 30;
				if (isWindowsBootWindow && eventType == EVENT_OBJECT_SHOW)
				{
					if (_startupSilentlyHiddenOnce.Add(appKey))
					{
						_startupSilentBurstUntilUtc[appKey] = now.AddSeconds(3);
						return;
					}

					if (_startupSilentBurstUntilUtc.TryGetValue(appKey, out DateTime burstUntil) && now < burstUntil)
					{
						return;
					}
				}

				TriggerPromptIfEligible(appKey, match.DisplayName, match.ExePath, isAlreadyCloakedReopen: false);
			}
			catch (Exception ex)
			{
				LogDiagRateLimited("inspect_err", $"InspectAndGuardWindow exception (HWND=0x{hwnd.ToInt64():X}): {ex.Message}", 10);
			}
		}
		
		private async Task VerifyPopupHiddenAfterDelayAsync(IntPtr hwnd, long seq, string appKey, uint pid)
		{
			try
			{
				await Task.Delay(350);
				if (_disposed)
					return;

				_dispatcherQueue.TryEnqueue(() =>
				{
					if (_disposed)
						return;

					if (!_pendingPopupHides.TryGetValue(hwnd, out long currentSeq) || currentSeq != seq)
						return;

					_pendingPopupHides.Remove(hwnd);

					if (!IsProtectionEnforced() || IsAppCurrentlyUnlocked(appKey, hwnd))
						return;

					if (IsWindow(hwnd) && IsWindowVisible(hwnd))
					{
						LogDiagRateLimited($"popupstillvis_{appKey}_{pid}", $"Popup remained visible 350ms after ShowWindowAsync(SW_HIDE) for {appKey} HWND=0x{hwnd.ToInt64():X} PID={pid}", 5);
						ReportHideFailedToService(appKey, pid);
					}
				});
			}
			catch
			{
			}
		}
		private void TriggerPromptIfEligible(string appKey, string displayName, string exePath, bool isAlreadyCloakedReopen)
		{
			DateTime now = DateTime.UtcNow;

			if (isAlreadyCloakedReopen && now < _globalReboundSuppressUntilUtc)
				return;

			if (_activePromptCooldownUtc.TryGetValue(appKey, out DateTime cooldownUntil) && now < cooldownUntil)
				return;

			_activePromptCooldownUtc[appKey] = now.AddMilliseconds(800);
			_globalReboundSuppressUntilUtc = now.AddMilliseconds(400);
			_dispatcherQueue.TryEnqueue(() => WindowUnlockRequested?.Invoke(appKey, displayName, exePath));
		}

		private bool CloakMainWindow(string appKey, IntPtr hwnd)
		{
			if (_cloakedLockedWindows.ContainsKey(hwnd))
			{
				EnsureCloakedAlphaZero(hwnd);
				return true;
			}

			long rawExStyle = GetWindowLongCompat(hwnd, GWL_EXSTYLE);
			long cleanOriginalExStyle = rawExStyle & ~(WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE);
			bool wasIconic = IsIconic(hwnd);

			long cloakedExStyle = (cleanOriginalExStyle | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE) & ~WS_EX_APPWINDOW;
			SetWindowLongCompat(hwnd, GWL_EXSTYLE, cloakedExStyle);

			if (!SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA))
			{
				return false;
			}

			SetWindowPos(hwnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_ASYNCWINDOWPOS);

			try
			{
				_taskbarList?.DeleteTab(hwnd);
			}
			catch
			{
			}

			_cloakedLockedWindows[hwnd] = new LockedWindowState(appKey, cleanOriginalExStyle, wasIconic);
			PersistCloakedState();
			return true;
		}

		private void EnsureCloakedAlphaZero(IntPtr hwnd)
		{
			if (!IsWindow(hwnd))
				return;

			long exStyle = GetWindowLongCompat(hwnd, GWL_EXSTYLE);
			long required = WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
			if ((exStyle & required) != required || (exStyle & WS_EX_APPWINDOW) != 0)
			{
				SetWindowLongCompat(hwnd, GWL_EXSTYLE, (exStyle | required) & ~WS_EX_APPWINDOW);
				SetWindowPos(hwnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_ASYNCWINDOWPOS);
			}

			if (!GetLayeredWindowAttributes(hwnd, out _, out byte alpha, out uint flags) || (flags & LWA_ALPHA) == 0 || alpha != 0)
			{
				SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA);
			}
		}

		private static bool IsWindowResponsive(IntPtr hWnd)
		{
			return SendMessageTimeoutW(hWnd, WM_NULL, UIntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 50, out _) != IntPtr.Zero;
		}

		private bool IsReRegistering(IntPtr hwnd)
		{
			if (_reRegisteringWindows.TryGetValue(hwnd, out var reg))
			{
				if (DateTime.UtcNow < reg.ExpiresUtc)
					return true;

				_reRegisteringWindows.Remove(hwnd);
			}
			return false;
		}

		private bool UncloakMainWindow(IntPtr hwnd, bool activate)
		{
			if (!_cloakedLockedWindows.TryGetValue(hwnd, out var state))
				return false;

			_cloakedLockedWindows.Remove(hwnd);
			PersistCloakedState();

			if (!IsWindow(hwnd))
				return false;

			bool responsive = IsWindowResponsive(hwnd);
			uint swpFlags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED;
			if (!responsive)
				swpFlags |= SWP_ASYNCWINDOWPOS;

			if (activate && IsWindowVisible(hwnd))
			{
				_activeUnlockedWindows[hwnd] = state.AppKey;
				_reRegisteringWindows[hwnd] = new ReRegisterState(DateTime.UtcNow.AddMilliseconds(600), RevealPosted: false);

				// Restore non-toolwindow styles while keeping alpha=0, then call AddTab to clear DeleteTab's shell suppression before SW_HIDE/SW_SHOW.
				SetWindowLongCompat(hwnd, GWL_EXSTYLE, state.OriginalExStyle | WS_EX_LAYERED);
				SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA);
				SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0, swpFlags);

				try
				{
					_taskbarList?.AddTab(hwnd);
				}
				catch
				{
				}

				_ = CompleteTaskbarReRegisterAsync(hwnd, state);
				return true;
			}

			SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
			SetWindowLongCompat(hwnd, GWL_EXSTYLE, state.OriginalExStyle);
			SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0, swpFlags);

			if (activate)
			{
				_activeUnlockedWindows[hwnd] = state.AppKey;
				try
				{
					_taskbarList?.AddTab(hwnd);
				}
				catch
				{
				}

				ShowWindowAsync(hwnd, (IsIconic(hwnd) || state.WasIconic) ? SW_RESTORE : SW_SHOW);
				BringWindowToTop(hwnd);
				SetForegroundWindow(hwnd);
			}
			else if (IsWindowVisible(hwnd))
			{
				try
				{
					_taskbarList?.AddTab(hwnd);
				}
				catch
				{
				}
			}

			return true;
		}

		private async Task CompleteTaskbarReRegisterAsync(IntPtr hwnd, LockedWindowState state)
		{
			try
			{
				// Allow Explorer to process AddTab on the visible (alpha=0) window before hiding it.
				await Task.Delay(30);
				if (_disposed)
					return;

				var hideTcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
				if (!_dispatcherQueue.TryEnqueue(() =>
				{
					if (_disposed || !IsWindow(hwnd) || !_activeUnlockedWindows.ContainsKey(hwnd) || _cloakedLockedWindows.ContainsKey(hwnd))
					{
						_reRegisteringWindows.Remove(hwnd);
						hideTcs.TrySetResult(false);
						return;
					}

					ShowWindowAsync(hwnd, SW_HIDE);
					hideTcs.TrySetResult(true);
				}))
				{
					return;
				}

				if (!await hideTcs.Task)
					return;

				for (int i = 0; i < 6; i++)
				{
					await Task.Delay(20);
					if (_disposed || !IsWindow(hwnd) || !IsWindowVisible(hwnd))
						break;
				}

				if (_disposed)
					return;

				_dispatcherQueue.TryEnqueue(() =>
				{
					if (_disposed || !IsWindow(hwnd))
					{
						_reRegisteringWindows.Remove(hwnd);
						_activeUnlockedWindows.Remove(hwnd);
						return;
					}

					// If LockAllNow or a config revision revoked access during the brief hide window, restore styles while hidden and abort reveal.
					if (!_activeUnlockedWindows.ContainsKey(hwnd) || _cloakedLockedWindows.ContainsKey(hwnd))
					{
						_reRegisteringWindows.Remove(hwnd);
						if (!_cloakedLockedWindows.ContainsKey(hwnd))
						{
							SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
							SetWindowLongCompat(hwnd, GWL_EXSTYLE, state.OriginalExStyle);
							SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_ASYNCWINDOWPOS);
						}
						return;
					}

					bool responsive = IsWindowResponsive(hwnd);
					uint swpFlags = SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED;
					if (!responsive)
						swpFlags |= SWP_ASYNCWINDOWPOS;

					SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
					SetWindowLongCompat(hwnd, GWL_EXSTYLE, state.OriginalExStyle);
					SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0, swpFlags);

					_reRegisteringWindows[hwnd] = new ReRegisterState(DateTime.UtcNow.AddMilliseconds(250), RevealPosted: true);

					ShowWindowAsync(hwnd, (IsIconic(hwnd) || state.WasIconic) ? SW_RESTORE : SW_SHOW);
					BringWindowToTop(hwnd);
					SetForegroundWindow(hwnd);
				});
			}
			catch
			{
				_dispatcherQueue.TryEnqueue(() => _reRegisteringWindows.Remove(hwnd));
			}
		}

		private static string GetCloakedStateFilePath()
		{
			string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecureAppLocker");
			return Path.Combine(dir, "cloaked_state.json");
		}

		private void PersistCloakedState()
		{
			try
			{
				string path = GetCloakedStateFilePath();
				if (_cloakedLockedWindows.Count == 0)
				{
					if (File.Exists(path))
						File.Delete(path);
					return;
				}

				var list = new List<PersistedCloakedWindowDto>(_cloakedLockedWindows.Count);
				foreach (var kvp in _cloakedLockedWindows)
				{
					if (!IsWindow(kvp.Key))
						continue;

					GetWindowThreadProcessId(kvp.Key, out uint pid);
					if (pid == 0)
						continue;

					list.Add(new PersistedCloakedWindowDto
					{
						Hwnd = kvp.Key.ToInt64(),
						Pid = pid,
						AppKey = kvp.Value.AppKey,
						OriginalExStyle = kvp.Value.OriginalExStyle,
						WasIconic = kvp.Value.WasIconic
					});
				}

				string? dir = Path.GetDirectoryName(path);
				if (!string.IsNullOrEmpty(dir))
					Directory.CreateDirectory(dir);

				string json = JsonSerializer.Serialize(list, ConfigManager.JsonOptions);
				string tempPath = path + ".tmp";
				File.WriteAllText(tempPath, json);
				File.Move(tempPath, path, overwrite: true);
			}
			catch (Exception ex)
			{
				LogDiagRateLimited("persist_cloak_err", $"PersistCloakedState failed: {ex.Message}", 10);
			}
		}

		private void AdoptOrphanedCloakedWindows()
		{
			try
			{
				string path = GetCloakedStateFilePath();
				if (!File.Exists(path))
					return;

				string json = File.ReadAllText(path);
				var entries = JsonSerializer.Deserialize<List<PersistedCloakedWindowDto>>(json, ConfigManager.JsonOptions);
				if (entries == null || entries.Count == 0)
				{
					File.Delete(path);
					return;
				}

				int adoptedCount = 0;
				int restoredHiddenCount = 0;

				foreach (var entry in entries)
				{
					IntPtr hwnd = new IntPtr(entry.Hwnd);
					if (hwnd == IntPtr.Zero || !IsWindow(hwnd))
						continue;

					GetWindowThreadProcessId(hwnd, out uint livePid);
					if (livePid == 0 || livePid != entry.Pid)
						continue;

					if (IsWindowVisible(hwnd))
					{
						_cloakedLockedWindows[hwnd] = new LockedWindowState(entry.AppKey, entry.OriginalExStyle, entry.WasIconic);
						adoptedCount++;
					}
					else
					{
						SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
						SetWindowLongCompat(hwnd, GWL_EXSTYLE, entry.OriginalExStyle);
						SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED | SWP_ASYNCWINDOWPOS);
						restoredHiddenCount++;
					}
				}

				if (adoptedCount > 0 || restoredHiddenCount > 0)
				{
					LogDiag($"Startup orphan recovery: adopted={adoptedCount}, restoredHidden={restoredHiddenCount}.");
				}

				PersistCloakedState();
			}
			catch (Exception ex)
			{
				LogDiag($"AdoptOrphanedCloakedWindows failed: {ex.Message}");
			}
		}

		private void DefocusCloakedWindow(IntPtr hwnd)
		{
			SetWindowPos(hwnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS);

			if (GetForegroundWindow() == hwnd)
			{
				IntPtr shell = GetShellWindow();
				if (shell != IntPtr.Zero)
				{
					SetForegroundWindow(shell);
				}
			}
		}

		private static int TryGetWindowTextLengthSafe(IntPtr hWnd)
		{
			IntPtr hr = SendMessageTimeoutW(hWnd, WM_GETTEXTLENGTH, UIntPtr.Zero, IntPtr.Zero, SMTO_ABORTIFHUNG, 30, out IntPtr result);
			return hr != IntPtr.Zero ? result.ToInt32() : 0;
		}

		private static bool IsContextMenuWindow(string className, IntPtr hwnd, RECT rect, int width, int height)
		{
			if (className.Contains("Popup", StringComparison.OrdinalIgnoreCase) ||
				className.Contains("Menu", StringComparison.OrdinalIgnoreCase))
			{
				return true;
			}

			if (className.Contains("Tool", StringComparison.OrdinalIgnoreCase))
			{
				return false;
			}

			long style = GetWindowLongCompat(hwnd, GWL_STYLE);
			long exStyle = GetWindowLongCompat(hwnd, GWL_EXSTYLE);

			bool isResizableMain = (style & WS_THICKFRAME) != 0 || (style & WS_MAXIMIZEBOX) != 0;
			bool hasCaption = (style & WS_CAPTION) == WS_CAPTION;
			bool isToolWindow = (exStyle & WS_EX_TOOLWINDOW) != 0;
			bool isNoActivate = (exStyle & WS_EX_NOACTIVATE) != 0;

			if (isToolWindow && !hasCaption && !isResizableMain && !isNoActivate)
			{
				if (GetCursorPos(out POINT pt) && DistanceFromRect(pt, rect) <= 80)
					return true;

				if (TryGetWindowTextLengthSafe(hwnd) == 0 && width < (int)(height * 1.4))
					return true;
			}

			return false;
		}

		private static int DistanceFromRect(POINT pt, RECT rect)
		{
			int dx = pt.X < rect.Left ? rect.Left - pt.X : (pt.X > rect.Right ? pt.X - rect.Right : 0);
			int dy = pt.Y < rect.Top ? rect.Top - pt.Y : (pt.Y > rect.Bottom ? pt.Y - rect.Bottom : 0);
			return (int)Math.Sqrt((double)dx * dx + (double)dy * dy);
		}

		private static bool IsNotificationPopupWindow(string className, IntPtr hwnd, int width, int height)
		{
			long style = GetWindowLongCompat(hwnd, GWL_STYLE);
			long exStyle = GetWindowLongCompat(hwnd, GWL_EXSTYLE);

			bool isResizableMain = (style & WS_THICKFRAME) != 0 || (style & WS_MAXIMIZEBOX) != 0;
			if (isResizableMain)
				return false;

			bool hasCaption = (style & WS_CAPTION) == WS_CAPTION;
			bool isTopMost = (exStyle & WS_EX_TOPMOST) != 0;
			bool isToolWindow = (exStyle & WS_EX_TOOLWINDOW) != 0;
			bool isNoActivate = (exStyle & WS_EX_NOACTIVATE) != 0;

			bool looksLikeToastBanner = width >= 200 && width <= 650 && height >= 35 && height <= 180 && width >= (int)(height * 1.5);
			if (!looksLikeToastBanner)
				return false;

			if (className.Contains("Tool", StringComparison.OrdinalIgnoreCase) && (isTopMost || isToolWindow))
				return true;

			return isNoActivate || (isTopMost && isToolWindow) || (isToolWindow && !hasCaption);
		}

		private static bool IsMinorToolWindow(IntPtr hwnd, int width, int height)
		{
			long style = GetWindowLongCompat(hwnd, GWL_STYLE);
			long exStyle = GetWindowLongCompat(hwnd, GWL_EXSTYLE);

			bool isToolWindow = (exStyle & WS_EX_TOOLWINDOW) != 0;
			bool hasCaption = (style & WS_CAPTION) == WS_CAPTION;
			bool hasTitle = TryGetWindowTextLengthSafe(hwnd) > 0;

			return isToolWindow && !hasCaption && (!hasTitle || (width < 220 && height < 140));
		}

		private static bool IsWindowCloaked(IntPtr hwnd)
		{
			try
			{
				return DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, out int cloaked, sizeof(int)) == 0 && cloaked != 0;
			}
			catch
			{
				return false;
			}
		}

		private static string GetWindowClassName(IntPtr hwnd)
		{
			var sb = new StringBuilder(128);
			int len = GetClassNameW(hwnd, sb, sb.Capacity);
			return len > 0 ? sb.ToString() : string.Empty;
		}

		private FileMetadataCacheEntry GetCachedFileMetadata(string exePath, string fileName)
		{
			long writeTicks = 0;
			long fileLength = -1;
			bool hasFileInfo = false;

			try
			{
				var fi = new FileInfo(exePath);
				if (fi.Exists)
				{
					writeTicks = fi.LastWriteTimeUtc.Ticks;
					fileLength = fi.Length;
					hasFileInfo = true;
				}
			}
			catch
			{
			}

			if (hasFileInfo &&
				_fileMetadataCache.TryGetValue(exePath, out var cached) &&
				cached.LastWriteTicksUtc == writeTicks &&
				cached.FileLength == fileLength)
			{
				return cached;
			}

			string orig = string.Empty;
			string prod = string.Empty;
			string displayName = Path.GetFileNameWithoutExtension(fileName);

			try
			{
				if (hasFileInfo)
				{
					var vi = FileVersionInfo.GetVersionInfo(exePath);
					orig = vi.OriginalFilename ?? string.Empty;
					prod = vi.ProductName ?? string.Empty;

					if (!string.IsNullOrWhiteSpace(vi.FileDescription))
						displayName = vi.FileDescription.Trim();
					else if (!string.IsNullOrWhiteSpace(prod))
						displayName = prod.Trim();
				}
			}
			catch
			{
			}

			var entry = new FileMetadataCacheEntry(orig, prod, displayName, writeTicks, fileLength);
			if (hasFileInfo)
			{
				if (_fileMetadataCache.Count > 1024)
				{
					_fileMetadataCache.Clear();
				}
				_fileMetadataCache[exePath] = entry;
			}
			return entry;
		}

		private ProcessMatchInfo ResolveWindowProcessMatch(IntPtr topLevelHwnd, uint pid)
		{
			string exePath = TryGetProcessImagePath((int)pid);
			if (!string.IsNullOrWhiteSpace(exePath) &&
				Path.GetFileName(exePath).Equals("ApplicationFrameHost.exe", StringComparison.OrdinalIgnoreCase))
			{
				uint hostedPid = FindHostedUwpChildPid(topLevelHwnd, pid);
				if (hostedPid != 0)
				{
					return ResolveProcessMatch(hostedPid);
				}

				return new ProcessMatchInfo(null, exePath, string.Empty, pid);
			}

			return ResolveProcessMatch(pid);
		}

		private uint FindHostedUwpChildPid(IntPtr frameHwnd, uint hostPid)
		{
			uint foundPid = 0;
			EnumChildWindows(frameHwnd, (childHwnd, _) =>
			{
				GetWindowThreadProcessId(childHwnd, out uint childPid);
				if (childPid != 0 && childPid != hostPid && childPid != (uint)_ownPid)
				{
					foundPid = childPid;
					return false;
				}
				return true;
			}, IntPtr.Zero);

			return foundPid;
		}

		private ProcessMatchInfo ResolveProcessMatch(uint pid)
		{
			if (_pidCache.TryGetValue(pid, out var cached))
				return cached;

			string exePath = TryGetProcessImagePath((int)pid);
			if (string.IsNullOrWhiteSpace(exePath))
			{
				return new ProcessMatchInfo(null, string.Empty, string.Empty, pid);
			}

			string fileName = Path.GetFileName(exePath);
			if (fileName.StartsWith("SecureAppLocker", StringComparison.OrdinalIgnoreCase) ||
				fileName.Equals("msedgewebview2.exe", StringComparison.OrdinalIgnoreCase))
			{
				var ignored = new ProcessMatchInfo(null, exePath, string.Empty, pid);
				_pidCache[pid] = ignored;
				return ignored;
			}

			WindowGuardRuleDto? matched = null;

			if (_config.Rules.Any(r => !string.IsNullOrWhiteSpace(r.PackageFamilyName)))
			{
				string pfn = TryGetProcessPackageFamilyName((int)pid);
				if (!string.IsNullOrEmpty(pfn))
				{
					matched = _config.Rules.FirstOrDefault(r =>
						!string.IsNullOrWhiteSpace(r.PackageFamilyName) &&
						r.PackageFamilyName.Equals(pfn, StringComparison.OrdinalIgnoreCase));
				}
			}

			var meta = GetCachedFileMetadata(exePath, fileName);

			if (matched == null)
			{
				matched = _config.Rules.FirstOrDefault(r =>
					string.IsNullOrWhiteSpace(r.PackageFamilyName) &&
					r.Name.Equals(fileName, StringComparison.OrdinalIgnoreCase));
			}

			if (matched == null)
			{
				matched = _config.Rules.FirstOrDefault(r =>
					string.IsNullOrWhiteSpace(r.PackageFamilyName) &&
					((!string.IsNullOrWhiteSpace(r.OriginalFileName) && meta.OriginalFileName.Equals(r.OriginalFileName, StringComparison.OrdinalIgnoreCase)) ||
					 (!string.IsNullOrWhiteSpace(r.ProductName) && meta.ProductName.Equals(r.ProductName, StringComparison.OrdinalIgnoreCase))));
			}

			string displayName = (matched != null && !string.IsNullOrWhiteSpace(matched.PackageFamilyName) && !string.IsNullOrWhiteSpace(matched.ProductName))
				? matched.ProductName
				: meta.DisplayName;

			var info = new ProcessMatchInfo(
				matched,
				exePath,
				displayName,
				pid,
				matched?.Aumid ?? string.Empty,
				matched?.IconPath ?? string.Empty);
			_pidCache[pid] = info;
			return info;
		}

		private void RestoreOrActivateApp(string appKey)
		{
			bool restoredAny = false;

			foreach (var kvp in _cloakedLockedWindows.ToList())
			{
				if (kvp.Value.AppKey.Equals(appKey, StringComparison.OrdinalIgnoreCase))
				{
					if (UncloakMainWindow(kvp.Key, activate: true))
					{
						restoredAny = true;
					}
				}
			}

			if (!restoredAny && TryGetAppInfo(appKey, out _, out string exePath, out string aumid, out _))
			{
				try
				{
					if (!string.IsNullOrWhiteSpace(aumid))
					{
						Process.Start(new ProcessStartInfo
						{
							FileName = "explorer.exe",
							Arguments = $"shell:AppsFolder\\{aumid}",
							UseShellExecute = true
						});
					}
					else if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
					{
						Process.Start(new ProcessStartInfo
						{
							FileName = exePath,
							UseShellExecute = true,
							WorkingDirectory = Path.GetDirectoryName(exePath) ?? string.Empty
						});
					}
				}
				catch
				{
				}
			}
		}

		private void ReportHideFailedToService(string appKey, uint pid)
		{
			DateTime now = DateTime.UtcNow;
			if (_hideFailedSentUtc.TryGetValue(pid, out DateTime lastSent) && (now - lastSent).TotalSeconds < 3)
				return;

			_hideFailedSentUtc[pid] = now;

			_ = Task.Run(async () =>
			{
				try
				{
					using var client = new NamedPipeClientStream(".", "SecureAppLocker_CommandPipe", PipeDirection.Out, PipeOptions.Asynchronous);
					await client.ConnectAsync(1500);
					using var writer = new StreamWriter(client) { AutoFlush = true };
					await writer.WriteLineAsync($"HIDE_FAILED|{appKey}|{pid}");
				}
				catch (Exception ex)
				{
					LogDiagRateLimited("hidefail_ipc", $"HIDE_FAILED IPC error: {ex.Message}", 10);
				}
			});
		}

		private void LogDiagRateLimited(string key, string message, int minSeconds)
		{
			DateTime now = DateTime.UtcNow;
			if (_diagRateLimitUtc.TryGetValue(key, out DateTime last) && (now - last).TotalSeconds < minSeconds)
				return;

			_diagRateLimitUtc[key] = now;
			LogDiag(message);
		}

		private static void LogDiag(string message)
		{
			try
			{
				string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecureAppLocker");
				Directory.CreateDirectory(dir);
				string logPath = Path.Combine(dir, "windowguard_diag.log");
				if (File.Exists(logPath) && new FileInfo(logPath).Length > 256 * 1024)
				{
					File.Delete(logPath);
				}
				File.AppendAllText(logPath, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff}] {message}\n");
			}
			catch
			{
			}
		}

		private static string TryGetProcessImagePath(int processId)
		{
			IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
			if (hProcess == IntPtr.Zero)
				return string.Empty;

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

			return string.Empty;
		}

		private static string TryGetProcessPackageFamilyName(int processId)
		{
			IntPtr hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, processId);
			if (hProcess == IntPtr.Zero)
				return string.Empty;

			try
			{
				uint length = 0;
				int rc = GetPackageFamilyName(hProcess, ref length, null);
				if (rc != 122 || length <= 1)
					return string.Empty;

				var sb = new StringBuilder((int)length);
				if (GetPackageFamilyName(hProcess, ref length, sb) == 0 && sb.Length > 0)
					return sb.ToString();
			}
			finally
			{
				CloseHandle(hProcess);
			}

			return string.Empty;
		}

		public void Dispose()
		{
			if (_disposed)
				return;

			_disposed = true;
			_sweepTimer.Stop();
			_syncTimer.Stop();

			foreach (var hwnd in _cloakedLockedWindows.Keys.ToList())
			{
				UncloakMainWindow(hwnd, activate: false);
			}

			PersistCloakedState();

			foreach (IntPtr hook in _hooks)
			{
				if (hook != IntPtr.Zero)
					UnhookWinEvent(hook);
			}
			_hooks.Clear();

			if (_taskbarList != null && Marshal.IsComObject(_taskbarList))
			{
				Marshal.FinalReleaseComObject(_taskbarList);
				_taskbarList = null;
			}
		}
	}
}