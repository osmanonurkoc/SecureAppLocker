using System;
using System.Diagnostics;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using System.Linq;
using SecureAppLocker.Core;

namespace SecureAppLocker.Service
{
	public class AppInfo
	{
		public string FilePath { get; set; } = string.Empty;
		public string DisplayName { get; set; } = string.Empty;
	}

	public class Worker : BackgroundService
	{
		[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
		private struct PROCESS_BASIC_INFORMATION
		{
			public IntPtr Reserved1;
			public IntPtr PebBaseAddress;
			public IntPtr Reserved2_0;
			public IntPtr Reserved2_1;
			public IntPtr UniqueProcessId;
			public IntPtr InheritedFromUniqueProcessId;
		}

		[System.Runtime.InteropServices.DllImport("ntdll.dll")]
		private static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass, ref PROCESS_BASIC_INFORMATION processInformation, int processInformationLength, out int returnLength);

		[System.Runtime.InteropServices.DllImport("wtsapi32.dll", SetLastError = true)]
		private static extern bool WTSQuerySessionInformation(IntPtr hServer, int sessionId, int wtsInfoClass, out IntPtr ppBuffer, out uint pBytesReturned);

		[System.Runtime.InteropServices.DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
		private static extern bool WTSQuerySessionInformationW(IntPtr hServer, int sessionId, int wtsInfoClass, out IntPtr ppBuffer, out uint pBytesReturned);

		[System.Runtime.InteropServices.DllImport("wtsapi32.dll", SetLastError = false)]
		private static extern void WTSFreeMemory(IntPtr memory);

		[System.Runtime.InteropServices.DllImport("kernel32.dll")]
		private static extern int WTSGetActiveConsoleSessionId();

		private const uint ProcessQueryLimitedInformation = 0x1000;

		[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
		private static extern IntPtr OpenProcess(uint dwDesiredAccess, [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

		[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
		[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
		private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, System.Text.StringBuilder lpExeName, ref int lpdwSize);

		[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
		[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
		private static extern bool CloseHandle(IntPtr hObject);

		[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
		private static extern int GetPackageFamilyName(IntPtr hProcess, ref uint packageFamilyNameLength, System.Text.StringBuilder? packageFamilyName);

		private const uint MAXIMUM_ALLOWED = 0x02000000;
		private const uint NORMAL_PRIORITY_CLASS = 0x00000020;
		private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;

		[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
		private struct STARTUPINFO
		{
			public int cb;
			public string? lpReserved;
			public string? lpDesktop;
			public string? lpTitle;
			public int dwX;
			public int dwY;
			public int dwXSize;
			public int dwYSize;
			public int dwXCountChars;
			public int dwYCountChars;
			public int dwFillAttribute;
			public int dwFlags;
			public short wShowWindow;
			public short cbReserved2;
			public IntPtr lpReserved2;
			public IntPtr hStdInput;
			public IntPtr hStdOutput;
			public IntPtr hStdError;
		}

		[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
		private struct PROCESS_INFORMATION
		{
			public IntPtr hProcess;
			public IntPtr hThread;
			public int dwProcessId;
			public int dwThreadId;
		}

		[System.Runtime.InteropServices.DllImport("wtsapi32.dll", SetLastError = true)]
		[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
		private static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

		[System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true)]
		[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
		private static extern bool DuplicateTokenEx(
			IntPtr hExistingToken,
			uint dwDesiredAccess,
			IntPtr lpTokenAttributes,
			int impersonationLevel,
			int tokenType,
			out IntPtr phNewToken);

		[System.Runtime.InteropServices.DllImport("userenv.dll", SetLastError = true)]
		[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
		private static extern bool CreateEnvironmentBlock(out IntPtr lpEnvironment, IntPtr hToken, [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)] bool bInherit);

		[System.Runtime.InteropServices.DllImport("userenv.dll", SetLastError = true)]
		[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
		private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

		[System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
		[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
		private static extern bool CreateProcessAsUserW(
			IntPtr hToken,
			string? lpApplicationName,
			string? lpCommandLine,
			IntPtr lpProcessAttributes,
			IntPtr lpThreadAttributes,
			[System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)] bool bInheritHandles,
			uint dwCreationFlags,
			IntPtr lpEnvironment,
			string? lpCurrentDirectory,
			ref STARTUPINFO lpStartupInfo,
			out PROCESS_INFORMATION lpProcessInformation);

		private readonly ILogger<Worker> _logger;
		private FileSystemWatcher? _configWatcher;

		private readonly ConcurrentDictionary<string, DateTime> _authCache;
		private readonly ConcurrentDictionary<string, AppInfo> _pendingApps;
		private readonly ConcurrentDictionary<string, DateTime> _activePrompts;
		private readonly ConcurrentDictionary<int, byte> _knownPids;
		private readonly ConcurrentDictionary<int, string> _approvedPids;
		private readonly ConcurrentDictionary<int, string> _grandfatheredPids;
		private readonly ConcurrentDictionary<int, bool> _safePids;
		private readonly ConcurrentDictionary<int, string> _windowModePids;
		
		private readonly ConcurrentDictionary<string, DateTime> _pendingTrustedRuns;
		
		private readonly object _promptLock = new object();
		private readonly object _usbLock = new object();
		private readonly object _lockoutLock = new object();
		private readonly object _iconPathsLock = new object();
		private readonly object _processTransitionLock = new object();

		private static readonly HashSet<string> SystemHardeningToolKeys = new(StringComparer.OrdinalIgnoreCase)
		{
			"cmd",
			"powershell",
			"pwsh",
			"windowsterminal",
			"wt",
			"wscript",
			"cscript",
			"mmc",
			"net",
			"wmic",
			"msconfig",
			"regedit",
			"taskmgr"
		};

		private static readonly HashSet<string> OsBackgroundScriptKeys = new(StringComparer.OrdinalIgnoreCase)
		{
			"cmd",
			"powershell",
			"pwsh",
			"wscript",
			"cscript",
			"net",
			"wmic"
		};

		private static bool IsOsServiceHostName(string processName)
		{
			return processName.Equals("svchost", StringComparison.OrdinalIgnoreCase) ||
				processName.Equals("services", StringComparison.OrdinalIgnoreCase) ||
				processName.Equals("taskhostw", StringComparison.OrdinalIgnoreCase) ||
				processName.Equals("sihost", StringComparison.OrdinalIgnoreCase) ||
				processName.Equals("net", StringComparison.OrdinalIgnoreCase);
		}
		private readonly SemaphoreSlim _triggerPipeLock = new SemaphoreSlim(1, 1);
		private string? _pendingTrayStatusMessage;
		private int _pendingWindowGuardSync;
		private int _pendingWindowGuardLockNow;
		private int _signalPumpRunning;
		private readonly ConcurrentDictionary<string, string> _iconPathsCache = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
		private int _failedAttempts = 0;
		private DateTime? _lockoutUntilUtc = null;
		private volatile bool _isUsbUnlocked = false;
		private volatile bool _isSessionLocked = false;
		private volatile bool _uiGuardHealthy = true;
		private DateTime _lastUiLaunchAttemptUtc = DateTime.MinValue;
		private string _activeUsbKeyFile = string.Empty;
		private string _activeUsbLabel = string.Empty;
		private int _usbRecheckRequested = 1;
		private long _configRevision = 1;
		private long _ignoreWatcherUntilUtcTicks = 0;

		private sealed record ProcessFileMeta(string FileName, string OriginalFileName, string ProductName, long LastWriteTicksUtc, long FileLength);
		private readonly ConcurrentDictionary<string, ProcessFileMeta> _processMetaCache = new ConcurrentDictionary<string, ProcessFileMeta>(StringComparer.OrdinalIgnoreCase);

		private LockerConfig _appConfig = new LockerConfig();

		public Worker(ILogger<Worker> logger)
		{
			_logger = logger;
			_authCache = new ConcurrentDictionary<string, DateTime>();
			_pendingApps = new ConcurrentDictionary<string, AppInfo>();
			_activePrompts = new ConcurrentDictionary<string, DateTime>();
			_knownPids = new ConcurrentDictionary<int, byte>();
			_approvedPids = new ConcurrentDictionary<int, string>();
			_grandfatheredPids = new ConcurrentDictionary<int, string>();
			_safePids = new ConcurrentDictionary<int, bool>();
			_windowModePids = new ConcurrentDictionary<int, string>();
			_pendingTrustedRuns = new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
		}

		private void LoadDynamicConfiguration()
		{
			try
			{
				string configPath = ConfigManager.GetConfigFilePath();
				if (!System.IO.File.Exists(configPath))
				{
					_logger.LogInformation("Config missing. Self-healing with default...");
					// Let LoadConfig handle default creation to ensure passwords are set
				}

				var newConfig = ConfigManager.LoadConfig();
				newConfig.LockNowPolicy = StrictLockPolicy.Normalize(newConfig.LockNowPolicy);
				newConfig.SessionLockPolicy = StrictLockPolicy.Normalize(newConfig.SessionLockPolicy);
				newConfig.UsbRemovalPolicy = StrictLockPolicy.Normalize(newConfig.UsbRemovalPolicy);
				newConfig.LogRetentionDays = LogRetentionPolicy.Normalize(newConfig.LogRetentionDays);
				Interlocked.Exchange(ref _appConfig, newConfig);
				Interlocked.Exchange(ref _usbRecheckRequested, 1);
				Interlocked.Increment(ref _configRevision);
				ApplyStrictPolicyTransition(newConfig, StrictLockPolicy.KeepOpen, "CONFIG_LOAD", "Configuration loaded.");
				NotifyTrayStatusChanged();
				NotifyWindowGuardSync();
				_logger.LogInformation($"Config loaded. Mode: {_appConfig.UnlockMode}, Protected Apps: {_appConfig.ProtectedApps.Count}");
			}
			catch (Exception ex)
			{
				_logger.LogError($"Failed to load config, self-healing... {ex.Message}");
				var defaultCfg = ConfigManager.LoadConfig(); // This will recreate the default config properly if it doesn't exist
				Interlocked.Exchange(ref _appConfig, defaultCfg);
			}
		}

		private void SetupConfigWatcher()
		{
			string configPath = ConfigManager.GetConfigFilePath();
			string directory = Path.GetDirectoryName(configPath) ?? string.Empty;
			string fileName = Path.GetFileName(configPath);

			_configWatcher = new FileSystemWatcher(directory, fileName)
			{
				NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size | NotifyFilters.CreationTime,
				EnableRaisingEvents = true
			};

			FileSystemEventHandler onConfigChanged = (s, e) =>
			{
				if (DateTime.UtcNow.Ticks < Interlocked.Read(ref _ignoreWatcherUntilUtcTicks))
					return;

				_logger.LogInformation("Config modification detected. Hot-reloading...");
				Thread.Sleep(300); // Give file time to close
				LoadDynamicConfiguration();
			};

			_configWatcher.Changed += onConfigChanged;
			_configWatcher.Created += onConfigChanged;
			
			_configWatcher.Renamed += (s, e) =>
			{
				if (DateTime.UtcNow.Ticks < Interlocked.Read(ref _ignoreWatcherUntilUtcTicks))
					return;

				_logger.LogInformation("Config file renamed. Hot-reloading...");
				Thread.Sleep(300);
				LoadDynamicConfiguration();
			};
		}

		private void SaveConfigLocalSuppressWatcher(LockerConfig config)
		{
			Interlocked.Exchange(ref _ignoreWatcherUntilUtcTicks, DateTime.UtcNow.AddMilliseconds(1500).Ticks);
			ConfigManager.SaveConfigLocal(config);
		}

		protected override async Task ExecuteAsync(CancellationToken stoppingToken)
		{
			_logger.LogInformation("Locker Service started (Pure Session-Independent Pipe Mode).");

			try
			{
				ConfigManager.EnforceSecurityACLs();
				_logger.LogInformation("Security ACLs enforced on configuration directory.");
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"Failed to enforce ACLs: {ex.Message}");
			}

			LoadDynamicConfiguration();
			RunLogRetentionCleanup(_appConfig);
			LoadLockoutState();
			LoadIconPathsCache();
			SetupConfigWatcher();

			// 0. Start WTS Session Lock Watcher, USB Key Watcher, UI Watchdog & Log Retention Watcher
			_ = Task.Run(() => StartSessionLockWatcherAsync(stoppingToken), stoppingToken);
			_ = Task.Run(() => StartUsbKeyWatcherAsync(stoppingToken), stoppingToken);
			_ = Task.Run(() => StartUiWatchdogAsync(stoppingToken), stoppingToken);
			_ = Task.Run(() => StartLogRetentionWatcherAsync(stoppingToken), stoppingToken);

			// 1. Start the micro-polling process interception watcher concurrently
			_ = Task.Run(() => StartProcessWatcherAsync(stoppingToken), stoppingToken);

			// 2. Start the Command Pipe (for SecureAppLocker.UI unlocks) concurrently
			_ = Task.Run(() => StartCommandPipeServerAsync(stoppingToken), stoppingToken);

			// 3. CRITICAL FIX: Start the Config Pipe (for SecureAppLocker.Manager) concurrently
			_ = Task.Run(() => StartConfigPipeServerAsync(stoppingToken), stoppingToken);

			// Keep the main worker thread alive
			try { await Task.Delay(Timeout.Infinite, stoppingToken); } catch (TaskCanceledException) { }
		}

		private async Task StartSessionLockWatcherAsync(CancellationToken token)
		{
			_logger.LogInformation("WTS Active Polling for Session Lock started.");
			bool wasLocked = false;
			
			while (!token.IsCancellationRequested)
			{
				bool isLocked = false;
				int sessionId = WTSGetActiveConsoleSessionId();
				
				if (sessionId != unchecked((int)0xFFFFFFFF))
				{
					IntPtr buffer = IntPtr.Zero;
					try
					{
						if (WTSQuerySessionInformation(IntPtr.Zero, sessionId, 25 /* WTSSessionInfoEx */, out buffer, out uint bytesReturned))
						{
							// SessionFlags is at offset 16 on 64-bit and 12 on 32-bit.
							int offset = IntPtr.Size == 8 ? 16 : 12;
							if (bytesReturned >= offset + 4)
							{
								int sessionFlags = System.Runtime.InteropServices.Marshal.ReadInt32(buffer, offset);
								if (sessionFlags == 0 /* WTS_SESSIONSTATE_LOCK (Win10/11: 0=LOCK, 1=UNLOCK) */)
								{
									isLocked = true;
								}
							}
						}
					}
					catch (Exception ex)
					{
						_logger.LogDebug($"WTSQuerySessionInformation failed: {ex.Message}");
					}
					finally
					{
						if (buffer != IntPtr.Zero)
						{
							WTSFreeMemory(buffer);
						}
					}
				}

				_isSessionLocked = isLocked;

				if (isLocked && !wasLocked)
				{
					var currentConfig = _appConfig;
					string policy = StrictLockPolicy.Normalize(currentConfig.SessionLockPolicy);
					int closedCount = ApplyStrictPolicyTransition(currentConfig, policy, "SESSION_LOCK", $"Windows session locked (policy: {policy}).");
					NotifyTrayStatusChanged();
					NotifyWindowGuardLockNow();
					_logger.LogInformation($"Windows Session Locked (WTS Polling). Policy: {policy}, closed: {closedCount}.");
					if (currentConfig.EnableLogging)
					{
						LogManager.WriteLog("SESSION_LOCK", "ALL", $"Session locked (policy: {policy}, closed: {closedCount}).");
					}
				}
				
				wasLocked = isLocked;
				await Task.Delay(1000, token); // Poll every 1 second
			}
		}

		private async Task StartUsbKeyWatcherAsync(CancellationToken token)
		{
			_logger.LogInformation("USB Hardware Key Watcher started.");
			string lastDriveSignature = string.Empty;

			while (!token.IsCancellationRequested)
			{
				try
				{
					var currentConfig = _appConfig;

					if (currentConfig.UsbKeys == null || currentConfig.UsbKeys.Count == 0)
					{
						if (_isUsbUnlocked)
						{
							RevokeUsbUnlock(currentConfig, "No USB keys remain registered.");
						}
						lastDriveSignature = string.Empty;
						await Task.Delay(1000, token);
						continue;
					}

					string driveSignature = string.Join("|", DriveInfo.GetDrives()
						.Where(d => d.IsReady && (d.DriveType == DriveType.Removable || d.DriveType == DriveType.Fixed))
						.Select(d => d.Name)
						.OrderBy(n => n, StringComparer.OrdinalIgnoreCase));

					bool recheck = Interlocked.Exchange(ref _usbRecheckRequested, 0) == 1;
					bool drivesChanged = !string.Equals(driveSignature, lastDriveSignature, StringComparison.OrdinalIgnoreCase);
					bool activeFileMissing = _isUsbUnlocked &&
						(string.IsNullOrEmpty(_activeUsbKeyFile) || !File.Exists(_activeUsbKeyFile));

					if (recheck || drivesChanged || activeFileMissing)
					{
						lastDriveSignature = driveSignature;

						if (UsbKeyHelper.TryFindAuthorizedUsb(currentConfig.UsbKeys, out var matchedRule, out string keyFilePath) && matchedRule != null)
						{
							bool newlyAuthenticated = false;
							lock (_usbLock)
							{
								if (!_isUsbUnlocked || !string.Equals(_activeUsbKeyFile, keyFilePath, StringComparison.OrdinalIgnoreCase))
								{
									_isUsbUnlocked = true;
									_activeUsbKeyFile = keyFilePath;
									_activeUsbLabel = matchedRule.Label;
									newlyAuthenticated = true;
								}
							}

							if (newlyAuthenticated)
							{
								_activePrompts.Clear();
								_pendingApps.Clear();
								NotifyTrayStatusChanged();
								NotifyWindowGuardSync();
								_logger.LogInformation($"USB Hardware Key authenticated: {matchedRule.Label} ({matchedRule.VolumeGuid})");
								if (currentConfig.EnableLogging)
								{
									LogManager.WriteLog("USB_UNLOCK", matchedRule.Label, $"Volume: {matchedRule.VolumeGuid}");
								}
							}
						}
						else if (_isUsbUnlocked)
						{
							RevokeUsbUnlock(currentConfig, "USB Hardware Key removed or invalid.");
						}
					}
				}
				catch (OperationCanceledException)
				{
					break;
				}
				catch (Exception ex)
				{
					_logger.LogDebug($"USB key watcher error: {ex.Message}");
				}

				await Task.Delay(1000, token);
			}
		}

		private void RevokeUsbUnlock(LockerConfig config, string reason)
		{
			string prevLabel;
			lock (_usbLock)
			{
				if (!_isUsbUnlocked) return;
				prevLabel = _activeUsbLabel;
				_isUsbUnlocked = false;
				_activeUsbKeyFile = string.Empty;
				_activeUsbLabel = string.Empty;
			}

			string policy = StrictLockPolicy.Normalize(config.UsbRemovalPolicy);
			int closedCount = ApplyStrictPolicyTransition(config, policy, "USB_LOCK", $"{reason} (policy: {policy})");
			NotifyTrayStatusChanged();
			NotifyWindowGuardLockNow();
			_logger.LogInformation($"{reason} Unlock caches cleared (policy: {policy}, closed: {closedCount}).");
			if (config.EnableLogging)
			{
				LogManager.WriteLog("USB_LOCK", string.IsNullOrEmpty(prevLabel) ? "ALL" : prevLabel, $"{reason} (policy: {policy}, closed: {closedCount})");
			}
		}

		public override Task StopAsync(CancellationToken cancellationToken)
		{
			_configWatcher?.Dispose();
			_logger.LogInformation("Locker Service stopped securely.");
			return base.StopAsync(cancellationToken);
		}

		private bool TryMatchProcessToRule(
			Process p,
			List<AppLockRule> activeApps,
			ref string? procPath,
			out AppLockRule? matchedRule,
			out string matchedAppKey,
			out string matchedProcName)
		{
			matchedRule = null;
			matchedAppKey = string.Empty;
			matchedProcName = string.Empty;

			string procName;
			try
			{
				procName = p.ProcessName;
			}
			catch
			{
				return false;
			}

			matchedProcName = procName;

			if (CriticalSystemProcesses.IsCritical(procName))
				return false;

			if (activeApps.Any(a => a.IsStoreApp))
			{
				string pfn = TryGetProcessPackageFamilyName(p);
				if (!string.IsNullOrEmpty(pfn))
				{
					var storeMatch = activeApps.FirstOrDefault(a =>
						a.IsStoreApp &&
						a.GetEffectivePackageFamilyName().Equals(pfn, StringComparison.OrdinalIgnoreCase));

					if (storeMatch != null)
					{
						matchedRule = storeMatch;
						matchedAppKey = storeMatch.GetAppKey();
						return true;
					}
				}
			}

			var directMatch = activeApps.FirstOrDefault(a =>
				!a.IsStoreApp &&
				procName.Equals(Path.GetFileNameWithoutExtension(a.Name), StringComparison.OrdinalIgnoreCase));

			if (directMatch != null)
			{
				matchedRule = directMatch;
				matchedAppKey = directMatch.GetAppKey();
				return true;
			}

			procPath ??= TryGetProcessImagePath(p);
			if (!string.IsNullOrEmpty(procPath))
			{
				var meta = GetCachedProcessMetadata(procPath);
				var metaMatch = activeApps.FirstOrDefault(a =>
					!a.IsStoreApp &&
					((!string.IsNullOrWhiteSpace(a.OriginalFileName) && meta.OriginalFileName.Equals(a.OriginalFileName, StringComparison.OrdinalIgnoreCase)) ||
					 (!string.IsNullOrWhiteSpace(a.ProductName) && meta.ProductName.Equals(a.ProductName, StringComparison.OrdinalIgnoreCase)) ||
					 (!string.IsNullOrWhiteSpace(a.Name) && meta.FileName.Equals(a.Name, StringComparison.OrdinalIgnoreCase))));

				if (metaMatch != null)
				{
					matchedRule = metaMatch;
					matchedAppKey = metaMatch.GetAppKey();
					return true;
				}
			}

			return false;
		}

		private static bool IsTerminalEcosystemKey(string appKey)
		{
			return appKey.Equals("cmd", StringComparison.OrdinalIgnoreCase) ||
				appKey.Equals("powershell", StringComparison.OrdinalIgnoreCase) ||
				appKey.Equals("pwsh", StringComparison.OrdinalIgnoreCase) ||
				appKey.Equals("windowsterminal", StringComparison.OrdinalIgnoreCase) ||
				appKey.Equals("wt", StringComparison.OrdinalIgnoreCase) ||
				appKey.Equals("openconsole", StringComparison.OrdinalIgnoreCase);
		}

		private bool IsTrustedRunDescendant(int startPid, IReadOnlySet<int> trustedRunPids)
		{
			if (trustedRunPids.Count == 0)
				return false;

			var visited = new HashSet<int> { startPid };
			int currentPid = GetParentProcessId(startPid);

			for (int depth = 0; depth < 8 && currentPid > 4; depth++)
			{
				if (!visited.Add(currentPid))
					break;

				if (trustedRunPids.Contains(currentPid))
					return true;

				currentPid = GetParentProcessId(currentPid);
			}

			return false;
		}

		private bool IsGrandfatheredDescendant(int directParentId, string childAppKey)
		{
			if (directParentId <= 4 || _grandfatheredPids.IsEmpty)
				return false;

			var visited = new HashSet<int>();
			int currentPid = directParentId;

			for (int depth = 0; depth < 6 && currentPid > 4; depth++)
			{
				if (!visited.Add(currentPid))
					break;

				if (_grandfatheredPids.TryGetValue(currentPid, out string? gpKey))
				{
					if (gpKey.Equals(childAppKey, StringComparison.OrdinalIgnoreCase))
						return true;

					if (IsTerminalEcosystemKey(gpKey) && IsTerminalEcosystemKey(childAppKey))
						return true;

					return false;
				}

				if (!IsTerminalEcosystemKey(childAppKey))
					return false;

				try
				{
					using var midProc = Process.GetProcessById(currentPid);
					string midName = midProc.ProcessName;
					if (!midName.Equals("OpenConsole", StringComparison.OrdinalIgnoreCase) &&
						!midName.Equals("conhost", StringComparison.OrdinalIgnoreCase))
					{
						break;
					}
				}
				catch
				{
					break;
				}

				currentPid = GetParentProcessId(currentPid);
			}

			return false;
		}

		private bool IsSystemOrTrustedBackgroundProcess(
			Process p,
			string appKey,
			LockerConfig config,
			IReadOnlySet<int> trustedRunPids,
			out string exemptReason)
		{
			exemptReason = string.Empty;

			try
			{
				if (p.SessionId == 0)
				{
					exemptReason = "Session0";
					return true;
				}
			}
			catch
			{
				exemptReason = "SessionQueryFailed";
				return true;
			}

			if (trustedRunPids.Contains(p.Id))
			{
				exemptReason = "TrustedRun";
				return true;
			}

			string directParentName = string.Empty;
			var visited = new HashSet<int> { p.Id };
			int currentParentId = GetParentProcessId(p.Id);

			for (int depth = 0; depth < 8 && currentParentId > 4; depth++)
			{
				if (!visited.Add(currentParentId))
					break;

				if (trustedRunPids.Contains(currentParentId))
				{
					exemptReason = "TrustedRunAncestor";
					return true;
				}

				try
				{
					using var parentProcess = Process.GetProcessById(currentParentId);
					string parentName = parentProcess.ProcessName;
					if (depth == 0)
					{
						directParentName = parentName;
					}

					string pNameLower = parentName.ToLowerInvariant();

					// Only exempt headless CLI/script tools directly spawned by an OS service host;
					// never propagate svchost (e.g., DcomLaunch for MSIX WindowsTerminal) to GUI apps or child shells.
					if (depth == 0 && OsBackgroundScriptKeys.Contains(appKey) && IsOsServiceHostName(parentName))
					{
						exemptReason = $"OsServiceHost({parentName})";
						return true;
					}

					if (config.TrustedParents.Any(tp => IsMatchWithWildcard(tp, pNameLower) || IsMatchWithWildcard(tp, parentName)))
					{
						exemptReason = $"TrustedParent({parentName})";
						return true;
					}
				}
				catch
				{
					break;
				}

				currentParentId = GetParentProcessId(currentParentId);
			}

			if ((appKey == "cmd" || appKey == "powershell" || appKey == "pwsh" || appKey == "windowsterminal" || appKey == "wt") &&
				config.TrustedCommands.Count > 0)
			{
				try
				{
					using var searcher = new System.Management.ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {p.Id}");
					using var objects = searcher.Get();
					var mo = objects.Cast<System.Management.ManagementBaseObject>().FirstOrDefault();
					string cmdLine = mo?["CommandLine"]?.ToString() ?? string.Empty;

					if (!string.IsNullOrWhiteSpace(cmdLine) &&
						config.TrustedCommands.Any(tc =>
							(string.IsNullOrWhiteSpace(tc.ParentProcess) || IsMatchWithWildcard(tc.ParentProcess, directParentName)) &&
							!string.IsNullOrWhiteSpace(tc.CommandSnippet) &&
							cmdLine.Contains(tc.CommandSnippet, StringComparison.OrdinalIgnoreCase)))
					{
						exemptReason = "TrustedCommand";
						return true;
					}
				}
				catch
				{
				}
			}

			return false;
		}

		private int ApplyStrictPolicyTransition(LockerConfig config, string rawPolicy, string eventTag, string reason)
		{
			string policy = StrictLockPolicy.Normalize(rawPolicy);
			int closedCount = 0;

			lock (_processTransitionLock)
			{
				// Preserve live Trusted Run roots and children across state transitions.
				var preservedTrustedRuns = new Dictionary<int, string>();
				foreach (var kvp in _approvedPids)
				{
					if (kvp.Value == "TRUSTED_RUN_ROOT" || kvp.Value == "TRUSTED_CHILD")
					{
						try
						{
							using var tp = Process.GetProcessById(kvp.Key);
							if (!tp.HasExited)
							{
								preservedTrustedRuns[kvp.Key] = kvp.Value;
							}
						}
						catch
						{
						}
					}
				}

				_authCache.Clear();
				_approvedPids.Clear();
				_grandfatheredPids.Clear();
				_knownPids.Clear();
				_safePids.Clear();
				_windowModePids.Clear();
				_activePrompts.Clear();
				_pendingApps.Clear();

				foreach (var kvp in preservedTrustedRuns)
				{
					_approvedPids.TryAdd(kvp.Key, kvp.Value);
					_safePids.TryAdd(kvp.Key, true);
				}

				bool isTimedPaused = config.PausedUntilUtc.HasValue && DateTime.UtcNow < config.PausedUntilUtc.Value;
				if (!config.IsActive || isTimedPaused || config.ProtectedApps.Count == 0)
					return 0;

				var activeApps = config.ProtectedApps.Where(a => a.IsEnabled).ToList();
				if (activeApps.Count == 0)
					return 0;

				var trustedRunPidSet = new HashSet<int>(preservedTrustedRuns.Keys);
				var allProcs = Process.GetProcesses();
				try
				{
					foreach (var p in allProcs)
					{
						try
						{
							if (p.Id <= 4)
							{
								_safePids.TryAdd(p.Id, true);
								continue;
							}

							if (trustedRunPidSet.Contains(p.Id))
								continue;

							if (IsTrustedRunDescendant(p.Id, trustedRunPidSet))
							{
								_approvedPids.TryAdd(p.Id, "TRUSTED_CHILD");
								_safePids.TryAdd(p.Id, true);
								trustedRunPidSet.Add(p.Id);
								continue;
							}

							string? procPath = null;
							if (!TryMatchProcessToRule(p, activeApps, ref procPath, out var matchedRule, out string matchedAppKey, out string matchedProcName) ||
								matchedRule == null)
							{
								continue;
							}

							bool isWindowMode = string.Equals(matchedRule.LockMode, "Window", StringComparison.OrdinalIgnoreCase);
							string livePath = procPath ?? TryGetProcessImagePath(p);
							if (!string.IsNullOrEmpty(livePath))
							{
								RecordIconPath(livePath);
							}

							if (isWindowMode && _uiGuardHealthy)
							{
								_windowModePids.TryAdd(p.Id, matchedAppKey);
								continue;
							}

							bool isHardeningTool = SystemHardeningToolKeys.Contains(matchedAppKey);
							bool shouldClose =
								policy == StrictLockPolicy.CloseAllStrict ||
								(policy == StrictLockPolicy.CloseHardeningOnly && isHardeningTool);

							if (shouldClose)
							{
								if (IsSystemOrTrustedBackgroundProcess(p, matchedAppKey, config, trustedRunPidSet, out string exemptReason))
								{
									_knownPids.TryAdd(p.Id, 1);
									_grandfatheredPids.TryAdd(p.Id, matchedAppKey);
									_logger.LogInformation($"[{eventTag}] Preserved {matchedProcName} (PID: {p.Id}) during '{policy}' transition ({exemptReason}).");
									continue;
								}

								if (!p.HasExited)
								{
									_knownPids.TryAdd(p.Id, 1);
									p.Kill();
									closedCount++;
									_logger.LogInformation($"[{eventTag}] Silently closed {matchedProcName} (PID: {p.Id}) per policy '{policy}'.");
									if (config.EnableLogging)
									{
										LogManager.WriteLog(eventTag, matchedProcName, $"Silently closed ({policy}); {reason}");
									}
								}
							}
							else
							{
								_knownPids.TryAdd(p.Id, 1);
								_grandfatheredPids.TryAdd(p.Id, matchedAppKey);
							}
						}
						catch (Exception ex)
						{
							_logger.LogDebug($"[{eventTag}] Policy transition skipped PID {p.Id}: {ex.Message}");
						}
					}
				}
				finally
				{
					foreach (var p in allProcs) { p.Dispose(); }
				}
			}

			return closedCount;
		}

		private async Task StartProcessWatcherAsync(CancellationToken token)
		{
			_logger.LogInformation("Hybrid Process Watcher started.");

			while (!token.IsCancellationRequested)
			{
				var currentConfig = _appConfig;

				if (currentConfig.PausedUntilUtc.HasValue && DateTime.UtcNow >= currentConfig.PausedUntilUtc.Value)
				{
					currentConfig.PausedUntilUtc = null;
					try
					{
						SaveConfigLocalSuppressWatcher(currentConfig);
					}
					catch (Exception ex)
					{
						_logger.LogDebug($"Failed to persist auto-rearm state: {ex.Message}");
					}

					if (currentConfig.IsActive)
					{
						ApplyStrictPolicyTransition(currentConfig, StrictLockPolicy.KeepOpen, "AUTO_REARM", "Timed pause expired; protection resumed.");
						NotifyTrayStatusChanged();
						NotifyWindowGuardLockNow();
						NotifyManagerPauseCleared();
						_logger.LogInformation("Timed pause expired. Protection automatically resumed (existing open Strict apps preserved).");
						if (currentConfig.EnableLogging)
						{
							LogManager.WriteLog("AUTO_REARM", "ALL", "Timed pause expired; protection resumed.");
						}
					}
				}

				lock (_processTransitionLock)
				{
					HashSet<int> currentTickPids = new HashSet<int>();
					currentConfig = _appConfig;
					bool isTimedPaused = currentConfig.PausedUntilUtc.HasValue && DateTime.UtcNow < currentConfig.PausedUntilUtc.Value;

					if (currentConfig.IsActive && !isTimedPaused && currentConfig.ProtectedApps.Count > 0)
					{
						var activeApps = currentConfig.ProtectedApps.Where(a => a.IsEnabled).ToList();
						bool hasPendingTrustedRuns = !_pendingTrustedRuns.IsEmpty;
						bool hasTrustedImmunityParents = _approvedPids.Values.Any(v => v == "TRUSTED_RUN_ROOT" || v == "TRUSTED_CHILD");
						var allProcs = Process.GetProcesses();

						try
						{
							foreach (var p in allProcs)
							{
								currentTickPids.Add(p.Id);

								if (p.Id <= 4)
								{
									_safePids.TryAdd(p.Id, true);
									continue;
								}

								if (_safePids.ContainsKey(p.Id) || _knownPids.ContainsKey(p.Id) || _windowModePids.ContainsKey(p.Id))
									continue;

								string? procPath = null;
								if (hasPendingTrustedRuns)
								{
									procPath = TryGetProcessImagePath(p);
									if (!string.IsNullOrEmpty(procPath) && _pendingTrustedRuns.TryGetValue(procPath, out DateTime exp))
									{
										if (DateTime.Now < exp)
										{
											_approvedPids.TryAdd(p.Id, "TRUSTED_RUN_ROOT");
											_safePids.TryAdd(p.Id, true);
											_pendingTrustedRuns.TryRemove(procPath, out _);
											hasTrustedImmunityParents = true;

											_logger.LogInformation($"Trusted Run started and granted full parent immunity: {procPath} (PID: {p.Id})");
											continue;
										}
										else
										{
											_pendingTrustedRuns.TryRemove(procPath, out _);
										}
									}
								}

								if (hasTrustedImmunityParents)
								{
									int parentId = GetParentProcessId(p);
									if (parentId > 0 && _approvedPids.TryGetValue(parentId, out string? parentAppKey) &&
										(parentAppKey == "TRUSTED_RUN_ROOT" || parentAppKey == "TRUSTED_CHILD"))
									{
										_approvedPids.TryAdd(p.Id, "TRUSTED_CHILD");
										_safePids.TryAdd(p.Id, true);
										continue;
									}
								}

								if (TryMatchProcessToRule(p, activeApps, ref procPath, out var matchedRule, out string matchedAppKey, out string matchedProcName) &&
									matchedRule != null)
								{
									bool isWindowMode = string.Equals(matchedRule.LockMode, "Window", StringComparison.OrdinalIgnoreCase);

									if (isWindowMode && _uiGuardHealthy)
									{
										string livePath = procPath ?? TryGetProcessImagePath(p);
										if (!string.IsNullOrEmpty(livePath))
										{
											RecordIconPath(livePath);
										}
										_windowModePids.TryAdd(p.Id, matchedAppKey);
									}
									else
									{
										_knownPids.TryAdd(p.Id, 1);
										HandleDetectedProcess(p, matchedRule, matchedAppKey, matchedProcName);
									}
								}
								else
								{
									_safePids.TryAdd(p.Id, true);
								}
							}
						}
						finally
						{
							foreach (var p in allProcs) { p.Dispose(); }
						}
					}

					if (currentTickPids.Count > 0)
					{
						foreach (var pid in _knownPids.Keys.ToList())
						{
							if (!currentTickPids.Contains(pid))
							{
								_knownPids.TryRemove(pid, out _);
								_approvedPids.TryRemove(pid, out _);
								_grandfatheredPids.TryRemove(pid, out _);
							}
						}

						foreach (var pid in _safePids.Keys.ToList())
						{
							if (!currentTickPids.Contains(pid))
							{
								_safePids.TryRemove(pid, out _);
								_approvedPids.TryRemove(pid, out _);
							}
						}

						foreach (var pid in _grandfatheredPids.Keys.ToList())
						{
							if (!currentTickPids.Contains(pid))
							{
								_grandfatheredPids.TryRemove(pid, out _);
							}
						}

						foreach (var pid in _windowModePids.Keys.ToList())
						{
							if (!currentTickPids.Contains(pid))
							{
								_windowModePids.TryRemove(pid, out _);
							}
						}
					}
				}

				int delay = currentConfig.PollingIntervalMs >= 50 ? currentConfig.PollingIntervalMs : 300;
				await Task.Delay(delay, token);
			}
		}

		private int GetParentProcessId(Process p) => GetParentProcessId(p.Id);

		private int GetParentProcessId(int processId)
		{
			IntPtr hProcess = OpenProcess(ProcessQueryLimitedInformation, false, processId);
			if (hProcess == IntPtr.Zero)
				return -1;

			try
			{
				PROCESS_BASIC_INFORMATION pbi = new PROCESS_BASIC_INFORMATION();
				int status = NtQueryInformationProcess(hProcess, 0, ref pbi, System.Runtime.InteropServices.Marshal.SizeOf(pbi), out _);
				if (status == 0)
				{
					return pbi.InheritedFromUniqueProcessId.ToInt32();
				}
			}
			catch
			{
			}
			finally
			{
				CloseHandle(hProcess);
			}
			return -1;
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

		private void LogAudit(string appKey, string parentName, string cmdLine)
		{
			try
			{
				string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
				string auditFile = Path.Combine(programData, "SecureAppLocker", "AuditLog.json");

				List<AuditLogEntry> logs = new List<AuditLogEntry>();
				if (File.Exists(auditFile))
				{
					string json = File.ReadAllText(auditFile);
					logs = JsonSerializer.Deserialize<List<AuditLogEntry>>(json, ConfigManager.JsonOptions) ?? new List<AuditLogEntry>();
				}

				if (logs.Count >= 100) logs.RemoveAt(0);

				logs.Add(new AuditLogEntry
				{
					Timestamp = DateTime.Now,
					AppKey = appKey,
					ParentProcess = string.IsNullOrEmpty(parentName) ? "Unknown" : parentName,
						 CommandLine = string.IsNullOrEmpty(cmdLine) ? "N/A" : cmdLine
				});

				File.WriteAllText(auditFile, JsonSerializer.Serialize(logs, ConfigManager.JsonOptions));
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"Audit log failed: {ex.Message}");
			}
		}

		private void HandleDetectedProcess(Process p, AppLockRule matchedRule, string appKey, string procName)
		{
			try
			{
				if (p.HasExited) return;

				// --- 1. SESSION 0 (OS BACKGROUND SERVICES) BYPASS ---
				try
				{
					if (p.SessionId == 0)
					{
						_logger.LogInformation($"Auto-bypass granted to {procName} (PID: {p.Id}) because it runs in Session 0 (OS Background Service).");
						return;
					}
				}
				catch { }

				string livePath = TryGetProcessImagePath(p);
				if (!string.IsNullOrEmpty(livePath))
				{
					RecordIconPath(livePath);
				}

				bool isGlobalUnlocked = string.Equals(_appConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase) &&
										_authCache.TryGetValue("GLOBAL_UNLOCK", out DateTime globalExpiry) &&
										DateTime.Now < globalExpiry;

				bool isAppUnlocked = _authCache.TryGetValue(appKey, out DateTime appExpiry) &&
									 DateTime.Now < appExpiry;

				bool isActiveAppImmunity = _approvedPids.Values.Contains(appKey);

				bool isParentApproved = false;
				bool isParentGrandfathered = false;
				int parentId = GetParentProcessId(p);
				string parentName = string.Empty;
				
				if (parentId > 0)
				{
					try
					{
						if (_approvedPids.ContainsKey(parentId))
						{
							isParentApproved = true;
						}
						else if (IsGrandfatheredDescendant(parentId, appKey))
						{
							isParentGrandfathered = true;
						}
						else
						{
							// --- 2. OS CORE PARENT BYPASS ---
							using (var parentProcess = Process.GetProcessById(parentId))
							{
								parentName = parentProcess.ProcessName;
                                string pNameLower = parentName.ToLowerInvariant();

								if (OsBackgroundScriptKeys.Contains(appKey) && IsOsServiceHostName(parentName))
								{
									isParentApproved = true;
									_logger.LogInformation($"Auto-bypass granted to {procName} because it was spawned by OS service: {parentName}");
								}
                                else if (_appConfig.TrustedParents.Any(tp => IsMatchWithWildcard(tp, pNameLower) || IsMatchWithWildcard(tp, parentName)))
                                {
                                    isParentApproved = true;
                                    _logger.LogInformation($"Auto-bypass granted to {procName} because parent {parentName} is in TrustedParents.");
                                }
							}
						}
					}
					catch 
					{ 
					}
				}

				bool isUsbUnlocked = _isUsbUnlocked &&
									 !string.IsNullOrEmpty(_activeUsbKeyFile) &&
									 File.Exists(_activeUsbKeyFile);

				if (isUsbUnlocked || isGlobalUnlocked || isAppUnlocked || isActiveAppImmunity || isParentApproved)
				{
					_approvedPids.TryAdd(p.Id, appKey);
					return;
				}

				if (isParentGrandfathered)
				{
					_grandfatheredPids.TryAdd(p.Id, appKey);
					return;
				}

				string cmdLine = string.Empty;
				if (appKey == "cmd" || appKey == "powershell" || appKey == "pwsh" || appKey == "windowsterminal" || appKey == "wt")
				{
					try
					{
						using (var searcher = new System.Management.ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {p.Id}"))
						using (var objects = searcher.Get())
						{
							var mo = objects.Cast<System.Management.ManagementBaseObject>().FirstOrDefault();
							if (mo != null && mo["CommandLine"] != null)
							{
								cmdLine = mo["CommandLine"]?.ToString() ?? string.Empty;
							}
						}

						if (_appConfig.TrustedCommands.Any(tc =>
							(string.IsNullOrWhiteSpace(tc.ParentProcess) || IsMatchWithWildcard(tc.ParentProcess, parentName)) &&
							!string.IsNullOrWhiteSpace(tc.CommandSnippet) &&
							cmdLine.Contains(tc.CommandSnippet, StringComparison.OrdinalIgnoreCase)))
						{
							_logger.LogInformation($"Auto-bypass granted to {procName} due to trusted command line rule.");
							_approvedPids.TryAdd(p.Id, appKey);
							return;
						}
					}
					catch { }
				}

				bool isGhostProcess = false;
				if ((appKey == "cmd" || appKey == "powershell" || appKey == "pwsh") && !string.IsNullOrWhiteSpace(cmdLine))
				{
					string cmdLower = cmdLine.ToLowerInvariant();
					if (cmdLower.Contains(" /c ") || cmdLower.Contains(" -c ") || cmdLower.Contains(" -file ") || cmdLower.Contains(" -executionpolicy ") || cmdLower.Contains(" --version ") || cmdLower.Contains("chrome-extension://"))
					{
						isGhostProcess = true;
					}
				}

				lock (_promptLock)
				{
					bool blockPrompt = false;

					if (string.Equals(_appConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase))
					{
						var keys = _activePrompts.Keys.ToList();
						foreach (var k in keys)
						{
							if (_activePrompts.TryGetValue(k, out DateTime exp) && DateTime.Now > exp)
								_activePrompts.TryRemove(k, out _);
						}

						if (_activePrompts.Count > 0) blockPrompt = true;
					}
					else
					{
						if (_activePrompts.TryGetValue(appKey, out DateTime expiry))
						{
							if (DateTime.Now < expiry) blockPrompt = true;
							else _activePrompts.TryRemove(appKey, out _);
						}
					}

					if (blockPrompt || isGhostProcess)
					{
						p.Kill();
                        if (isGhostProcess)
                        {
                            LogAudit(appKey, parentName, cmdLine ?? string.Empty);
                        }
						return;
					}
				}

				string targetPath = !string.IsNullOrEmpty(livePath) ? livePath : procName;

				p.Kill();
				_logger.LogInformation($"Process {procName} natively killed.");

				if (_appConfig.EnableLogging)
				{
					LogManager.WriteLog("KILLED", procName, $"Path: {targetPath}");
				}

				TriggerPasswordUI(appKey, targetPath, matchedRule);
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"Failed to inspect or kill process {procName} (PID: {p.Id}): {ex.Message}");
			}
		}

		private void TriggerPasswordUI(string appKey, string targetPath, AppLockRule? rule = null)
		{
			_activePrompts[appKey] = DateTime.Now.AddMinutes(2);
			_pendingApps[appKey] = new AppInfo { FilePath = targetPath };

			string aumid = rule?.Aumid?.Replace('|', ' ') ?? string.Empty;
			string displayName = (rule != null && rule.IsStoreApp && !string.IsNullOrWhiteSpace(rule.ProductName))
				? rule.ProductName.Replace('|', ' ')
				: string.Empty;
			string iconPath = rule?.IconPath?.Replace('|', ' ') ?? string.Empty;

			_ = Task.Run(async () =>
			{
				string message = string.IsNullOrEmpty(aumid)
					? $"TRIGGER|{appKey}|{targetPath}"
					: $"TRIGGER|{appKey}|{targetPath}|{aumid}|{displayName}|{iconPath}";
				bool success = await SendToTriggerPipeAsync(message, connectTimeoutMs: 1500, maxRetries: 3, retryDelayMs: 300);

				if (success)
				{
					_logger.LogInformation($"UI triggered successfully via Named Pipe for {appKey}.");
				}
				else
				{
					_logger.LogWarning($"Giving up on triggering UI for {appKey}. Clearing pending prompt state.");
					_activePrompts.TryRemove(appKey, out _);
					_pendingApps.TryRemove(appKey, out _);
				}
			});
		}

		private PipeSecurity CreateCommonPipeSecurity()
		{
			var pipeSecurity = new PipeSecurity();
			
			// CRITICAL: Block all incoming LAN connections
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
				PipeAccessRights.FullControl,
				AccessControlType.Deny));

			// Allow Interactive Session 1 UI
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
				PipeAccessRights.ReadWrite,
				AccessControlType.Allow));

			// Allow NT Service / SYSTEM
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
				PipeAccessRights.FullControl,
				AccessControlType.Allow));

			return pipeSecurity;
		}

		private async Task StartCommandPipeServerAsync(CancellationToken stoppingToken)
		{
			var pipeSecurity = CreateCommonPipeSecurity();
			_logger.LogInformation("Command IPC Server is listening for UI signals on SecureAppLocker_CommandPipe.");

			while (!stoppingToken.IsCancellationRequested)
			{
				try
				{
					var pipeServer = NamedPipeServerStreamAcl.Create(
						"SecureAppLocker_CommandPipe",
						PipeDirection.InOut,
						NamedPipeServerStream.MaxAllowedServerInstances,
						PipeTransmissionMode.Byte,
						PipeOptions.Asynchronous,
						4096, 4096, pipeSecurity);

					await pipeServer.WaitForConnectionAsync(stoppingToken);

					_ = Task.Run(async () =>
					{
						try
						{
							using (pipeServer)
							using (var reader = new StreamReader(pipeServer))
							using (var writer = new StreamWriter(pipeServer) { AutoFlush = true })
							{
								var request = await reader.ReadLineAsync();
								if (string.IsNullOrEmpty(request)) return;

								if (request == "GET_UI_SETTINGS")
								{
									if (pipeServer.IsConnected)
									{
										var currentConfig = _appConfig;
										string langCode = LocalizationManager.NormalizeCode(currentConfig.Language);
										int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
										await writer.WriteLineAsync($"AUTO_UNLOCK={(currentConfig.AutoUnlockOnMatch ? "1" : "0")};LANG={langCode};LOCKOUT_SEC={lockoutSec}");
									}
									return;
								}

								if (request == "GET_LOCKOUT_STATUS")
								{
									if (pipeServer.IsConnected)
									{
										int lockoutSec = GetRemainingLockoutSeconds(_appConfig);
										await writer.WriteLineAsync($"LOCKOUT_SEC={lockoutSec}");
									}
									return;
								}

								if (request == "GET_TRAY_STATUS")
								{
									if (pipeServer.IsConnected)
									{
										await writer.WriteLineAsync(BuildTrayStatusPayload());
									}
									return;
								}

								if (request == "GET_WINDOW_GUARD_CONFIG")
								{
									if (pipeServer.IsConnected)
									{
										await writer.WriteLineAsync(BuildWindowGuardPayload());
									}
									return;
								}

								if (request == "CLEAR_AUDIT_LOG")
								{
									bool cleared = LogManager.ClearLog();
									_logger.LogInformation(cleared ? "Activity log cleared via Manager IPC." : "Activity log clear requested, but no log file existed.");
									if (pipeServer.IsConnected)
									{
										await writer.WriteLineAsync(cleared ? "SUCCESS" : "EMPTY");
									}
									return;
								}

								if (request == "LOCK_NOW")
								{
									var currentConfig = _appConfig;
									if (currentConfig.PausedUntilUtc.HasValue)
									{
										currentConfig.PausedUntilUtc = null;
										try
										{
											SaveConfigLocalSuppressWatcher(currentConfig);
										}
										catch (Exception ex)
										{
											_logger.LogDebug($"Failed to persist lock-now state: {ex.Message}");
										}
									}

									string policy = StrictLockPolicy.Normalize(currentConfig.LockNowPolicy);
									int closedCount = ApplyStrictPolicyTransition(currentConfig, policy, "LOCK_NOW", $"Manual Lock Now (policy: {policy}).");
									NotifyTrayStatusChanged();
									NotifyWindowGuardLockNow();
									NotifyManagerPauseCleared();
									_logger.LogInformation($"Manual Lock Now triggered from tray (policy: {policy}, closed: {closedCount}).");
									if (currentConfig.EnableLogging)
									{
										LogManager.WriteLog("LOCK_NOW", "ALL", $"Protection manually re-armed from tray (policy: {policy}, closed: {closedCount}).");
									}

									if (pipeServer.IsConnected)
									{
										await writer.WriteLineAsync("SUCCESS");
									}
									return;
								}

								int separatorIndex = request.IndexOf('|');
								if (separatorIndex > 0)
								{
									string command = request.Substring(0, separatorIndex);

									if (command == "UNLOCK" || command == "UNLOCK_SILENT")
									{
										bool isSilent = command == "UNLOCK_SILENT";
										var parts = request.Split('|', 3);
										if (parts.Length >= 3)
										{
											string appKey = parts[1].Trim().ToLowerInvariant();
											string password = parts[2];
											var currentConfig = _appConfig;

											int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
											if (lockoutSec > 0)
											{
												if (pipeServer.IsConnected)
												{
													await writer.WriteLineAsync($"LOCKED_OUT|{lockoutSec}");
												}
												return;
											}

											if (isSilent && !currentConfig.AutoUnlockOnMatch)
											{
												if (pipeServer.IsConnected)
												{
													await writer.WriteLineAsync("NO_MATCH");
												}
												return;
											}

											bool isValid = false;
											try
											{
												byte[] encryptedBytes = Convert.FromBase64String(currentConfig.MasterPasswordHash);
												string decryptedPassword = CryptoHelper.UnprotectLocalData(encryptedBytes);
												isValid = (password == decryptedPassword);
											}
											catch (System.Security.Cryptography.CryptographicException)
											{
												isValid = false;
											}
											catch (Exception)
											{
												isValid = false;
											}

											if (isValid)
											{
												ResetLockoutState();
												int configTimeout = currentConfig.TimeoutMinutes >= 0 ? currentConfig.TimeoutMinutes : 5;
												TimeSpan cacheDuration = configTimeout == 0 ? TimeSpan.FromSeconds(15) : TimeSpan.FromMinutes(configTimeout);

												if (string.Equals(currentConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase))
												{
													_authCache["GLOBAL_UNLOCK"] = DateTime.Now.Add(cacheDuration);
													NotifyTrayStatusChanged();
													_logger.LogInformation($"GLOBAL Access Granted for {cacheDuration.TotalMinutes} minutes.");
													if (currentConfig.EnableLogging) LogManager.WriteLog("UNLOCK_GLOBAL", "ALL", $"Timeout: {configTimeout}m (Instant={configTimeout==0})");
												}
												else
												{
													bool isTerminalEcosystem = appKey == "windowsterminal" || appKey == "wt" || appKey == "powershell" || appKey == "cmd" || appKey == "pwsh" || appKey == "openconsole";

													if (isTerminalEcosystem)
													{
														_authCache["cmd"] = DateTime.Now.Add(cacheDuration);
														_authCache["powershell"] = DateTime.Now.Add(cacheDuration);
														_authCache["pwsh"] = DateTime.Now.Add(cacheDuration);
														_authCache["windowsterminal"] = DateTime.Now.Add(cacheDuration);
														_authCache["wt"] = DateTime.Now.Add(cacheDuration);
														_authCache["openconsole"] = DateTime.Now.Add(cacheDuration);
													}
													else
													{
														_authCache[appKey] = DateTime.Now.Add(cacheDuration);
													}

													_logger.LogInformation($"Access Granted for {appKey} for {cacheDuration.TotalMinutes} minutes.");
													if (currentConfig.EnableLogging) LogManager.WriteLog("UNLOCK_APP", appKey, $"Timeout: {configTimeout}m (Instant={configTimeout==0})");
												}

												NotifyTrayStatusChanged();
												NotifyWindowGuardSync();

												if (pipeServer.IsConnected)
												{
													await writer.WriteLineAsync("SUCCESS");
												}

												if (_pendingApps.TryRemove(appKey, out AppInfo? info))
												{
													_logger.LogInformation($"App unlock successful for {appKey}.");
												}

												_activePrompts.TryRemove(appKey, out _);

												if (appKey == "windowsterminal" || appKey == "wt" || appKey == "powershell" || appKey == "cmd" || appKey == "pwsh" || appKey == "openconsole")
												{
													string[] terminalKeys = { "cmd", "powershell", "pwsh", "windowsterminal", "wt", "openconsole" };
													foreach (var tk in terminalKeys)
													{
														_activePrompts.TryRemove(tk, out _);
														_pendingApps.TryRemove(tk, out _);
													}
												}
											}
											else
											{
												if (isSilent)
												{
													if (pipeServer.IsConnected)
													{
														await writer.WriteLineAsync("NO_MATCH");
													}
												}
												else
												{
													var (lockedOut, value) = RecordFailedAttempt(currentConfig, appKey);
													string reply = lockedOut
														? $"LOCKED_OUT|{value}"
														: (value > 0 ? $"INVALID|{value}" : "INVALID");

													if (pipeServer.IsConnected)
													{
														await writer.WriteLineAsync(reply);
													}

													_logger.LogWarning($"Invalid password attempt for {appKey}.");
													if (currentConfig.EnableLogging) LogManager.WriteLog("INVALID_PASSWORD", appKey, "Wrong master password entered.");
												}
											}
										}
									}
									else if (command == "TRUSTED_RUN" || command == "TRUSTED_RUN_SILENT")
									{
										bool isSilent = command == "TRUSTED_RUN_SILENT";
										var parts = request.Split('|', 3);
										if (parts.Length >= 3)
										{
											string targetPath = parts[1].Trim();
											string password = parts[2];
											var currentConfig = _appConfig;

											int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
											if (lockoutSec > 0)
											{
												if (pipeServer.IsConnected) await writer.WriteLineAsync($"LOCKED_OUT|{lockoutSec}");
												return;
											}

											if (isSilent && !currentConfig.AutoUnlockOnMatch)
											{
												if (pipeServer.IsConnected) await writer.WriteLineAsync("NO_MATCH");
												return;
											}

											bool isValid = false;
											try
											{
												byte[] encryptedBytes = Convert.FromBase64String(currentConfig.MasterPasswordHash);
												string decryptedPassword = CryptoHelper.UnprotectLocalData(encryptedBytes);
												isValid = (password == decryptedPassword);
											}
											catch { isValid = false; }

											if (isValid)
											{
												ResetLockoutState();
												_pendingTrustedRuns[targetPath] = DateTime.Now.AddSeconds(15);
												if (pipeServer.IsConnected) await writer.WriteLineAsync("SUCCESS");
												_logger.LogInformation($"Pre-auth granted for Trusted Run. Waiting for: {targetPath}");
											}
											else
											{
												if (isSilent)
												{
													if (pipeServer.IsConnected) await writer.WriteLineAsync("NO_MATCH");
												}
												else
												{
													string targetName = Path.GetFileName(targetPath);
													var (lockedOut, value) = RecordFailedAttempt(currentConfig, string.IsNullOrEmpty(targetName) ? "TRUSTED_RUN" : targetName);
													string reply = lockedOut
														? $"LOCKED_OUT|{value}"
														: (value > 0 ? $"INVALID|{value}" : "INVALID");

													if (pipeServer.IsConnected) await writer.WriteLineAsync(reply);
													_logger.LogWarning($"Invalid password attempt for Trusted Run: {targetPath}");
													if (currentConfig.EnableLogging) LogManager.WriteLog("INVALID_PASSWORD", string.IsNullOrEmpty(targetName) ? "TRUSTED_RUN" : targetName, "Wrong master password entered.");
												}
											}
										}
									}
									else if (command == "VERIFY_MASTER")
									{
										string password = request.Substring(separatorIndex + 1);
										var currentConfig = _appConfig;

										int lockoutSec = GetRemainingLockoutSeconds(currentConfig);
										if (lockoutSec > 0)
										{
											if (pipeServer.IsConnected) await writer.WriteLineAsync($"LOCKED_OUT|{lockoutSec}");
											return;
										}

										bool isValid = false;
										try
										{
											byte[] encryptedBytes = Convert.FromBase64String(currentConfig.MasterPasswordHash);
											string decryptedPassword = CryptoHelper.UnprotectLocalData(encryptedBytes);
											isValid = (password == decryptedPassword);
										}
										catch { isValid = false; }

										if (isValid)
										{
											ResetLockoutState();
											if (pipeServer.IsConnected) await writer.WriteLineAsync("SUCCESS");
										}
										else
										{
											var (lockedOut, value) = RecordFailedAttempt(currentConfig, "MANAGER_LOGIN");
											string reply = lockedOut
												? $"LOCKED_OUT|{value}"
												: (value > 0 ? $"INVALID|{value}" : "INVALID");

											if (pipeServer.IsConnected) await writer.WriteLineAsync(reply);
											_logger.LogWarning("Invalid password attempt for Manager login.");
											if (currentConfig.EnableLogging) LogManager.WriteLog("INVALID_PASSWORD", "MANAGER_LOGIN", "Wrong master password entered.");
										}
									}
									else if (command == "CANCEL")
									{
										var parts = request.Split('|');
										if (parts.Length >= 2)
										{
											string appKey = parts[1];
											_pendingApps.TryRemove(appKey, out _);
											_activePrompts.TryRemove(appKey, out _);

											bool isTerminalEcosystem = appKey == "windowsterminal" || appKey == "wt" || appKey == "powershell" || appKey == "cmd" || appKey == "pwsh" || appKey == "openconsole";
											if (isTerminalEcosystem)
											{
												_activePrompts.TryRemove("cmd", out _);
												_activePrompts.TryRemove("powershell", out _);
												_activePrompts.TryRemove("pwsh", out _);
												_activePrompts.TryRemove("windowsterminal", out _);
												_activePrompts.TryRemove("wt", out _);
												_activePrompts.TryRemove("openconsole", out _);
											}

											_logger.LogInformation($"Prompt cancelled by user. Lock cleared for: {appKey}");
										}
									}
									else if (command == "HIDE_FAILED")
									{
										var parts = request.Split('|');
										if (parts.Length >= 3 && int.TryParse(parts[2], out int targetPid) && targetPid > 0)
										{
											string appKey = parts[1].Trim().ToLowerInvariant();
											HandleWindowHideFailedFallback(appKey, targetPid);
										}
									}
								}
							}
						}
						catch (IOException ex)
						{
							if (!ex.Message.Contains("Pipe is broken", StringComparison.OrdinalIgnoreCase))
							{
								_logger.LogWarning($"UI client disconnected unexpectedly: {ex.Message}");
							}
						}
						catch (Exception ex)
						{
							_logger.LogError(ex, "UI client handler failed.");
						}
					}, stoppingToken);
				}
				catch (UnauthorizedAccessException uae)
				{
					_logger.LogError($"Command Server access denied: {uae.Message}");
					try { await Task.Delay(2000, stoppingToken); } catch { }
				}
				catch (OperationCanceledException) { break; }
				catch (Exception ex)
				{
					_logger.LogError($"Command Server connection error: {ex.GetType().Name} - {ex.Message}");
					try { await Task.Delay(2000, stoppingToken); } catch { }
				}
			}
		}

		private async Task StartConfigPipeServerAsync(CancellationToken stoppingToken)
		{
			var pipeSecurity = CreateCommonPipeSecurity();
			_logger.LogInformation("Config IPC Server is listening for Manager signals.");

			while (!stoppingToken.IsCancellationRequested)
			{
				try
				{
					var pipeServer = NamedPipeServerStreamAcl.Create(
						"SecureAppLocker_ConfigPipe",
						PipeDirection.InOut,
						NamedPipeServerStream.MaxAllowedServerInstances,
						PipeTransmissionMode.Byte,
						PipeOptions.Asynchronous,
						4096, 4096, pipeSecurity);

					await pipeServer.WaitForConnectionAsync(stoppingToken);

					_ = Task.Run(async () =>
					{
						try
						{
							using (pipeServer)
							using (var reader = new StreamReader(pipeServer))
							using (var writer = new StreamWriter(pipeServer) { AutoFlush = true })
							{
								var request = await reader.ReadLineAsync();
								if (string.IsNullOrEmpty(request)) return;

								int separatorIndex = request.IndexOf('|');
								if (separatorIndex > 0)
								{
									string command = request.Substring(0, separatorIndex);

									if (command == "UPDATE_CONFIG")
									{
										try
										{
											string json = request.Substring(separatorIndex + 1);
											_logger.LogInformation($"[DEBUG] IPC Server: Received UPDATE_CONFIG with JSON length {json.Length}");
											var config = System.Text.Json.JsonSerializer.Deserialize<LockerConfig>(json, ConfigManager.JsonOptions);
											if (config != null)
											{
												config.MaxFailedAttempts = Math.Clamp(config.MaxFailedAttempts, 3, 20);
												config.LockoutDurationMinutes = Math.Clamp(config.LockoutDurationMinutes, 1, 60);
												config.LockNowPolicy = StrictLockPolicy.Normalize(config.LockNowPolicy);
												config.SessionLockPolicy = StrictLockPolicy.Normalize(config.SessionLockPolicy);
												config.UsbRemovalPolicy = StrictLockPolicy.Normalize(config.UsbRemovalPolicy);
												config.LogRetentionDays = LogRetentionPolicy.Normalize(config.LogRetentionDays);
												SaveConfigLocalSuppressWatcher(config);
												Interlocked.Exchange(ref _appConfig, config);
												Interlocked.Exchange(ref _usbRecheckRequested, 1);
												ResetLockoutState();
												Interlocked.Increment(ref _configRevision);
												ApplyStrictPolicyTransition(config, StrictLockPolicy.KeepOpen, "CONFIG_UPDATE", "Configuration updated via IPC.");
												_ = Task.Run(() => RunLogRetentionCleanup(config));
												NotifyTrayStatusChanged();
												NotifyWindowGuardSync();
												_logger.LogInformation("Configuration updated securely via IPC.");
												if (pipeServer.IsConnected)
												{
													await writer.WriteLineAsync("SUCCESS");
												}
											}
										}
										catch (Exception ex)
										{
											_logger.LogError($"Failed to update config via IPC: {ex.Message}");
											if (pipeServer.IsConnected)
											{
												try { await writer.WriteLineAsync("ERROR"); } catch { }
											}
										}
									}
								}
							}
						}
						catch (IOException ex)
						{
							if (ex.Message.Contains("Pipe is broken", StringComparison.OrdinalIgnoreCase)) { }
							else _logger.LogWarning($"Manager client disconnected unexpectedly: {ex.Message}");
						}
						catch (Exception ex)
						{
							_logger.LogError(ex, "Manager client handler failed.");
						}
					}, stoppingToken);
				}
				catch (UnauthorizedAccessException uae)
				{
					_logger.LogError($"Config Server access denied: {uae.Message}");
					try { await Task.Delay(2000, stoppingToken); } catch { }
				}
				catch (OperationCanceledException) { break; }
				catch (Exception ex)
				{
					_logger.LogError($"Config Server connection error: {ex.GetType().Name} - {ex.Message}");
					try { await Task.Delay(2000, stoppingToken); } catch { }
				}
			}
		}

		private string BuildTrayStatusPayload()
		{
			var currentConfig = _appConfig;

			bool usbActive;
			string usbLabel;
			string usbFile;
			lock (_usbLock)
			{
				usbActive = _isUsbUnlocked;
				usbLabel = _activeUsbLabel;
				usbFile = _activeUsbKeyFile;
			}

			usbActive = usbActive && !string.IsNullOrEmpty(usbFile) && File.Exists(usbFile);

			long pausedUntilMs = 0;
			if (currentConfig.IsActive && currentConfig.PausedUntilUtc.HasValue && currentConfig.PausedUntilUtc.Value > DateTime.UtcNow)
			{
				pausedUntilMs = new DateTimeOffset(DateTime.SpecifyKind(currentConfig.PausedUntilUtc.Value, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
			}

			long globalUntilMs = 0;
			if (currentConfig.IsActive &&
				string.Equals(currentConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase) &&
				_authCache.TryGetValue("GLOBAL_UNLOCK", out DateTime globalExpiry) &&
				DateTime.Now < globalExpiry)
			{
				globalUntilMs = new DateTimeOffset(globalExpiry.ToUniversalTime()).ToUnixTimeMilliseconds();
			}

			string langCode = LocalizationManager.NormalizeCode(currentConfig.Language);
			string escapedLabel = Uri.EscapeDataString(usbActive ? usbLabel : string.Empty);

			bool hasActiveUnlocks = currentConfig.IsActive && _authCache.Values.Any(exp => exp > DateTime.Now);
			return $"ACTIVE={(currentConfig.IsActive ? "1" : "0")};PAUSED_UNTIL={pausedUntilMs};GLOBAL_UNTIL={globalUntilMs};USB={(usbActive ? "1" : "0")};USB_LABEL={escapedLabel};LANG={langCode};HAS_UNLOCKS={(hasActiveUnlocks ? "1" : "0")}";
		}

		private void NotifyTrayStatusChanged()
		{
			Interlocked.Exchange(ref _pendingTrayStatusMessage, $"TRAY_STATUS|{BuildTrayStatusPayload()}");
			EnsureTriggerSignalPumpRunning();
		}

		private void NotifyManagerPauseCleared()
		{
			_ = Task.Run(async () =>
			{
				try
				{
					using var pipeClient = new NamedPipeClientStream(".", "SecureAppLocker_ManagerPipe", PipeDirection.Out, PipeOptions.Asynchronous);
					await pipeClient.ConnectAsync(300);
					using var writer = new StreamWriter(pipeClient) { AutoFlush = true };
					await writer.WriteLineAsync("PAUSE_CLEARED");
				}
				catch (Exception ex)
				{
					_logger.LogDebug($"ManagerPipe PAUSE_CLEARED notification skipped: {ex.Message}");
				}
			});
		}

		private void NotifyWindowGuardSync()
		{
			Interlocked.Exchange(ref _pendingWindowGuardSync, 1);
			EnsureTriggerSignalPumpRunning();
		}

		private void NotifyWindowGuardLockNow()
		{
			Interlocked.Exchange(ref _pendingWindowGuardLockNow, 1);
			Interlocked.Exchange(ref _pendingWindowGuardSync, 0);
			EnsureTriggerSignalPumpRunning();
		}

		private void EnsureTriggerSignalPumpRunning()
		{
			if (Interlocked.CompareExchange(ref _signalPumpRunning, 1, 0) != 0)
				return;

			_ = Task.Run(async () =>
			{
				try
				{
					while (true)
					{
						bool didWork = false;

						string? trayMsg = Interlocked.Exchange(ref _pendingTrayStatusMessage, null);
						if (!string.IsNullOrEmpty(trayMsg))
						{
							didWork = true;
							await SendToTriggerPipeAsync(trayMsg, connectTimeoutMs: 800, maxRetries: 3, retryDelayMs: 100);
						}

						if (Interlocked.Exchange(ref _pendingWindowGuardLockNow, 0) == 1)
						{
							didWork = true;
							await SendToTriggerPipeAsync("WINDOW_GUARD_LOCK_NOW", connectTimeoutMs: 800, maxRetries: 3, retryDelayMs: 100);
						}
						else if (Interlocked.Exchange(ref _pendingWindowGuardSync, 0) == 1)
						{
							didWork = true;
							await SendToTriggerPipeAsync("WINDOW_GUARD_SYNC", connectTimeoutMs: 800, maxRetries: 3, retryDelayMs: 100);
						}

						if (!didWork)
						{
							Interlocked.Exchange(ref _signalPumpRunning, 0);
							if (_pendingTrayStatusMessage != null ||
								Volatile.Read(ref _pendingWindowGuardLockNow) == 1 ||
								Volatile.Read(ref _pendingWindowGuardSync) == 1)
							{
								if (Interlocked.CompareExchange(ref _signalPumpRunning, 1, 0) == 0)
									continue;
							}
							break;
						}
					}
				}
				catch (Exception ex)
				{
					Interlocked.Exchange(ref _signalPumpRunning, 0);
					_logger.LogWarning($"TriggerPipe signal pump failed: {ex.Message}");
				}
			});
		}

		private async Task<bool> SendToTriggerPipeAsync(string message, int connectTimeoutMs, int maxRetries, int retryDelayMs)
		{
			await _triggerPipeLock.WaitAsync();
			try
			{
				int sep = message.IndexOf('|');
				string signalTag = sep > 0 ? message.Substring(0, sep) : message;
				Exception? lastError = null;

				for (int attempt = 1; attempt <= maxRetries; attempt++)
				{
					try
					{
						using var pipeClient = new NamedPipeClientStream(".", "SecureAppLocker_TriggerPipe", PipeDirection.Out, PipeOptions.Asynchronous);
						await pipeClient.ConnectAsync(connectTimeoutMs);
						using var writer = new StreamWriter(pipeClient) { AutoFlush = true };
						await writer.WriteLineAsync(message);
						return true;
					}
					catch (Exception ex)
					{
						lastError = ex;
						if (attempt < maxRetries)
						{
							await Task.Delay(retryDelayMs);
						}
					}
				}

				_logger.LogWarning($"Failed to deliver TriggerPipe signal '{signalTag}' after {maxRetries} attempts: {lastError?.Message}");
				return false;
			}
			finally
			{
				_triggerPipeLock.Release();
			}
		}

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

		private string BuildWindowGuardPayload()
		{
			var currentConfig = _appConfig;

			bool usbActive;
			string usbFile;
			lock (_usbLock)
			{
				usbActive = _isUsbUnlocked;
				usbFile = _activeUsbKeyFile;
			}
			usbActive = usbActive && !string.IsNullOrEmpty(usbFile) && File.Exists(usbFile);

			long pausedUntilUtcMs = 0;
			if (currentConfig.IsActive && currentConfig.PausedUntilUtc.HasValue && currentConfig.PausedUntilUtc.Value > DateTime.UtcNow)
			{
				pausedUntilUtcMs = new DateTimeOffset(DateTime.SpecifyKind(currentConfig.PausedUntilUtc.Value, DateTimeKind.Utc)).ToUnixTimeMilliseconds();
			}
			bool isPaused = pausedUntilUtcMs > 0;

			long globalUntilMs = 0;
			var appUnlocks = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

			if (currentConfig.TimeoutMinutes > 0)
			{
				DateTime nowLocal = DateTime.Now;
				if (string.Equals(currentConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase) &&
					_authCache.TryGetValue("GLOBAL_UNLOCK", out DateTime gExp) &&
					gExp > nowLocal)
				{
					globalUntilMs = new DateTimeOffset(gExp.ToUniversalTime()).ToUnixTimeMilliseconds();
				}

				foreach (var kvp in _authCache)
				{
					if (kvp.Key.Equals("GLOBAL_UNLOCK", StringComparison.OrdinalIgnoreCase))
						continue;
					if (kvp.Value > nowLocal)
					{
						appUnlocks[kvp.Key] = new DateTimeOffset(kvp.Value.ToUniversalTime()).ToUnixTimeMilliseconds();
					}
				}
			}

			var rules = currentConfig.ProtectedApps
				.Where(a => a.IsEnabled && string.Equals(a.LockMode, "Window", StringComparison.OrdinalIgnoreCase))
				.Select(a => new WindowGuardRuleDto
				{
					AppKey = a.GetAppKey(),
					Name = a.Name,
					OriginalFileName = a.OriginalFileName,
					ProductName = a.ProductName,
					ExecutablePath = a.ExecutablePath,
					Aumid = a.Aumid,
					PackageFamilyName = a.GetEffectivePackageFamilyName(),
					IconPath = a.IconPath
				})
				.ToList();

			var dto = new WindowGuardConfigDto
			{
				ConfigRevision = Interlocked.Read(ref _configRevision),
				IsActive = currentConfig.IsActive,
				IsPaused = isPaused,
				PausedUntilUtcMs = pausedUntilUtcMs,
				IsUsbUnlocked = usbActive,
				UnlockMode = currentConfig.UnlockMode,
				TimeoutMinutes = currentConfig.TimeoutMinutes,
				ShowMaskedNotificationAlerts = currentConfig.ShowMaskedNotificationAlerts,
				GlobalUnlockUntilUtcMs = globalUntilMs,
				AppUnlocksUtcMs = appUnlocks,
				Rules = rules
			};

			return JsonSerializer.Serialize(dto, ConfigManager.JsonOptions);
		}

		private void HandleWindowHideFailedFallback(string appKey, int targetPid)
		{
			try
			{
				var currentConfig = _appConfig;
				if (!currentConfig.IsActive)
					return;

				if (currentConfig.PausedUntilUtc.HasValue && DateTime.UtcNow < currentConfig.PausedUntilUtc.Value)
					return;

				bool usbUnlocked = _isUsbUnlocked && !string.IsNullOrEmpty(_activeUsbKeyFile) && File.Exists(_activeUsbKeyFile);
				if (usbUnlocked)
					return;

				if (currentConfig.TimeoutMinutes > 0)
				{
					if (string.Equals(currentConfig.UnlockMode, "Global", StringComparison.OrdinalIgnoreCase) &&
						_authCache.TryGetValue("GLOBAL_UNLOCK", out DateTime gExp) && DateTime.Now < gExp)
						return;

					if (_authCache.TryGetValue(appKey, out DateTime aExp) && DateTime.Now < aExp)
						return;
				}

				var matchingRule = currentConfig.ProtectedApps.FirstOrDefault(a =>
					a.IsEnabled &&
					string.Equals(a.LockMode, "Window", StringComparison.OrdinalIgnoreCase) &&
					a.GetAppKey().Equals(appKey, StringComparison.OrdinalIgnoreCase));

				if (matchingRule == null)
					return;

				using var proc = Process.GetProcessById(targetPid);
				if (proc.HasExited || proc.SessionId == 0)
					return;

				string livePath = TryGetProcessImagePath(proc);
				bool processMatchesRule;

				if (matchingRule.IsStoreApp)
				{
					string livePfn = TryGetProcessPackageFamilyName(proc);
					processMatchesRule = !string.IsNullOrEmpty(livePfn) &&
						livePfn.Equals(matchingRule.GetEffectivePackageFamilyName(), StringComparison.OrdinalIgnoreCase);
				}
				else
				{
					string procFileName = !string.IsNullOrEmpty(livePath) ? Path.GetFileName(livePath) : (proc.ProcessName + ".exe");
					processMatchesRule =
						procFileName.Equals(matchingRule.Name, StringComparison.OrdinalIgnoreCase) ||
						(!string.IsNullOrWhiteSpace(matchingRule.OriginalFileName) && procFileName.Equals(matchingRule.OriginalFileName, StringComparison.OrdinalIgnoreCase));

					if (!processMatchesRule && !string.IsNullOrEmpty(livePath) && File.Exists(livePath))
					{
						try
						{
							var vi = FileVersionInfo.GetVersionInfo(livePath);
							processMatchesRule =
								(!string.IsNullOrWhiteSpace(matchingRule.OriginalFileName) && string.Equals(vi.OriginalFilename, matchingRule.OriginalFileName, StringComparison.OrdinalIgnoreCase)) ||
								(!string.IsNullOrWhiteSpace(matchingRule.ProductName) && string.Equals(vi.ProductName, matchingRule.ProductName, StringComparison.OrdinalIgnoreCase));
						}
						catch { }
					}
				}

				if (!processMatchesRule)
					return;

				_windowModePids.TryRemove(targetPid, out _);
				string targetPath = !string.IsNullOrEmpty(livePath) ? livePath : proc.ProcessName;

				proc.Kill();
				_logger.LogWarning($"UIPI hide fallback: terminated elevated process {proc.ProcessName} (PID: {targetPid}) for Window-mode rule '{appKey}'.");

				if (currentConfig.EnableLogging)
				{
					LogManager.WriteLog("KILLED_UIPI_FALLBACK", proc.ProcessName, $"Elevated window could not be hidden; Path: {targetPath}");
				}

				bool suppressPrompt = false;
				lock (_promptLock)
				{
					if (_activePrompts.TryGetValue(appKey, out DateTime exp) && DateTime.Now < exp)
						suppressPrompt = true;
				}

				if (!suppressPrompt)
				{
					TriggerPasswordUI(appKey, targetPath, matchingRule);
				}
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"HIDE_FAILED fallback error for {appKey} (PID {targetPid}): {ex.Message}");
			}
		}

		private async Task StartUiWatchdogAsync(CancellationToken token)
		{
			_logger.LogInformation("UI Companion Watchdog started (unconditional interactive session monitoring).");
			bool uiSeenInCurrentSession = false;
			int lastSessionId = -1;
			int missingCount = 0;
			int consecutiveLaunchAttempts = 0;

			while (!token.IsCancellationRequested)
			{
				try
				{
					int sessionId = WTSGetActiveConsoleSessionId();
					if (sessionId != lastSessionId)
					{
						lastSessionId = sessionId;
						uiSeenInCurrentSession = false;
						missingCount = 0;
						consecutiveLaunchAttempts = 0;
						_uiGuardHealthy = true;
					}

					if (sessionId <= 0 || _isSessionLocked)
					{
						_uiGuardHealthy = true;
						missingCount = 0;
						await Task.Delay(2000, token);
						continue;
					}

					var currentConfig = _appConfig;
					bool hasWindowRules = currentConfig.IsActive &&
						!(currentConfig.PausedUntilUtc.HasValue && DateTime.UtcNow < currentConfig.PausedUntilUtc.Value) &&
						currentConfig.ProtectedApps.Any(a => a.IsEnabled && string.Equals(a.LockMode, "Window", StringComparison.OrdinalIgnoreCase));

					bool uiRunning = false;
					var uiProcs = Process.GetProcessesByName("SecureAppLocker.UI");
					try
					{
						foreach (var up in uiProcs)
						{
							try
							{
								if (!up.HasExited && up.SessionId == sessionId)
								{
									uiRunning = true;
									break;
								}
							}
							catch { }
						}
					}
					finally
					{
						foreach (var up in uiProcs) up.Dispose();
					}

					if (uiRunning)
					{
						if (!_uiGuardHealthy || consecutiveLaunchAttempts > 0)
						{
							_logger.LogInformation("UI Companion recovered; syncing tray status and WindowGuard.");
							NotifyTrayStatusChanged();
							NotifyWindowGuardSync();
						}
						uiSeenInCurrentSession = true;
						missingCount = 0;
						consecutiveLaunchAttempts = 0;
						_uiGuardHealthy = true;
					}
					else
					{
						missingCount++;

						if ((DateTime.UtcNow - _lastUiLaunchAttemptUtc).TotalSeconds >= 4)
						{
							_lastUiLaunchAttemptUtc = DateTime.UtcNow;
							consecutiveLaunchAttempts++;

							bool preferTaskFallback = consecutiveLaunchAttempts >= 2 && (consecutiveLaunchAttempts % 2 == 0);
							bool launched = false;

							if (!preferTaskFallback)
							{
								launched = TryLaunchUiInSession((uint)sessionId);
								if (launched)
								{
									_logger.LogWarning($"UI Companion was not running in session {sessionId}; relaunched via CreateProcessAsUser.");
								}
							}

							if (!launched)
							{
								if (TryLaunchUiViaScheduledTask((uint)sessionId))
								{
									_logger.LogWarning($"UI Companion was not running in session {sessionId}; relaunched via interactive scheduled task fallback.");
								}
							}
						}

						if (hasWindowRules && ((uiSeenInCurrentSession && missingCount >= 3) || missingCount >= 10))
						{
							if (_uiGuardHealthy)
							{
								_uiGuardHealthy = false;
								_windowModePids.Clear();
								_logger.LogWarning("UI Companion unavailable; activating temporary Process-Kill safety fallback for Window-mode rules.");
								if (currentConfig.EnableLogging)
								{
									LogManager.WriteLog("WATCHDOG_FALLBACK", "SecureAppLocker.UI", "UI companion missing; falling back to process termination.");
								}
							}
						}
						else if (!hasWindowRules)
						{
							_uiGuardHealthy = true;
						}
					}
				}
				catch (OperationCanceledException)
				{
					break;
				}
				catch (Exception ex)
				{
					_logger.LogWarning($"UI Watchdog error: {ex.Message}");
				}

				await Task.Delay(2000, token);
			}
		}

		private string? FindUiExecutablePath()
		{
			string baseDir = AppContext.BaseDirectory;
			string[] candidates =
			{
				Path.Combine(baseDir, "SecureAppLocker.UI.exe"),
				Path.GetFullPath(Path.Combine(baseDir, "..", "SecureAppLocker.UI.exe"))
			};

			foreach (string candidate in candidates)
			{
				if (File.Exists(candidate))
					return candidate;
			}

			return null;
		}

		private string? TryGetSessionUserAccount(uint sessionId)
		{
			string userName = QueryWtsSessionString((int)sessionId, 5 /* WTSUserName */);
			if (string.IsNullOrWhiteSpace(userName))
				return null;

			string domainName = QueryWtsSessionString((int)sessionId, 7 /* WTSDomainName */);
			return string.IsNullOrWhiteSpace(domainName) ? userName : $"{domainName}\\{userName}";
		}

		private string QueryWtsSessionString(int sessionId, int wtsInfoClass)
		{
			IntPtr buffer = IntPtr.Zero;
			try
			{
				if (WTSQuerySessionInformationW(IntPtr.Zero, sessionId, wtsInfoClass, out buffer, out uint bytesReturned) &&
					buffer != IntPtr.Zero && bytesReturned > 0)
				{
					return System.Runtime.InteropServices.Marshal.PtrToStringUni(buffer)?.TrimEnd('\0') ?? string.Empty;
				}
			}
			catch
			{
			}
			finally
			{
				if (buffer != IntPtr.Zero)
					WTSFreeMemory(buffer);
			}

			return string.Empty;
		}

		private bool TryLaunchUiInSession(uint sessionId)
		{
			string? uiPath = FindUiExecutablePath();
			if (string.IsNullOrEmpty(uiPath))
			{
				_logger.LogWarning("UI Watchdog could not find SecureAppLocker.UI.exe.");
				return false;
			}

			IntPtr userToken = IntPtr.Zero;
			IntPtr primaryToken = IntPtr.Zero;
			IntPtr envBlock = IntPtr.Zero;

			try
			{
				if (!WTSQueryUserToken(sessionId, out userToken))
				{
					_logger.LogWarning($"WTSQueryUserToken failed for session {sessionId} (Win32={System.Runtime.InteropServices.Marshal.GetLastWin32Error()}).");
					return false;
				}

				if (!DuplicateTokenEx(userToken, MAXIMUM_ALLOWED, IntPtr.Zero, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, out primaryToken))
				{
					_logger.LogWarning($"DuplicateTokenEx failed for session {sessionId} (Win32={System.Runtime.InteropServices.Marshal.GetLastWin32Error()}).");
					return false;
				}

				if (!CreateEnvironmentBlock(out envBlock, primaryToken, false))
				{
					_logger.LogWarning($"CreateEnvironmentBlock failed for session {sessionId} (Win32={System.Runtime.InteropServices.Marshal.GetLastWin32Error()}).");
					envBlock = IntPtr.Zero;
				}

				var si = new STARTUPINFO
				{
					cb = System.Runtime.InteropServices.Marshal.SizeOf<STARTUPINFO>(),
					lpDesktop = @"winsta0\default"
				};

				uint creationFlags = NORMAL_PRIORITY_CLASS | (envBlock != IntPtr.Zero ? CREATE_UNICODE_ENVIRONMENT : 0);
				bool created = CreateProcessAsUserW(
					primaryToken,
					uiPath,
					$"\"{uiPath}\"",
					IntPtr.Zero,
					IntPtr.Zero,
					false,
					creationFlags,
					envBlock,
					Path.GetDirectoryName(uiPath),
					ref si,
					out PROCESS_INFORMATION pi);

				if (created)
				{
					if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
					if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
					return true;
				}

				_logger.LogWarning($"CreateProcessAsUserW failed for session {sessionId} (Win32={System.Runtime.InteropServices.Marshal.GetLastWin32Error()}).");
			}
			catch (Exception ex)
			{
				_logger.LogWarning($"Failed to launch UI in session {sessionId}: {ex.Message}");
			}
			finally
			{
				if (envBlock != IntPtr.Zero) DestroyEnvironmentBlock(envBlock);
				if (primaryToken != IntPtr.Zero) CloseHandle(primaryToken);
				if (userToken != IntPtr.Zero) CloseHandle(userToken);
			}

			return false;
		}

		private bool TryLaunchUiViaScheduledTask(uint sessionId)
		{
			string? uiPath = FindUiExecutablePath();
			if (string.IsNullOrEmpty(uiPath))
				return false;

			string? account = TryGetSessionUserAccount(sessionId);
			if (string.IsNullOrWhiteSpace(account))
			{
				_logger.LogWarning($"Scheduled task fallback skipped: could not resolve user account for session {sessionId}.");
				return false;
			}

			const string taskName = "SecureAppLocker_UI_Recover";
			string schtasksPath = Path.Combine(Environment.SystemDirectory, "schtasks.exe");

			try
			{
				var (createExit, createErr) = RunHiddenCommand(
					schtasksPath,
					$"/Create /F /TN \"{taskName}\" /SC ONLOGON /RU \"{account}\" /IT /RL LIMITED /TR \"\\\"{uiPath}\\\"\"",
					5000);

				if (createExit != 0)
				{
					_logger.LogWarning($"schtasks /Create failed (exit={createExit}): {createErr}");
					return false;
				}

				var (runExit, runErr) = RunHiddenCommand(schtasksPath, $"/Run /TN \"{taskName}\"", 5000);
				if (runExit != 0)
				{
					_logger.LogWarning($"schtasks /Run failed (exit={runExit}): {runErr}");
					return false;
				}

				Thread.Sleep(500);
				return true;
			}
			catch (Exception ex)
			{
				_logger.LogWarning($"Scheduled task UI recovery failed: {ex.Message}");
				return false;
			}
			finally
			{
				try
				{
					RunHiddenCommand(schtasksPath, $"/Delete /F /TN \"{taskName}\"", 3000);
				}
				catch
				{
				}
			}
		}

		private static (int ExitCode, string ErrorText) RunHiddenCommand(string fileName, string arguments, int timeoutMs)
		{
			using var proc = new Process
			{
				StartInfo = new ProcessStartInfo
				{
					FileName = fileName,
					Arguments = arguments,
					UseShellExecute = false,
					CreateNoWindow = true,
					RedirectStandardOutput = true,
					RedirectStandardError = true
				}
			};

			proc.Start();
			string stdErr = proc.StandardError.ReadToEnd();
			if (!proc.WaitForExit(timeoutMs))
			{
				try { proc.Kill(); } catch { }
				return (-1, "Timed out");
			}

			return (proc.ExitCode, stdErr.Trim());
		}

		private sealed class LockoutState
		{
			public int FailedAttempts { get; set; }
			public DateTime? LockoutUntilUtc { get; set; }
		}

		private void LoadLockoutState()
		{
			lock (_lockoutLock)
			{
				try
				{
					string path = ConfigManager.GetLockoutFilePath();
					if (!File.Exists(path))
						return;

					string json = File.ReadAllText(path);
					var state = JsonSerializer.Deserialize<LockoutState>(json, ConfigManager.JsonOptions);
					if (state == null)
						return;

					if (state.LockoutUntilUtc.HasValue)
					{
						DateTime utcUntil = DateTime.SpecifyKind(state.LockoutUntilUtc.Value, DateTimeKind.Utc);
						if (utcUntil > DateTime.UtcNow)
						{
							_lockoutUntilUtc = utcUntil;
							_failedAttempts = 0;
						}
						else
						{
							_lockoutUntilUtc = null;
							_failedAttempts = 0;
							SaveLockoutStateLocked();
						}
					}
					else
					{
						_failedAttempts = Math.Max(0, state.FailedAttempts);
					}
				}
				catch (Exception ex)
				{
					_logger.LogDebug($"Failed to load lockout state: {ex.Message}");
				}
			}
		}

		private void SaveLockoutStateLocked()
		{
			try
			{
				string path = ConfigManager.GetLockoutFilePath();
				if (_failedAttempts == 0 && !_lockoutUntilUtc.HasValue)
				{
					if (File.Exists(path))
						File.Delete(path);
					return;
				}

				var state = new LockoutState
				{
					FailedAttempts = _failedAttempts,
					LockoutUntilUtc = _lockoutUntilUtc
				};

				string json = JsonSerializer.Serialize(state, ConfigManager.JsonOptions);
				string tempPath = path + ".tmp";
				File.WriteAllText(tempPath, json);
				File.Move(tempPath, path, overwrite: true);
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"Failed to save lockout state: {ex.Message}");
			}
		}

		private int GetRemainingLockoutSeconds(LockerConfig config)
		{
			if (!config.EnableFailedAttemptLockout)
				return 0;

			lock (_lockoutLock)
			{
				if (!_lockoutUntilUtc.HasValue)
					return 0;

				TimeSpan remaining = _lockoutUntilUtc.Value - DateTime.UtcNow;
				if (remaining > TimeSpan.Zero)
					return (int)Math.Ceiling(remaining.TotalSeconds);

				_lockoutUntilUtc = null;
				_failedAttempts = 0;
				SaveLockoutStateLocked();
				return 0;
			}
		}

		private (bool LockedOut, int Value) RecordFailedAttempt(LockerConfig config, string context)
		{
			if (!config.EnableFailedAttemptLockout)
				return (false, -1);

			lock (_lockoutLock)
			{
				if (_lockoutUntilUtc.HasValue)
				{
					TimeSpan existing = _lockoutUntilUtc.Value - DateTime.UtcNow;
					if (existing > TimeSpan.Zero)
						return (true, (int)Math.Ceiling(existing.TotalSeconds));

					_lockoutUntilUtc = null;
					_failedAttempts = 0;
				}

				int maxAttempts = Math.Clamp(config.MaxFailedAttempts, 3, 20);
				int durationMinutes = Math.Clamp(config.LockoutDurationMinutes, 1, 60);

				_failedAttempts++;

				if (_failedAttempts >= maxAttempts)
				{
					_lockoutUntilUtc = DateTime.UtcNow.AddMinutes(durationMinutes);
					_failedAttempts = 0;
					SaveLockoutStateLocked();

					_logger.LogWarning($"Lockout triggered for {durationMinutes}m after {maxAttempts} failed attempts ({context}).");
					if (config.EnableLogging)
					{
						LogManager.WriteLog("LOCKOUT", context, $"Locked out for {durationMinutes}m after {maxAttempts} failed attempts.");
					}

					return (true, durationMinutes * 60);
				}

				SaveLockoutStateLocked();
				return (false, maxAttempts - _failedAttempts);
			}
		}

		private void ResetLockoutState()
		{
			lock (_lockoutLock)
			{
				if (_failedAttempts == 0 && !_lockoutUntilUtc.HasValue)
					return;

				_failedAttempts = 0;
				_lockoutUntilUtc = null;
				SaveLockoutStateLocked();
			}
		}

		private static string GetIconPathsFilePath()
		{
			string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
			return Path.Combine(programData, "SecureAppLocker", "icon-paths.json");
		}

		private void LoadIconPathsCache()
		{
			lock (_iconPathsLock)
			{
				try
				{
					string path = GetIconPathsFilePath();
					if (!File.Exists(path))
						return;

					string json = File.ReadAllText(path);
					var map = JsonSerializer.Deserialize<Dictionary<string, string>>(json, ConfigManager.JsonOptions);
					if (map == null)
						return;

					foreach (var kvp in map)
					{
						if (!string.IsNullOrWhiteSpace(kvp.Key) && !string.IsNullOrWhiteSpace(kvp.Value))
						{
							_iconPathsCache[kvp.Key] = kvp.Value;
						}
					}
				}
				catch (Exception ex)
				{
					_logger.LogDebug($"Failed to load icon paths cache: {ex.Message}");
				}
			}
		}

		private void RecordIconPath(string filePath)
		{
			try
			{
				if (string.IsNullOrWhiteSpace(filePath) ||
					!filePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
					!Path.IsPathRooted(filePath))
				{
					return;
				}

				string fileName = Path.GetFileName(filePath);
				if (string.IsNullOrWhiteSpace(fileName))
					return;

				if (_iconPathsCache.TryGetValue(fileName, out string? existing) &&
					string.Equals(existing, filePath, StringComparison.OrdinalIgnoreCase))
				{
					return;
				}

				_iconPathsCache[fileName] = filePath;

				_ = Task.Run(() =>
				{
					lock (_iconPathsLock)
					{
						try
						{
							string cacheFile = GetIconPathsFilePath();
							string? dir = Path.GetDirectoryName(cacheFile);
							if (!string.IsNullOrEmpty(dir))
								Directory.CreateDirectory(dir);

							var snapshot = new Dictionary<string, string>(_iconPathsCache, StringComparer.OrdinalIgnoreCase);
							string json = JsonSerializer.Serialize(snapshot, ConfigManager.JsonOptions);
							string tempPath = cacheFile + ".tmp";
							File.WriteAllText(tempPath, json);
							File.Move(tempPath, cacheFile, overwrite: true);
						}
						catch (Exception ex)
						{
							_logger.LogDebug($"Failed to persist icon paths cache: {ex.Message}");
						}
					}
				});
			}
			catch
			{
			}
		}

		private ProcessFileMeta GetCachedProcessMetadata(string filePath)
		{
			long writeTicks = 0;
			long fileLength = -1;
			bool hasFileInfo = false;

			try
			{
				var fi = new FileInfo(filePath);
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
				_processMetaCache.TryGetValue(filePath, out var cached) &&
				cached.LastWriteTicksUtc == writeTicks &&
				cached.FileLength == fileLength)
			{
				return cached;
			}

			string fileName = Path.GetFileName(filePath);
			string originalName = string.Empty;
			string productName = string.Empty;

			try
			{
				if (hasFileInfo)
				{
					var vi = FileVersionInfo.GetVersionInfo(filePath);
					originalName = vi.OriginalFilename ?? string.Empty;
					productName = vi.ProductName ?? string.Empty;
				}
			}
			catch
			{
			}

			if (string.IsNullOrWhiteSpace(originalName) && string.IsNullOrWhiteSpace(productName))
			{
				originalName = fileName;
			}

			var meta = new ProcessFileMeta(fileName, originalName, productName, writeTicks, fileLength);
			if (hasFileInfo)
			{
				if (_processMetaCache.Count > 2048)
				{
					_processMetaCache.Clear();
				}
				_processMetaCache[filePath] = meta;
			}
			return meta;
		}

		private static string TryGetProcessImagePath(Process p)
		{
			IntPtr hProcess = OpenProcess(ProcessQueryLimitedInformation, false, p.Id);
			if (hProcess == IntPtr.Zero)
				return string.Empty;

			try
			{
				var sb = new System.Text.StringBuilder(1024);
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

		private async Task StartLogRetentionWatcherAsync(CancellationToken token)
		{
			while (!token.IsCancellationRequested)
			{
				try
				{
					await Task.Delay(TimeSpan.FromHours(6), token);
					RunLogRetentionCleanup(_appConfig);
				}
				catch (OperationCanceledException)
				{
					break;
				}
				catch (Exception ex)
				{
					_logger.LogDebug($"Periodic log retention cleanup error: {ex.Message}");
				}
			}
		}

		private void RunLogRetentionCleanup(LockerConfig config)
		{
			try
			{
				int days = LogRetentionPolicy.Normalize(config.LogRetentionDays);
				if (days <= 0)
					return;

				int removed = LogManager.PruneOldEntries(days);
				if (removed > 0)
				{
					_logger.LogInformation($"Activity log retention cleanup removed {removed} entries older than {days} days.");
				}
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"Log retention cleanup failed: {ex.Message}");
			}
		}

		private static string TryGetProcessPackageFamilyName(Process p)
		{
			IntPtr hProcess = OpenProcess(ProcessQueryLimitedInformation, false, p.Id);
			if (hProcess == IntPtr.Zero)
				return string.Empty;

			try
			{
				uint length = 0;
				int rc = GetPackageFamilyName(hProcess, ref length, null);
				if (rc != 122 || length <= 1)
					return string.Empty;

				var sb = new System.Text.StringBuilder((int)length);
				if (GetPackageFamilyName(hProcess, ref length, sb) == 0 && sb.Length > 0)
					return sb.ToString();
			}
			finally
			{
				CloseHandle(hProcess);
			}

			return string.Empty;
		}
	}
}