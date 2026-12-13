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

		private readonly ILogger<Worker> _logger;
		private FileSystemWatcher? _configWatcher;

		private readonly ConcurrentDictionary<string, DateTime> _authCache;
		private readonly ConcurrentDictionary<string, AppInfo> _pendingApps;
		private readonly ConcurrentDictionary<string, DateTime> _activePrompts;
		private readonly ConcurrentDictionary<int, byte> _knownPids;
		private readonly ConcurrentDictionary<int, string> _approvedPids;
		private readonly ConcurrentDictionary<int, bool> _safePids;
		
		private readonly ConcurrentDictionary<string, DateTime> _pendingTrustedRuns;
		
		private readonly object _promptLock = new object();
		private readonly object _usbLock = new object();
		private readonly object _lockoutLock = new object();
		private readonly object _iconPathsLock = new object();
		private readonly ConcurrentDictionary<string, string> _iconPathsCache = new ConcurrentDictionary<string, string>(StringComparer.OrdinalIgnoreCase);
		private int _failedAttempts = 0;
		private DateTime? _lockoutUntilUtc = null;
		private volatile bool _isUsbUnlocked = false;
		private string _activeUsbKeyFile = string.Empty;
		private string _activeUsbLabel = string.Empty;
		private int _usbRecheckRequested = 1;

		private LockerConfig _appConfig = new LockerConfig();

		public Worker(ILogger<Worker> logger)
		{
			_logger = logger;
			_authCache = new ConcurrentDictionary<string, DateTime>();
			_pendingApps = new ConcurrentDictionary<string, AppInfo>();
			_activePrompts = new ConcurrentDictionary<string, DateTime>();
			_knownPids = new ConcurrentDictionary<int, byte>();
			_approvedPids = new ConcurrentDictionary<int, string>();
			_safePids = new ConcurrentDictionary<int, bool>();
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
				Interlocked.Exchange(ref _appConfig, newConfig);
				Interlocked.Exchange(ref _usbRecheckRequested, 1);
				NotifyTrayStatusChanged();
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
				_logger.LogInformation("Config modification detected. Hot-reloading...");
				Thread.Sleep(300); // Give file time to close
				LoadDynamicConfiguration();
			};

			_configWatcher.Changed += onConfigChanged;
			_configWatcher.Created += onConfigChanged;
			
			_configWatcher.Renamed += (s, e) =>
			{
				_logger.LogInformation("Config file renamed. Hot-reloading...");
				Thread.Sleep(300);
				LoadDynamicConfiguration();
			};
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
			LoadLockoutState();
			LoadIconPathsCache();
			SetupConfigWatcher();

			// 0. Start WTS Session Lock Watcher
			_ = Task.Run(() => StartSessionLockWatcherAsync(stoppingToken), stoppingToken);
			_ = Task.Run(() => StartUsbKeyWatcherAsync(stoppingToken), stoppingToken);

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
								if (sessionFlags == 1 /* WTS_SESSIONSTATE_LOCK */)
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

				if (isLocked && !wasLocked)
				{
					_logger.LogInformation("Windows Session Locked (WTS Polling). Invalidating all credential caches...");
					_authCache.Clear();
					_approvedPids.Clear();
					NotifyTrayStatusChanged();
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

			_authCache.Clear();
			_approvedPids.Clear();
			NotifyTrayStatusChanged();
			_logger.LogInformation($"{reason} All unlock caches cleared.");
			if (config.EnableLogging)
			{
				LogManager.WriteLog("USB_LOCK", string.IsNullOrEmpty(prevLabel) ? "ALL" : prevLabel, reason);
			}
		}

		public override Task StopAsync(CancellationToken cancellationToken)
		{
			_configWatcher?.Dispose();
			_logger.LogInformation("Locker Service stopped securely.");
			return base.StopAsync(cancellationToken);
		}

		private async Task StartProcessWatcherAsync(CancellationToken token)
		{
			_logger.LogInformation("Hybrid Process Watcher started.");

			while (!token.IsCancellationRequested)
			{
				HashSet<int> currentTickPids = new HashSet<int>();
				var currentConfig = _appConfig;

				if (currentConfig.PausedUntilUtc.HasValue && DateTime.UtcNow >= currentConfig.PausedUntilUtc.Value)
				{
					currentConfig.PausedUntilUtc = null;
					try
					{
						ConfigManager.SaveConfigLocal(currentConfig);
					}
					catch (Exception ex)
					{
						_logger.LogDebug($"Failed to persist auto-rearm state: {ex.Message}");
					}

					if (currentConfig.IsActive)
					{
						_authCache.Clear();
						_approvedPids.Clear();
						_safePids.Clear();
						NotifyTrayStatusChanged();
						NotifyManagerPauseCleared();
						_logger.LogInformation("Timed pause expired. Protection automatically resumed.");
						if (currentConfig.EnableLogging)
						{
							LogManager.WriteLog("AUTO_REARM", "ALL", "Timed pause expired; protection resumed.");
						}
					}
				}

				bool isTimedPaused = currentConfig.PausedUntilUtc.HasValue && DateTime.UtcNow < currentConfig.PausedUntilUtc.Value;

				if (currentConfig.IsActive && !isTimedPaused && currentConfig.ProtectedApps.Count > 0)
				{
					var activeApps = currentConfig.ProtectedApps.Where(a => a.IsEnabled).ToList();
					var allProcs = Process.GetProcesses();

					foreach (var p in allProcs)
					{
						currentTickPids.Add(p.Id);

						if (_safePids.ContainsKey(p.Id) || _knownPids.ContainsKey(p.Id))
							continue;

						string procPath = string.Empty;
						try { procPath = p.MainModule?.FileName ?? string.Empty; } catch { }

						if (!string.IsNullOrEmpty(procPath) && _pendingTrustedRuns.ContainsKey(procPath))
						{
							if (_pendingTrustedRuns.TryGetValue(procPath, out DateTime exp) && DateTime.Now < exp)
							{
								_approvedPids.TryAdd(p.Id, "TRUSTED_RUN_ROOT");
								_safePids.TryAdd(p.Id, true);
								_pendingTrustedRuns.TryRemove(procPath, out _);
								
								_logger.LogInformation($"Trusted Run started and granted full parent immunity: {procPath} (PID: {p.Id})");
								continue;
							}
							else
							{
								_pendingTrustedRuns.TryRemove(procPath, out _);
							}
						}

						bool inheritsImmunity = false;
						int parentId = GetParentProcessId(p);
						
						if (parentId > 0 && _approvedPids.TryGetValue(parentId, out string parentAppKey))
						{
							if (parentAppKey == "TRUSTED_RUN_ROOT" || parentAppKey == "TRUSTED_CHILD")
							{
								_approvedPids.TryAdd(p.Id, "TRUSTED_CHILD");
								_safePids.TryAdd(p.Id, true);
								inheritsImmunity = true;
							}
						}

						if (inheritsImmunity) continue;

						bool isTarget = false;
						string matchedAppKey = string.Empty;
						string matchedProcName = p.ProcessName;

						var directMatch = activeApps.FirstOrDefault(a =>
							p.ProcessName.Equals(System.IO.Path.GetFileNameWithoutExtension(a.Name), StringComparison.OrdinalIgnoreCase));

						if (directMatch != null)
						{
							isTarget = true;
							matchedAppKey = System.IO.Path.GetFileNameWithoutExtension(directMatch.Name).ToLowerInvariant();
						}
						else
						{
							try
							{
								var module = p.MainModule;
								if (module != null)
								{
									string filePath = module.FileName;
									string fileName = System.IO.Path.GetFileName(filePath);
									var vi = module.FileVersionInfo;

									string originalName = vi.OriginalFilename ?? string.Empty;
									string productName = vi.ProductName ?? string.Empty;

									if (string.IsNullOrWhiteSpace(originalName) && string.IsNullOrWhiteSpace(productName))
									{
										originalName = fileName;
									}

									var metaMatch = activeApps.FirstOrDefault(a =>
										(!string.IsNullOrWhiteSpace(a.OriginalFileName) && originalName.Equals(a.OriginalFileName, StringComparison.OrdinalIgnoreCase)) ||
										(!string.IsNullOrWhiteSpace(a.ProductName) && productName.Equals(a.ProductName, StringComparison.OrdinalIgnoreCase)) ||
										(!string.IsNullOrWhiteSpace(a.Name) && fileName.Equals(a.Name, StringComparison.OrdinalIgnoreCase))
									);

									if (metaMatch != null)
									{
										isTarget = true;
										matchedAppKey = System.IO.Path.GetFileNameWithoutExtension(metaMatch.Name).ToLowerInvariant();
									}
								}
							}
							catch { }
						}

						if (isTarget)
						{
							_knownPids.TryAdd(p.Id, 1);
							HandleDetectedProcess(p, matchedAppKey, matchedProcName);
						}
						else
						{
							_safePids.TryAdd(p.Id, true);
						}
					}

					foreach (var p in allProcs) { p.Dispose(); }
				}

				foreach (var pid in _knownPids.Keys.ToList())
				{
					if (!currentTickPids.Contains(pid))
					{
						_knownPids.TryRemove(pid, out _);
						_approvedPids.TryRemove(pid, out _);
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

				int delay = currentConfig.PollingIntervalMs >= 50 ? currentConfig.PollingIntervalMs : 300;
				await Task.Delay(delay, token);
			}
		}

		private int GetParentProcessId(Process p)
		{
			try
			{
				PROCESS_BASIC_INFORMATION pbi = new PROCESS_BASIC_INFORMATION();
				int status = NtQueryInformationProcess(p.Handle, 0, ref pbi, System.Runtime.InteropServices.Marshal.SizeOf(pbi), out int returnLength);
				if (status == 0)
				{
					return pbi.InheritedFromUniqueProcessId.ToInt32();
				}
			}
			catch 
			{ 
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

		private void HandleDetectedProcess(Process p, string appKey, string procName)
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
						else
						{
							// --- 2. OS CORE PARENT BYPASS ---
							using (var parentProcess = Process.GetProcessById(parentId))
							{
								parentName = parentProcess.ProcessName;
                                string pNameLower = parentName.ToLowerInvariant();

								if (pNameLower == "svchost" || pNameLower == "services" || pNameLower == "taskhostw" || pNameLower == "sihost" || pNameLower == "net")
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

				TriggerPasswordUI(appKey, targetPath);
			}
			catch (Exception ex)
			{
				_logger.LogDebug($"Failed to inspect or kill process {procName} (PID: {p.Id}): {ex.Message}");
			}
		}

		private void TriggerPasswordUI(string appKey, string targetPath)
		{
			// Mark the password prompt as triggered
			_activePrompts[appKey] = DateTime.Now.AddMinutes(2);
			_pendingApps[appKey] = new AppInfo { FilePath = targetPath };

			Task.Run(async () =>
			{
				int maxRetries = 3;
				int currentRetry = 0;
				bool success = false;
				string message = $"TRIGGER|{appKey}|{targetPath}";

				while (currentRetry < maxRetries && !success)
				{
					using (var pipeClient = new NamedPipeClientStream(".", "SecureAppLocker_TriggerPipe", PipeDirection.Out, PipeOptions.Asynchronous))
					{
						try
						{
							await pipeClient.ConnectAsync(1500);

							using (var writer = new StreamWriter(pipeClient))
							{
								writer.AutoFlush = true;
								await writer.WriteLineAsync(message);
								success = true; 
								_logger.LogInformation($"UI triggered successfully via Named Pipe for {appKey}.");
							}
						}
						catch (TimeoutException)
						{
							currentRetry++;
							_logger.LogInformation($"UI companion not responding (Timeout). Retry {currentRetry}/{maxRetries}...");
							await Task.Delay(500); // Short delay before the next attempt
						}
						catch (Exception ex)
						{
							currentRetry++;
							_logger.LogError($"Failed to contact UI companion via pipe: {ex.Message}. Retry {currentRetry}/{maxRetries}...");
							await Task.Delay(500);
						}
					}
				}

				if (!success)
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

								if (request == "LOCK_NOW")
								{
									var currentConfig = _appConfig;
									if (currentConfig.PausedUntilUtc.HasValue)
									{
										currentConfig.PausedUntilUtc = null;
										try
										{
											ConfigManager.SaveConfigLocal(currentConfig);
										}
										catch (Exception ex)
										{
											_logger.LogDebug($"Failed to persist lock-now state: {ex.Message}");
										}
									}

									_authCache.Clear();
									_approvedPids.Clear();
									_safePids.Clear();
									NotifyTrayStatusChanged();
									NotifyManagerPauseCleared();
									_logger.LogInformation("Manual Lock Now triggered from tray.");
									if (currentConfig.EnableLogging)
									{
										LogManager.WriteLog("LOCK_NOW", "ALL", "Protection manually re-armed from tray.");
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
												ConfigManager.SaveConfigLocal(config);
												Interlocked.Exchange(ref _appConfig, config);
												Interlocked.Exchange(ref _usbRecheckRequested, 1);
												ResetLockoutState();
												_authCache.Clear();
												_approvedPids.Clear();
												_safePids.Clear();
												NotifyTrayStatusChanged();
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

			return $"ACTIVE={(currentConfig.IsActive ? "1" : "0")};PAUSED_UNTIL={pausedUntilMs};GLOBAL_UNTIL={globalUntilMs};USB={(usbActive ? "1" : "0")};USB_LABEL={escapedLabel};LANG={langCode}";
		}

		private void NotifyTrayStatusChanged()
		{
			string message = $"TRAY_STATUS|{BuildTrayStatusPayload()}";

			_ = Task.Run(async () =>
			{
				try
				{
					using var pipeClient = new NamedPipeClientStream(".", "SecureAppLocker_TriggerPipe", PipeDirection.Out, PipeOptions.Asynchronous);
					await pipeClient.ConnectAsync(500);
					using var writer = new StreamWriter(pipeClient) { AutoFlush = true };
					await writer.WriteLineAsync(message);
				}
				catch
				{
				}
			});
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
				catch
				{
				}
			});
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

		private static string TryGetProcessImagePath(Process p)
		{
			IntPtr hProcess = OpenProcess(ProcessQueryLimitedInformation, false, p.Id);
			if (hProcess != IntPtr.Zero)
			{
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
			}

			try
			{
				return p.MainModule?.FileName ?? string.Empty;
			}
			catch
			{
				return string.Empty;
			}
		}
	}
}