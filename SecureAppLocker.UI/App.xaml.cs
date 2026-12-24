using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.UI.Xaml;

namespace SecureAppLocker.UI
{
	public partial class App : Application
	{
		private MainWindow? _mainWindow;
		private TrayIconManager? _trayIconManager;
		private WindowGuardManager? _windowGuardManager;
		private Mutex? _persistentInstanceMutex;

		public App()
		{
			this.InitializeComponent();
			this.UnhandledException += App_UnhandledException;
			AppDomain.CurrentDomain.ProcessExit += (_, _) =>
			{
				_windowGuardManager?.Dispose();
				_trayIconManager?.Dispose();
				try { _persistentInstanceMutex?.ReleaseMutex(); } catch { }
				_persistentInstanceMutex?.Dispose();
			};
		}

		protected override void OnLaunched(LaunchActivatedEventArgs args)
		{
			base.OnLaunched(args);

			string[] cmdArgs = Environment.GetCommandLineArgs();
			bool isManualRun = cmdArgs.Any(a => a.Equals("--trusted-run", StringComparison.OrdinalIgnoreCase));

			if (!isManualRun)
			{
				_persistentInstanceMutex = new Mutex(true, @"Local\SecureAppLocker_UI_Persistent", out bool createdNew);
				if (!createdNew)
				{
					_persistentInstanceMutex.Dispose();
					_persistentInstanceMutex = null;
					Environment.Exit(0);
					return;
				}
			}

			var dispatcherQueue = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();

			_mainWindow = new MainWindow();
			_mainWindow.Activate();

			if (!isManualRun)
			{
				_mainWindow.IsPersistentInstance = true;
				_mainWindow.AppWindow.Hide();

				_trayIconManager = new TrayIconManager(dispatcherQueue);
				_windowGuardManager = new WindowGuardManager(dispatcherQueue);

				_mainWindow.WindowModeUnlocked += appKey =>
				{
					_trayIconManager?.ResetMaskedNotificationCount(appKey);
					_windowGuardManager?.OnAppUnlocked(appKey);
				};
				_mainWindow.WindowModeCancelled += appKey => _windowGuardManager?.OnPromptCancelled(appKey);

				_windowGuardManager.WindowUnlockRequested += (appKey, displayName, exePath) =>
				{
					ShowWindowModePrompt(appKey, displayName, exePath);
				};

				_windowGuardManager.MaskedNotificationRequested += (appKey, displayName, exePath) =>
				{
					_trayIconManager?.ShowMaskedNotification(appKey, displayName, exePath);
				};

				_trayIconManager.MaskedNotificationClicked += (appKey, displayName, exePath) =>
				{
					_trayIconManager?.ResetMaskedNotificationCount(appKey);
					ShowWindowModePrompt(appKey, displayName, exePath);
				};

				Task.Run(() => StartPersistentListenerAsync(dispatcherQueue));
			}
			else
			{
				// Mark as a single-use manual run instance
				_mainWindow.IsPersistentInstance = false;
				_mainWindow.ShowAndFocus();
			}
		}

		private void ShowWindowModePrompt(string appKey, string displayName, string exePath)
		{
			if (_mainWindow == null)
			{
				_mainWindow = new MainWindow { IsPersistentInstance = true };
				_mainWindow.WindowModeUnlocked += k => _windowGuardManager?.OnAppUnlocked(k);
				_mainWindow.WindowModeCancelled += k => _windowGuardManager?.OnPromptCancelled(k);
			}

			string aumid = string.Empty;
			string iconPath = string.Empty;
			if (_windowGuardManager != null &&
				_windowGuardManager.TryGetAppInfo(appKey, out _, out _, out string resolvedAumid, out string resolvedIcon))
			{
				aumid = resolvedAumid;
				iconPath = resolvedIcon;
			}

			_mainWindow.UpdatePrompt(appKey, displayName, exePath, isWindowMode: true, aumid: aumid, iconPath: iconPath);
			_mainWindow.ShowAndFocus();
		}

		private static PipeSecurity CreateTriggerPipeSecurity()
		{
			var pipeSecurity = new PipeSecurity();
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
				PipeAccessRights.FullControl,
				AccessControlType.Deny));

			SecurityIdentifier? currentUserSid = WindowsIdentity.GetCurrent().User;
			if (currentUserSid != null)
			{
				pipeSecurity.AddAccessRule(new PipeAccessRule(
					currentUserSid,
					PipeAccessRights.FullControl,
					AccessControlType.Allow));
			}

			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
				PipeAccessRights.ReadWrite,
				AccessControlType.Allow));
			pipeSecurity.AddAccessRule(new PipeAccessRule(
				new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
				PipeAccessRights.FullControl,
				AccessControlType.Allow));

			return pipeSecurity;
		}

		private async Task StartPersistentListenerAsync(Microsoft.UI.Dispatching.DispatcherQueue dispatcherQueue)
		{
			var pipeSecurity = CreateTriggerPipeSecurity();
			NamedPipeServerStream? server = null;

			while (true)
			{
				try
				{
					server ??= NamedPipeServerStreamAcl.Create(
						"SecureAppLocker_TriggerPipe",
						PipeDirection.In,
						1,
						PipeTransmissionMode.Byte,
						PipeOptions.Asynchronous,
						4096, 4096, pipeSecurity);

					await server.WaitForConnectionAsync();

					string? message = null;
					try
					{
						using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
						using var reader = new StreamReader(server, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 1024, leaveOpen: true);
						message = await reader.ReadLineAsync(readCts.Token);
					}
					catch (OperationCanceledException)
					{
						LogUiError("TriggerPipe read timed out; resetting pipe handle.");
						server.Dispose();
						server = null;
					}
					finally
					{
						if (server != null)
						{
							try
							{
								if (server.IsConnected)
									server.Disconnect();
							}
							catch
							{
								server.Dispose();
								server = null;
							}
						}
					}

					if (!string.IsNullOrEmpty(message))
					{
						DispatchTriggerMessage(dispatcherQueue, message);
					}
				}
				catch (UnauthorizedAccessException ex)
				{
					server?.Dispose();
					server = null;
					LogUiError($"TriggerPipe UnauthorizedAccessException: {ex.Message}");
					await Task.Delay(1000);
				}
				catch (Exception ex)
				{
					server?.Dispose();
					server = null;
					LogUiError($"TriggerPipe Exception: {ex}");
					await Task.Delay(500);
				}
			}
		}

		private void DispatchTriggerMessage(Microsoft.UI.Dispatching.DispatcherQueue dispatcherQueue, string message)
		{
			if (message.StartsWith("TRAY_STATUS|", StringComparison.Ordinal))
			{
				string payload = message.Substring("TRAY_STATUS|".Length);
				dispatcherQueue?.TryEnqueue(() => _trayIconManager?.ApplyStatusPayload(payload));
				return;
			}

			if (message == "WINDOW_GUARD_SYNC")
			{
				_windowGuardManager?.RequestConfigSync();
				return;
			}

			if (message == "WINDOW_GUARD_LOCK_NOW")
			{
				_windowGuardManager?.LockAllNow();
				return;
			}

			if (message.StartsWith("TRIGGER|", StringComparison.Ordinal))
			{
				var parts = message.Split('|', 6);
				if (parts.Length >= 3)
				{
					string appKey = parts[1];
					string targetPath = parts[2];
					string aumid = parts.Length >= 4 ? parts[3] : string.Empty;
					string overrideDisplayName = parts.Length >= 5 ? parts[4] : string.Empty;
					string iconPath = parts.Length >= 6 ? parts[5] : string.Empty;

					_ = Task.Run(() =>
					{
						string displayName = !string.IsNullOrWhiteSpace(overrideDisplayName)
							? overrideDisplayName
							: Path.GetFileNameWithoutExtension(targetPath);

						if (string.IsNullOrWhiteSpace(overrideDisplayName))
						{
							try
							{
								if (File.Exists(targetPath))
								{
									var versionInfo = FileVersionInfo.GetVersionInfo(targetPath);
									if (!string.IsNullOrEmpty(versionInfo.FileDescription))
									{
										displayName = versionInfo.FileDescription;
									}
								}
							}
							catch
							{
							}
						}

						dispatcherQueue?.TryEnqueue(() =>
						{
							if (_mainWindow == null)
							{
								_mainWindow = new MainWindow { IsPersistentInstance = true };
							}

							_mainWindow.UpdatePrompt(appKey, displayName, targetPath, isWindowMode: false, aumid: aumid, iconPath: iconPath);
							_mainWindow.ShowAndFocus();
						});
					});
				}
			}
		}

		private static void LogUiError(string message)
		{
			string line = $"[{DateTime.Now}] {message}\n";
			try
			{
				File.AppendAllText(Path.Combine(AppContext.BaseDirectory, "ui_crash.log"), line);
				return;
			}
			catch
			{
			}

			try
			{
				string fallbackDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecureAppLocker");
				Directory.CreateDirectory(fallbackDir);
				File.AppendAllText(Path.Combine(fallbackDir, "ui_crash.log"), line);
			}
			catch
			{
			}
		}

		private void App_UnhandledException(object sender, Microsoft.UI.Xaml.UnhandledExceptionEventArgs e)
		{
			LogUiError($"Unhandled XAML Exception: {e.Exception}");
		}
	}
}