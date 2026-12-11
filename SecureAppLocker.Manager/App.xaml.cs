using System;
using System.IO;
using System.IO.Pipes;
using Microsoft.UI.Xaml;

namespace SecureAppLocker.Manager
{
	public partial class App : Application
	{
		private MainWindow? _mainWindow;

		public App()
		{
			this.InitializeComponent();
		}

		protected override void OnLaunched(LaunchActivatedEventArgs args)
		{
			base.OnLaunched(args);

			if (TryActivateExistingInstance())
			{
				Environment.Exit(0);
				return;
			}

			_mainWindow = new MainWindow();
			_mainWindow.Activate();
		}

		private static bool TryActivateExistingInstance()
		{
			try
			{
				using var client = new NamedPipeClientStream(".", "SecureAppLocker_ManagerPipe", PipeDirection.Out);
				client.Connect(150);
				using var writer = new StreamWriter(client) { AutoFlush = true };
				writer.WriteLine("ACTIVATE");
				return true;
			}
			catch
			{
				return false;
			}
		}
	}
}