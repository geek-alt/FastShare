using System;
using System.Windows;
using System.Windows.Threading;

namespace FastShare.Windows
{
    public sealed class FastShareApp : Application
    {
        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);
            ShutdownMode = ShutdownMode.OnMainWindowClose;
            DispatcherUnhandledException += OnDispatcherUnhandledException;
            try
            {
                MainWindow window = new MainWindow();
                MainWindow = window;
                // Explorer Send To / command line: one quoted local regular file path selects that file only.
                // Nothing is sent, connected, or approved; unsafe paths, URLs, shares, and extra args are ignored.
                window.ApplyStartupArguments(e.Args);
                window.Show();
            }
            catch (Exception)
            {
                MessageBox.Show(
                    "FastShare could not open its window. Rebuild it with build.ps1 and try again.",
                    "FastShare",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                Shutdown(1);
            }
        }

        private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
        {
            e.Handled = true;
            MessageBox.Show(
                "FastShare hit an unexpected error and needs to close. No transfer will be left running.",
                "FastShare",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Shutdown(1);
        }
    }
}
