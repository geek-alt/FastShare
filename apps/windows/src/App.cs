using System;
using System.Windows;
using System.Windows.Threading;

[assembly: System.Reflection.AssemblyVersion("0.7.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("0.7.0.0")]
[assembly: System.Reflection.AssemblyInformationalVersion("0.7.0")]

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
                // Explorer Send To / command line: one quoted local regular file path, or exactly two
                // quoted positional local regular file paths, selects that preselection only. Nothing is
                // sent, connected, or approved; unsafe paths or other argument counts are ignored.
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
