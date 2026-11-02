using System.Windows;

namespace VibeShield.App;

/// <summary>
/// Interaction logic for App.xaml
/// </summary>
public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Show the animated splash first; open the main window when it finishes.
        var splash = new SplashWindow();
        splash.Completed += () =>
        {
            var main = new MainWindow();
            main.Show();
            main.Activate();
            splash.Close();
        };
        splash.Show();
    }
}
