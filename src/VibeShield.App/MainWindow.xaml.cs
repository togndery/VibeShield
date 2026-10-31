using System.Windows;
using System.Windows.Input;
using VibeShield.App.ViewModels;

namespace VibeShield.App;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        DataContext = new ViewModels.MainViewModel();

        var area = SystemParameters.WorkArea;
        Width = Math.Min(1440, area.Width - 40);
        Height = Math.Min(900, area.Height - 40);
    }

    private void OnMinimize(object sender, ExecutedRoutedEventArgs e) =>
        SystemCommands.MinimizeWindow(this);

    private void OnToggleMaximize(object sender, ExecutedRoutedEventArgs e)
    {
        if (WindowState == WindowState.Maximized)
            SystemCommands.RestoreWindow(this);
        else
            SystemCommands.MaximizeWindow(this);
    }

    private void OnClose(object sender, ExecutedRoutedEventArgs e) =>
        SystemCommands.CloseWindow(this);

    // A borderless window overflows the screen by a few pixels when maximized.
    private void OnStateChanged(object? sender, EventArgs e) =>
        RootGrid.Margin = WindowState == WindowState.Maximized ? new Thickness(7) : new Thickness(0);
}
