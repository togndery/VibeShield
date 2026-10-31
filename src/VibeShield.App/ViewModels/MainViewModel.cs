using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace VibeShield.App.ViewModels;

public partial class MainViewModel : ObservableObject
{
    private readonly Dictionary<string, PageViewModel> _pages = new()
    {
        ["newscan"]  = new PlaceholderViewModel("New Scan", "Choose a project folder, site or database to check"),
        ["results"]  = new ResultsViewModel(),
        ["findings"] = new PlaceholderViewModel("Findings", "Every issue found, with how to fix it"),
        ["reports"]  = new PlaceholderViewModel("Reports", "Export PDF reports and see past scans"),
        ["settings"] = new PlaceholderViewModel("Settings", "Language, privacy and scan options"),
    };

    [ObservableProperty]
    public partial PageViewModel CurrentPage { get; set; }

    public MainViewModel()
    {
        CurrentPage = _pages["newscan"];
    }

    [RelayCommand]
    private void Navigate(string key)
    {
        if (_pages.TryGetValue(key, out var page))
            CurrentPage = page;
    }
}
