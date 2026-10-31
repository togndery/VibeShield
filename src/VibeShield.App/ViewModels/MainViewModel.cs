using System.Net.Http;
using CommunityToolkit.Mvvm.ComponentModel;
using VibeShield.Scanners;


namespace VibeShield.App.ViewModels;

public partial class MainViewModel : ObservableObject
{
    // One HttpClient for the whole app (creating one per request exhausts network sockets).
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };

    private readonly Dictionary<string, PageViewModel> _pages;

    public MainViewModel()
    {
        var engine = ScanEngine.CreateDefault(Http);
        var newScan = new NewScanViewModel(engine);
        var results = new ResultsViewModel();

        // When a scan finishes, show its results.
        newScan.ScanCompleted += result =>
        {
            results.Load(result);
            CurrentKey = "results";
        };

        _pages = new()
        {
            ["newscan"]  = newScan,
            ["results"]  = results,
            ["findings"] = new PlaceholderViewModel("Findings", "Every issue found, with how to fix it"),
            ["reports"]  = new PlaceholderViewModel("Reports", "Export PDF reports and see past scans"),
            ["settings"] = new PlaceholderViewModel("Settings", "Language, privacy and scan options"),
        };

        CurrentPage = _pages["newscan"];
        CurrentKey = "newscan";
    }

    [ObservableProperty]
    public partial PageViewModel CurrentPage { get; set; }

    // The sidebar binds to this key, so it stays in sync even when we navigate from code.
    [ObservableProperty]
    public partial string CurrentKey { get; set; }

    partial void OnCurrentKeyChanged(string value)
    {
        if (_pages.TryGetValue(value, out var page))
            CurrentPage = page;
    }
}
