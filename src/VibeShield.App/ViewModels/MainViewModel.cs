using System.Net.Http;
using CommunityToolkit.Mvvm.ComponentModel;
using VibeShield.Core.Models;
using VibeShield.Core.Reporting;
using VibeShield.Scanners;

namespace VibeShield.App.ViewModels;

public partial class MainViewModel : ObservableObject
{
    // One HttpClient for the whole app (creating one per request exhausts network sockets).
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };

    private readonly IgnoreStore _ignore = new();
    private readonly ResultsViewModel _results = new();
    private readonly FindingsViewModel _findings = new();
    private readonly Dictionary<string, PageViewModel> _pages;

    private ScanResult? _lastResult;

    public MainViewModel()
    {
        var engine = ScanEngine.CreateDefault(Http);
        var newScan = new NewScanViewModel(engine);

        newScan.ScanCompleted += result =>
        {
            _lastResult = result;
            ApplyIgnores();
            CurrentKey = "results";
        };

        // Ignoring a finding on the Findings page updates the score and counts on Results.
        _findings.IgnoreChanged += ApplyIgnores;

        // Clicking a severity count on Results opens the Findings page filtered to it.
        _results.SeverityChosen += severity =>
        {
            _findings.Filter = severity;
            CurrentKey = "findings";
        };

        _pages = new()
        {
            ["newscan"]  = newScan,
            ["results"]  = _results,
            ["findings"] = _findings,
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

    private void ApplyIgnores()
    {
        if (_lastResult is null)
            return;

        var scope = Scope(_lastResult.Context);
        var ignored = _ignore.IgnoredIn(scope);

        // Results (score, counts, fix-first) see only the findings the user has NOT ignored.
        var visible = _lastResult.Findings.Where(f => !ignored.Contains(FindingId.For(f))).ToList();
        _results.Load(_lastResult with { Findings = visible });

        // Findings page sees everything, and marks which are ignored.
        _findings.Load(_lastResult, _ignore, scope);
    }

    private static string Scope(ScanContext context) =>
        context.ProjectPath ?? context.SiteUrl?.ToString() ?? "global";
}
