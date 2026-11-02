using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using VibeShield.Core.Models;
using VibeShield.Core.Reporting;

namespace VibeShield.App.ViewModels;

public partial class FindingsViewModel : PageViewModel
{
    private List<FindingRow> _all = [];
    private string _subtitle = "Every issue found, with how to fix it";
    private IgnoreStore? _store;
    private string _scope = "global";

    // Raised when the user ignores or restores a finding, so the Results page can recompute.
    public event Action? IgnoreChanged;

    public FindingsViewModel()
    {
        Filter = "all";
        Summary = string.Empty;
    }

    public override string Title => "Findings";

    public override string Subtitle => _subtitle;

    public ObservableCollection<FindingRow> Items { get; } = [];

    [ObservableProperty]
    public partial bool HasResult { get; set; }

    // "all", "critical", "high", "medium", "low", "info" or "ignored"
    [ObservableProperty]
    public partial string Filter { get; set; }

    [ObservableProperty]
    public partial string Summary { get; set; }

    [ObservableProperty]
    public partial bool IsEmpty { get; set; }

    public void Load(ScanResult result, IgnoreStore store, string scope)
    {
        _store = store;
        _scope = scope;
        var ignored = store.IgnoredIn(scope);

        _all = result.Findings
            .OrderBy(f => f.Severity)
            .ThenBy(f => f.Category)
            .ThenBy(f => f.RuleId)
            .Select(f => new FindingRow(f) { IsIgnored = ignored.Contains(FindingId.For(f)) })
            .ToList();

        _subtitle = $"{_all.Count} findings · {result.Context.ProjectPath ?? result.Context.SiteUrl?.ToString()}";
        OnPropertyChanged(nameof(Subtitle));

        if (!HasResult)
            Filter = "all";
        HasResult = true;
        Apply();
    }

    [RelayCommand]
    private void Ignore(FindingRow row)
    {
        if (_store is null) return;
        _store.Ignore(_scope, FindingId.For(row.Finding));
        row.IsIgnored = true;
        Apply();
        IgnoreChanged?.Invoke();
    }

    [RelayCommand]
    private void Restore(FindingRow row)
    {
        if (_store is null) return;
        _store.Unignore(_scope, FindingId.For(row.Finding));
        row.IsIgnored = false;
        Apply();
        IgnoreChanged?.Invoke();
    }

    partial void OnFilterChanged(string value) => Apply();

    private void Apply()
    {
        Items.Clear();
        foreach (var row in _all.Where(Matches))
            Items.Add(row);

        IsEmpty = Items.Count == 0;
        var ignoredCount = _all.Count(r => r.IsIgnored);
        Summary = Filter switch
        {
            "ignored" => $"{Items.Count} ignored finding(s)",
            "all" => $"Showing {Items.Count} findings" + (ignoredCount > 0 ? $" · {ignoredCount} ignored" : ""),
            _ => $"Showing {Items.Count} of {_all.Count(r => !r.IsIgnored)} findings"
        };
    }

    private bool Matches(FindingRow row)
    {
        if (Filter == "ignored")
            return row.IsIgnored;
        if (row.IsIgnored)
            return false;
        return Filter switch
        {
            "critical" => row.Finding.Severity == Severity.Critical,
            "high" => row.Finding.Severity == Severity.High,
            "medium" => row.Finding.Severity == Severity.Medium,
            "low" => row.Finding.Severity == Severity.Low,
            "info" => row.Finding.Severity == Severity.Info,
            _ => true
        };
    }
}
