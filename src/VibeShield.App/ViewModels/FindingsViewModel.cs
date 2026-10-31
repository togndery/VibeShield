using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using VibeShield.Core.Models;

namespace VibeShield.App.ViewModels;

public partial class FindingsViewModel : PageViewModel
{
    private IReadOnlyList<Finding> _all = [];
    private string _subtitle = "Every issue found, with how to fix it";

    public FindingsViewModel()
    {
        Filter = "all";
        Summary = string.Empty;
    }

    public override string Title => "Findings";

    public override string Subtitle => _subtitle;

    public ObservableCollection<Finding> Items { get; } = [];

    [ObservableProperty]
    public partial bool HasResult { get; set; }

    // "all", "critical", "high", "medium", "low" or "info"
    [ObservableProperty]
    public partial string Filter { get; set; }

    [ObservableProperty]
    public partial string Summary { get; set; }

    [ObservableProperty]
    public partial bool IsEmpty { get; set; }

    public void Load(ScanResult result)
    {
        // Most serious first, then grouped by rule so similar issues sit together.
        _all = result.Findings
            .OrderBy(f => f.Severity)
            .ThenBy(f => f.Category)
            .ThenBy(f => f.RuleId)
            .ToList();

        _subtitle = $"{_all.Count} findings · {result.Context.ProjectPath}";
        OnPropertyChanged(nameof(Subtitle));

        HasResult = true;
        Filter = "all";
        Apply();
    }

    partial void OnFilterChanged(string value) => Apply();

    private void Apply()
    {
        Items.Clear();
        foreach (var f in _all.Where(Matches))
            Items.Add(f);

        IsEmpty = Items.Count == 0;
        Summary = Filter == "all"
            ? $"Showing all {Items.Count} findings"
            : $"Showing {Items.Count} of {_all.Count} findings";
    }

    private bool Matches(Finding f) => Filter switch
    {
        "critical" => f.Severity == Severity.Critical,
        "high" => f.Severity == Severity.High,
        "medium" => f.Severity == Severity.Medium,
        "low" => f.Severity == Severity.Low,
        "info" => f.Severity == Severity.Info,
        _ => true
    };
}
