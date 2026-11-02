using System.Collections.ObjectModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using VibeShield.Core.Models;
using VibeShield.Core.Reporting;
using VibeShield.Reports;

namespace VibeShield.App.ViewModels;

public record CategoryCount(string Name, int Count);

public partial class ResultsViewModel : PageViewModel
{
    private string _subtitle = "Latest scan";
    private ScanResult? _result;

    public ResultsViewModel()
    {
        ScoreLabel = string.Empty;
        Notice = string.Empty;
    }

    // Raised when the user clicks a severity count card, to open the Findings page filtered to it.
    public event Action<string>? SeverityChosen;

    [RelayCommand]
    private void ShowSeverity(string severity) => SeverityChosen?.Invoke(severity);

    public override string Title => "Results";

    public override string Subtitle => _subtitle;

    [ObservableProperty]
    public partial bool HasResult { get; set; }

    [ObservableProperty]
    public partial int Score { get; set; }

    [ObservableProperty]
    public partial string ScoreLabel { get; set; }

    [ObservableProperty]
    public partial Severity ScoreSeverity { get; set; }

    [ObservableProperty]
    public partial int Critical { get; set; }

    [ObservableProperty]
    public partial int High { get; set; }

    [ObservableProperty]
    public partial int Medium { get; set; }

    [ObservableProperty]
    public partial int Low { get; set; }

    [ObservableProperty]
    public partial string Notice { get; set; }

    [ObservableProperty]
    public partial bool NothingToFix { get; set; }

    public ObservableCollection<FixItem> FixFirst { get; } = [];

    public ObservableCollection<CategoryCount> Categories { get; } = [];

    public void Load(ScanResult result)
    {
        _result = result;
        ExportPdfCommand.NotifyCanExecuteChanged();

        var findings = result.Findings;

        Score = SecurityScore.Calculate(findings);
        ScoreLabel = SecurityScore.Label(Score).En;
        ScoreSeverity = Score switch
        {
            >= 90 => Severity.Low,
            >= 70 => Severity.Medium,
            >= 40 => Severity.High,
            _ => Severity.Critical
        };

        Critical = result.Count(Severity.Critical);
        High = result.Count(Severity.High);
        Medium = result.Count(Severity.Medium);
        Low = result.Count(Severity.Low);

        FixFirst.Clear();
        foreach (var item in FixPlanner.Plan(findings).Take(3))
            FixFirst.Add(item);

        NothingToFix = FixFirst.Count == 0;

        Categories.Clear();
        foreach (var group in findings.Where(f => f.Severity != Severity.Info).GroupBy(f => f.Category))
            Categories.Add(new CategoryCount(CategoryName(group.Key), group.Count()));

        var skipped = findings.Count(f => f.Severity == Severity.Info && f.RuleId.EndsWith("-000", StringComparison.Ordinal)) + result.FailedScanners.Count;
        Notice = skipped > 0
            ? $"{skipped} check(s) could not run. See Findings for details."
            : string.Empty;

        _subtitle = $"{result.Context.ProjectPath} · {result.StartedAt:HH:mm} · {result.Duration.TotalSeconds:F1}s";
        OnPropertyChanged(nameof(Subtitle));
        HasResult = true;
    }

    private static string CategoryName(Category category) => category switch
    {
        Category.Secrets => "Secrets in code",
        Category.Configuration => ".env & configuration",
        Category.Dependencies => "Vulnerable packages",
        Category.Database => "Database",
        Category.WebExposure => "Live site",
        Category.Technology => "Technology",
        _ => category.ToString()
    };

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ExportPdfCommand))]
    public partial bool IsExporting { get; set; }

    private bool CanExportPdf() => _result is not null && !IsExporting;

    // parameter is the report language: "en" or "he"
    [RelayCommand(CanExecute = nameof(CanExportPdf))]
    private async Task ExportPdfAsync(string lang)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Save security report",
            Filter = "PDF files (*.pdf)|*.pdf",
            FileName = $"vibescan-report-{DateTime.Now:yyyy-MM-dd}-{lang}.pdf"
        };
        if (dialog.ShowDialog() != true)
            return;

        IsExporting = true;
        try
        {
            var result = _result!;
            await Task.Run(() => PdfReport.Generate(result, dialog.FileName, lang));
            Process.Start(new ProcessStartInfo(dialog.FileName) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            Notice = $"Could not create the PDF: {ex.Message}";
        }
        finally
        {
            IsExporting = false;
        }
    }
}
