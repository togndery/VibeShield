using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Scanners;

namespace VibeShield.App.ViewModels;

public partial class NewScanViewModel : PageViewModel
{
    private readonly ScanEngine _engine;

    public NewScanViewModel(ScanEngine engine)
    {
        _engine = engine;
        ProjectPath = string.Empty;
        SupabaseUrl = string.Empty;
        SiteUrl = string.Empty;
        SupabaseKey = string.Empty;
        StatusText = "Choose at least one target and confirm ownership to start.";
    }

    public override string Title => "New Scan";

    public override string Subtitle => "Choose a project folder, site or database to check";

    public event Action<ScanResult>? ScanCompleted;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    public partial string ProjectPath { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    [NotifyPropertyChangedFor(nameof(SupabaseEnabled))]
    public partial string SupabaseUrl { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    [NotifyPropertyChangedFor(nameof(SupabaseEnabled))]
    public partial string SupabaseKey { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    [NotifyPropertyChangedFor(nameof(SiteEnabled))]
    public partial string SiteUrl { get; set; }

    public bool SiteEnabled => ParseSite(SiteUrl) is not null;

    // Accepts "my-app.com" as well as "https://my-app.com".
    private static Uri? ParseSite(string text)
    {
        var t = text.Trim();
        if (t.Length == 0)
            return null;
        if (!t.Contains("://", StringComparison.Ordinal))
            t = "https://" + t;
        return Uri.TryCreate(t, UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp) && u.Host.Contains('.')
            ? u
            : null;
    }

    public bool SupabaseEnabled =>
        !string.IsNullOrWhiteSpace(SupabaseUrl) && !string.IsNullOrWhiteSpace(SupabaseKey);

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    public partial bool OwnershipConfirmed { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    public partial bool IsScanning { get; set; }

    [ObservableProperty]
    public partial string StatusText { get; set; }

    [RelayCommand]
    private void Browse()
    {
        var dialog = new OpenFolderDialog { Title = "Choose your project folder" };
        if (dialog.ShowDialog() == true)
            ProjectPath = dialog.FolderName;
    }

    private bool CanStartScan() =>
        !IsScanning && OwnershipConfirmed && (Directory.Exists(ProjectPath) || SupabaseEnabled || SiteEnabled);

    [RelayCommand(CanExecute = nameof(CanStartScan))]
    private async Task StartScanAsync()
    {
        IsScanning = true;
        try
        {
            var context = new ScanContext
            {
                ProjectPath = Directory.Exists(ProjectPath) ? ProjectPath : null,
                SiteUrl = ParseSite(SiteUrl),
                SupabaseUrl = SupabaseEnabled ? SupabaseUrl.Trim() : null,
                SupabaseAnonKey = SupabaseEnabled ? SupabaseKey.Trim() : null,
                OwnershipConfirmed = OwnershipConfirmed
            };
            var progress = new Progress<ScanProgress>(p =>
                StatusText = $"Running {p.ScannerName.En} ({p.Index}/{p.Total})…");

            var result = await _engine.RunAsync(context, progress, CancellationToken.None);

            StatusText = Summarize(result);
            ScanCompleted?.Invoke(result);
        }
        catch (Exception ex)
        {
            StatusText = $"The scan stopped: {ex.Message}";
        }
        finally
        {
            IsScanning = false;
        }
    }

    private static string Summarize(ScanResult result)
    {
        var text = $"Scan complete · {result.Findings.Count} findings " +
                   $"({result.Count(Severity.Critical)} critical, {result.Count(Severity.High)} high) " +
                   $"in {result.Duration.TotalSeconds:F1}s";

        if (result.FailedScanners.Count > 0)
            text += $" · Could not run: {string.Join(", ", result.FailedScanners)}";

        return text;
    }
}
