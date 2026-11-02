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
        SiteUrl = string.Empty;
        SupabaseUrl = string.Empty;
        SupabaseKey = string.Empty;
        FirebaseProject = string.Empty;
        FirebaseKey = string.Empty;
        MySqlConn = string.Empty;
        MsSqlConn = string.Empty;
        MongoConn = string.Empty;
        DbTab = "supabase";
        StatusText = "Choose at least one target and confirm ownership to start.";
        CurrentStep = string.Empty;
    }

    public override string Title => "New Scan";

    public override string Subtitle => "Choose a project folder, site or database to check";

    public event Action<ScanResult>? ScanCompleted;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    public partial string ProjectPath { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    [NotifyPropertyChangedFor(nameof(SiteEnabled))]
    public partial string SiteUrl { get; set; }

    public bool SiteEnabled => ParseSite(SiteUrl) is not null;

    // ----- which database tab is selected -----
    [ObservableProperty]
    public partial string DbTab { get; set; }

    // ----- Supabase (live) -----
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    [NotifyPropertyChangedFor(nameof(SupabaseEnabled), nameof(DbAnyEnabled))]
    public partial string SupabaseUrl { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    [NotifyPropertyChangedFor(nameof(SupabaseEnabled), nameof(DbAnyEnabled))]
    public partial string SupabaseKey { get; set; }

    public bool SupabaseEnabled =>
        !string.IsNullOrWhiteSpace(SupabaseUrl) && !string.IsNullOrWhiteSpace(SupabaseKey);

    // ----- Firebase (live) -----
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    [NotifyPropertyChangedFor(nameof(FirebaseEnabled), nameof(DbAnyEnabled))]
    public partial string FirebaseProject { get; set; }

    [ObservableProperty]
    public partial string FirebaseKey { get; set; }

    public bool FirebaseEnabled => !string.IsNullOrWhiteSpace(FirebaseProject);

    // ----- MySQL / SQL Server / MongoDB (static connection-string review) -----
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    [NotifyPropertyChangedFor(nameof(DbConnEnabled), nameof(DbAnyEnabled))]
    public partial string MySqlConn { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    [NotifyPropertyChangedFor(nameof(DbConnEnabled), nameof(DbAnyEnabled))]
    public partial string MsSqlConn { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    [NotifyPropertyChangedFor(nameof(DbConnEnabled), nameof(DbAnyEnabled))]
    public partial string MongoConn { get; set; }

    public bool DbConnEnabled =>
        !string.IsNullOrWhiteSpace(MySqlConn) || !string.IsNullOrWhiteSpace(MsSqlConn) || !string.IsNullOrWhiteSpace(MongoConn);

    public bool DbAnyEnabled => SupabaseEnabled || FirebaseEnabled || DbConnEnabled;

    // ----- ownership / state -----
    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    public partial bool OwnershipConfirmed { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartScanCommand))]
    public partial bool IsScanning { get; set; }

    [ObservableProperty]
    public partial string StatusText { get; set; }

    [ObservableProperty]
    public partial string CurrentStep { get; set; }

    // Accepts "my-app.com" as well as "https://my-app.com".
    private static Uri? ParseSite(string text)
    {
        var t = text.Trim();
        if (t.Length == 0)
            return null;
        if (!t.Contains("://", StringComparison.Ordinal))
            t = "https://" + t;
        return Uri.TryCreate(t, UriKind.Absolute, out var u)
            && (u.Scheme == Uri.UriSchemeHttps || u.Scheme == Uri.UriSchemeHttp) && u.Host.Contains('.')
            ? u
            : null;
    }

    [RelayCommand]
    private void Browse()
    {
        var dialog = new OpenFolderDialog { Title = "Choose your project folder" };
        if (dialog.ShowDialog() == true)
            ProjectPath = dialog.FolderName;
    }

    private bool CanStartScan() =>
        !IsScanning && OwnershipConfirmed
        && (Directory.Exists(ProjectPath) || SiteEnabled || DbAnyEnabled);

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
                FirebaseProjectId = FirebaseEnabled ? FirebaseProject.Trim() : null,
                FirebaseApiKey = FirebaseEnabled && !string.IsNullOrWhiteSpace(FirebaseKey) ? FirebaseKey.Trim() : null,
                MySqlConnectionString = Blank(MySqlConn),
                MsSqlConnectionString = Blank(MsSqlConn),
                MongoConnectionString = Blank(MongoConn),
                OwnershipConfirmed = OwnershipConfirmed
            };
            CurrentStep = "Starting…";
            var progress = new Progress<ScanProgress>(p =>
                CurrentStep = $"{p.ScannerName.En}  ·  step {p.Index} of {p.Total}");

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

    private static string? Blank(string s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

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
