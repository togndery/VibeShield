using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using System.Text.Json;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;

namespace VibeShield.Scanners.Dependencies;

public sealed partial class DependencyScanner(OsvClient osv) : IScanner
{
    private const int MaxParallelRequests = 5;

    public LocalizedText Name { get; } = new("Vulnerable dependencies", "תלויות עם חולשות ידועות");

    public bool RequiresOwnership => false;

    public bool CanRun(ScanContext context) =>
        !string.IsNullOrWhiteSpace(context.ProjectPath)
        && (File.Exists(Path.Combine(context.ProjectPath, "package-lock.json"))
            || File.Exists(Path.Combine(context.ProjectPath, "package.json")));

    public async Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
    {
        var root = context.ProjectPath!;
        var source = File.Exists(Path.Combine(root, "package-lock.json"))
            ? "package-lock.json"
            : "package.json";

        var packages = NpmManifestReader.Read(root);
        if (packages.Count == 0)
            return [];

        try
        {
            var matches = await osv.QueryAsync(packages, ct);
            var ids = matches.Values.SelectMany(v => v).Distinct().ToList();
            var details = new ConcurrentDictionary<string, OsvVulnerability>();

            var options = new ParallelOptions
            {
                MaxDegreeOfParallelism = MaxParallelRequests,
                CancellationToken = ct
            };

            await Parallel.ForEachAsync(ids, options, async (id, token) =>
            {
                var vuln = await osv.GetVulnerabilityAsync(id, token);
                if (vuln is not null)
                    details[id] = vuln;
            });

            return matches
                .SelectMany(match => match.Value
                    .Where(details.ContainsKey)
                    .Select(id => ToFinding(match.Key, details[id], source)))
                .ToList();
        }
        catch (Exception ex) when (
            (ex is HttpRequestException or TaskCanceledException or JsonException)
            && !ct.IsCancellationRequested)
        {
            return [OsvUnavailableFinding()];
        }
    }

    // The advisory's human description, cleaned up from markdown and trimmed.
    private static string Explain(OsvVulnerability vuln)
    {
        var text = !string.IsNullOrWhiteSpace(vuln.Details) ? vuln.Details! : vuln.Summary;
        if (string.IsNullOrWhiteSpace(text))
            return "This package version has a known security advisory.";

        // Turn "[text](url)" into "text", drop markdown headings/emphasis, collapse whitespace.
        text = MarkdownLink().Replace(text, "$1");
        text = text.Replace("`", "").Replace("#", "").Replace("*", "").Replace(">", "");
        text = WhiteSpace().Replace(text, " ").Trim();

        const int max = 500;
        if (text.Length > max)
        {
            var cut = text.LastIndexOf(' ', max);
            text = text[..(cut > 200 ? cut : max)].TrimEnd() + "…";
        }

        if (text.Length > 0 && !".!?…".Contains(text[^1]))
            text += ".";
        return text;
    }

    [GeneratedRegex(@"\[([^\]]+)\]\([^)]+\)", RegexOptions.None, 100)]
    private static partial Regex MarkdownLink();

    [GeneratedRegex(@"\s+", RegexOptions.None, 100)]
    private static partial Regex WhiteSpace();

    public static Severity MapSeverity(string? osvSeverity) => osvSeverity?.ToUpperInvariant() switch
    {
        "CRITICAL" => Severity.Critical,
        "HIGH" => Severity.High,
        "MODERATE" or "MEDIUM" => Severity.Medium,
        "LOW" => Severity.Low,
        _ => Severity.Medium
    };

    public static string? FindFixedVersion(OsvVulnerability vuln, string packageName) =>
        (vuln.Affected ?? Enumerable.Empty<OsvAffected>())
            .Where(a => a.Package?.Name == packageName)
            .SelectMany(a => a.Ranges ?? Enumerable.Empty<OsvRange>())
            .SelectMany(r => r.Events ?? Enumerable.Empty<OsvEvent>())
            .Select(e => e.Fixed)
            .FirstOrDefault(f => f is not null);

    private static Finding ToFinding(PackageRef package, OsvVulnerability vuln, string source)
    {
        var fixedVersion = FindFixedVersion(vuln, package.Name);
        var summary = string.IsNullOrWhiteSpace(vuln.Summary) ? vuln.Id : vuln.Summary;
        var link = $"https://osv.dev/vulnerability/{vuln.Id}";
        var isEstimate = source == "package.json";

        // What the weakness actually is: the advisory's own description, plus the CVE id to look it up.
        var what = Explain(vuln);
        var cve = (vuln.Aliases ?? []).FirstOrDefault(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase));
        var reference = cve is not null ? $"{vuln.Id}, {cve}" : vuln.Id;

        var estimateEn = isEstimate ? " (The version was estimated from package.json; run npm install to create package-lock.json for an exact result.)" : "";
        var estimateHe = isEstimate ? " (הגרסה הוערכה מתוך package.json; הרץ npm install כדי ליצור package-lock.json ולקבל תוצאה מדויקת.)" : "";

        return new Finding
        {
            RuleId = "DEP-001",
            Severity = MapSeverity(vuln.DatabaseSpecific?.Severity),
            Category = Category.Dependencies,
            Title = new($"{package.Name} {package.Version}: {summary}",
                        $"{package.Name} {package.Version}: {summary}"),
            Description = new(
                $"What it is: {what} Reference: {reference}. Full details: {link}" + estimateEn,
                $"מהי החולשה: {what} מזהה: {reference}. פרטים מלאים: {link}" + estimateHe),
            Fix = fixedVersion is not null
                ? new($"Upgrade to version {fixedVersion} or later: npm install {package.Name}@{fixedVersion}",
                      $"עדכן לגרסה {fixedVersion} ומעלה: npm install {package.Name}@{fixedVersion}")
                : new("No fixed version has been published yet. Check the advisory for a workaround, or replace the package.",
                      "עדיין לא פורסמה גרסה מתוקנת. בדוק בדף החולשה אם יש מעקף, או החלף את החבילה."),
            Location = source,
            Evidence = $"{package.Name}@{package.Version} · {vuln.Id}",
            Package = package.Name,
            FixedVersion = fixedVersion
        };
    }

    private static Finding OsvUnavailableFinding() => new()
    {
        RuleId = "DEP-000",
        Severity = Severity.Info,
        Category = Category.Dependencies,
        Title = new("Dependency check was skipped",
                    "בדיקת התלויות לא רצה"),
        Description = new(
            "VibeShield could not reach the OSV vulnerability database (api.osv.dev), so your packages were not checked.",
            "VibeShield לא הצליח להתחבר למאגר החולשות OSV (api.osv.dev), ולכן החבילות שלך לא נבדקו."),
        Fix = new(
            "Check your internet connection or firewall and run the scan again. You can also run 'npm audit' in the project folder.",
            "בדוק את החיבור לאינטרנט או את חומת האש והרץ את הסריקה שוב. אפשר גם להריץ 'npm audit' בתיקיית הפרויקט.")
    };
}
