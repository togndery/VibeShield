using System.Text.RegularExpressions;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Core.Security;
using VibeShield.Scanners.Git;

namespace VibeShield.Scanners.Secrets;

// Scans the Git history for secrets that were committed and later removed. A key deleted from
// the current code is still recoverable by anyone who clones the repo, so it is still leaked.
public sealed class GitHistoryScanner : IScanner
{
    private const int MaxCommitsScanned = 2000;
    private const int MaxDiffLines = 300_000;

    public LocalizedText Name { get; } = new("Secrets in Git history", "סודות בהיסטוריית Git");

    public bool RequiresOwnership => false;

    public bool CanRun(ScanContext context) =>
        !string.IsNullOrWhiteSpace(context.ProjectPath)
        && Directory.Exists(context.ProjectPath)
        && GitRunner.IsRepository(context.ProjectPath);

    public async Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
    {
        var root = context.ProjectPath!;

        // One pass over every branch's diffs, 0 context lines, marking each commit with SOH + its hash.
        var (exit, lines) = await GitRunner.RunLinesAsync(root, MaxDiffLines, ct,
            "log", "--all", "--no-color", "-p", "-U0", "--no-textconv",
            $"-n{MaxCommitsScanned}", "--pretty=format:\u0001%H");

        if (exit != 0 && lines.Count == 0)
            return [Skipped()];

        // ruleId + "|" + full secret  ->  where it was first seen. Full value kept only in memory.
        var candidates = new Dictionary<string, (SecretRule Rule, string Value, string File, string Commit)>(StringComparer.Ordinal);

        var commit = "";
        var file = "";
        foreach (var line in lines)
        {
            ct.ThrowIfCancellationRequested();

            if (line.Length > 0 && line[0] == '\u0001')
            {
                commit = line[1..].Trim();
                continue;
            }
            if (line.StartsWith("+++ ", StringComparison.Ordinal))
            {
                file = line.Length > 6 && line[4] == 'b' ? line[6..] : line[4..];
                continue;
            }
            // Only added content; skip the "+++" header handled above.
            if (!line.StartsWith('+') || line.StartsWith("+++", StringComparison.Ordinal))
                continue;

            var added = line[1..];
            foreach (var rule in SecretRules.All)
            {
                Match match;
                try { match = rule.Pattern.Match(added); }
                catch (RegexMatchTimeoutException) { continue; }
                if (!match.Success)
                    continue;

                candidates.TryAdd($"{rule.RuleId}|{match.Value}", (rule, match.Value, file, commit));
            }
        }

        var findings = new List<Finding>();
        foreach (var (_, c) in candidates)
        {
            ct.ThrowIfCancellationRequested();

            // If the secret is still in the current code, the normal secrets scanner already reports it.
            // Here we only surface the dangerous surprise: secrets that were removed but remain in history.
            if (await IsInCurrentCodeAsync(root, c.Value, ct))
                continue;

            findings.Add(HistoryFinding(c.Rule, c.Value, c.File, c.Commit));
        }

        return findings;
    }

    private static async Task<bool> IsInCurrentCodeAsync(string root, string value, CancellationToken ct)
    {
        // git grep in HEAD: exit 0 = found, 1 = not found. On any error, assume not present and report.
        var (exit, _) = await GitRunner.RunAsync(root, ct, "grep", "--no-color", "-I", "-F", "-e", value, "HEAD");
        return exit == 0;
    }

    private static Finding HistoryFinding(SecretRule rule, string value, string file, string commit)
    {
        var shortCommit = commit.Length >= 10 ? commit[..10] : commit;
        return new Finding
        {
            RuleId = $"{rule.RuleId}-HIST",
            Severity = rule.Severity,
            Category = Category.Secrets,
            Title = new($"{rule.Title.En} — in Git history, removed from current code",
                        $"{rule.Title.He} — בהיסטוריית Git, הוסר מהקוד הנוכחי"),
            Description = new(
                $"This secret is no longer in the current code, but it is still in the Git history (commit {shortCommit}). Anyone who clones the repository can recover it, so it must be treated as leaked. " + rule.Description.En,
                $"הסוד הזה כבר לא נמצא בקוד הנוכחי, אבל הוא עדיין בהיסטוריית Git (commit {shortCommit}). כל מי שמשכפל את המאגר יכול לשחזר אותו, ולכן צריך להתייחס אליו כאל סוד שדלף. " + rule.Description.He),
            Fix = new(
                "Rotate this key with the provider now — assume it is already compromised. Deleting it from the current code is not enough. To remove it from history, use git filter-repo or BFG, then force-push and have everyone re-clone.",
                "בטל את המפתח אצל הספק עכשיו והנפק חדש — צריך להניח שהוא כבר דלף. מחיקה מהקוד הנוכחי לא מספיקה. כדי להסיר אותו מההיסטוריה, השתמש ב-git filter-repo או ב-BFG, ואז בצע force-push ובקש מכולם לשכפל מחדש."),
            Location = $"{file} @ {shortCommit}",
            Evidence = SecretMasker.Mask(value)
        };
    }

    private static Finding Skipped() => new()
    {
        RuleId = "SEC-H000",
        Severity = Severity.Info,
        Category = Category.Secrets,
        Title = new("Git history check was skipped", "בדיקת היסטוריית Git לא רצה"),
        Description = new(
            "VibeShield could not read the Git history (git may not be installed, or the folder is not a repository).",
            "VibeShield לא הצליח לקרוא את היסטוריית ה-Git (ייתכן ש-git לא מותקן, או שהתיקייה אינה מאגר)."),
        Fix = new(
            "Make sure git is installed and the project is a Git repository, then scan again.",
            "ודא ש-git מותקן ושהפרויקט הוא מאגר Git, וסרוק שוב.")
    };
}
