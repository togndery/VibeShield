using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Scanners.Files;
using VibeShield.Scanners.Git;

namespace VibeShield.Scanners.Config;

public sealed class EnvFileScanner : IScanner
{
    private static readonly string[] PublicPrefixes =
        ["NEXT_PUBLIC_", "VITE_", "REACT_APP_", "EXPO_PUBLIC_", "NUXT_PUBLIC_", "PUBLIC_"];

    private static readonly string[] SensitiveWords =
        ["SECRET", "SERVICE_ROLE", "PRIVATE", "PASSWORD", "OPENAI", "ANTHROPIC"];

    private static readonly string[] ExampleSuffixes =
        [".example", ".sample", ".template"];

    public LocalizedText Name { get; } = new("Environment files", "קבצי סביבה (.env)");

    public bool RequiresOwnership => false;

    public bool CanRun(ScanContext context) =>
        !string.IsNullOrWhiteSpace(context.ProjectPath)
        && Directory.Exists(context.ProjectPath);

    public async Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
    {
        var root = context.ProjectPath!;
        var findings = new List<Finding>();

        var envFiles = ProjectFileWalker.Enumerate(root)
            .Where(f => Path.GetFileName(f).StartsWith(".env", StringComparison.OrdinalIgnoreCase))
            .Select(f => Path.GetRelativePath(root, f).Replace('\\', '/'))
            .ToList();

        foreach (var relativePath in envFiles)
        {
            ct.ThrowIfCancellationRequested();
            var lines = await File.ReadAllLinesAsync(Path.Combine(root, relativePath), ct);

            for (var i = 0; i < lines.Length; i++)
            {
                var key = ParseKey(lines[i]);
                if (key is not null && IsPublicSecret(key))
                    findings.Add(PublicSecretFinding(key, $"{relativePath}:{i + 1}"));
            }
        }

        if (GitRunner.IsRepository(root))
            findings.AddRange(await CheckGitAsync(root, envFiles.Where(f => !IsExampleFile(f)), ct));

        return findings;
    }

    private static async Task<List<Finding>> CheckGitAsync(
        string root, IEnumerable<string> envFiles, CancellationToken ct)
    {
        var findings = new List<Finding>();

        var (lsExit, lsOutput) = await GitRunner.RunAsync(root, ct, "ls-files");
        if (lsExit != 0)
        {
            findings.Add(GitSkippedFinding(lsExit));
            return findings;
        }

        var tracked = lsOutput
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToHashSet(StringComparer.Ordinal);

        foreach (var file in envFiles)
        {
            if (tracked.Contains(file))
            {
                findings.Add(TrackedFinding(file));
                continue;
            }

            var (ignoreExit, _) = await GitRunner.RunAsync(root, ct, "check-ignore", "-q", "--", file);
            if (ignoreExit == 1)
                findings.Add(NotIgnoredFinding(file));
        }

        return findings;
    }

    public static string? ParseKey(string line)
    {
        var text = line.Trim();
        if (text.Length == 0 || text.StartsWith('#'))
            return null;

        if (text.StartsWith("export ", StringComparison.Ordinal))
            text = text["export ".Length..].TrimStart();

        var equals = text.IndexOf('=');
        return equals > 0 ? text[..equals].Trim() : null;
    }

    public static bool IsPublicSecret(string key)
    {
        var upper = key.ToUpperInvariant();
        return PublicPrefixes.Any(p => upper.StartsWith(p, StringComparison.Ordinal))
            && SensitiveWords.Any(w => upper.Contains(w, StringComparison.Ordinal));
    }

    public static bool IsExampleFile(string path) =>
        ExampleSuffixes.Any(s => path.EndsWith(s, StringComparison.OrdinalIgnoreCase));

    private static Finding PublicSecretFinding(string key, string location) => new()
    {
        RuleId = "CFG-001",
        Severity = Severity.Critical,
        Category = Category.Configuration,
        Title = new("Secret exposed through a public environment variable",
                    "סוד חשוף דרך משתנה סביבה ציבורי"),
        Description = new(
            "Variables that start with NEXT_PUBLIC_, VITE_ and similar prefixes are bundled into the JavaScript sent to every visitor. Anyone can open the browser DevTools and read this value.",
            "משתנים שמתחילים ב-NEXT_PUBLIC_, VITE_ וקידומות דומות נארזים לתוך ה-JavaScript שנשלח לכל מבקר. כל אחד יכול לפתוח את כלי המפתחים בדפדפן ולקרוא את הערך."),
        Fix = new(
            "Remove the public prefix and read the variable only in server code (API route, server action or edge function). The key was already exposed, so rotate it with the provider.",
            "הסר את הקידומת הציבורית וקרא את המשתנה רק בקוד צד-שרת (API route, server action או edge function). המפתח כבר נחשף, ולכן צריך גם לבטל אותו אצל הספק ולהנפיק חדש."),
        Location = location,
        Evidence = key
    };

    private static Finding TrackedFinding(string file) => new()
    {
        RuleId = "CFG-002",
        Severity = Severity.Critical,
        Category = Category.Configuration,
        Title = new(".env file is committed to Git",
                    "קובץ .env נשמר בתוך Git"),
        Description = new(
            "Every secret in this file is part of the repository and its history. If the repository is on GitHub, or ever will be, these secrets are exposed.",
            "כל הסודות בקובץ הזה הם חלק מהמאגר ומההיסטוריה שלו. אם המאגר נמצא ב-GitHub, או יגיע לשם אי פעם, הסודות חשופים."),
        Fix = new(
            $"Run: git rm --cached {file}, add it to .gitignore and commit. Then rotate every secret in the file. Deleting the file does not remove it from Git history.",
            $"הרץ: git rm --cached {file}, הוסף את הקובץ ל-.gitignore ובצע commit. אחר כך החלף כל סוד שבקובץ. מחיקת הקובץ לא מוחקת אותו מההיסטוריה של Git."),
        Location = file
    };

    private static Finding NotIgnoredFinding(string file) => new()
    {
        RuleId = "CFG-003",
        Severity = Severity.High,
        Category = Category.Configuration,
        Title = new(".env file is not in .gitignore",
                    "קובץ .env לא נמצא ב-.gitignore"),
        Description = new(
            "The file is not committed yet, but the next 'git add .' will include it, and your secrets will end up in the repository.",
            "הקובץ עוד לא נשמר ב-Git, אבל ה-'git add .' הבא יכניס אותו, והסודות שלך יגיעו למאגר."),
        Fix = new(
            "Add these lines to .gitignore:  .env  and  .env*.local . Keep a .env.example with variable names only, without values.",
            "הוסף ל-.gitignore את השורות:  .env  ו-  .env*.local . שמור קובץ .env.example עם שמות המשתנים בלבד, בלי ערכים."),
        Location = file
    };

    private static Finding GitSkippedFinding(int exitCode) => new()
    {
        RuleId = "CFG-000",
        Severity = Severity.Info,
        Category = Category.Configuration,
        Title = new("Git checks were skipped",
                    "בדיקות Git לא רצו"),
        Description = new(
            exitCode == -1
                ? "Git is not installed or not on PATH, so VibeShield could not check whether .env files are committed or ignored."
                : "Git refused to run in this folder, so VibeShield could not check whether .env files are committed or ignored.",
            exitCode == -1
                ? "Git לא מותקן או לא נמצא ב-PATH, ולכן VibeShield לא יכול לבדוק אם קבצי .env נשמרו ב-Git או נמצאים ב-.gitignore."
                : "Git סירב לרוץ בתיקייה הזו, ולכן VibeShield לא יכול לבדוק אם קבצי .env נשמרו ב-Git או נמצאים ב-.gitignore."),
        Fix = new(
            "Open a terminal in the project folder and run 'git status' to see the error. A common cause is 'dubious ownership', which is fixed with: git config --global --add safe.directory <folder>",
            "פתח טרמינל בתיקיית הפרויקט והרץ 'git status' כדי לראות את השגיאה. סיבה נפוצה היא 'dubious ownership', ומתקנים אותה עם: git config --global --add safe.directory <תיקייה>")
    };
}
