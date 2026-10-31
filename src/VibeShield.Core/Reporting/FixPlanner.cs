using VibeShield.Core.Models;

namespace VibeShield.Core.Reporting;

// Turns raw findings into a short "what to fix first" list.
// Vulnerable packages are merged per package, so one upgrade fixes all of them.
public static class FixPlanner
{
    public static IReadOnlyList<FixItem> Plan(IEnumerable<Finding> findings)
    {
        var open = findings.Where(f => f.Severity != Severity.Info).ToList();

        var packageItems = open
            .Where(f => f.Package is not null)
            .GroupBy(f => f.Package!)
            .Select(ForPackage);

        var otherItems = open
            .Where(f => f.Package is null)
            .Select(f => new FixItem(f.Severity, f.Title, f.Location, f.Fix));

        return packageItems.Concat(otherItems)
            .OrderBy(i => i.Severity)
            .ToList();
    }

    private static FixItem ForPackage(IGrouping<string, Finding> group)
    {
        var worst = group.Min(f => f.Severity);
        var count = group.Count();
        var target = group
            .Select(f => f.FixedVersion)
            .Where(v => v is not null)
            .MaxBy(v => ParseVersion(v!));

        var title = new LocalizedText(
            $"{group.Key}: {count} known {(count == 1 ? "vulnerability" : "vulnerabilities")}",
            $"{group.Key}: {count} חולשות ידועות");

        var fix = target is null
            ? new LocalizedText(
                "No fixed version has been published for at least one of these. Check the advisories, or replace the package.",
                "לפחות לאחת מהחולשות האלה עדיין אין גרסה מתוקנת. בדוק את דפי החולשות, או החלף את החבילה.")
            : new LocalizedText(
                $"npm install {group.Key}@{target} fixes all of them.",
                $"npm install {group.Key}@{target} מתקן את כולן.");

        return new FixItem(worst, title, group.First().Location, fix);
    }

    // "4.17.21" -> 4.17.21, "1.2.0-beta.1" -> 1.2.0. Compared as numbers, not text.
    public static Version ParseVersion(string text)
    {
        var core = text.Split('-', '+')[0];
        return Version.TryParse(core, out var v) ? v : new Version(0, 0);
    }
}
