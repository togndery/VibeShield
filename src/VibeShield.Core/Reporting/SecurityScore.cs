using VibeShield.Core.Models;

namespace VibeShield.Core.Reporting;

// A simple, explainable score: start at 100 and subtract per open finding.
public static class SecurityScore
{
    public static int Calculate(IEnumerable<Finding> findings)
    {
        var penalty = findings.Sum(f => f.Severity switch
        {
            Severity.Critical => 25,
            Severity.High => 10,
            Severity.Medium => 4,
            Severity.Low => 1,
            _ => 0
        });

        return Math.Max(0, 100 - penalty);
    }

    public static LocalizedText Label(int score) => score switch
    {
        >= 90 => new("Good", "טוב"),
        >= 70 => new("Needs attention", "דורש תשומת לב"),
        >= 40 => new("At risk", "בסיכון"),
        _ => new("Critical risk", "סיכון קריטי")
    };
}
