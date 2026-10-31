namespace VibeShield.Core.Models;

public record ScanResult(
    ScanContext Context,
    IReadOnlyList<Finding> Findings,
    DateTime StartedAt,
    TimeSpan Duration,
    IReadOnlyList<string> FailedScanners)
{
    public int Count(Severity severity) => Findings.Count(f => f.Severity == severity);
}
