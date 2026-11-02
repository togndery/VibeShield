using System.Diagnostics;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Scanners.Config;
using VibeShield.Scanners.Database;
using VibeShield.Scanners.Dependencies;
using VibeShield.Scanners.Secrets;
using VibeShield.Scanners.Stack;
using VibeShield.Scanners.Web;

namespace VibeShield.Scanners;

public sealed class ScanEngine(IReadOnlyList<IScanner> scanners)
{
    public static ScanEngine CreateDefault(HttpClient http) =>
        new([new SecretsScanner(), new GitHistoryScanner(), new EnvFileScanner(), new DependencyScanner(new OsvClient(http)), new SupabaseScanner(http), new FirebaseScanner(http), new ConnectionStringScanner(), new SiteScanner(http), new StackScanner(http), new LinkScanner(http)]);

    public async Task<ScanResult> RunAsync(
        ScanContext context, IProgress<ScanProgress>? progress, CancellationToken ct)
    {
        var startedAt = DateTime.Now;
        var watch = Stopwatch.StartNew();
        var findings = new List<Finding>();
        var failed = new List<string>();

        var toRun = scanners
            .Where(s => s.CanRun(context) && (!s.RequiresOwnership || context.OwnershipConfirmed))
            .ToList();

        for (var i = 0; i < toRun.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var scanner = toRun[i];
            progress?.Report(new ScanProgress(scanner.Name, i + 1, toRun.Count, findings.Count));

            try
            {
                // Run off the UI thread so the window stays responsive.
                var result = await Task.Run(() => scanner.ScanAsync(context, ct), ct);
                findings.AddRange(result);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception)
            {
                // One broken scanner must not stop the others, but it must be reported.
                failed.Add(scanner.Name.En);
            }
        }

        return new ScanResult(context, findings, startedAt, watch.Elapsed, failed);
    }
}
