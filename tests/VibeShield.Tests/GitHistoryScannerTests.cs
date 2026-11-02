using VibeShield.Core.Models;
using VibeShield.Scanners.Git;
using VibeShield.Scanners.Secrets;

namespace VibeShield.Tests;

public class GitHistoryScannerTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("vibeshield-hist-").FullName;

    private async Task GitAsync(params string[] args) =>
        await GitRunner.RunAsync(_root, CancellationToken.None, args);

    private async Task CommitAsync(string file, string content, string message)
    {
        File.WriteAllText(Path.Combine(_root, file), content);
        await GitAsync("add", "-A");
        await GitAsync("-c", "user.email=t@t.co", "-c", "user.name=T", "commit", "-q", "-m", message);
    }

    [Fact]
    public async Task SecretAddedThenRemoved_IsReportedAsHistory()
    {
        await GitAsync("init", "-q");
        var key = "sk_live_" + new string('A', 24);
        await CommitAsync("config.ts", $"const k = \"{key}\";", "add key");
        await CommitAsync("config.ts", "const k = process.env.KEY;", "remove key");

        var scanner = new GitHistoryScanner();
        var findings = await scanner.ScanAsync(new ScanContext { ProjectPath = _root }, CancellationToken.None);

        var finding = Assert.Single(findings, f => f.RuleId == "SEC-001-HIST");
        Assert.Equal(Severity.Critical, finding.Severity);
        Assert.DoesNotContain(key, finding.Evidence);        // masked
        Assert.Contains("filter-repo", finding.Fix.En);
    }

    [Fact]
    public async Task SecretStillInCurrentCode_IsNotReportedHere()
    {
        await GitAsync("init", "-q");
        var key = "sk_live_" + new string('B', 24);
        await CommitAsync("config.ts", $"const k = \"{key}\";", "add key");
        // never removed -> the normal SecretsScanner owns this one, not the history scanner.

        var scanner = new GitHistoryScanner();
        var findings = await scanner.ScanAsync(new ScanContext { ProjectPath = _root }, CancellationToken.None);

        Assert.Empty(findings);
    }

    [Fact]
    public void CanRun_RequiresAGitRepository()
    {
        Assert.False(new GitHistoryScanner().CanRun(new ScanContext { ProjectPath = _root }));
    }

    public void Dispose()
    {
        foreach (var f in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
        {
            try { File.SetAttributes(f, FileAttributes.Normal); } catch { }
        }
        try { Directory.Delete(_root, recursive: true); } catch { }
    }
}
