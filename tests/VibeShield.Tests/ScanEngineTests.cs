using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Scanners;

namespace VibeShield.Tests;

public class ScanEngineTests
{
    private sealed class FakeScanner(string name, bool throws = false, bool needsOwnership = false) : IScanner
    {
        public LocalizedText Name { get; } = new(name, name);
        public bool RequiresOwnership => needsOwnership;
        public bool CanRun(ScanContext context) => true;

        public Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
        {
            if (throws)
                throw new InvalidOperationException("boom");

            IReadOnlyList<Finding> one =
            [
                new Finding
                {
                    RuleId = "TEST-1", Severity = Severity.High, Category = Category.Secrets,
                    Title = new("t", "t"), Description = new("d", "d"), Fix = new("f", "f")
                }
            ];
            return Task.FromResult(one);
        }
    }

    [Fact]
    public async Task RunAsync_KeepsGoing_WhenOneScannerFails()
    {
        var engine = new ScanEngine([new FakeScanner("A"), new FakeScanner("Broken", throws: true), new FakeScanner("C")]);

        var result = await engine.RunAsync(new ScanContext(), null, CancellationToken.None);

        Assert.Equal(2, result.Findings.Count);
        Assert.Equal(["Broken"], result.FailedScanners);
    }

    [Fact]
    public async Task RunAsync_SkipsOwnershipScanners_WhenNotConfirmed()
    {
        var engine = new ScanEngine([new FakeScanner("Local"), new FakeScanner("Remote", needsOwnership: true)]);

        var result = await engine.RunAsync(new ScanContext { OwnershipConfirmed = false }, null, CancellationToken.None);

        Assert.Single(result.Findings);
    }
}
