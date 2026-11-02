using VibeShield.Core.Models;
using VibeShield.Core.Reporting;

namespace VibeShield.Tests;

public class IgnoreStoreTests
{
    private static Finding Sample(string ruleId = "SEC-001", string? location = "src/a.ts:3", string? evidence = "sk_live_...AAAA") => new()
    {
        RuleId = ruleId, Severity = Severity.Critical, Category = Category.Secrets,
        Title = new("t", "t"), Description = new("d", "d"), Fix = new("f", "f"),
        Location = location, Evidence = evidence
    };

    [Fact]
    public void Fingerprint_IsStableForSameFinding_AndDiffersForOthers()
    {
        Assert.Equal(FindingId.For(Sample()), FindingId.For(Sample()));
        Assert.NotEqual(FindingId.For(Sample()), FindingId.For(Sample(location: "src/b.ts:9")));
        Assert.NotEqual(FindingId.For(Sample()), FindingId.For(Sample(ruleId: "SEC-002")));
    }

    [Fact]
    public void Ignore_ThenReload_RemembersAcrossInstances()
    {
        var path = Path.Combine(Path.GetTempPath(), $"vibescan-ignores-{Guid.NewGuid():N}.json");
        try
        {
            var fp = FindingId.For(Sample());

            var store = new IgnoreStore(path);
            Assert.False(store.IsIgnored("projX", fp));
            store.Ignore("projX", fp, "reviewed, test key");
            Assert.True(store.IsIgnored("projX", fp));

            // A brand new instance reads the saved file.
            var reopened = new IgnoreStore(path);
            Assert.True(reopened.IsIgnored("projX", fp));
            Assert.False(reopened.IsIgnored("projY", fp));   // scoped per project

            reopened.Unignore("projX", fp);
            Assert.False(new IgnoreStore(path).IsIgnored("projX", fp));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
