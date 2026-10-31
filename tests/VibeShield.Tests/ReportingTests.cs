using VibeShield.Core.Models;
using VibeShield.Core.Reporting;

namespace VibeShield.Tests;

public class ReportingTests
{
    private static Finding F(Severity s, string? package = null, string? fixedVersion = null) => new()
    {
        RuleId = "T", Severity = s, Category = Category.Dependencies,
        Title = new("t", "t"), Description = new("d", "d"), Fix = new("f", "f"),
        Location = "package.json", Package = package, FixedVersion = fixedVersion
    };

    [Fact]
    public void Score_SubtractsBySeverity_AndIgnoresInfo()
    {
        var findings = new[] { F(Severity.Critical), F(Severity.High), F(Severity.Info) };

        Assert.Equal(65, SecurityScore.Calculate(findings));
    }

    [Fact]
    public void Score_NeverGoesBelowZero()
    {
        var findings = Enumerable.Repeat(F(Severity.Critical), 10);

        Assert.Equal(0, SecurityScore.Calculate(findings));
    }

    [Fact]
    public void Plan_MergesPackage_AndPicksHighestFixedVersion()
    {
        var findings = new[]
        {
            F(Severity.Medium, "lodash", "4.17.21"),
            F(Severity.High, "lodash", "4.9.0"),
            F(Severity.Medium, "lodash", "4.18.0"),
        };

        var item = Assert.Single(FixPlanner.Plan(findings));

        Assert.Equal(Severity.High, item.Severity);
        Assert.Contains("lodash@4.18.0", item.Fix.En);
        Assert.Contains("3 known vulnerabilities", item.Title.En);
    }

    [Theory]
    [InlineData("4.17.21", "4.9.0")]
    [InlineData("10.0.0", "9.9.9")]
    [InlineData("1.2.0", "1.2.0-beta.1")]
    public void ParseVersion_ComparesNumerically(string higher, string lower)
    {
        Assert.True(FixPlanner.ParseVersion(higher) >= FixPlanner.ParseVersion(lower));
    }
}
