using VibeShield.Core.Models;
using VibeShield.Scanners.Database;

namespace VibeShield.Tests;

public class ConnectionStringScannerTests
{
    private static bool Has(IReadOnlyList<Finding> f, string ruleId) => f.Any(x => x.RuleId == ruleId);

    [Fact]
    public void Postgres_SslDisabled_AndHasPassword_FlagsEncryptionOnly()
    {
        var f = ConnectionStringScanner.Analyze("MySQL", "postgres://app:s3cret@db.example.com:5432/app?sslmode=disable");

        Assert.True(Has(f, "DBC-001"));   // encryption off
        Assert.False(Has(f, "DBC-002"));  // has password
        Assert.False(Has(f, "DBC-003"));  // has auth
        Assert.True(Has(f, "DBC-004"));   // public host
    }

    [Fact]
    public void Mongo_NoAuth_IsFlagged()
    {
        var f = ConnectionStringScanner.Analyze("MongoDB", "mongodb://db.example.com:27017/app");
        Assert.True(Has(f, "DBC-003"));
    }

    [Fact]
    public void Localhost_NoPassword_IsNotMarkedPublic()
    {
        var f = ConnectionStringScanner.Analyze("MySQL", "mysql://root@localhost:3306/app");
        Assert.True(Has(f, "DBC-002"));   // user, no password
        Assert.False(Has(f, "DBC-004"));  // localhost is not public
    }

    [Fact]
    public void SqlServer_KeyValue_EncryptFalse_IsFlagged_AndPasswordMasked()
    {
        var conn = "Server=db.example.com;Database=app;User Id=sa;Password=P@ssw0rd!;Encrypt=False";
        var f = ConnectionStringScanner.Analyze("SQL Server", conn);

        Assert.True(Has(f, "DBC-001"));
        var any = f.First(x => x.RuleId == "DBC-010");
        Assert.DoesNotContain("P@ssw0rd!", any.Evidence);
    }

    [Fact]
    public void AlwaysReturnsTheInfoReview()
    {
        var f = ConnectionStringScanner.Analyze("MySQL", "mysql://app:pw@localhost/app");
        Assert.True(Has(f, "DBC-010"));
    }

    [Fact]
    public void EmptyInput_ReturnsNothing()
    {
        Assert.Empty(ConnectionStringScanner.Analyze("MySQL", ""));
        Assert.Empty(ConnectionStringScanner.Analyze("MySQL", null));
    }
}
