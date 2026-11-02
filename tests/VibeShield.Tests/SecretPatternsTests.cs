using VibeShield.Core.Models;
using VibeShield.Scanners.Secrets;

namespace VibeShield.Tests;

public class SecretPatternsTests
{
    // Builds a throwaway project folder with one source file, runs the real scanner over it,
    // and returns the findings. All "secrets" below are obviously fake test values.
    private static async Task<IReadOnlyList<Finding>> Scan(string fileContents, string fileName = "app.ts")
    {
        var dir = Path.Combine(Path.GetTempPath(), "vs_sec_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            await File.WriteAllTextAsync(Path.Combine(dir, fileName), fileContents);
            var scanner = new SecretsScanner();
            var ctx = new ScanContext { ProjectPath = dir };
            return await scanner.ScanAsync(ctx, CancellationToken.None);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    private static bool Has(IReadOnlyList<Finding> f, string ruleId) => f.Any(x => x.RuleId == ruleId);

    [Fact]
    public async Task DetectsGoogleApiKey()
    {
        var f = await Scan("const k = \"AIzaSyD-ExampleKey1234567890abcdefghIJK\";");
        Assert.True(Has(f, "SEC-007"));
    }

    [Fact]
    public async Task DetectsSlackToken()
    {
        var f = await Scan("const t = \"xoxb-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx\";");
        Assert.True(Has(f, "SEC-008"));
    }

    [Fact]
    public async Task DetectsSendGridKey()
    {
        var f = await Scan("SENDGRID_API_KEY=SG.AbCdEfGhIjKlMnOpQrStUv.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfG");
        Assert.True(Has(f, "SEC-009"));
    }

    [Fact]
    public async Task DetectsTwilioKey()
    {
        var f = await Scan("const sid = \"SK0123456789abcdef0123456789abcdef\";");
        Assert.True(Has(f, "SEC-010"));
    }

    [Fact]
    public async Task DetectsJwt()
    {
        var jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        var f = await Scan($"const token = \"{jwt}\";");
        // JWT rule is specific, so it wins and the generic rule is suppressed on that line.
        Assert.True(Has(f, "SEC-011"));
    }

    [Fact]
    public async Task DetectsGenericHighEntropySecret()
    {
        var f = await Scan("const apiKey = \"Zx9Kq2Lm7Pw4Rt1Yv6Bn3Hs8Jd5Fg0Qw\";");
        Assert.True(Has(f, "SEC-100"));
    }

    [Fact]
    public async Task IgnoresPlaceholderValues()
    {
        var f = await Scan("const apiKey = \"your_api_key_here_please\";");
        Assert.False(Has(f, "SEC-100"));
    }

    [Fact]
    public async Task SpecificRuleSuppressesGenericOnSameLine()
    {
        // The Stripe key also sits next to a secret-ish name, but we should report it once, as SEC-001.
        var f = await Scan("const stripeKey = \"sk_live_51H8xMnOpQrStUvWxYz0123456789ABCD\";");
        Assert.True(Has(f, "SEC-001"));
        Assert.False(Has(f, "SEC-100"));
    }
}
