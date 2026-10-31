using System.Net;
using System.Text;
using VibeShield.Core.Models;
using VibeShield.Scanners.Stack;

namespace VibeShield.Tests;

public class StackScannerTests
{
    private sealed class FakeSite(Dictionary<string, string> headers, string html) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(html, Encoding.UTF8, "text/html"),
                RequestMessage = request
            };
            foreach (var (k, v) in headers)
                response.Headers.TryAddWithoutValidation(k, v);
            return Task.FromResult(response);
        }
    }

    private static StackScanner SiteOnly(Dictionary<string, string> headers, string html = "<html></html>") =>
        new(new HttpClient(new FakeSite(headers, html)));

    private static string Evidence(IReadOnlyList<Finding> findings) =>
        findings.Single(f => f.RuleId == "TECH-001").Evidence ?? "";

    [Fact]
    public async Task FromCode_DetectsNodeFrameworkAndDatabase()
    {
        var root = Directory.CreateTempSubdirectory("vibeshield-stack-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(root, "package.json"),
                """{ "dependencies": { "next": "14.0.0", "@supabase/supabase-js": "2.39.0" } }""");
            Directory.CreateDirectory(Path.Combine(root, "prisma"));
            File.WriteAllText(Path.Combine(root, "prisma", "schema.prisma"),
                "datasource db {\n provider = \"postgresql\"\n url = env(\"DATABASE_URL\")\n}");

            var scanner = new StackScanner(new HttpClient(new FakeSite(new(), "")));
            var findings = await scanner.ScanAsync(new ScanContext { ProjectPath = root }, CancellationToken.None);

            var evidence = Evidence(findings);
            Assert.Contains("Node.js", evidence);
            Assert.Contains("Next.js", evidence);
            Assert.Contains("PostgreSQL", evidence);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task FromSite_DetectsHostingAndFramework_WithoutAProjectFolder()
    {
        var headers = new Dictionary<string, string>
        {
            ["Server"] = "Vercel",
            ["x-vercel-id"] = "abc123"
        };
        var scanner = SiteOnly(headers, "<html><body><script src=\"/_next/static/app.js\"></script></body></html>");

        var findings = await scanner.ScanAsync(
            new ScanContext { SiteUrl = new Uri("https://my-app.example.com/") }, CancellationToken.None);

        var evidence = Evidence(findings);
        Assert.Contains("Vercel", evidence);
        Assert.Contains("Next.js", evidence);
    }

    [Fact]
    public async Task VersionInServerHeader_IsReportedAsLow()
    {
        var scanner = SiteOnly(new Dictionary<string, string> { ["Server"] = "nginx/1.18.0" });

        var findings = await scanner.ScanAsync(
            new ScanContext { SiteUrl = new Uri("https://my-app.example.com/") }, CancellationToken.None);

        var version = Assert.Single(findings, f => f.RuleId == "TECH-010");
        Assert.Equal(Severity.Low, version.Severity);
    }

    [Fact]
    public async Task NothingDetected_ReturnsNoFindings()
    {
        var scanner = SiteOnly(new Dictionary<string, string>(), "<html></html>");

        var findings = await scanner.ScanAsync(
            new ScanContext { SiteUrl = new Uri("https://my-app.example.com/") }, CancellationToken.None);

        Assert.Empty(findings);
    }
}
