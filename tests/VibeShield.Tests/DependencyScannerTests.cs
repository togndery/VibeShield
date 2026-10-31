using System.Net;
using System.Text;
using VibeShield.Core.Models;
using VibeShield.Scanners.Dependencies;

namespace VibeShield.Tests;

public class DependencyScannerTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("vibeshield-deps-").FullName;

    private sealed class RoutingHandler(Func<HttpRequestMessage, string> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(respond(request), Encoding.UTF8, "application/json")
            });
    }

    private sealed class FailingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            throw new HttpRequestException("No network");
    }

    private void WriteLockFile() => File.WriteAllText(Path.Combine(_root, "package-lock.json"), """
        {
          "lockfileVersion": 3,
          "packages": {
            "": { "name": "demo" },
            "node_modules/lodash": { "version": "4.17.15" }
          }
        }
        """);

    [Fact]
    public async Task ScanAsync_ReturnsFinding_WithSeverityAndFix()
    {
        WriteLockFile();
        var handler = new RoutingHandler(request =>
            request.RequestUri!.AbsolutePath.EndsWith("querybatch")
                ? """{ "results": [ { "vulns": [ { "id": "GHSA-test-0001" } ] } ] }"""
                : """
                  {
                    "id": "GHSA-test-0001",
                    "summary": "Prototype pollution in lodash",
                    "database_specific": { "severity": "HIGH" },
                    "affected": [ {
                      "package": { "name": "lodash", "ecosystem": "npm" },
                      "ranges": [ { "events": [ { "introduced": "0" }, { "fixed": "4.17.19" } ] } ]
                    } ]
                  }
                  """);
        var scanner = new DependencyScanner(new OsvClient(new HttpClient(handler)));

        var findings = await scanner.ScanAsync(new ScanContext { ProjectPath = _root }, CancellationToken.None);

        var finding = Assert.Single(findings);
        Assert.Equal("DEP-001", finding.RuleId);
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Equal("lodash@4.17.15 · GHSA-test-0001", finding.Evidence);
        Assert.Contains("4.17.19", finding.Fix.En);
    }

    [Fact]
    public async Task ScanAsync_WhenOsvIsUnreachable_ReturnsInfoFinding()
    {
        WriteLockFile();
        var scanner = new DependencyScanner(new OsvClient(new HttpClient(new FailingHandler())));

        var findings = await scanner.ScanAsync(new ScanContext { ProjectPath = _root }, CancellationToken.None);

        var finding = Assert.Single(findings);
        Assert.Equal("DEP-000", finding.RuleId);
        Assert.Equal(Severity.Info, finding.Severity);
    }

    [Theory]
    [InlineData("CRITICAL", Severity.Critical)]
    [InlineData("HIGH", Severity.High)]
    [InlineData("MODERATE", Severity.Medium)]
    [InlineData("low", Severity.Low)]
    [InlineData(null, Severity.Medium)]
    public void MapSeverity_ConvertsOsvValues(string? osv, Severity expected)
    {
        Assert.Equal(expected, DependencyScanner.MapSeverity(osv));
    }

    public void Dispose() => Directory.Delete(_root, recursive: true);
}
