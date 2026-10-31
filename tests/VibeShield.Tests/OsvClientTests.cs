using System.Net;
using System.Text;
using VibeShield.Scanners.Dependencies;

namespace VibeShield.Tests;

public class OsvClientTests
{
    private sealed class FakeHandler(string responseJson) : HttpMessageHandler
    {
        public List<string> RequestBodies { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken ct)
        {
            if (request.Content is not null)
                RequestBodies.Add(await request.Content.ReadAsStringAsync(ct));

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(responseJson, Encoding.UTF8, "application/json")
            };
        }
    }

    [Fact]
    public async Task QueryAsync_MapsResultsToPackagesByOrder()
    {
        var handler = new FakeHandler("""
            { "results": [ { "vulns": [ { "id": "GHSA-test-0001" } ] }, {} ] }
            """);
        var client = new OsvClient(new HttpClient(handler));
        var vulnerable = new PackageRef("lodash", "4.17.15");
        var safe = new PackageRef("react", "18.2.0");

        var result = await client.QueryAsync([vulnerable, safe], CancellationToken.None);

        Assert.Equal(["GHSA-test-0001"], result[vulnerable]);
        Assert.False(result.ContainsKey(safe));
        Assert.Contains("\"ecosystem\":\"npm\"", Assert.Single(handler.RequestBodies));
    }

    [Fact]
    public async Task GetVulnerabilityAsync_ReadsSeverityAndFixedVersion()
    {
        var handler = new FakeHandler("""
            {
              "id": "GHSA-test-0001",
              "summary": "Prototype pollution in lodash",
              "aliases": [ "CVE-2020-0000" ],
              "database_specific": { "severity": "HIGH" },
              "affected": [ {
                "package": { "name": "lodash", "ecosystem": "npm" },
                "ranges": [ { "events": [ { "introduced": "0" }, { "fixed": "4.17.19" } ] } ]
              } ]
            }
            """);
        var client = new OsvClient(new HttpClient(handler));

        var vuln = await client.GetVulnerabilityAsync("GHSA-test-0001", CancellationToken.None);

        Assert.NotNull(vuln);
        Assert.Equal("HIGH", vuln.DatabaseSpecific?.Severity);
        Assert.Equal("4.17.19", vuln.Affected![0].Ranges![0].Events![1].Fixed);
    }
}
