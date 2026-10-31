using System.Net;
using System.Text;
using VibeShield.Core.Models;
using VibeShield.Scanners.Web;

namespace VibeShield.Tests;

public class LinkScannerTests
{
    // path -> (status, html). HEAD and GET both answered the same way.
    private sealed class FakeSite(Dictionary<string, (HttpStatusCode Status, string Html)> pages) : HttpMessageHandler
    {
        public List<HttpMethod> Methods { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Methods.Add(request.Method);
            var path = request.RequestUri!.AbsolutePath;
            if (!pages.TryGetValue(path, out var page))
                page = (HttpStatusCode.NotFound, "");

            var response = new HttpResponseMessage(page.Status)
            {
                Content = new StringContent(page.Html, Encoding.UTF8, "text/html"),
                RequestMessage = request
            };
            return Task.FromResult(response);
        }
    }

    private static ScanContext Context() => new()
    {
        SiteUrl = new Uri("https://my-app.example.com/"), OwnershipConfirmed = true
    };

    [Fact]
    public async Task FindsBrokenLink_ReportsStatusAndSourcePage()
    {
        var pages = new Dictionary<string, (HttpStatusCode, string)>
        {
            ["/"] = (HttpStatusCode.OK, "<a href=\"/ok\">ok</a> <a href=\"/missing\">gone</a>"),
            ["/ok"] = (HttpStatusCode.OK, "<html>fine</html>"),
            // "/missing" is not in the map -> 404
        };
        var scanner = new LinkScanner(new HttpClient(new FakeSite(pages)));

        var findings = await scanner.ScanAsync(Context(), CancellationToken.None);

        var finding = Assert.Single(findings);
        Assert.Equal("LINK-001", finding.RuleId);
        Assert.Contains("/missing", finding.Evidence);
        Assert.DoesNotContain("/ok", finding.Evidence);
    }

    [Fact]
    public async Task NoBrokenLinks_ReturnsNothing()
    {
        var pages = new Dictionary<string, (HttpStatusCode, string)>
        {
            ["/"] = (HttpStatusCode.OK, "<a href=\"/about\">about</a>"),
            ["/about"] = (HttpStatusCode.OK, "<html>about</html>"),
        };
        var scanner = new LinkScanner(new HttpClient(new FakeSite(pages)));

        Assert.Empty(await scanner.ScanAsync(Context(), CancellationToken.None));
    }

    [Fact]
    public async Task OnlySendsReadRequests()
    {
        var site = new FakeSite(new() { ["/"] = (HttpStatusCode.OK, "<a href=\"/x\">x</a>") });
        var scanner = new LinkScanner(new HttpClient(site));

        await scanner.ScanAsync(Context(), CancellationToken.None);

        Assert.All(site.Methods, m => Assert.True(m == HttpMethod.Get || m == HttpMethod.Head));
    }
}
