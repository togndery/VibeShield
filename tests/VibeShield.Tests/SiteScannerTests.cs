using System.Net;
using System.Text;
using VibeShield.Core.Models;
using VibeShield.Scanners.Web;

namespace VibeShield.Tests;

public class SiteScannerTests
{
    // A fake website: path -> (status, body, headers). Unknown paths return the SPA's index.html, like many real hosts.
    private sealed class FakeSite(Dictionary<string, (HttpStatusCode Status, string Body)> pages,
        Dictionary<string, string>? headers = null) : HttpMessageHandler
    {
        public List<HttpMethod> Methods { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Methods.Add(request.Method);
            var uri = request.RequestUri!;

            // Simulate a redirect from http:// to https:// (a real handler updates the request the same way).
            if (uri.Scheme == "http")
            {
                uri = new UriBuilder(uri) { Scheme = "https", Port = -1 }.Uri;
                request.RequestUri = uri;
            }

            var (status, body) = pages.TryGetValue(uri.AbsolutePath, out var p)
                ? p
                : (HttpStatusCode.OK, "<!doctype html><html><body>app</body></html>");

            var response = new HttpResponseMessage(status)
            {
                Content = new StringContent(body, Encoding.UTF8, "text/html"),
                RequestMessage = request
            };
            foreach (var (k, v) in headers ?? new Dictionary<string, string>())
                response.Headers.TryAddWithoutValidation(k, v);
            return Task.FromResult(response);
        }
    }

    private static ScanContext Context() => new()
    {
        SiteUrl = new Uri("https://my-app.example.com/"), OwnershipConfirmed = true
    };

    private static readonly Dictionary<string, string> GoodHeaders = new()
    {
        ["Strict-Transport-Security"] = "max-age=31536000",
        ["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'",
        ["X-Content-Type-Options"] = "nosniff",
        ["Referrer-Policy"] = "strict-origin-when-cross-origin"
    };

    [Fact]
    public async Task WellConfiguredSite_HasNoFindings()
    {
        var site = new FakeSite(new() { ["/"] = (HttpStatusCode.OK, "<!doctype html><html></html>") }, GoodHeaders);

        var findings = await new SiteScanner(new HttpClient(site)).ScanAsync(Context(), CancellationToken.None);

        Assert.Empty(findings);
    }

    [Fact]
    public async Task SpaFallbackPage_IsNotReportedAsAnExposedEnvFile()
    {
        // Every unknown path, including /.env, returns index.html with 200.
        var site = new FakeSite(new(), GoodHeaders);

        var findings = await new SiteScanner(new HttpClient(site)).ScanAsync(Context(), CancellationToken.None);

        Assert.DoesNotContain(findings, f => f.RuleId == "WEB-003");
    }

    [Fact]
    public async Task RealEnvFile_IsCritical_AndItsContentIsNotStored()
    {
        var site = new FakeSite(new()
        {
            ["/"] = (HttpStatusCode.OK, "<!doctype html><html></html>"),
            ["/.env"] = (HttpStatusCode.OK, "DATABASE_URL=postgres://secret-value\nAPI_KEY=abc123"),
        }, GoodHeaders);

        var findings = await new SiteScanner(new HttpClient(site)).ScanAsync(Context(), CancellationToken.None);

        var env = Assert.Single(findings, f => f.RuleId == "WEB-003");
        Assert.Equal(Severity.Critical, env.Severity);
        Assert.DoesNotContain("secret-value", env.Evidence);
    }

    [Fact]
    public async Task MissingHeaders_AreReported()
    {
        var site = new FakeSite(new() { ["/"] = (HttpStatusCode.OK, "<!doctype html><html></html>") });

        var findings = await new SiteScanner(new HttpClient(site)).ScanAsync(Context(), CancellationToken.None);

        Assert.Contains(findings, f => f.RuleId == "WEB-010");
        Assert.Contains(findings, f => f.RuleId == "WEB-011");
    }

    [Fact]
    public async Task SecretInBundledJavaScript_IsFound_AndMasked()
    {
        var key = "sk_live_" + new string('A', 24);
        var site = new FakeSite(new()
        {
            ["/"] = (HttpStatusCode.OK, "<!doctype html><html><script src=\"/assets/app.js\"></script></html>"),
            ["/assets/app.js"] = (HttpStatusCode.OK, $"const k=\"{key}\";"),
        }, GoodHeaders);

        var findings = await new SiteScanner(new HttpClient(site)).ScanAsync(Context(), CancellationToken.None);

        var secret = Assert.Single(findings, f => f.RuleId == "WEB-020");
        Assert.DoesNotContain(key, secret.Evidence);
    }

    [Fact]
    public async Task OnlySendsReadRequests()
    {
        // GET reads pages and files; OPTIONS is a CORS preflight. Neither changes anything.
        // The scanner must never send POST/PUT/PATCH/DELETE.
        var site = new FakeSite(new(), GoodHeaders);

        await new SiteScanner(new HttpClient(site)).ScanAsync(Context(), CancellationToken.None);

        Assert.All(site.Methods, m => Assert.True(m == HttpMethod.Get || m == HttpMethod.Options, $"unexpected method: {m}"));
    }

    [Fact]
    public void Cors_ReflectedOriginWithCredentials_IsCritical()
    {
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Access-Control-Allow-Origin"] = "https://probe.vibescan.invalid",
            ["Access-Control-Allow-Credentials"] = "true"
        };

        var finding = SiteScanner.EvaluateCors(new Uri("https://my-app.example.com/api/me"), headers);

        Assert.NotNull(finding);
        Assert.Equal(Severity.Critical, finding.Severity);
    }

    [Fact]
    public void Cors_ReflectedOriginWithoutCredentials_IsNotFlagged()
    {
        // Reflecting an origin without credentials is normal for public APIs: no finding.
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Access-Control-Allow-Origin"] = "https://probe.vibescan.invalid"
        };

        Assert.Null(SiteScanner.EvaluateCors(new Uri("https://my-app.example.com/api/me"), headers));
    }

    [Fact]
    public void Cors_NoCorsHeaders_IsNotFlagged()
    {
        Assert.Null(SiteScanner.EvaluateCors(new Uri("https://my-app.example.com/"),
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)));
    }
}
