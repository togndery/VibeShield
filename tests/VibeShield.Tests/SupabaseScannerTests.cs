using System.Net;
using System.Text;
using VibeShield.Core.Models;
using VibeShield.Scanners.Database;

namespace VibeShield.Tests;

public class SupabaseScannerTests
{
    private const string Url = "https://abcd1234.supabase.co";
    private const string PublishableKey = "sb_publishable_test";

    private sealed class FakeSupabase(Dictionary<string, long?> tableCounts, bool listTables = true) : HttpMessageHandler
    {
        public List<HttpMethod> Methods { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Methods.Add(request.Method);
            var path = request.RequestUri!.AbsolutePath;

            if (path == "/rest/v1/")
            {
                if (!listTables)
                    return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));
                var paths = string.Join(",", tableCounts.Keys.Select(t => $"\"/{t}\":{{}}").Append("\"/rpc/do_thing\":{}"));
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent($"{{\"paths\":{{\"/\":{{}},{paths}}}}}", Encoding.UTF8, "application/json")
                });
            }

            var table = path["/rest/v1/".Length..];
            if (!tableCounts.TryGetValue(table, out var count) || count is null)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Unauthorized));

            var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("") };
            response.Content.Headers.TryAddWithoutValidation("Content-Range", $"*/{count}");
            return Task.FromResult(response);
        }
    }

    private static ScanContext Context(string key = PublishableKey, string? projectPath = null) => new()
    {
        SupabaseUrl = Url, SupabaseAnonKey = key, OwnershipConfirmed = true, ProjectPath = projectPath
    };

    [Fact]
    public async Task ReportsOnlyTablesWithVisibleRows_AndRanksSensitiveNamesCritical()
    {
        var fake = new FakeSupabase(new() { ["profiles"] = 12, ["products"] = 30, ["orders"] = 0, ["secrets"] = null });
        var scanner = new SupabaseScanner(new HttpClient(fake));

        var findings = await scanner.ScanAsync(Context(), CancellationToken.None);

        Assert.Equal(2, findings.Count);
        Assert.Equal(Severity.Critical, findings.Single(f => f.Title.En.Contains("profiles")).Severity);
        Assert.Equal(Severity.High, findings.Single(f => f.Title.En.Contains("products")).Severity);
    }

    [Fact]
    public async Task NeverSendsAnythingButReadRequests()
    {
        var fake = new FakeSupabase(new() { ["profiles"] = 3 });
        var scanner = new SupabaseScanner(new HttpClient(fake));

        await scanner.ScanAsync(Context(), CancellationToken.None);

        Assert.All(fake.Methods, m => Assert.True(m == HttpMethod.Get || m == HttpMethod.Head));
    }

    [Fact]
    public async Task SecretKey_IsRefused_WithoutAnyRequest()
    {
        var payload = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"role\":\"service_role\"}")).TrimEnd('=');
        var fake = new FakeSupabase(new() { ["profiles"] = 3 });
        var scanner = new SupabaseScanner(new HttpClient(fake));

        var findings = await scanner.ScanAsync(Context($"eyJhbGciOiJIUzI1NiJ9.{payload}.sig"), CancellationToken.None);

        Assert.Equal("DB-002", Assert.Single(findings).RuleId);
        Assert.Empty(fake.Methods);
    }

    [Fact]
    public async Task FindsTableNamesInCode_WhenSupabaseDoesNotListThem()
    {
        var root = Directory.CreateTempSubdirectory("vibeshield-sb-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(root, "app.ts"), "const { data } = await supabase.from('profiles').select('*');");
            var fake = new FakeSupabase(new() { ["profiles"] = 5 }, listTables: false);
            var scanner = new SupabaseScanner(new HttpClient(fake));

            var findings = await scanner.ScanAsync(Context(projectPath: root), CancellationToken.None);

            Assert.Equal("DB-001", Assert.Single(findings).RuleId);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }

    [Theory]
    [InlineData("sb_secret_abc", true)]
    [InlineData("sb_publishable_abc", false)]
    [InlineData("not-a-jwt", false)]
    public void IsSecretKey_RecognisesKeyTypes(string key, bool expected)
    {
        Assert.Equal(expected, SupabaseScanner.IsSecretKey(key));
    }
}
