using System.Net;
using System.Text;
using VibeShield.Core.Models;
using VibeShield.Scanners.Database;

namespace VibeShield.Tests;

public class FirebaseScannerTests
{
    private sealed class FakeFirebase(Func<Uri, (HttpStatusCode, string)> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var (status, body) = respond(request.RequestUri!);
            return Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
        }
    }

    [Fact]
    public async Task OpenRealtimeDatabase_IsCritical()
    {
        var handler = new FakeFirebase(uri =>
            uri.Host.Contains("firebaseio.com") ? (HttpStatusCode.OK, "{\"users\":true}") : (HttpStatusCode.Forbidden, "{}"));
        var scanner = new FirebaseScanner(new HttpClient(handler));

        var findings = await scanner.ScanAsync(
            new ScanContext { FirebaseProjectId = "my-proj", OwnershipConfirmed = true }, CancellationToken.None);

        var rtdb = Assert.Single(findings, f => f.RuleId == "FB-001");
        Assert.Equal(Severity.Critical, rtdb.Severity);
    }

    [Fact]
    public async Task ProtectedProject_HasNoOpenFindings()
    {
        var handler = new FakeFirebase(_ => (HttpStatusCode.Unauthorized, "{\"error\":\"Permission denied\"}"));
        var scanner = new FirebaseScanner(new HttpClient(handler));

        var findings = await scanner.ScanAsync(
            new ScanContext { FirebaseProjectId = "my-proj", FirebaseApiKey = "AIzaKey", OwnershipConfirmed = true },
            CancellationToken.None);

        Assert.DoesNotContain(findings, f => f.RuleId is "FB-001" or "FB-002");
    }
}
