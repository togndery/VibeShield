using System.Net.Http.Json;

namespace VibeShield.Scanners.Dependencies;

public sealed class OsvClient(HttpClient http)
{
    private const int BatchSize = 1000;
    private static readonly Uri BaseUri = new("https://api.osv.dev/");

    public async Task<Dictionary<PackageRef, List<string>>> QueryAsync(
        IReadOnlyList<PackageRef> packages, CancellationToken ct)
    {
        var result = new Dictionary<PackageRef, List<string>>();

        foreach (var chunk in packages.Chunk(BatchSize))
        {
            var request = new OsvBatchRequest(
                chunk.Select(p => new OsvQuery(new OsvPackage(p.Name, "npm"), p.Version)).ToList());

            using var response = await http.PostAsJsonAsync(new Uri(BaseUri, "v1/querybatch"), request, ct);
            response.EnsureSuccessStatusCode();

            var body = await response.Content.ReadFromJsonAsync<OsvBatchResponse>(ct);
            if (body?.Results is null)
                continue;

            for (var i = 0; i < chunk.Length && i < body.Results.Count; i++)
            {
                var ids = body.Results[i].Vulns?.Select(v => v.Id).ToList();
                if (ids is { Count: > 0 })
                    result[chunk[i]] = ids;
            }
        }

        return result;
    }

    public Task<OsvVulnerability?> GetVulnerabilityAsync(string id, CancellationToken ct) =>
        http.GetFromJsonAsync<OsvVulnerability>(
            new Uri(BaseUri, $"v1/vulns/{Uri.EscapeDataString(id)}"), ct);
}
