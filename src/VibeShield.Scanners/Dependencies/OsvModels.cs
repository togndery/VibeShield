using System.Text.Json.Serialization;

namespace VibeShield.Scanners.Dependencies;

public record OsvBatchRequest(List<OsvQuery> Queries);
public record OsvQuery(OsvPackage Package, string Version);
public record OsvPackage(string Name, string Ecosystem);

public record OsvBatchResponse(List<OsvBatchResult>? Results);
public record OsvBatchResult(List<OsvVulnRef>? Vulns);
public record OsvVulnRef(string Id);

public record OsvVulnerability(
    string Id,
    string? Summary,
    string? Details,
    List<string>? Aliases,
    [property: JsonPropertyName("database_specific")] OsvDatabaseSpecific? DatabaseSpecific,
    List<OsvAffected>? Affected);

public record OsvDatabaseSpecific(string? Severity);
public record OsvAffected(OsvPackage? Package, List<OsvRange>? Ranges);
public record OsvRange(List<OsvEvent>? Events);
public record OsvEvent(string? Introduced, string? Fixed);
