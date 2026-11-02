namespace VibeShield.Core.Models;

public record ScanContext
{
    public string? ProjectPath { get; init; }

    public Uri? SiteUrl { get; init; }

    public string? SupabaseUrl { get; init; }

    public string? SupabaseAnonKey { get; init; }

    public string? FirebaseProjectId { get; init; }

    public string? FirebaseApiKey { get; init; }

    // Analyzed statically (never connected to): the tool parses these for insecure settings only.
    public string? MySqlConnectionString { get; init; }

    public string? MsSqlConnectionString { get; init; }

    public string? MongoConnectionString { get; init; }

    public bool OwnershipConfirmed { get; init; }
}
