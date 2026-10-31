using VibeShield.Core.Models;

namespace VibeShield.Core.Reporting;

public record FixItem(Severity Severity, LocalizedText Title, string? Location, LocalizedText Fix);
