using VibeShield.Core.Models;

namespace VibeShield.Core.Scanning;

public record ScanProgress(LocalizedText ScannerName, int Index, int Total, int FindingsSoFar);
