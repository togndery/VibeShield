using System.Security.Cryptography;
using System.Text;
using VibeShield.Core.Models;

namespace VibeShield.Core.Reporting;

// A stable fingerprint for a finding, so "ignore this" survives across scans.
// Based on the rule, where it was found and the (masked) evidence — not the scan time.
public static class FindingId
{
    public static string For(Finding finding)
    {
        var raw = $"{finding.RuleId}\n{finding.Location}\n{finding.Evidence}";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(hash.AsSpan(0, 10)).ToLowerInvariant();
    }
}
