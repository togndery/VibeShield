using System;
using System.Collections.Generic;
using System.Text;
using VibeShield.Core.Models;
using VibeShield.Scanners.Secrets;

namespace VibeShield.Tests
{
    public class SecretsScannerTests : IDisposable
    {
        private readonly string _root = Directory.CreateTempSubdirectory("vibeshield-").FullName;
        private readonly SecretsScanner _scanner = new();

        [Fact]
        public async Task ScanAsync_FindsKey_WithLocationAndMaskedEvidence()
        {
            var key = "sk_live_" + new string('A', 24);
            Directory.CreateDirectory(Path.Combine(_root, "src"));
            File.WriteAllLines(Path.Combine(_root, "src", "config.ts"),
            [
                "// payment config",
            "",
            $"const stripeKey = \"{key}\";"
            ]);

            var findings = await _scanner.ScanAsync(
                new ScanContext { ProjectPath = _root }, CancellationToken.None);

            var finding = Assert.Single(findings);
            Assert.Equal("SEC-001", finding.RuleId);
            Assert.Equal("src/config.ts:3", finding.Location);
            Assert.Equal("sk_live_...AAAA", finding.Evidence);
            Assert.DoesNotContain(key, finding.Evidence);
        }

        [Fact]
        public void CanRun_WithoutProjectPath_ReturnsFalse()
        {
            Assert.False(_scanner.CanRun(new ScanContext()));
        }

        public void Dispose() => Directory.Delete(_root, recursive: true);
    }
}
