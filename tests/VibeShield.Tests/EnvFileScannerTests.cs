using System;
using System.Collections.Generic;
using System.Text;
using VibeShield.Scanners.Config;
using VibeShield.Core.Models;
using VibeShield.Scanners.Git;
namespace VibeShield.Tests
{
    public class EnvFileScannerTests
    {
        [Theory]
        [InlineData("NEXT_PUBLIC_OPENAI_API_KEY", true)]
        [InlineData("VITE_SUPABASE_SERVICE_ROLE_KEY", true)]
        [InlineData("REACT_APP_STRIPE_SECRET_KEY", true)]
        [InlineData("NEXT_PUBLIC_SUPABASE_ANON_KEY", false)]
        [InlineData("NEXT_PUBLIC_SUPABASE_URL", false)]
        [InlineData("OPENAI_API_KEY", false)]
        [InlineData("VITE_APP_TITLE", false)]
        public void IsPublicSecret_DetectsOnlyDangerousCombinations(string key, bool expected)
        {
            Assert.Equal(expected, EnvFileScanner.IsPublicSecret(key));
        }

        [Theory]
        [InlineData("API_KEY=abc", "API_KEY")]
        [InlineData("  export DB_PASSWORD = x", "DB_PASSWORD")]
        [InlineData("# NEXT_PUBLIC_SECRET=old", null)]
        [InlineData("", null)]
        [InlineData("=no-key", null)]
        public void ParseKey_HandlesCommonFormats(string line, string? expected)
        {
            Assert.Equal(expected, EnvFileScanner.ParseKey(line));
        }

        [Fact]
        public async Task Git_ReportsNotIgnored_ThenTracked()
        {
            var root = Directory.CreateTempSubdirectory("vibeshield-git-").FullName;
            try
            {
                await GitRunner.RunAsync(root, CancellationToken.None, "init", "-q");
                File.WriteAllText(Path.Combine(root, ".env"), "API_KEY=x");
                var scanner = new EnvFileScanner();
                var context = new ScanContext { ProjectPath = root };

                var notIgnored = await scanner.ScanAsync(context, CancellationToken.None);
                Assert.Equal("CFG-003", Assert.Single(notIgnored).RuleId);

                await GitRunner.RunAsync(root, CancellationToken.None, "add", "-f", ".env");
                var tracked = await scanner.ScanAsync(context, CancellationToken.None);
                Assert.Equal("CFG-002", Assert.Single(tracked).RuleId);
            }
            finally
            {
                ForceDelete(root);
            }
        }

        private static void ForceDelete(string path)
        {
            foreach (var file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
                File.SetAttributes(file, FileAttributes.Normal);
            Directory.Delete(path, recursive: true);
        }
    }
}
