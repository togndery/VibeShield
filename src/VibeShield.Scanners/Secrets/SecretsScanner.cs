using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Core.Security;
using VibeShield.Scanners.Files;

namespace VibeShield.Scanners.Secrets
{
    public sealed class SecretsScanner :IScanner
    {
        public LocalizedText Name { get; } = new("Secrets in code ", "סודות בקוד");

        public bool RequiresOwnership => false;

        public bool CanRun(ScanContext context) =>
        !string.IsNullOrWhiteSpace(context.ProjectPath)
        && Directory.Exists(context.ProjectPath);

        public async Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
        {
            var root = context.ProjectPath!;
            var findings = new List<Finding>();

            foreach (var file in ProjectFileWalker.Enumerate(root))
            {
                ct.ThrowIfCancellationRequested();

                var relativePath = Path.GetRelativePath(root, file).Replace('\\', '/');
                var lineNumber = 0;

                try
                {
                    await foreach (var line in File.ReadLinesAsync(file, ct))
                    {
                        lineNumber++;

                        if (line.Contains('\0'))
                            break;

                        ScanLine(line, relativePath, lineNumber, findings);
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }

            return findings;
        }

        private static void ScanLine(string line, string file, int lineNumber, List<Finding> findings)
        {
            foreach (var rule in SecretRules.All)
            {
                Match match;
                try
                {
                    match = rule.Pattern.Match(line);
                }
                catch (RegexMatchTimeoutException)
                {
                    continue;
                }

                if (!match.Success)
                    continue;

                findings.Add(new Finding
                {
                    RuleId = rule.RuleId,
                    Severity = rule.Severity,
                    Category = Category.Secrets,
                    Title = rule.Title,
                    Description = rule.Description,
                    Fix = rule.Fix,
                    Location = $"{file}:{lineNumber}",
                    Evidence = SecretMasker.Mask(match.Value)
                });
            }
        }
    }
}
