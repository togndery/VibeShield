using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Core.Security;
using VibeShield.Scanners.Files;

namespace VibeShield.Scanners.Secrets
{
    public sealed partial class SecretsScanner : IScanner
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
            var matchedSpecific = false;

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

                matchedSpecific = true;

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

            // A specific rule already named the secret on this line; don't also raise the generic one.
            if (!matchedSpecific)
                ScanGeneric(line, file, lineNumber, findings);
        }

        // Generic catch-all: a secret-looking variable assigned a long, high-entropy value.
        // Deliberately conservative — it requires a secret-ish keyword next to the value AND a
        // high Shannon entropy AND mixed character classes, so placeholders and plain words are skipped.
        private static void ScanGeneric(string line, string file, int lineNumber, List<Finding> findings)
        {
            Match m;
            try
            {
                m = GenericSecret().Match(line);
            }
            catch (RegexMatchTimeoutException)
            {
                return;
            }

            if (!m.Success)
                return;

            var value = m.Groups["val"].Value;

            if (!LooksLikeSecret(value))
                return;

            findings.Add(new Finding
            {
                RuleId = "SEC-100",
                Severity = Severity.Medium,
                Category = Category.Secrets,
                Title = new("Possible hard-coded secret (high-entropy value)",
                            "ייתכן סוד מקודד-קשיח (מחרוזת בעלת אנטרופיה גבוהה)"),
                Description = new(
                    "A variable named like a secret is assigned a long, random-looking value. This is often a real API key, token or password left in the code.",
                    "משתנה ששמו מרמז על סוד מקבל ערך ארוך שנראה אקראי. לעתים קרובות זה מפתח API, טוקן או סיסמה אמיתיים שנשכחו בקוד."),
                Fix = new(
                    "If this is a real secret, move it to a server-side environment variable and rotate it. If it is a false positive (a hash, an id or test data), you can ignore this finding.",
                    "אם זה סוד אמיתי — העבר אותו למשתנה סביבה בצד השרת והחלף אותו. אם זו התראת שווא (hash, מזהה או נתוני בדיקה) — אפשר להתעלם מהממצא."),
                Location = $"{file}:{lineNumber}",
                Evidence = SecretMasker.Mask(value)
            });
        }

        private static bool LooksLikeSecret(string value)
        {
            if (value.Length < 20)
                return false;

            var lower = value.ToLowerInvariant();
            foreach (var junk in Placeholders)
                if (lower.Contains(junk, StringComparison.Ordinal))
                    return false;

            // Real secrets mix character classes; natural-language placeholders usually don't.
            var hasDigit = value.Any(char.IsDigit);
            var hasUpper = value.Any(char.IsUpper);
            var hasLower = value.Any(char.IsLower);
            if (!hasDigit && !(hasUpper && hasLower))
                return false;

            return ShannonEntropy(value) >= 3.5;
        }

        private static readonly string[] Placeholders =
        [
            "example", "your_", "your-", "yourkey", "changeme", "change_me", "placeholder",
            "xxxx", "0000", "1234", "aaaa", "todo", "sample", "dummy", "redacted",
            "<", ">", "{{", "}}", "insert", "replace"
        ];

        private static double ShannonEntropy(string s)
        {
            var counts = new Dictionary<char, int>();
            foreach (var c in s)
                counts[c] = counts.GetValueOrDefault(c) + 1;

            double entropy = 0;
            int n = s.Length;
            foreach (var kv in counts)
            {
                double p = (double)kv.Value / n;
                entropy -= p * Math.Log2(p);
            }
            return entropy;
        }

        // keyword  [: or =]  optional-quote  (value)  — value is base64 / hex / url-safe, >= 20 chars.
        [GeneratedRegex(
            @"(?i)\b(?:api[_-]?key|secret|token|passwd|password|pwd|auth[_-]?token|access[_-]?key|client[_-]?secret|credential|private[_-]?key|bearer)\b[""']?\s*[:=]\s*[""']?(?<val>[A-Za-z0-9+/=_\-\.]{20,})[""']?",
            RegexOptions.None, 100)]
        private static partial Regex GenericSecret();
    }
}
