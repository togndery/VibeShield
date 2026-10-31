using System;
using System.Collections.Generic;
using System.Text;
using VibeShield.Scanners.Secrets;

namespace VibeShield.Tests
{
    public class SecretRulesTests
    {
        private static List<string> MatchingRules(string text) =>
            SecretRules.All
                .Where(r => r.Pattern.IsMatch(text))
                .Select(r => r.RuleId)
                .ToList();

        public static TheoryData<string, string> RealKeys => new()
    {
        { "SEC-001", "const key = \"sk_live_" + new string('A', 24) + "\";" },
        { "SEC-002", "OPENAI_API_KEY=sk-proj-" + new string('a', 30) },
        { "SEC-003", "apiKey: 'sk-ant-api03-" + new string('b', 30) + "'" },
        { "SEC-004", "aws_access_key_id = AKIA" + "ABCDEFGHIJKLMNOP" },
        { "SEC-005", "-----BEGIN RSA"+" PRIVATE KEY-----" },
        { "SEC-006", "token: ghp_" + new string('c', 36) },
    };

        [Theory]
        [MemberData(nameof(RealKeys))]
        public void RealKey_IsDetected_ByExactlyOneRule(string expectedRule, string line)
        {
            var matches = MatchingRules(line);

            Assert.Equal([expectedRule], matches);
        }

        public static TheoryData<string> InnocentLines => new()
    {
        "const publishableKey = \"pk_live_" + new string('A', 24) + "\";",
        "STRIPE_KEY=sk_test_" + new string('A', 24),
        "const taskManagerName = \"task-manager-component-settings\";",
        "// TODO: read the key from process.env.OPENAI_API_KEY",
    };

        [Theory]
        [MemberData(nameof(InnocentLines))]
        public void InnocentLine_IsNotFlagged(string line)
        {
            Assert.Empty(MatchingRules(line));
        }
    }
}
