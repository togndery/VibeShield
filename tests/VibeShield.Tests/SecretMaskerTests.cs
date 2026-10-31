using VibeShield.Core.Security;

namespace VibeShield.Tests;

public class SecretMaskerTests
{
    [Fact]
    public void Mask_LongSecret_ShowsOnlyPrefixAndSuffix()
    {
        var secret = "sk_live_51HabcdefghijklmnopA9xz";

        var masked = SecretMasker.Mask(secret);

        Assert.Equal("sk_live_...A9xz", masked);              // ← 3 נקודות
        Assert.DoesNotContain("abcdefghijklmnop", masked);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Mask_NullOrEmpty_ReturnsEmpty(string? secret)
    {
        Assert.Equal(string.Empty, SecretMasker.Mask(secret));
    }

    [Theory]
    [InlineData("abcdefgh", "ab...")]                          // ← 3 נקודות
    [InlineData("123456789012", "12...")]                      // ← 3 נקודות
    [InlineData("x", "x...")]                                  // ← 3 נקודות
    public void Mask_ShortSecret_ShowsAtMostTwoChars(string secret, string expected)
    {
        Assert.Equal(expected, SecretMasker.Mask(secret));
    }
}