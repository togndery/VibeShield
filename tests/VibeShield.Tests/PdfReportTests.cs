using VibeShield.Core.Models;
using VibeShield.Reports;

namespace VibeShield.Tests;

public class PdfReportTests
{
    private static ScanResult SampleResult() => new(
        new ScanContext { ProjectPath = @"C:\dev\demo" },
        [
            new Finding
            {
                RuleId = "SEC-001", Severity = Severity.Critical, Category = Category.Secrets,
                Title = new("Stripe live secret key exposed", "מפתח סודי של Stripe חשוף בקוד"),
                Description = new("Anyone with this key can move money.", "כל מי שמחזיק במפתח יכול להזיז כסף."),
                Fix = new("Roll the key and move it to the server.", "בטל את המפתח והעבר אותו לשרת."),
                Location = "src/pay.ts:12", Evidence = "sk_live_...AAAA"
            }
        ],
        DateTime.Now, TimeSpan.FromSeconds(1.2), []);

    [Theory]
    [InlineData("en")]
    [InlineData("he")]
    public void Generate_WritesAValidPdf(string lang)
    {
        var path = Path.Combine(Path.GetTempPath(), $"vibescan-test-{lang}-{Guid.NewGuid():N}.pdf");
        try
        {
            PdfReport.Generate(SampleResult(), path, lang);

            var header = File.ReadAllBytes(path).Take(4).ToArray();
            Assert.Equal("%PDF"u8.ToArray(), header);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
