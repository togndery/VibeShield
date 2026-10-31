using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;
using VibeShield.Core.Models;
using VibeShield.Core.Reporting;

namespace VibeShield.Reports;

// Builds the printable report: a light theme, because people print these and forward them.
public static class PdfReport
{
    private const string Ink = "#0F172A";
    private const string Muted = "#64748B";
    private const string Line = "#E2E8F0";
    private const string Brand = "#2563EB";

    static PdfReport()
    {
        // Free for individuals and companies under USD 1M annual revenue.
        QuestPDF.Settings.License = LicenseType.Community;

        // VIBE SCAN is a Windows-only desktop app, so Segoe UI (with Hebrew) and Consolas
        // are always installed. QuestPDF 2026.9+ ignores system fonts unless told otherwise.
        QuestPDF.Settings.UseSystemFonts = true;
    }

    public static void Generate(ScanResult result, string path, string lang = "en")
    {
        var he = lang == "he";
        string L(string en, string hebrew) => he ? hebrew : en;

        var findings = result.Findings.Where(f => f.Severity != Severity.Info).OrderBy(f => f.Severity).ToList();
        // Info findings are of two kinds: "-000" means a check could not run; anything else
        // (for example the API-surface list) is an informational note that DID run.
        var notices = result.Findings.Where(f => f.Severity == Severity.Info && !f.RuleId.EndsWith("-000", StringComparison.Ordinal)).ToList();
        var skipped = result.Findings.Where(f => f.Severity == Severity.Info && f.RuleId.EndsWith("-000", StringComparison.Ordinal)).ToList();
        var score = SecurityScore.Calculate(result.Findings);

        Document.Create(doc => doc.Page(page =>
        {
            page.Size(PageSizes.A4);
            page.Margin(36);
            page.PageColor(Colors.White);
            page.DefaultTextStyle(t => t.FontFamily("Segoe UI").FontSize(10).FontColor(Ink));
            if (he)
                page.ContentFromRightToLeft();

            // ===== Header =====
            page.Header().PaddingBottom(14).BorderBottom(1).BorderColor(Line).Row(row =>
            {
                row.RelativeItem().Column(col =>
                {
                    col.Item().Text("VIBE SCAN").FontSize(9).Bold().FontColor(Brand).LetterSpacing(0.2f);
                    col.Item().Text(L("Security report", "דוח אבטחה")).FontSize(22).Bold();
                    col.Item().PaddingTop(4).Text(result.Context.ProjectPath ?? "").FontFamily("Consolas").FontSize(9).FontColor(Muted);
                    col.Item().Text($"{result.StartedAt:yyyy-MM-dd HH:mm} · {result.Duration.TotalSeconds:F1}s").FontSize(9).FontColor(Muted);
                });

                row.ConstantItem(130).Border(1).BorderColor(Line).Padding(10).AlignCenter().Column(col =>
                {
                    col.Item().AlignCenter().Text(L("Security score", "ציון אבטחה")).FontSize(9).FontColor(Muted);
                    col.Item().AlignCenter().Text($"{score}/100").FontSize(24).Bold().FontColor(ScoreColor(score));
                    col.Item().AlignCenter().Text(SecurityScore.Label(score).Get(lang)).FontSize(9).SemiBold().FontColor(ScoreColor(score));
                });
            });

            // ===== Body =====
            page.Content().PaddingTop(18).Column(col =>
            {
                col.Spacing(16);

                // Counts
                col.Item().Row(row =>
                {
                    row.Spacing(10);
                    foreach (var s in new[] { Severity.Critical, Severity.High, Severity.Medium, Severity.Low })
                    {
                        row.RelativeItem().BorderLeft(3).BorderColor(SeverityColor(s)).Background("#F8FAFC")
                            .Padding(10).Column(c =>
                            {
                                c.Item().Text(result.Count(s).ToString()).FontSize(18).Bold().FontColor(SeverityColor(s));
                                c.Item().Text(SeverityName(s, he)).FontSize(9).FontColor(Muted);
                            });
                    }
                });

                // Fix first
                var plan = FixPlanner.Plan(result.Findings);
                col.Item().Element(c => SectionTitle(c, L("What to fix first", "מה לתקן קודם")));
                if (plan.Count == 0)
                    col.Item().Text(L("No issues were found by the checks that ran.", "הבדיקות שרצו לא מצאו ליקויים.")).FontColor(Muted);

                var n = 1;
                foreach (var item in plan)
                {
                    var number = n++;
                    col.Item().Row(row =>
                    {
                        row.ConstantItem(22).Text($"{number}.").Bold().FontColor(SeverityColor(item.Severity));
                        row.RelativeItem().Column(c =>
                        {
                            c.Item().Text(item.Title.Get(lang)).SemiBold();
                            c.Item().Text(item.Fix.Get(lang)).FontColor(Muted);
                        });
                    });
                }

                // All findings, grouped by category
                col.Item().PaddingTop(6).Element(c => SectionTitle(c, L("All findings", "כל הממצאים")));
                foreach (var group in findings.GroupBy(f => f.Category))
                {
                    col.Item().Text(CategoryName(group.Key, he)).FontSize(12).Bold().FontColor(Brand);

                    foreach (var f in group)
                    {
                        col.Item().ShowEntire().BorderLeft(3).BorderColor(SeverityColor(f.Severity))
                            .Background("#F8FAFC").Padding(10).Column(c =>
                            {
                                c.Spacing(3);
                                c.Item().Row(r =>
                                {
                                    r.RelativeItem().Text(f.Title.Get(lang)).SemiBold();
                                    r.AutoItem().Text($"{SeverityName(f.Severity, he)} · {f.RuleId}").FontSize(8).FontColor(SeverityColor(f.Severity));
                                });
                                if (!string.IsNullOrEmpty(f.Location))
                                    c.Item().Text(f.Location).FontFamily("Consolas").FontSize(8.5f).FontColor(Muted);
                                if (!string.IsNullOrEmpty(f.Evidence))
                                    c.Item().Text(f.Evidence).FontFamily("Consolas").FontSize(8.5f).FontColor(Muted);
                                c.Item().PaddingTop(2).Text(f.Description.Get(lang));
                                c.Item().Text(t =>
                                {
                                    t.Span(L("How to fix: ", "איך מתקנים: ")).SemiBold().FontColor(Brand);
                                    t.Span(f.Fix.Get(lang));
                                });
                            });
                    }
                }

                // Information (notes that ran successfully, e.g. the API surface list)
                if (notices.Count > 0)
                {
                    col.Item().PaddingTop(6).Element(c => SectionTitle(c, L("Information", "מידע")));
                    foreach (var f in notices)
                    {
                        col.Item().ShowEntire().BorderLeft(3).BorderColor("#0284C7").Background("#F8FAFC").Padding(10).Column(c =>
                        {
                            c.Spacing(3);
                            c.Item().Text(f.Title.Get(lang)).SemiBold();
                            c.Item().Text(f.Description.Get(lang));
                            if (!string.IsNullOrEmpty(f.Evidence))
                                c.Item().PaddingTop(2).Text(f.Evidence).FontFamily("Consolas").FontSize(8.5f).FontColor(Muted);
                            c.Item().PaddingTop(2).Text(t =>
                            {
                                t.Span(L("Next step: ", "הצעד הבא: ")).SemiBold().FontColor(Brand);
                                t.Span(f.Fix.Get(lang));
                            });
                        });
                    }
                }

                // Checks that did not run
                if (skipped.Count > 0 || result.FailedScanners.Count > 0)
                {
                    col.Item().PaddingTop(6).Element(c => SectionTitle(c, L("Checks that did not run", "בדיקות שלא רצו")));
                    foreach (var f in skipped)
                        col.Item().Text($"• {f.Title.Get(lang)}: {f.Fix.Get(lang)}").FontColor(Muted);
                    foreach (var name in result.FailedScanners)
                        col.Item().Text($"• {name}").FontColor(Muted);
                }

                // Honest scope note
                col.Item().PaddingTop(10).BorderTop(1).BorderColor(Line).PaddingTop(8)
                    .Text(L(
                        "This report lists issues found by automated, read-only checks. It is not a full security audit, and a clean result does not prove the app is secure.",
                        "הדוח מציג ליקויים שנמצאו בבדיקות אוטומטיות לקריאה בלבד. הוא אינו ביקורת אבטחה מלאה, ותוצאה נקייה אינה מוכיחה שהאפליקציה מאובטחת."))
                    .FontSize(8.5f).FontColor(Muted);
            });

            // ===== Footer =====
            page.Footer().AlignCenter().Text(t =>
            {
                t.DefaultTextStyle(s => s.FontSize(8).FontColor(Muted));
                t.Span(L("Generated locally by VIBE SCAN · Page ", "נוצר מקומית ע\"י VIBE SCAN · עמוד "));
                t.CurrentPageNumber();
                t.Span(" / ");
                t.TotalPages();
            });
        })).GeneratePdf(path);
    }

    private static void SectionTitle(IContainer container, string text) =>
        container.PaddingBottom(2).BorderBottom(1).BorderColor(Line).PaddingBottom(4)
            .Text(text).FontSize(14).Bold();

    private static string SeverityColor(Severity s) => s switch
    {
        Severity.Critical => "#E11D48",
        Severity.High => "#D97706",
        Severity.Medium => "#CA8A04",
        Severity.Low => "#0284C7",
        _ => Muted
    };

    private static string ScoreColor(int score) => score switch
    {
        >= 90 => "#059669",
        >= 70 => "#CA8A04",
        >= 40 => "#D97706",
        _ => "#E11D48"
    };

    private static string SeverityName(Severity s, bool he) => (s, he) switch
    {
        (Severity.Critical, false) => "Critical",
        (Severity.High, false) => "High",
        (Severity.Medium, false) => "Medium",
        (Severity.Low, false) => "Low",
        (Severity.Critical, true) => "קריטי",
        (Severity.High, true) => "גבוה",
        (Severity.Medium, true) => "בינוני",
        (Severity.Low, true) => "נמוך",
        _ => he ? "מידע" : "Info"
    };

    private static string CategoryName(Category c, bool he) => (c, he) switch
    {
        (Category.Secrets, false) => "Secrets in code",
        (Category.Configuration, false) => ".env & configuration",
        (Category.Dependencies, false) => "Vulnerable packages",
        (Category.Database, false) => "Database",
        (Category.WebExposure, false) => "Live site",
        (Category.Technology, false) => "Technology stack",
        (Category.Secrets, true) => "סודות בקוד",
        (Category.Configuration, true) => "קבצי .env והגדרות",
        (Category.Dependencies, true) => "חבילות עם חולשות",
        (Category.Database, true) => "מסד נתונים",
        (Category.WebExposure, true) => "האתר החי",
        (Category.Technology, true) => "טכנולוגיות",
        _ => c.ToString()
    };
}
