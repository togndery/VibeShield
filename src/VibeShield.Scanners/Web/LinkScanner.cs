using System.Text;
using System.Text.RegularExpressions;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;

namespace VibeShield.Scanners.Web;

// Crawls the site's own pages, follows the links it finds, and reports the ones that are
// broken (return an error or cannot be reached). Read-only: only GET and HEAD requests.
public sealed partial class LinkScanner(HttpClient http) : IScanner
{
    private const int MaxPages = 25;     // same-origin pages to crawl
    private const int MaxLinks = 300;    // distinct links to check
    private const int MaxPageBytes = 2_000_000;
    private const int MaxReported = 50;

    [GeneratedRegex(@"<a\b[^>]*\bhref\s*=\s*[""']([^""'>]+)", RegexOptions.IgnoreCase, 300)]
    private static partial Regex Href();

    public LocalizedText Name { get; } = new("Broken links", "קישורים שבורים");

    public bool RequiresOwnership => true;

    public bool CanRun(ScanContext context) =>
        context.SiteUrl is { IsAbsoluteUri: true } url && (url.Scheme == Uri.UriSchemeHttps || url.Scheme == Uri.UriSchemeHttp);

    public async Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
    {
        var start = context.SiteUrl!;
        var host = start.Host;

        var toVisit = new Queue<Uri>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // link -> the first page we saw it on (so the user knows where to fix it)
        var links = new Dictionary<string, Uri>(StringComparer.OrdinalIgnoreCase);

        toVisit.Enqueue(start);
        visited.Add(Normalize(start));

        // 1. Crawl same-origin pages and collect every link.
        while (toVisit.Count > 0 && visited.Count <= MaxPages)
        {
            ct.ThrowIfCancellationRequested();
            var page = toVisit.Dequeue();

            string html;
            try { html = await GetHtmlAsync(page, ct); }
            catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested) { continue; }

            foreach (var href in ExtractHrefs(html))
            {
                if (!Uri.TryCreate(page, href, out var target) || target.Scheme is not ("http" or "https"))
                    continue;

                var key = Normalize(target);
                links.TryAdd(key, page);

                // Only crawl further into pages on the same site.
                if (target.Host.Equals(host, StringComparison.OrdinalIgnoreCase)
                    && visited.Count <= MaxPages && visited.Add(key))
                    toVisit.Enqueue(target);
            }
        }

        // 2. Check each link's status.
        var broken = new List<(Uri Link, Uri Source, string Status)>();
        foreach (var (key, source) in links.Take(MaxLinks))
        {
            ct.ThrowIfCancellationRequested();
            var link = new Uri(key);
            var status = await CheckAsync(link, ct);
            if (status is not null)
                broken.Add((link, source, status));
        }

        return broken.Count == 0 ? [] : [BrokenLinksFinding(start, broken)];
    }

    private static IEnumerable<string> ExtractHrefs(string html)
    {
        MatchCollection matches;
        try { matches = Href().Matches(html); }
        catch (RegexMatchTimeoutException) { yield break; }

        foreach (Match m in matches)
        {
            var href = m.Groups[1].Value.Trim();
            if (href.Length == 0 || href.StartsWith('#')
                || href.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase)
                || href.StartsWith("tel:", StringComparison.OrdinalIgnoreCase)
                || href.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase)
                || href.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
                continue;
            // Drop the fragment; a#b and a are the same page.
            yield return href.Split('#')[0];
        }
    }

    // Returns a short status string if the link is broken, or null if it is fine.
    private async Task<string?> CheckAsync(Uri url, CancellationToken ct)
    {
        try
        {
            using var head = new HttpRequestMessage(HttpMethod.Head, url);
            head.Headers.TryAddWithoutValidation("User-Agent", "VibeScan/0.1 (read-only link check)");
            using var response = await http.SendAsync(head, HttpCompletionOption.ResponseHeadersRead, ct);

            // Some servers don't support HEAD; confirm with a GET before calling it broken.
            if (response.StatusCode is System.Net.HttpStatusCode.MethodNotAllowed
                or System.Net.HttpStatusCode.NotImplemented
                or System.Net.HttpStatusCode.Forbidden)
                return await CheckGetAsync(url, ct);

            return (int)response.StatusCode >= 400 ? $"HTTP {(int)response.StatusCode}" : null;
        }
        catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested)
        {
            return await CheckGetAsync(url, ct);
        }
    }

    private async Task<string?> CheckGetAsync(Uri url, CancellationToken ct)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.TryAddWithoutValidation("User-Agent", "VibeScan/0.1 (read-only link check)");
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            return (int)response.StatusCode >= 400 ? $"HTTP {(int)response.StatusCode}" : null;
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            return "timed out";
        }
        catch (HttpRequestException)
        {
            return "unreachable";
        }
    }

    private async Task<string> GetHtmlAsync(Uri url, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.TryAddWithoutValidation("User-Agent", "VibeScan/0.1 (read-only link check)");
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);

        var mediaType = response.Content.Headers.ContentType?.MediaType;
        if (mediaType is not null && !mediaType.Contains("html", StringComparison.OrdinalIgnoreCase))
            return string.Empty;

        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[MaxPageBytes];
        var total = 0;
        int read;
        while (total < MaxPageBytes && (read = await stream.ReadAsync(buffer.AsMemory(total, MaxPageBytes - total), ct)) > 0)
            total += read;
        return Encoding.UTF8.GetString(buffer, 0, total);
    }

    // Ignore the fragment and a trailing slash so the same page isn't checked twice.
    private static string Normalize(Uri url)
    {
        var builder = new UriBuilder(url) { Fragment = string.Empty };
        var s = builder.Uri.GetLeftPart(UriPartial.Query);
        return s.Length > 1 && s.EndsWith('/') ? s[..^1] : s;
    }

    private static Finding BrokenLinksFinding(Uri site, List<(Uri Link, Uri Source, string Status)> broken)
    {
        var lines = broken
            .OrderBy(b => b.Link.Host.Equals(site.Host, StringComparison.OrdinalIgnoreCase) ? 0 : 1)
            .Take(MaxReported)
            .Select(b => $"{b.Status,-12}{b.Link}   (linked from {b.Source.PathAndQuery})");

        var internalCount = broken.Count(b => b.Link.Host.Equals(site.Host, StringComparison.OrdinalIgnoreCase));

        return new Finding
        {
            RuleId = "LINK-001",
            Severity = Severity.Low,
            Category = Category.WebExposure,
            Title = new($"{broken.Count} broken link(s) on the site",
                        $"{broken.Count} קישורים שבורים באתר"),
            Description = new(
                $"These links lead to pages that return an error or cannot be reached ({internalCount} on your own site). Broken links frustrate visitors and hurt search ranking. A broken link to an outside domain that has expired is worse: someone else can register that domain and put their own content behind a link your site trusts.",
                $"הקישורים האלה מובילים לעמודים שמחזירים שגיאה או שלא ניתן להגיע אליהם ({internalCount} באתר שלך עצמו). קישורים שבורים מתסכלים מבקרים ופוגעים בדירוג בחיפוש. קישור שבור לדומיין חיצוני שפג תוקפו גרוע יותר: מישהו אחר יכול לרשום את הדומיין ולשים תוכן משלו מאחורי קישור שהאתר שלך סומך עליו."),
            Fix = new(
                "Fix the address or remove the link. For internal links, check for a renamed or deleted page. For external links, point to a working page or drop the link.",
                "תקן את הכתובת או הסר את הקישור. בקישורים פנימיים, בדוק אם העמוד שונה או נמחק. בקישורים חיצוניים, הפנה לעמוד שעובד או הסר את הקישור."),
            Location = site.ToString(),
            Evidence = string.Join("\n", lines)
        };
    }
}
