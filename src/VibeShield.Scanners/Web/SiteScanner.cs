using System.Text;
using System.Text.RegularExpressions;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Core.Security;
using VibeShield.Scanners.Secrets;

namespace VibeShield.Scanners.Web;

// Looks at the deployed site the way any visitor (or attacker) can: read-only GET requests.
// Checks HTTPS, security headers, files that should never be public, and secrets in the JavaScript it ships.
public sealed partial class SiteScanner(HttpClient http) : IScanner
{
    private const int MaxPageBytes = 2_000_000;
    private const int MaxScriptBytes = 5_000_000;
    private const int MaxScripts = 25;
    private const int MaxEndpointsListed = 60;
    private const int MaxCorsProbes = 15;
    private const string ProbeOrigin = "https://probe.vibescan.invalid";

    // Each sensitive path, plus a test that the response is the real file and not the app's 404 page.
    private static readonly (string Path, Func<string, bool> LooksReal, LocalizedText What)[] SensitiveFiles =
    [
        ("/.env", IsEnvFile, new(".env file", "קובץ .env")),
        ("/.env.local", IsEnvFile, new(".env.local file", "קובץ .env.local")),
        ("/.env.production", IsEnvFile, new(".env.production file", "קובץ .env.production")),
        ("/.git/HEAD", t => t.TrimStart().StartsWith("ref: refs/", StringComparison.Ordinal), new("Git repository (.git/HEAD)", "מאגר Git (.git/HEAD)")),
        ("/.git/config", t => t.Contains("[core]", StringComparison.Ordinal), new("Git repository (.git/config)", "מאגר Git (.git/config)")),
    ];

    [GeneratedRegex(@"<script[^>]+src\s*=\s*[""']([^""']+)[""']", RegexOptions.IgnoreCase, 200)]
    private static partial Regex ScriptSrc();

    [GeneratedRegex(@"<meta[^>]+http-equiv\s*=\s*[""']content-security-policy[""']", RegexOptions.IgnoreCase, 200)]
    private static partial Regex MetaCsp();

    [GeneratedRegex(@"^\s*[A-Za-z_][A-Za-z0-9_]*\s*=", RegexOptions.Multiline, 200)]
    private static partial Regex EnvLine();

    [GeneratedRegex(@"/api/[A-Za-z0-9_\-./]*", RegexOptions.IgnoreCase, 200)]
    private static partial Regex ApiPath();

    // "axios.post(" / "http.get(" / "$.delete(" just before the URL quote.
    [GeneratedRegex("\\.(get|post|put|patch|delete|head)\\s*\\(\\s*[\"'`]\\s*$", RegexOptions.IgnoreCase, 100)]
    private static partial Regex CallVerb();

    // "method: 'POST'" or "type: \"PUT\"" shortly after the URL (fetch / jQuery style).
    [GeneratedRegex("(?:method|type)\\s*:\\s*[\"'`](get|post|put|patch|delete|head)", RegexOptions.IgnoreCase, 100)]
    private static partial Regex MethodProp();

    // "body:" or "data:" that carries the request payload (fetch / axios).
    [GeneratedRegex("(?:body|data)\\s*:", RegexOptions.IgnoreCase, 100)]
    private static partial Regex BodyProp();

    // A key inside an object literal: "name:" or 'name:' or name:. Approximate (also matches nested keys).
    [GeneratedRegex("[\"']?([A-Za-z_$][A-Za-z0-9_$]*)[\"']?\\s*:", RegexOptions.None, 100)]
    private static partial Regex JsonKey();

    public LocalizedText Name { get; } = new("Live site", "האתר החי");

    public bool RequiresOwnership => true;

    public bool CanRun(ScanContext context) =>
        context.SiteUrl is { IsAbsoluteUri: true } url && (url.Scheme == Uri.UriSchemeHttps || url.Scheme == Uri.UriSchemeHttp);

    public async Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
    {
        var site = context.SiteUrl!;
        var findings = new List<Finding>();

        // 1. The page itself
        Page home;
        try
        {
            home = await GetAsync(site, MaxPageBytes, ct);
        }
        catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested)
        {
            return [Skipped($"The site could not be reached: {ex.Message}", $"לא ניתן היה להגיע לאתר: {ex.Message}")];
        }

        // 2. HTTPS
        findings.AddRange(await CheckHttpsAsync(site, home, ct));

        // 3. Security headers (only meaningful once we know the final page)
        findings.AddRange(CheckHeaders(home));

        // 4. Files that must never be public
        var origin = new Uri(home.FinalUri.GetLeftPart(UriPartial.Authority));
        foreach (var file in SensitiveFiles)
        {
            ct.ThrowIfCancellationRequested();
            var url = new Uri(origin, file.Path);
            try
            {
                var page = await GetAsync(url, 64_000, ct);
                if (page.Ok && !LooksLikeHtml(page.Text) && file.LooksReal(page.Text))
                    findings.Add(ExposedFileFinding(url, file.What, page.Text));
            }
            catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested) { }
        }

        // 5. Secrets inside the JavaScript the site sends to every visitor,
        //    and the API paths that JavaScript talks to (used in step 6).
        var endpoints = new SortedDictionary<string, Endpoint>(StringComparer.OrdinalIgnoreCase);
        CollectEndpoints(home.Text, endpoints);

        foreach (var scriptUrl in SameOriginScripts(home).Take(MaxScripts))
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var script = await GetAsync(scriptUrl, MaxScriptBytes, ct);
                if (script.Ok)
                {
                    findings.AddRange(SecretsIn(script.Text, scriptUrl));
                    CollectEndpoints(script.Text, endpoints);
                }
            }
            catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested) { }
        }

        // 6. API surface: list the endpoints found, and check CORS on the site and on each.
        //    Both are read-only: listing parses text we already downloaded, and the CORS
        //    check sends only OPTIONS preflight requests, which never change anything.
        if (endpoints.Count > 0)
            findings.Add(ApiSurfaceFinding(origin, endpoints));

        var corsTargets = new List<Uri> { new(origin, "/") };
        foreach (var path in endpoints.Keys)
            if (Uri.TryCreate(origin, path, out var u) && corsTargets.Count < MaxCorsProbes)
                corsTargets.Add(u);

        var corsSeen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in corsTargets)
        {
            ct.ThrowIfCancellationRequested();
            var headers = await CorsProbeAsync(target, ct);
            if (headers is null)
                continue;
            var finding = EvaluateCors(target, headers);
            if (finding is not null && corsSeen.Add(finding.Severity.ToString()))
                findings.Add(finding);
        }

        return findings;
    }

    private static void CollectEndpoints(string text, SortedDictionary<string, Endpoint> into)
    {
        MatchCollection matches;
        try { matches = ApiPath().Matches(text); }
        catch (RegexMatchTimeoutException) { return; }

        foreach (Match m in matches)
        {
            // Drop anything after a query string, a template placeholder or whitespace.
            var path = m.Value.Split('?', '#', '`', '$', ' ')[0].TrimEnd('/', '.', '\\');
            if (path.Length <= 4)
                continue;
            if (!into.ContainsKey(path) && into.Count >= MaxEndpointsListed)
                continue;

            if (!into.TryGetValue(path, out var endpoint))
                into[path] = endpoint = new Endpoint();

            var method = DetectMethod(text, m.Index, m.Index + m.Length);
            endpoint.Methods.Add(method);

            // Only write requests carry a payload worth showing.
            if (MutatingMethods.Contains(method))
            {
                var fields = ExtractBodyFields(text, m.Index + m.Length);
                if (fields is { Count: > 0 })
                    foreach (var f in fields)
                        endpoint.BodyFields.Add(f);
                else
                    endpoint.BodyWasPresentButUnreadable = true;
            }
        }
    }

    // What the front-end knows about one API path: which methods it uses, and the fields
    // a write request sends. Both are read from the code; nothing is ever sent.
    private sealed class Endpoint
    {
        public SortedSet<string> Methods { get; } = new(StringComparer.Ordinal);
        public SortedSet<string> BodyFields { get; } = new(StringComparer.Ordinal);
        public bool BodyWasPresentButUnreadable { get; set; }

        public bool Mutates => Methods.Contains("POST") || Methods.Contains("PUT") || Methods.Contains("PATCH");
    }

    private static readonly string[] MutatingMethods = ["POST", "PUT", "PATCH"];

    // Reads the field NAMES (never values) of the request body the code sends with a write call.
    // Best-effort: finds the nearest body:/data: object after the URL and lists its keys.
    private static List<string>? ExtractBodyFields(string text, int afterIndex)
    {
        var windowLen = Math.Min(400, text.Length - afterIndex);
        if (windowLen <= 0)
            return null;
        var window = text.Substring(afterIndex, windowLen);

        Match body;
        try { body = BodyProp().Match(window); }
        catch (RegexMatchTimeoutException) { return null; }
        if (!body.Success)
            return null;

        var braceStart = window.IndexOf('{', body.Index);
        if (braceStart < 0)
            return null;

        // Find the closing brace of this object literal.
        var depth = 0;
        var braceEnd = -1;
        for (var i = braceStart; i < window.Length; i++)
        {
            if (window[i] == '{') depth++;
            else if (window[i] == '}' && --depth == 0) { braceEnd = i; break; }
        }
        if (braceEnd < 0)
            return null;

        var objectBody = window[(braceStart + 1)..braceEnd];
        var keys = new List<string>();
        try
        {
            foreach (Match k in JsonKey().Matches(objectBody))
            {
                var key = k.Groups[1].Value;
                if (!keys.Contains(key, StringComparer.Ordinal))
                    keys.Add(key);
                if (keys.Count >= 12)
                    break;
            }
        }
        catch (RegexMatchTimeoutException) { }

        return keys;
    }

    // Best-effort HTTP method for one call site, read from the code around the URL.
    // Minified bundles keep the verb close to the URL, so a small window is enough.
    private static string DetectMethod(string text, int matchStart, int matchEnd)
    {
        var beforeStart = Math.Max(0, matchStart - 24);
        var before = text[beforeStart..matchStart];
        try
        {
            var verb = CallVerb().Match(before);
            if (verb.Success)
                return verb.Groups[1].Value.ToUpperInvariant();
        }
        catch (RegexMatchTimeoutException) { }

        var afterLen = Math.Min(160, text.Length - matchEnd);
        try
        {
            var prop = MethodProp().Match(text.Substring(matchEnd, afterLen));
            if (prop.Success)
                return prop.Groups[1].Value.ToUpperInvariant();
        }
        catch (RegexMatchTimeoutException) { }

        // fetch() and most callers default to GET when no method is given.
        return "GET";
    }

    // Sends an OPTIONS preflight from an origin we do not control, and reads the CORS answer.
    private async Task<Dictionary<string, string>?> CorsProbeAsync(Uri url, CancellationToken ct)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Options, url);
            request.Headers.TryAddWithoutValidation("Origin", ProbeOrigin);
            request.Headers.TryAddWithoutValidation("Access-Control-Request-Method", "POST");
            request.Headers.TryAddWithoutValidation("User-Agent", "VibeScan/0.1 (read-only security self-check)");

            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in response.Headers.NonValidated.Concat(response.Content.Headers.NonValidated))
                headers.TryAdd(h.Key, string.Join(", ", h.Value));
            return headers;
        }
        catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested)
        {
            return null;
        }
    }

    public static Finding? EvaluateCors(Uri url, Dictionary<string, string> headers)
    {
        if (!headers.TryGetValue("Access-Control-Allow-Origin", out var acao))
            return null;

        acao = acao.Trim();
        var credentials = string.Equals(headers.GetValueOrDefault("Access-Control-Allow-Credentials")?.Trim(),
            "true", StringComparison.OrdinalIgnoreCase);

        // The dangerous case: the server echoes back ANY origin it is asked about, and also
        // allows credentials. That lets any website make logged-in requests to this API.
        var reflectsAnyOrigin = string.Equals(acao, ProbeOrigin, StringComparison.OrdinalIgnoreCase);

        if (reflectsAnyOrigin && credentials)
            return CorsFinding(url, Severity.Critical,
                new("This endpoint reflects any website's origin and also allows credentials. Any site a logged-in user visits can read their data from this endpoint.",
                    "נקודת הקצה הזו מחזירה את הכתובת של כל אתר שמבקש, וגם מתירה credentials. כל אתר שמשתמש מחובר מבקר בו יכול לקרוא את הנתונים שלו מכאן."));

        if (acao == "*" && credentials)
            return CorsFinding(url, Severity.High,
                new("This endpoint sets Access-Control-Allow-Origin: * together with credentials. This is a misconfiguration (browsers block the pair, but it signals the rules are too loose).",
                    "נקודת הקצה מגדירה Access-Control-Allow-Origin: * יחד עם credentials. זו שגיאת הגדרה (דפדפנים חוסמים את הצירוף, אבל זה מסמן שההרשאות רופפות מדי)."));

        return null;
    }

    // ---------- checks ----------

    private async Task<IEnumerable<Finding>> CheckHttpsAsync(Uri site, Page home, CancellationToken ct)
    {
        if (home.FinalUri.Scheme != Uri.UriSchemeHttps)
            return [NoHttpsFinding(home.FinalUri)];

        // Does the plain http:// address send visitors to https?
        var plain = new UriBuilder(home.FinalUri) { Scheme = Uri.UriSchemeHttp, Port = -1 }.Uri;
        try
        {
            var page = await GetAsync(plain, 16_000, ct);
            if (page.FinalUri.Scheme != Uri.UriSchemeHttps)
                return [NoRedirectFinding(plain)];
        }
        catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested)
        {
            // Many hosts simply do not answer on port 80. That is fine.
        }

        return [];
    }

    private static IEnumerable<Finding> CheckHeaders(Page home)
    {
        var location = home.FinalUri.ToString();
        var isHttps = home.FinalUri.Scheme == Uri.UriSchemeHttps;
        var hasCsp = home.Has("Content-Security-Policy") || MetaCsp().IsMatch(home.Text);

        if (isHttps && !home.Has("Strict-Transport-Security"))
            yield return HeaderFinding("WEB-010", Severity.Medium, location, "Strict-Transport-Security",
                new("Without HSTS, the first visit can be downgraded to plain HTTP on hostile Wi-Fi.",
                    "בלי HSTS, הביקור הראשון יכול לרדת ל-HTTP לא מוצפן ברשת Wi-Fi עוינת."),
                "Strict-Transport-Security: max-age=31536000; includeSubDomains");

        if (!hasCsp)
            yield return HeaderFinding("WEB-011", Severity.Medium, location, "Content-Security-Policy",
                new("Without a Content Security Policy, an injected script (XSS) can run freely and send data anywhere.",
                    "בלי Content Security Policy, סקריפט מוזרק (XSS) יכול לרוץ בחופשיות ולשלוח מידע לכל מקום."),
                "Content-Security-Policy: default-src 'self'; (then allow only the domains your app needs)");

        var csp = home.Header("Content-Security-Policy") ?? string.Empty;
        if (!home.Has("X-Frame-Options") && !csp.Contains("frame-ancestors", StringComparison.OrdinalIgnoreCase))
            yield return HeaderFinding("WEB-012", Severity.Low, location, "X-Frame-Options",
                new("Other sites can load your app inside an invisible frame and trick users into clicking (clickjacking).",
                    "אתרים אחרים יכולים לטעון את האפליקציה שלך בתוך מסגרת שקופה ולגרום למשתמשים ללחוץ על דברים (clickjacking)."),
                "X-Frame-Options: DENY  (or CSP frame-ancestors 'none')");

        if (!string.Equals(home.Header("X-Content-Type-Options"), "nosniff", StringComparison.OrdinalIgnoreCase))
            yield return HeaderFinding("WEB-013", Severity.Low, location, "X-Content-Type-Options",
                new("Browsers may guess file types, which can turn an uploaded file into runnable script.",
                    "דפדפנים עלולים לנחש את סוג הקובץ, וכך קובץ שהועלה יכול להפוך לסקריפט שרץ."),
                "X-Content-Type-Options: nosniff");

        if (!home.Has("Referrer-Policy"))
            yield return HeaderFinding("WEB-014", Severity.Low, location, "Referrer-Policy",
                new("Full page addresses, which can include tokens or IDs, may leak to other sites in the Referer header.",
                    "כתובות מלאות של עמודים, שיכולות לכלול טוקנים או מזהים, עלולות לדלוף לאתרים אחרים דרך כותרת Referer."),
                "Referrer-Policy: strict-origin-when-cross-origin");
    }

    private static List<Uri> SameOriginScripts(Page home)
    {
        var result = new List<Uri>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (Match m in ScriptSrc().Matches(home.Text))
            {
                if (Uri.TryCreate(home.FinalUri, m.Groups[1].Value, out var url)
                    && url.Host == home.FinalUri.Host
                    && seen.Add(url.AbsoluteUri))
                    result.Add(url);
            }
        }
        catch (RegexMatchTimeoutException) { }

        return result;
    }

    private static IEnumerable<Finding> SecretsIn(string script, Uri scriptUrl)
    {
        foreach (var rule in SecretRules.All)
        {
            Match match;
            try { match = rule.Pattern.Match(script); }
            catch (RegexMatchTimeoutException) { continue; }

            if (!match.Success)
                continue;

            yield return new Finding
            {
                RuleId = "WEB-020",
                Severity = Severity.Critical,
                Category = Category.WebExposure,
                Title = new($"{rule.Title.En} in the live site's JavaScript", $"{rule.Title.He} בקוד ה-JavaScript של האתר החי"),
                Description = new(
                    "This file is downloaded by every visitor, so the key is public right now. " + rule.Description.En,
                    "כל מבקר באתר מוריד את הקובץ הזה, כך שהמפתח ציבורי כבר עכשיו. " + rule.Description.He),
                Fix = rule.Fix,
                Location = scriptUrl.ToString(),
                Evidence = SecretMasker.Mask(match.Value)
            };
        }
    }

    // ---------- helpers ----------

    private static bool IsEnvFile(string text) => EnvLine().Matches(text).Count >= 1;

    private static bool LooksLikeHtml(string text)
    {
        var start = text.TrimStart();
        return start.StartsWith("<!doctype", StringComparison.OrdinalIgnoreCase)
            || start.StartsWith("<html", StringComparison.OrdinalIgnoreCase);
    }

    private sealed record Page(bool Ok, Uri FinalUri, Dictionary<string, string> Headers, string Text)
    {
        public bool Has(string name) => Headers.ContainsKey(name);

        public string? Header(string name) => Headers.GetValueOrDefault(name);
    }

    // GET with a size limit, so a huge file cannot fill memory.
    private async Task<Page> GetAsync(Uri url, int maxBytes, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.TryAddWithoutValidation("User-Agent", "VibeScan/0.1 (read-only security self-check)");
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);

        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[maxBytes];
        var total = 0;
        int read;
        while (total < maxBytes && (read = await stream.ReadAsync(buffer.AsMemory(total, maxBytes - total), ct)) > 0)
            total += read;

        // Copy the headers we care about before the response is disposed.
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in response.Headers.NonValidated.Concat(response.Content.Headers.NonValidated))
            headers.TryAdd(h.Key, string.Join(", ", h.Value));

        return new Page(
            response.IsSuccessStatusCode,
            response.RequestMessage?.RequestUri ?? url,
            headers,
            Encoding.UTF8.GetString(buffer, 0, total));
    }

    // ---------- findings ----------

    private static Finding NoHttpsFinding(Uri url) => new()
    {
        RuleId = "WEB-001",
        Severity = Severity.High,
        Category = Category.WebExposure,
        Title = new("The site does not use HTTPS", "האתר לא משתמש ב-HTTPS"),
        Description = new(
            "Passwords, session cookies and everything else travel unencrypted, so anyone on the same network can read or change them.",
            "סיסמאות, עוגיות התחברות וכל השאר עוברים בלי הצפנה, כך שכל מי שנמצא באותה רשת יכול לקרוא או לשנות אותם."),
        Fix = new(
            "Turn on HTTPS in your hosting settings (Vercel, Netlify and most hosts do it for free) and redirect all http:// traffic to https://.",
            "הפעל HTTPS בהגדרות האחסון (Vercel, Netlify ורוב השירותים עושים את זה בחינם), והפנה את כל התעבורה מ-http:// ל-https://."),
        Location = url.ToString()
    };

    private static Finding NoRedirectFinding(Uri url) => new()
    {
        RuleId = "WEB-002",
        Severity = Severity.Medium,
        Category = Category.WebExposure,
        Title = new("http:// does not redirect to https://", "הכתובת http:// לא מפנה ל-https://"),
        Description = new(
            "Visitors who type the address without https:// stay on an unencrypted connection.",
            "מבקרים שמקלידים את הכתובת בלי https:// נשארים בחיבור לא מוצפן."),
        Fix = new(
            "Enable 'Force HTTPS' / 'Always use HTTPS' in your hosting or CDN settings.",
            "הפעל את האפשרות 'Force HTTPS' או 'Always use HTTPS' בהגדרות האחסון או ה-CDN."),
        Location = url.ToString()
    };

    private static Finding HeaderFinding(string ruleId, Severity severity, string location, string header,
        LocalizedText why, string example) => new()
    {
        RuleId = ruleId,
        Severity = severity,
        Category = Category.WebExposure,
        Title = new($"Missing security header: {header}", $"חסרה כותרת אבטחה: {header}"),
        Description = why,
        Fix = new(
            $"Add this response header in your hosting config (for example vercel.json, netlify.toml or next.config.js): {example}",
            $"הוסף את הכותרת הזו בהגדרות האחסון (למשל vercel.json, netlify.toml או next.config.js): {example}"),
        Location = location
    };

    private static Finding ExposedFileFinding(Uri url, LocalizedText what, string text) => new()
    {
        RuleId = "WEB-003",
        Severity = Severity.Critical,
        Category = Category.WebExposure,
        Title = new($"{what.En} is publicly downloadable", $"{what.He} זמין להורדה לכל אחד"),
        Description = new(
            "Anyone can download this file from your site. An .env file usually holds API keys and passwords, and a .git folder can expose your entire source code and its history.",
            "כל אחד יכול להוריד את הקובץ הזה מהאתר. קובץ .env מכיל בדרך כלל מפתחות API וסיסמאות, ותיקיית .git יכולה לחשוף את כל קוד המקור וההיסטוריה שלו."),
        Fix = new(
            "Remove the file from the deployed folder and block dotfiles in your hosting config. Then rotate every secret that was in it: assume it was already copied.",
            "הסר את הקובץ מהתיקייה שעולה לאוויר, וחסום קבצים שמתחילים בנקודה בהגדרות האחסון. אחר כך החלף כל סוד שהיה בו: צריך להניח שהוא כבר הועתק."),
        Location = url.ToString(),
        // Never store the content. Only say what we saw.
        Evidence = $"HTTP 200, {Math.Min(text.Length, 64_000)} bytes, matches the {what.En} format"
    };

    private static Finding ApiSurfaceFinding(Uri origin, SortedDictionary<string, Endpoint> endpoints)
    {
        // Each line: the method(s), the path, and for write calls the body fields read from the code.
        var lines = endpoints.Select(kv =>
        {
            var line = $"{string.Join("/", kv.Value.Methods),-18}{kv.Key}";
            if (kv.Value.BodyFields.Count > 0)
                line += $"   body: {{ {string.Join(", ", kv.Value.BodyFields)} }}";
            else if (kv.Value.BodyWasPresentButUnreadable)
                line += "   body: (sent, but the fields could not be read from the code)";
            return line;
        });

        return new Finding
        {
            RuleId = "WEB-021",
            Severity = Severity.Info,
            Category = Category.WebExposure,
            Title = new($"{endpoints.Count} API endpoint(s) found in the site's code",
                        $"נמצאו {endpoints.Count} נקודות API בקוד של האתר"),
            Description = new(
                "These are the API paths the front-end calls, with the HTTP method and, for write calls, the body fields it sends (all read from the code, a best guess). GET only reads; POST, PUT, PATCH and DELETE change data, so check those first: does the endpoint require signing in, and does the server validate every field instead of trusting it? VibeShield never sends requests to these endpoints.",
                "אלה כתובות ה-API שה-front-end קורא להן, עם סוג הבקשה (method) ובקריאות כתיבה גם השדות שהגוף שולח (הכל נקרא מהקוד, הערכה). GET רק קורא; POST, PUT, PATCH ו-DELETE משנים נתונים, אז בדוק אותם קודם: האם נקודת הקצה דורשת התחברות, והאם השרת מאמת כל שדה במקום לסמוך עליו? VibeShield לעולם לא שולח בקשות לנקודות האלה."),
            Fix = new(
                "On the server, require a valid session on every endpoint that reads or changes data, and filter results by the logged-in user. Never trust an ID sent from the browser alone.",
                "בצד השרת, דרוש session תקין בכל נקודת קצה שקוראת או משנה נתונים, וסנן את התוצאות לפי המשתמש המחובר. לעולם אל תסמוך על מזהה שנשלח מהדפדפן בלבד."),
            Location = origin.ToString(),
            Evidence = string.Join("\n", lines)
        };
    }

    private static Finding CorsFinding(Uri url, Severity severity, LocalizedText description) => new()
    {
        RuleId = "WEB-030",
        Severity = severity,
        Category = Category.WebExposure,
        Title = new("Cross-origin requests are allowed too broadly (CORS)",
                    "בקשות ממקור זר מותרות באופן רחב מדי (CORS)"),
        Description = description,
        Fix = new(
            "Replace the wildcard / reflected origin with an explicit allow-list of only the domains your own app uses, and send Access-Control-Allow-Credentials: true only for those exact origins.",
            "החלף את ה-wildcard או את ההחזרה של כל מקור ברשימת היתר מפורשת של הדומיינים שהאפליקציה שלך באמת משתמשת בהם, ושלח Access-Control-Allow-Credentials: true רק עבור המקורות המדויקים האלה."),
        Location = url.ToString()
    };

    private static Finding Skipped(string en, string he) => new()
    {
        RuleId = "WEB-000",
        Severity = Severity.Info,
        Category = Category.WebExposure,
        Title = new("Live site check was skipped", "בדיקת האתר החי לא רצה"),
        Description = new(en, he),
        Fix = new("Check the address and that the site is online, then scan again.", "בדוק את הכתובת ושהאתר באוויר, וסרוק שוב.")
    };
}
