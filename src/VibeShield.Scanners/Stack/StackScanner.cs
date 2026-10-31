using System.Text;
using System.Text.RegularExpressions;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Scanners.Config;
using VibeShield.Scanners.Dependencies;

namespace VibeShield.Scanners.Stack;

// Figures out what the app is built on: runtime, framework, database and hosting.
// From the project folder it reads manifests (certain); from the live site it reads
// response headers and the HTML (a guess). It uses whichever of the two it is given.
public sealed partial class StackScanner(HttpClient http) : IScanner
{
    private const int MaxHtmlBytes = 400_000;

    private sealed record Tech(string Kind, string Name, string Source);

    // Order techs are shown in the report.
    private static readonly string[] KindOrder = ["Runtime", "Framework", "Library", "Database", "Hosting", "Server", "CMS"];

    // npm package name -> what it tells us.
    private static readonly (string Needle, string Kind, string Name)[] NpmSignatures =
    [
        ("next", "Framework", "Next.js"),
        ("nuxt", "Framework", "Nuxt"),
        ("@angular/core", "Framework", "Angular"),
        ("vue", "Framework", "Vue"),
        ("@sveltejs/kit", "Framework", "SvelteKit"),
        ("svelte", "Framework", "Svelte"),
        ("@remix-run/react", "Framework", "Remix"),
        ("astro", "Framework", "Astro"),
        ("react", "Framework", "React"),
        ("express", "Framework", "Express"),
        ("fastify", "Framework", "Fastify"),
        ("@nestjs/core", "Framework", "NestJS"),
        ("@prisma/client", "Library", "Prisma ORM"),
        ("drizzle-orm", "Library", "Drizzle ORM"),
        ("typeorm", "Library", "TypeORM"),
        ("sequelize", "Library", "Sequelize"),
        ("pg", "Database", "PostgreSQL"),
        ("postgres", "Database", "PostgreSQL"),
        ("@neondatabase/serverless", "Database", "PostgreSQL (Neon)"),
        ("mysql", "Database", "MySQL"),
        ("mysql2", "Database", "MySQL"),
        ("@planetscale/database", "Database", "MySQL (PlanetScale)"),
        ("mongodb", "Database", "MongoDB"),
        ("mongoose", "Database", "MongoDB"),
        ("@supabase/supabase-js", "Database", "Supabase (PostgreSQL)"),
        ("firebase", "Database", "Firebase"),
        ("firebase-admin", "Database", "Firebase"),
        ("redis", "Database", "Redis"),
        ("ioredis", "Database", "Redis"),
        ("better-sqlite3", "Database", "SQLite"),
        ("sqlite3", "Database", "SQLite"),
    ];

    // A file at the project root -> what it tells us.
    private static readonly (string File, string Kind, string Name)[] FileSignatures =
    [
        ("requirements.txt", "Runtime", "Python"),
        ("pyproject.toml", "Runtime", "Python"),
        ("Pipfile", "Runtime", "Python"),
        ("go.mod", "Runtime", "Go"),
        ("composer.json", "Runtime", "PHP"),
        ("Gemfile", "Runtime", "Ruby"),
        ("pom.xml", "Runtime", "Java"),
        ("build.gradle", "Runtime", "Java"),
        ("Cargo.toml", "Runtime", "Rust"),
        ("Dockerfile", "Hosting", "Docker"),
        ("vercel.json", "Hosting", "Vercel"),
        ("netlify.toml", "Hosting", "Netlify"),
    ];

    // A .env variable NAME (never its value) -> what it tells us.
    private static readonly (string KeyContains, string Name)[] EnvSignatures =
    [
        ("SUPABASE", "Supabase (PostgreSQL)"),
        ("MONGO", "MongoDB"),
        ("REDIS", "Redis"),
        ("FIREBASE", "Firebase"),
        ("MYSQL", "MySQL"),
        ("POSTGRES", "PostgreSQL"),
    ];

    [GeneratedRegex(@"provider\s*=\s*""([a-z]+)""", RegexOptions.IgnoreCase, 100)]
    private static partial Regex PrismaProvider();

    [GeneratedRegex(@"<meta[^>]+name=[""']generator[""'][^>]+content=[""']([^""']+)", RegexOptions.IgnoreCase, 200)]
    private static partial Regex Generator();

    [GeneratedRegex(@"ng-version=[""']([^""']+)", RegexOptions.IgnoreCase, 200)]
    private static partial Regex NgVersion();

    public LocalizedText Name { get; } = new("Technology & database", "טכנולוגיות ומסד נתונים");

    public bool RequiresOwnership => false;

    public bool CanRun(ScanContext context) =>
        (!string.IsNullOrWhiteSpace(context.ProjectPath) && Directory.Exists(context.ProjectPath))
        || context.SiteUrl is { IsAbsoluteUri: true };

    public async Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
    {
        var techs = new List<Tech>();
        var findings = new List<Finding>();

        if (!string.IsNullOrWhiteSpace(context.ProjectPath) && Directory.Exists(context.ProjectPath))
            FromCode(context.ProjectPath, techs);

        if (context.SiteUrl is { IsAbsoluteUri: true } site)
            await FromSiteAsync(site, techs, findings, ct);

        var ordered = Dedupe(techs);
        if (ordered.Count > 0)
            findings.Insert(0, StackFinding(ordered));

        return findings;
    }

    // ---------- from the project code ----------

    private static void FromCode(string root, List<Tech> techs)
    {
        if (File.Exists(Path.Combine(root, "package.json")))
        {
            techs.Add(new("Runtime", "Node.js", "code: package.json"));
            IReadOnlyList<PackageRef> packages;
            try { packages = NpmManifestReader.Read(root); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { packages = []; }

            var names = packages.Select(p => p.Name.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
            foreach (var (needle, kind, name) in NpmSignatures)
                if (names.Contains(needle))
                    techs.Add(new(kind, name, $"code: {needle}"));
        }

        // Prisma states the exact database in its schema file.
        var prisma = Path.Combine(root, "prisma", "schema.prisma");
        if (File.Exists(prisma))
        {
            try
            {
                var match = PrismaProvider().Match(File.ReadAllText(prisma));
                if (match.Success)
                    techs.Add(new("Database", PrismaProviderName(match.Groups[1].Value), "code: prisma/schema.prisma"));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or RegexMatchTimeoutException) { }
        }

        foreach (var (file, kind, name) in FileSignatures)
            if (File.Exists(Path.Combine(root, file)))
                techs.Add(new(kind, name, $"code: {file}"));

        try
        {
            if (Directory.EnumerateFiles(root, "*.csproj").Any())
                techs.Add(new("Runtime", ".NET", "code: .csproj"));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        foreach (var envFile in new[] { ".env", ".env.example", ".env.local" })
        {
            var path = Path.Combine(root, envFile);
            if (!File.Exists(path))
                continue;
            try
            {
                foreach (var line in File.ReadAllLines(path))
                {
                    var key = EnvFileScanner.ParseKey(line)?.ToUpperInvariant();
                    if (key is null)
                        continue;
                    foreach (var (needle, name) in EnvSignatures)
                        if (key.Contains(needle, StringComparison.Ordinal))
                            techs.Add(new("Database", name, $"env: {envFile}"));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    private static string PrismaProviderName(string provider) => provider.ToLowerInvariant() switch
    {
        "postgresql" => "PostgreSQL",
        "mysql" => "MySQL",
        "sqlite" => "SQLite",
        "mongodb" => "MongoDB",
        "sqlserver" => "SQL Server",
        "cockroachdb" => "CockroachDB",
        _ => provider
    };

    // ---------- from the live site ----------

    private async Task FromSiteAsync(Uri site, List<Tech> techs, List<Finding> findings, CancellationToken ct)
    {
        Dictionary<string, string> headers;
        string html;
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, site);
            request.Headers.TryAddWithoutValidation("User-Agent", "VibeScan/0.1 (read-only security self-check)");
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);

            headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in response.Headers.NonValidated.Concat(response.Content.Headers.NonValidated))
                headers.TryAdd(h.Key, string.Join(", ", h.Value));

            await using var stream = await response.Content.ReadAsStreamAsync(ct);
            var buffer = new byte[MaxHtmlBytes];
            var total = 0;
            int read;
            while (total < MaxHtmlBytes && (read = await stream.ReadAsync(buffer.AsMemory(total, MaxHtmlBytes - total), ct)) > 0)
                total += read;
            html = Encoding.UTF8.GetString(buffer, 0, total);
        }
        catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested)
        {
            return;
        }

        string? H(string name) => headers.GetValueOrDefault(name);

        // Server software (and a version-disclosure finding if it leaks one).
        var server = H("Server");
        if (!string.IsNullOrWhiteSpace(server))
        {
            techs.Add(new("Server", server.Trim(), "site: Server header"));
            if (server.Any(char.IsDigit))
                findings.Add(VersionDisclosureFinding(site, "Server", server.Trim()));
        }

        var poweredBy = H("X-Powered-By");
        if (!string.IsNullOrWhiteSpace(poweredBy))
        {
            techs.Add(new("Framework", poweredBy.Trim(), "site: X-Powered-By header"));
            if (poweredBy.Any(char.IsDigit))
                findings.Add(VersionDisclosureFinding(site, "X-Powered-By", poweredBy.Trim()));
        }

        // Hosting / CDN, from vendor headers.
        if (headers.ContainsKey("x-vercel-id") || (server?.Contains("Vercel", StringComparison.OrdinalIgnoreCase) ?? false))
            techs.Add(new("Hosting", "Vercel", "site: vendor header"));
        if (headers.ContainsKey("x-nf-request-id") || (server?.Contains("Netlify", StringComparison.OrdinalIgnoreCase) ?? false))
            techs.Add(new("Hosting", "Netlify", "site: vendor header"));
        if (headers.ContainsKey("x-github-request-id") || (server?.Contains("GitHub.com", StringComparison.OrdinalIgnoreCase) ?? false))
            techs.Add(new("Hosting", "GitHub Pages", "site: vendor header"));
        if (headers.ContainsKey("cf-ray"))
            techs.Add(new("Hosting", "Cloudflare", "site: cf-ray header"));
        if (headers.ContainsKey("x-amz-cf-id"))
            techs.Add(new("Hosting", "AWS CloudFront", "site: vendor header"));
        if (headers.ContainsKey("x-render-origin-server"))
            techs.Add(new("Hosting", "Render", "site: vendor header"));

        // Session cookies reveal the server framework.
        var cookies = H("Set-Cookie") ?? string.Empty;
        if (cookies.Contains("connect.sid", StringComparison.OrdinalIgnoreCase))
            techs.Add(new("Framework", "Express", "site: session cookie"));
        if (cookies.Contains("PHPSESSID", StringComparison.OrdinalIgnoreCase))
            techs.Add(new("Runtime", "PHP", "site: session cookie"));
        if (cookies.Contains("laravel_session", StringComparison.OrdinalIgnoreCase))
            techs.Add(new("Framework", "Laravel", "site: session cookie"));
        if (cookies.Contains("JSESSIONID", StringComparison.OrdinalIgnoreCase))
            techs.Add(new("Runtime", "Java", "site: session cookie"));
        if (cookies.Contains("csrftoken", StringComparison.OrdinalIgnoreCase))
            techs.Add(new("Framework", "Django", "site: session cookie"));

        // Clues in the HTML.
        if (html.Contains("/_next/", StringComparison.Ordinal) || html.Contains("__NEXT_DATA__", StringComparison.Ordinal))
            techs.Add(new("Framework", "Next.js", "site: HTML"));
        if (html.Contains("/_nuxt/", StringComparison.Ordinal))
            techs.Add(new("Framework", "Nuxt", "site: HTML"));
        if (html.Contains("window.__remixContext", StringComparison.Ordinal))
            techs.Add(new("Framework", "Remix", "site: HTML"));
        if (html.Contains("/_astro/", StringComparison.Ordinal))
            techs.Add(new("Framework", "Astro", "site: HTML"));
        if (html.Contains("wp-content", StringComparison.OrdinalIgnoreCase))
            techs.Add(new("CMS", "WordPress", "site: HTML"));

        try
        {
            var ng = NgVersion().Match(html);
            if (ng.Success)
                techs.Add(new("Framework", $"Angular {ng.Groups[1].Value}", "site: HTML"));

            var gen = Generator().Match(html);
            if (gen.Success)
                techs.Add(new("CMS", gen.Groups[1].Value.Trim(), "site: generator meta"));
        }
        catch (RegexMatchTimeoutException) { }
    }

    // ---------- shaping ----------

    private static List<Tech> Dedupe(List<Tech> techs)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<Tech>();
        foreach (var t in techs)
            if (seen.Add($"{t.Kind}|{t.Name}"))
                result.Add(t);

        return result
            .OrderBy(t => Array.IndexOf(KindOrder, t.Kind) is var i && i >= 0 ? i : int.MaxValue)
            .ThenBy(t => t.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static Finding StackFinding(List<Tech> techs)
    {
        var lines = techs.Select(t => $"{t.Kind,-10}{t.Name,-28}({t.Source})");
        return new Finding
        {
            RuleId = "TECH-001",
            Severity = Severity.Info,
            Category = Category.Technology,
            Title = new($"Detected technology stack ({techs.Count} item(s))",
                        $"זוהתה ערכת הטכנולוגיות ({techs.Count} פריטים)"),
            Description = new(
                "What the app appears to be built on. Items marked \"code:\" are read from your project files and are reliable; items marked \"site:\" are guessed from what the live site reveals to every visitor. Knowing the stack tells you which security checks matter (for example RLS for Supabase) and which known vulnerabilities apply to each version.",
                "על מה האפליקציה בנויה, ככל הנראה. פריטים שמסומנים \"code:\" נקראים מקבצי הפרויקט והם אמינים; פריטים שמסומנים \"site:\" הם הערכה לפי מה שהאתר החי חושף לכל מבקר. היכרות עם הסטאק אומרת אילו בדיקות אבטחה רלוונטיות (למשל RLS ל-Supabase) ואילו חולשות ידועות נוגעות לכל גרסה."),
            Fix = new(
                "Use this list to focus your review. If a database here is Supabase or Firebase, run that scan too. Keep each framework and runtime on a supported, patched version.",
                "השתמש ברשימה כדי למקד את הבדיקה. אם מסד נתונים כאן הוא Supabase או Firebase, הרץ גם את הבדיקה שלו. החזק כל framework וסביבת ריצה בגרסה נתמכת ומעודכנת."),
            Evidence = string.Join("\n", lines)
        };
    }

    private static Finding VersionDisclosureFinding(Uri site, string header, string value) => new()
    {
        RuleId = "TECH-010",
        Severity = Severity.Low,
        Category = Category.Technology,
        Title = new($"The {header} header reveals exact software and version",
                    $"כותרת {header} חושפת את התוכנה והגרסה המדויקת"),
        Description = new(
            $"The site sends \"{header}: {value}\" to every visitor. Naming the exact version hands an attacker the list of known vulnerabilities to try first.",
            $"האתר שולח לכל מבקר \"{header}: {value}\". ציון הגרסה המדויקת מגיש לתוקף את רשימת החולשות הידועות שכדאי לנסות קודם."),
        Fix = new(
            "Hide the version in your server or hosting config. For nginx: server_tokens off. For Express: app.disable('x-powered-by'). Many hosts let you strip these headers in their settings.",
            "הסתר את הגרסה בהגדרות השרת או האחסון. ב-nginx: server_tokens off. ב-Express: app.disable('x-powered-by'). רוב שירותי האחסון מאפשרים להסיר את הכותרות האלה בהגדרות."),
        Location = site.ToString(),
        Evidence = $"{header}: {value}"
    };
}
