using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Scanners.Files;

namespace VibeShield.Scanners.Database;

// Checks which Supabase tables an anonymous visitor can read (missing Row Level Security).
// Read-only by design: it sends HEAD requests and only reads the row COUNT. No row data is downloaded.
public sealed partial class SupabaseScanner(HttpClient http) : IScanner
{
    private const int MaxTables = 200;

    [GeneratedRegex(@"\.from\(\s*['""`]([A-Za-z0-9_]+)['""`]\s*\)", RegexOptions.None, 100)]
    private static partial Regex FromCall();

    [GeneratedRegex(@"user|profile|account|customer|order|payment|invoice|message|address|token|secret|session|subscription|email",
        RegexOptions.IgnoreCase, 100)]
    private static partial Regex SensitiveName();

    [GeneratedRegex(@"^[A-Za-z0-9_]+$")]
    private static partial Regex SafeName();

    public LocalizedText Name { get; } = new("Supabase access rules", "הרשאות Supabase");

    public bool RequiresOwnership => true;

    public bool CanRun(ScanContext context) =>
        !string.IsNullOrWhiteSpace(context.SupabaseUrl)
        && !string.IsNullOrWhiteSpace(context.SupabaseAnonKey);

    public async Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
    {
        var key = context.SupabaseAnonKey!.Trim();

        // A secret key bypasses every rule, so scanning with it would prove nothing. Stop and warn.
        if (IsSecretKey(key))
            return [SecretKeyFinding()];

        if (!Uri.TryCreate(context.SupabaseUrl!.Trim().TrimEnd('/'), UriKind.Absolute, out var baseUri)
            || baseUri.Scheme != Uri.UriSchemeHttps)
            return [Skipped("The Supabase URL must start with https://, for example https://abcd1234.supabase.co",
                            "כתובת ה-Supabase חייבת להתחיל ב-https://, למשל https://abcd1234.supabase.co")];

        var tables = new SortedSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (var t in await TablesFromApiAsync(baseUri, key, ct))
                tables.Add(t);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            if (ct.IsCancellationRequested) throw;
        }

        if (!string.IsNullOrWhiteSpace(context.ProjectPath) && Directory.Exists(context.ProjectPath))
            foreach (var t in await TablesFromCodeAsync(context.ProjectPath, ct))
                tables.Add(t);

        if (tables.Count == 0)
            return [Skipped(
                "No tables were found to check. Supabase did not list them, and no supabase.from('table') calls were found in the project folder.",
                "לא נמצאו טבלאות לבדיקה. Supabase לא החזיר רשימה, ולא נמצאו קריאות supabase.from('table') בתיקיית הפרויקט.")];

        var findings = new List<Finding>();
        foreach (var table in tables.Take(MaxTables))
        {
            ct.ThrowIfCancellationRequested();
            var count = await CountVisibleRowsAsync(baseUri, key, table, ct);
            if (count > 0)
                findings.Add(ReadableTableFinding(table, count.Value));
        }

        return findings;
    }

    // ---------- discovery ----------

    private async Task<IEnumerable<string>> TablesFromApiAsync(Uri baseUri, string key, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(baseUri, "/rest/v1/"));
        AddAuth(request, key);
        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
            return [];

        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        if (!doc.RootElement.TryGetProperty("paths", out var paths))
            return [];

        return paths.EnumerateObject()
            .Select(p => p.Name.TrimStart('/'))
            .Where(n => n.Length > 0 && !n.StartsWith("rpc/", StringComparison.Ordinal) && SafeName().IsMatch(n))
            .ToList();
    }

    private async Task<IEnumerable<string>> TablesFromCodeAsync(string root, CancellationToken ct)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        var codeExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".mjs", ".cjs" };

        foreach (var file in ProjectFileWalker.Enumerate(root).Where(f => codeExtensions.Contains(Path.GetExtension(f))))
        {
            ct.ThrowIfCancellationRequested();
            string text;
            try { text = await File.ReadAllTextAsync(file, ct); }
            catch (IOException) { continue; }
            catch (UnauthorizedAccessException) { continue; }

            try
            {
                foreach (Match m in FromCall().Matches(text))
                    names.Add(m.Groups[1].Value);
            }
            catch (RegexMatchTimeoutException) { }
        }

        return names;
    }

    // ---------- the check ----------

    // Returns how many rows an anonymous visitor can see, or null if the table is not reachable.
    private async Task<long?> CountVisibleRowsAsync(Uri baseUri, string key, string table, CancellationToken ct)
    {
        try
        {
            var url = new Uri(baseUri, $"/rest/v1/{Uri.EscapeDataString(table)}?select=*");
            using var request = new HttpRequestMessage(HttpMethod.Head, url);
            AddAuth(request, key);
            request.Headers.TryAddWithoutValidation("Prefer", "count=exact");

            using var response = await http.SendAsync(request, ct);
            if (response.StatusCode is not (HttpStatusCode.OK or HttpStatusCode.PartialContent))
                return null;

            return ParseTotal(response);
        }
        catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested)
        {
            return null;
        }
    }

    // PostgREST answers with "Content-Range: 0-9/42" or "*/42". The part after "/" is the total.
    public static long? ParseTotal(HttpResponseMessage response)
    {
        if (!response.Content.Headers.NonValidated.TryGetValues("Content-Range", out var values)
            && !response.Headers.NonValidated.TryGetValues("Content-Range", out values))
            return null;

        var raw = values.FirstOrDefault() ?? string.Empty;
        var slash = raw.LastIndexOf('/');
        return slash >= 0 && long.TryParse(raw[(slash + 1)..], out var total) ? total : null;
    }

    // ---------- keys ----------

    private static void AddAuth(HttpRequestMessage request, string key)
    {
        request.Headers.TryAddWithoutValidation("apikey", key);
        // Legacy keys are JWTs and also go in Authorization. New sb_publishable_ keys go only in apikey.
        if (key.StartsWith("eyJ", StringComparison.Ordinal))
            request.Headers.TryAddWithoutValidation("Authorization", $"Bearer {key}");
    }

    public static bool IsSecretKey(string key)
    {
        if (key.StartsWith("sb_secret_", StringComparison.Ordinal))
            return true;

        var parts = key.Split('.');
        if (parts.Length != 3)
            return false;

        try
        {
            var payload = parts[1].Replace('-', '+').Replace('_', '/');
            payload = payload.PadRight(payload.Length + (4 - payload.Length % 4) % 4, '=');
            using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(payload)));
            return doc.RootElement.TryGetProperty("role", out var role) && role.GetString() == "service_role";
        }
        catch (Exception ex) when (ex is FormatException or JsonException or InvalidOperationException)
        {
            return false;
        }
    }

    // ---------- findings ----------

    private static Finding ReadableTableFinding(string table, long count)
    {
        var sensitive = SensitiveName().IsMatch(table);
        return new Finding
        {
            RuleId = "DB-001",
            Severity = sensitive ? Severity.Critical : Severity.High,
            Category = Category.Database,
            Title = new($"Table \"{table}\" can be read without signing in",
                        $"את הטבלה \"{table}\" אפשר לקרוא בלי להתחבר"),
            Description = new(
                $"Anyone with your public anon key, which is visible in your site's JavaScript, can read {count} row(s) of this table. " +
                (sensitive ? "The name suggests it holds personal or account data." : "If this table is meant to be public (for example a product list), this is fine."),
                $"כל מי שמחזיק במפתח ה-anon הציבורי, שגלוי בקוד ה-JavaScript של האתר, יכול לקרוא {count} שורות מהטבלה הזו. " +
                (sensitive ? "לפי השם, נראה שהיא מכילה מידע אישי או מידע על חשבונות." : "אם הטבלה אמורה להיות ציבורית (למשל רשימת מוצרים), זה בסדר.")),
            Fix = new(
                $"In the Supabase SQL editor run: alter table public.{table} enable row level security; " +
                $"then add a policy that allows only what is needed, for example: create policy \"own rows\" on public.{table} for select using (auth.uid() = user_id);",
                $"ב-SQL editor של Supabase הרץ: alter table public.{table} enable row level security; " +
                $"ואז הוסף policy שמתירה רק את מה שצריך, למשל: create policy \"own rows\" on public.{table} for select using (auth.uid() = user_id);"),
            Location = $"{table} (public schema)",
            Evidence = $"{count} row(s) visible to anonymous visitors"
        };
    }

    private static Finding SecretKeyFinding() => new()
    {
        RuleId = "DB-002",
        Severity = Severity.Critical,
        Category = Category.Database,
        Title = new("A secret Supabase key was entered", "הוזן מפתח Supabase סודי"),
        Description = new(
            "This is a service_role or sb_secret_ key. It bypasses every access rule in your database. The scan was not run with it, because the results would be meaningless.",
            "זה מפתח service_role או sb_secret_. הוא עוקף את כל כללי הגישה במסד הנתונים. הסריקה לא הורצה איתו, כי התוצאות לא היו אומרות כלום."),
        Fix = new(
            "Use the anon / publishable key instead (Project Settings → API). If this secret key was ever placed in frontend code or shared, rotate it now.",
            "השתמש במפתח ה-anon / publishable במקומו (Project Settings ← API). אם המפתח הסודי הזה הופיע אי פעם בקוד צד-לקוח או נשלח למישהו, החלף אותו עכשיו."),
        Location = "Supabase key field"
    };

    private static Finding Skipped(string en, string he) => new()
    {
        RuleId = "DB-000",
        Severity = Severity.Info,
        Category = Category.Database,
        Title = new("Supabase check was skipped", "בדיקת Supabase לא רצה"),
        Description = new(en, he),
        Fix = new(
            "Check the project URL and anon key under Project Settings → API in Supabase, then scan again.",
            "בדוק את כתובת הפרויקט ואת מפתח ה-anon תחת Project Settings ← API ב-Supabase, וסרוק שוב.")
    };
}
