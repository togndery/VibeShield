using System.Text.RegularExpressions;
using VibeShield.Core.Models;
using VibeShield.Core.Scanning;

namespace VibeShield.Scanners.Database;

// Reviews a database connection string WITHOUT connecting to the database. It only parses the text
// locally for insecure settings. The string never leaves the machine and is never sent anywhere.
public sealed partial class ConnectionStringScanner : IScanner
{
    public LocalizedText Name { get; } = new("Database connection strings", "מחרוזות חיבור למסד נתונים");

    public bool RequiresOwnership => false;

    public bool CanRun(ScanContext context) =>
        !string.IsNullOrWhiteSpace(context.MySqlConnectionString)
        || !string.IsNullOrWhiteSpace(context.MsSqlConnectionString)
        || !string.IsNullOrWhiteSpace(context.MongoConnectionString);

    public Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
    {
        var findings = new List<Finding>();
        findings.AddRange(Analyze("MySQL", context.MySqlConnectionString));
        findings.AddRange(Analyze("SQL Server", context.MsSqlConnectionString));
        findings.AddRange(Analyze("MongoDB", context.MongoConnectionString));
        return Task.FromResult<IReadOnlyList<Finding>>(findings);
    }

    public static IReadOnlyList<Finding> Analyze(string dbName, string? connection)
    {
        if (string.IsNullOrWhiteSpace(connection))
            return [];

        var conn = connection.Trim();
        var lower = conn.ToLowerInvariant();
        var (host, hasUser, hasPassword, noAuth) = Parse(conn);
        var masked = Mask(conn);
        var findings = new List<Finding>();

        void Add(string ruleId, Severity severity, LocalizedText title, LocalizedText description, LocalizedText fix) =>
            findings.Add(new Finding
            {
                RuleId = ruleId,
                Severity = severity,
                Category = Category.Database,
                Title = title,
                Description = description,
                Fix = fix,
                Location = host is not null ? $"{dbName}: {host}" : dbName,
                Evidence = masked
            });

        if (noAuth)
            Add("DBC-003", Severity.High,
                new($"The {dbName} connection string has no username or password",
                    $"במחרוזת החיבור ל-{dbName} אין שם משתמש או סיסמה"),
                new("If this points at a shared or production database, it accepts connections with no credentials — anyone who reaches it can read and change everything.",
                    "אם זה מצביע על מסד משותף או ייצור, הוא מקבל חיבורים בלי שום פרטי התחברות — כל מי שמגיע אליו יכול לקרוא ולשנות הכול."),
                new("Require authentication on the database and use a dedicated account with a strong password.",
                    "דרוש אימות במסד הנתונים והשתמש בחשבון ייעודי עם סיסמה חזקה."));
        else if (hasUser && !hasPassword)
            Add("DBC-002", Severity.High,
                new($"The {dbName} connection string has a user but no password",
                    $"במחרוזת החיבור ל-{dbName} יש משתמש בלי סיסמה"),
                new("An account with no password is as good as open.",
                    "חשבון בלי סיסמה שקול לגישה פתוחה."),
                new("Set a strong password on the database account and keep the string server-side only.",
                    "קבע סיסמה חזקה לחשבון במסד הנתונים ושמור את המחרוזת בצד השרת בלבד."));

        if (EncryptionDisabled(lower))
            Add("DBC-001", Severity.High,
                new($"The {dbName} connection turns encryption off",
                    $"החיבור ל-{dbName} מכבה את ההצפנה"),
                new("Traffic to the database, including credentials and data, travels unencrypted and can be read on the network.",
                    "התעבורה למסד, כולל פרטי התחברות ונתונים, עוברת בלי הצפנה וניתנת לקריאה ברשת."),
                new("Remove the setting that disables SSL/TLS (for example sslmode=disable, ssl=false or Encrypt=False) and require encryption.",
                    "הסר את ההגדרה שמכבה SSL/TLS (למשל sslmode=disable, ssl=false או Encrypt=False) ודרוש הצפנה."));

        if (host is not null && IsPublicHost(host))
            Add("DBC-004", Severity.Low,
                new($"The {dbName} host looks like it is on the public internet",
                    $"נראה שהשרת של {dbName} נמצא באינטרנט הפתוח"),
                new("A database should sit behind your app, not be reachable from the internet.",
                    "מסד נתונים צריך לשבת מאחורי האפליקציה, לא להיות נגיש מהאינטרנט."),
                new("Restrict access with a firewall or private networking so only your server can connect. Managed services (Atlas, RDS) are public DNS but should still be IP-restricted.",
                    "הגבל גישה עם firewall או רשת פרטית כך שרק השרת שלך יוכל להתחבר. שירותים מנוהלים (Atlas, RDS) הם DNS ציבורי אך עדיין כדאי להגביל לפי IP."));

        // Always emitted: a reminder to review the string manually. The password is masked in the evidence.
        Add("DBC-010", Severity.Info,
            new($"Review this {dbName} connection string",
                $"סקור את מחרוזת החיבור ל-{dbName}"),
            new("VibeShield analyzed this connection string locally and never connected to the database. Make sure it is stored server-side only and never ships to the browser or a public repository.",
                "VibeShield ניתח את מחרוזת החיבור מקומית ולא התחבר למסד הנתונים. ודא שהיא נשמרת בצד השרת בלבד ולא מגיעה לדפדפן או למאגר ציבורי."),
            new("Keep connection strings in server-side environment variables, not in client code or committed files.",
                "שמור מחרוזות חיבור במשתני סביבה בצד השרת, לא בקוד צד-לקוח או בקבצים שנשמרים ב-git."));

        return findings;
    }

    // ---------- parsing (no connection is ever opened) ----------

    private static (string? Host, bool HasUser, bool HasPassword, bool NoAuth) Parse(string conn)
    {
        if (conn.Contains("://", StringComparison.Ordinal))
        {
            // URI form: scheme://user:pass@host:port/db
            var afterScheme = conn[(conn.IndexOf("://", StringComparison.Ordinal) + 3)..];
            var slash = afterScheme.IndexOf('/');
            var authority = slash >= 0 ? afterScheme[..slash] : afterScheme;

            string userInfo = "", hostPart = authority;
            var at = authority.LastIndexOf('@');
            if (at >= 0)
            {
                userInfo = authority[..at];
                hostPart = authority[(at + 1)..];
            }

            var host = hostPart.Split(',')[0].Split(':')[0];
            if (userInfo.Length == 0)
                return (NullIfEmpty(host), false, false, true);

            var colon = userInfo.IndexOf(':');
            var hasUser = (colon < 0 ? userInfo : userInfo[..colon]).Length > 0;
            var hasPassword = colon >= 0 && userInfo[(colon + 1)..].Length > 0;
            return (NullIfEmpty(host), hasUser, hasPassword, !hasUser && !hasPassword);
        }

        // key=value form (SQL Server / ADO.NET)
        var pairs = conn.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(p => p.Split('=', 2))
            .Where(p => p.Length == 2)
            .ToDictionary(p => p[0].Trim().ToLowerInvariant(), p => p[1].Trim(), StringComparer.Ordinal);

        string? Get(params string[] keys) => keys.Select(k => pairs.GetValueOrDefault(k)).FirstOrDefault(v => v is not null);

        var kvHost = Get("server", "data source", "host", "addr", "address");
        var kvUser = Get("user id", "uid", "user", "username");
        var kvPass = Get("password", "pwd");
        var hasU = !string.IsNullOrEmpty(kvUser);
        var hasP = !string.IsNullOrEmpty(kvPass);
        return (NullIfEmpty(kvHost), hasU, hasP, !hasU && !hasP);
    }

    private static bool EncryptionDisabled(string lower) =>
        lower.Contains("sslmode=disable", StringComparison.Ordinal)
        || lower.Contains("ssl=false", StringComparison.Ordinal)
        || lower.Contains("tls=false", StringComparison.Ordinal)
        || lower.Contains("tlsallowinvalidcertificates=true", StringComparison.Ordinal)
        || Regex.IsMatch(lower, @"encrypt\s*=\s*false");

    private static bool IsPublicHost(string host)
    {
        var h = host.Trim().Trim('[', ']').ToLowerInvariant();
        if (h.Length == 0 || h == "localhost" || h.EndsWith(".local", StringComparison.Ordinal)
            || h == "127.0.0.1" || h == "::1" || h == "host.docker.internal")
            return false;
        if (h.StartsWith("10.", StringComparison.Ordinal) || h.StartsWith("192.168.", StringComparison.Ordinal))
            return false;
        if (Regex.IsMatch(h, @"^172\.(1[6-9]|2\d|3[01])\."))
            return false;
        return true;
    }

    private static string? NullIfEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;

    public static string Mask(string conn)
    {
        conn = UriPassword().Replace(conn, "$1***$2");
        conn = KvPassword().Replace(conn, m => $"{m.Groups[1].Value}=***");
        return conn;
    }

    [GeneratedRegex(@"(://[^:/@]+:)[^@]*(@)", RegexOptions.None, 100)]
    private static partial Regex UriPassword();

    [GeneratedRegex(@"(?i)\b(password|pwd)\s*=\s*[^;]*", RegexOptions.None, 100)]
    private static partial Regex KvPassword();
}
