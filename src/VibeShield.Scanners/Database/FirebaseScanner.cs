using VibeShield.Core.Models;
using VibeShield.Core.Scanning;

namespace VibeShield.Scanners.Database;

// Checks whether a Firebase project's Realtime Database or Firestore can be read without signing in
// (the "allow read: if true" mistake). Read-only HTTP, using the public web API key only.
public sealed class FirebaseScanner(HttpClient http) : IScanner
{
    public LocalizedText Name { get; } = new("Firebase rules", "חוקי Firebase");

    public bool RequiresOwnership => true;

    public bool CanRun(ScanContext context) => !string.IsNullOrWhiteSpace(context.FirebaseProjectId);

    public async Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct)
    {
        var project = NormalizeProject(context.FirebaseProjectId!);
        var findings = new List<Finding>();
        var reached = false;

        // --- Realtime Database: open rules return data to an anonymous GET of /.json ---
        foreach (var host in new[] { $"{project}-default-rtdb.firebaseio.com", $"{project}.firebaseio.com" })
        {
            ct.ThrowIfCancellationRequested();
            var url = new Uri($"https://{host}/.json?shallow=true");
            try
            {
                using var response = await http.GetAsync(url, ct);
                reached = true;
                if (response.IsSuccessStatusCode)
                {
                    findings.Add(RealtimeOpenFinding(host));
                    break; // the two hosts are the same database
                }
                if (response.StatusCode is System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden)
                    break; // protected, and this is the right host
            }
            catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested) { }
        }

        // --- Firestore: needs the public web API key to query ---
        if (!string.IsNullOrWhiteSpace(context.FirebaseApiKey))
        {
            ct.ThrowIfCancellationRequested();
            var url = new Uri($"https://firestore.googleapis.com/v1/projects/{project}/databases/(default)/documents?pageSize=1&key={Uri.EscapeDataString(context.FirebaseApiKey!.Trim())}");
            try
            {
                using var response = await http.GetAsync(url, ct);
                reached = true;
                if (response.IsSuccessStatusCode)
                    findings.Add(FirestoreOpenFinding(project));
            }
            catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException) && !ct.IsCancellationRequested) { }
        }

        if (!reached)
            findings.Add(Skipped());

        return findings;
    }

    private static string NormalizeProject(string input)
    {
        var p = input.Trim();
        if (p.Contains("://", StringComparison.Ordinal))
            p = p[(p.IndexOf("://", StringComparison.Ordinal) + 3)..];
        p = p.Split('/')[0];
        foreach (var suffix in new[] { "-default-rtdb.firebaseio.com", ".firebaseio.com", ".firebaseapp.com", ".web.app" })
            if (p.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                p = p[..^suffix.Length];
        return p;
    }

    private static Finding RealtimeOpenFinding(string host) => new()
    {
        RuleId = "FB-001",
        Severity = Severity.Critical,
        Category = Category.Database,
        Title = new("Firebase Realtime Database can be read without signing in",
                    "אפשר לקרוא את Firebase Realtime Database בלי להתחבר"),
        Description = new(
            "Anyone can read your Realtime Database over the public REST API, with no account. Your security rules are open (\"allow read: if true\" or the default test mode).",
            "כל אחד יכול לקרוא את ה-Realtime Database שלך דרך ה-REST API הציבורי, בלי חשבון. חוקי האבטחה פתוחים (\"allow read: if true\" או מצב בדיקה שנשאר פתוח)."),
        Fix = new(
            "In the Firebase console → Realtime Database → Rules, require authentication, for example: { \"rules\": { \".read\": \"auth != null\", \".write\": \"auth != null\" } } and tighten per path.",
            "ב-Firebase console ← Realtime Database ← Rules, דרוש התחברות, למשל: { \"rules\": { \".read\": \"auth != null\", \".write\": \"auth != null\" } } והדק לפי נתיב."),
        Location = host,
        Evidence = "GET /.json returned data to an anonymous request"
    };

    private static Finding FirestoreOpenFinding(string project) => new()
    {
        RuleId = "FB-002",
        Severity = Severity.Critical,
        Category = Category.Database,
        Title = new("Firestore can be read without signing in",
                    "אפשר לקרוא את Firestore בלי להתחבר"),
        Description = new(
            "Documents in your Firestore database can be read over the public API with only the web API key, which is in your site's code. The security rules are open.",
            "אפשר לקרוא מסמכים מ-Firestore דרך ה-API הציבורי עם מפתח ה-web בלבד, שנמצא בקוד האתר. חוקי האבטחה פתוחים."),
        Fix = new(
            "In the Firebase console → Firestore → Rules, require authentication and scope access to the owner, for example: allow read, write: if request.auth != null && request.auth.uid == resource.data.userId;",
            "ב-Firebase console ← Firestore ← Rules, דרוש התחברות והגבל גישה לבעלים, למשל: allow read, write: if request.auth != null && request.auth.uid == resource.data.userId;"),
        Location = $"projects/{project}/databases/(default)",
        Evidence = "Anonymous query returned HTTP 200"
    };

    private static Finding Skipped() => new()
    {
        RuleId = "FB-000",
        Severity = Severity.Info,
        Category = Category.Database,
        Title = new("Firebase check was skipped", "בדיקת Firebase לא רצה"),
        Description = new(
            "VibeShield could not reach Firebase. Check the project ID (and the web API key for Firestore), then scan again.",
            "VibeShield לא הצליח להגיע ל-Firebase. בדוק את מזהה הפרויקט (ואת מפתח ה-web עבור Firestore), וסרוק שוב."),
        Fix = new(
            "Find the project ID and web API key in the Firebase console → Project settings.",
            "מזהה הפרויקט ומפתח ה-web נמצאים ב-Firebase console ← Project settings.")
    };
}
