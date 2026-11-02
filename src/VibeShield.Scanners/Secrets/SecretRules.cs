using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using VibeShield.Core.Models;

namespace VibeShield.Scanners.Secrets
{
    public static class SecretRules
    {
        private static readonly TimeSpan TimeOut = TimeSpan.FromMilliseconds(100);

        private static Regex R(string pattern) =>
            new(pattern, RegexOptions.Compiled, TimeOut);

        public static readonly IReadOnlyList<SecretRule> All =
   [
       new("SEC-001", Severity.Critical,
            R(@"\bsk_live_[0-9a-zA-Z]{24,}"),
            new("Stripe live secret key exposed",
                "מפתח סודי של Stripe חשוף בקוד"),
            new("Anyone with this key can issue refunds, read customer data and move money in your Stripe account.",
                "כל מי שמחזיק במפתח הזה יכול לבצע החזרים, לקרוא נתוני לקוחות ולהזיז כסף בחשבון ה-Stripe שלך."),
            new("Roll the key in the Stripe dashboard now, then move it to a server-side environment variable. Never use sk_live_ in frontend code.",
                "בטל את המפתח בלוח הבקרה של Stripe והנפק חדש, ואז העבר אותו למשתנה סביבה בצד השרת. לעולם אל תשתמש ב-sk_live_ בקוד צד-לקוח.")),

        new("SEC-002", Severity.Critical,
            R(@"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}"),
            new("OpenAI API key exposed",
                "מפתח OpenAI חשוף בקוד"),
            new("Attackers scan public code for these keys and run up large bills on your account within hours.",
                "תוקפים סורקים קוד ציבורי בחיפוש אחרי מפתחות כאלה, ומריצים חשבונות של אלפי דולרים תוך שעות."),
            new("Revoke the key at platform.openai.com, create a new one and call OpenAI only from your backend.",
                "בטל את המפתח ב-platform.openai.com, צור מפתח חדש, ופנה ל-OpenAI רק מצד השרת.")),

        new("SEC-003", Severity.Critical,
            R(@"\bsk-ant-[A-Za-z0-9_-]{20,}"),
            new("Anthropic API key exposed",
                "מפתח Anthropic חשוף בקוד"),
            new("This key gives full access to your Anthropic API usage and billing.",
                "המפתח הזה נותן גישה מלאה לשימוש ולחיוב שלך ב-Anthropic API."),
            new("Revoke the key in the Anthropic Console, create a new one and keep it on the server only.",
                "בטל את המפתח ב-Anthropic Console, צור חדש ושמור אותו בצד השרת בלבד.")),

        new("SEC-004", Severity.Critical,
            R(@"\bAKIA[0-9A-Z]{16}"),
            new("AWS access key exposed",
                "מפתח גישה של AWS חשוף בקוד"),
            new("An AWS key can be used to spin up servers, read S3 buckets and generate huge bills.",
                "מפתח AWS מאפשר להרים שרתים, לקרוא קבצים מ-S3 ולייצר חשבונות עתק."),
            new("Deactivate the key in IAM immediately, check CloudTrail for unknown activity and switch to IAM roles.",
                "השבת את המפתח ב-IAM מיד, בדוק ב-CloudTrail אם הייתה פעילות לא מוכרת, ועבור לשימוש ב-IAM Roles.")),

        new("SEC-005", Severity.Critical,
            R(@"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            new("Private key in source code",
                "מפתח פרטי בתוך הקוד"),
            new("A private key lets anyone impersonate your server or decrypt your traffic.",
                "מפתח פרטי מאפשר לכל אחד להתחזות לשרת שלך או לפענח את התעבורה שלו."),
            new("Remove the file from the repository and its Git history, and generate a new key pair.",
                "הסר את הקובץ מהמאגר ומההיסטוריה של Git, וצור זוג מפתחות חדש.")),

        new("SEC-006", Severity.High,
            R(@"\bgh[pousr]_[A-Za-z0-9]{36,}"),
            new("GitHub token exposed",
                "טוקן GitHub חשוף בקוד"),
            new("A GitHub token can give access to your private repositories and let attackers push code.",
                "טוקן GitHub יכול לתת גישה למאגרים הפרטיים שלך ולאפשר לתוקף לדחוף קוד."),
            new("Revoke the token under GitHub → Settings → Developer settings, and create a new one with minimal scopes.",
                "בטל את הטוקן ב-GitHub ← Settings ← Developer settings, וצור חדש עם הרשאות מינימליות.")),

        new("SEC-007", Severity.High,
            R(@"\bAIza[0-9A-Za-z_\-]{35}\b"),
            new("Google API key exposed",
                "מפתח Google API חשוף בקוד"),
            new("A Google API key can be abused to run up billing on Maps, Cloud or other Google services, and some keys grant access to your data.",
                "מפתח Google API יכול לשמש לצבירת חיובים ב-Maps, ב-Cloud או בשירותי Google אחרים, וחלק מהמפתחות נותנים גישה לנתונים שלך."),
            new("Revoke the key in the Google Cloud Console, create a new one and restrict it by API and HTTP referrer / IP.",
                "בטל את המפתח ב-Google Cloud Console, צור חדש, והגבל אותו לפי API ולפי referrer / IP.")),

        new("SEC-008", Severity.High,
            R(@"\bxox[baprs]-[0-9A-Za-z]{10,}(?:-[0-9A-Za-z]{10,}){1,3}"),
            new("Slack token exposed",
                "טוקן Slack חשוף בקוד"),
            new("A Slack token can read and post messages, access channels and leak internal conversations from your workspace.",
                "טוקן Slack מאפשר לקרוא ולשלוח הודעות, לגשת לערוצים ולהדליף שיחות פנימיות מה-workspace שלך."),
            new("Revoke the token in the Slack app settings (OAuth & Permissions) and rotate it. Store tokens server-side only.",
                "בטל את הטוקן בהגדרות אפליקציית ה-Slack (OAuth & Permissions) והנפק חדש. שמור טוקנים בצד השרת בלבד.")),

        new("SEC-009", Severity.High,
            R(@"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
            new("SendGrid API key exposed",
                "מפתח SendGrid חשוף בקוד"),
            new("A SendGrid key lets anyone send email as your domain, which enables phishing and can ruin your sending reputation.",
                "מפתח SendGrid מאפשר לכל אחד לשלוח אימייל בשם הדומיין שלך — דבר שמאפשר פישינג ועלול להרוס את מוניטין השליחה שלך."),
            new("Delete the key in the SendGrid dashboard (Settings → API Keys), create a new one with minimal scopes and keep it server-side.",
                "מחק את המפתח בלוח הבקרה של SendGrid (Settings → API Keys), צור חדש עם הרשאות מינימליות ושמור אותו בצד השרת.")),

        new("SEC-010", Severity.High,
            R(@"\bSK[0-9a-fA-F]{32}\b"),
            new("Twilio API key exposed",
                "מפתח Twilio API חשוף בקוד"),
            new("A Twilio key can send SMS and make calls on your account, running up charges and enabling smishing from your numbers.",
                "מפתח Twilio יכול לשלוח SMS ולבצע שיחות בחשבון שלך — לצבור חיובים ולאפשר התחזות (smishing) מהמספרים שלך."),
            new("Revoke the API key in the Twilio console, create a new one and store the Account SID + token server-side only.",
                "בטל את המפתח ב-Twilio console, צור חדש, ושמור את ה-Account SID והטוקן בצד השרת בלבד.")),

        new("SEC-011", Severity.Medium,
            R(@"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
            new("JSON Web Token (JWT) in code",
                "JSON Web Token‏ (JWT) בתוך הקוד"),
            new("A hard-coded JWT is often a live session or access token. If it has not expired, it can let someone act as the user or service it was issued for.",
                "JWT מקודד-קשיח הוא לרוב טוקן סשן או גישה חי. אם הוא לא פג, הוא מאפשר למישהו לפעול בשם המשתמש או השירות שעבורו הונפק."),
            new("Remove the token from the code, treat it as compromised and rotate the signing secret if it is yours. Issue tokens at runtime, never commit them.",
                "הסר את הטוקן מהקוד, התייחס אליו כמודלף, והחלף את מפתח החתימה אם הוא שלך. הנפק טוקנים בזמן ריצה, לעולם אל תשמור אותם ב-git.")),
    ];
    }
}
