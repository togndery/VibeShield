using System;
using System.Collections.Generic;
using System.Text;

namespace VibeShield.Core.Security
{
    public static class SecretMasker
    {
        public static string Mask(string? secret)
        {
            if (string.IsNullOrEmpty(secret))
                return string.Empty;

            if (secret.Length <= 12)
            {
                int visible = Math.Min(2, secret.Length);   // ← התיקון לבאג
                return secret[..visible] + "...";           // ← 3 נקודות
            }

            return $"{secret[..8]}...{secret[^4..]}";        // ← 3 נקודות
        }

    }
}
