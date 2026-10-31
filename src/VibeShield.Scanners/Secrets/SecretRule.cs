using System;
using System.Collections.Generic;
using System.Text;
using System.Text.RegularExpressions;
using VibeShield.Core.Models;

namespace VibeShield.Scanners.Secrets
{
    public record SecretRule
    (
        string RuleId,
        Severity Severity,
        Regex Pattern,
        LocalizedText Title,
        LocalizedText Description,
        LocalizedText fix
    );
    
}
