using System;
using System.Collections.Generic;
using System.Text;

namespace VibeShield.Core.Models
{
    public record LocalizedText(string En , string He)
    {
        public string Get(string lang) => lang == "he" ? He : En;
    }
}
