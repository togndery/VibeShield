using System;
using System.Collections.Generic;
using System.Text;

namespace VibeShield.Core.Models
{
    public record Finding
    {
        public required string RuleId { get; init; }
        public required Severity Severity { get; init; }
        public required Category Category { get; init; }

        public required LocalizedText Title { get; init; }

        public required LocalizedText Description { get; init; }

        public required LocalizedText Fix { get; init; }

        public string ? Location { get; init; }

        public string? Evidence { get; init;  }
    }
}
