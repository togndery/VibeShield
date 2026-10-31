using System;
using System.Collections.Generic;
using System.Text;

namespace VibeShield.Core.Models
{
    public record ScanContext
    {
        public string ? ProjectPath { get; init; }

        public Uri? SiteUrl { get; init; }

        public string? SupabaseUrl {  get; init; }

        public string? SupabaseAnonKey { get; init; }

        public string ? FirebaseProjectId { get; init; }

        public bool Ownershipfirmed { get; init; }
    }
}
