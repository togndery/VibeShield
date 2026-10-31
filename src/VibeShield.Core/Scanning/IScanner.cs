using System;
using System.Collections.Generic;
using System.Text;
using VibeShield.Core.Models;

namespace VibeShield.Core.Scanning
{
    public interface IScanner
    {
        LocalizedText Name { get; }
        bool RequiresOwnership { get; }
        bool CanRun(ScanContext context);
        Task<IReadOnlyList<Finding>> ScanAsync(ScanContext context, CancellationToken ct);
    }
}
