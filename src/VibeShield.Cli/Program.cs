using VibeShield.Core.Models;
using VibeShield.Core.Scanning;
using VibeShield.Scanners.Config;
using VibeShield.Scanners.Secrets;

if (args.Length == 0 || !Directory.Exists(args[0]))
{
    Console.WriteLine("Usage: dotnet run --project src/VibeShield.Cli -- <project-folder>");
    return 1;
}

var context = new ScanContext { ProjectPath = args[0] };
IScanner[] scanners = [new SecretsScanner(), new EnvFileScanner()];

Console.WriteLine($"Scanning {context.ProjectPath} ...");
var started = DateTime.Now;

var findings = new List<Finding>();
foreach (var scanner in scanners.Where(s => s.CanRun(context)))
{
    Console.WriteLine($"  → {scanner.Name.En}");
    findings.AddRange(await scanner.ScanAsync(context, CancellationToken.None));
}

Console.WriteLine($"Done in {(DateTime.Now - started).TotalSeconds:F1}s. {findings.Count} finding(s).");
Console.WriteLine();

foreach (var f in findings.OrderBy(f => f.Severity))
{
    Console.ForegroundColor = f.Severity switch
    {
        Severity.Critical => ConsoleColor.Red,
        Severity.High => ConsoleColor.Yellow,
        _ => ConsoleColor.Gray
    };
    Console.WriteLine($"[{f.Severity}] {f.RuleId} {f.Title.En}");
    Console.ResetColor();
    Console.WriteLine($"   {f.Location}   {f.Evidence}");
}

return findings.Any(f => f.Severity <= Severity.High) ? 2 : 0;