using System.ComponentModel;
using System.Diagnostics;

namespace VibeShield.Scanners.Git;

public static class GitRunner
{
    public static async Task<(int ExitCode, string Output)> RunAsync(
        string workingDirectory, CancellationToken ct, params string[] args)
    {
        var psi = BaseStartInfo(workingDirectory, args);
        try
        {
            using var process = Process.Start(psi)!;
            var outputTask = process.StandardOutput.ReadToEndAsync(ct);
            var errorTask = process.StandardError.ReadToEndAsync(ct);
            await process.WaitForExitAsync(ct);
            await errorTask;
            return (process.ExitCode, await outputTask);
        }
        catch (Win32Exception)
        {
            return (-1, string.Empty);
        }
    }

    // Streams stdout line by line, stopping after maxLines so a huge history can't fill memory.
    public static async Task<(int ExitCode, IReadOnlyList<string> Lines)> RunLinesAsync(
        string workingDirectory, int maxLines, CancellationToken ct, params string[] args)
    {
        var psi = BaseStartInfo(workingDirectory, args);
        var lines = new List<string>();
        try
        {
            using var process = Process.Start(psi)!;
            // Drain stderr in the background so a full stderr pipe can't deadlock the stdout read.
            var drainError = process.StandardError.ReadToEndAsync(ct);

            string? line;
            while (lines.Count < maxLines && (line = await process.StandardOutput.ReadLineAsync(ct)) is not null)
                lines.Add(line);

            if (!process.HasExited)
            {
                try { process.Kill(entireProcessTree: true); } catch { /* best effort */ }
            }

            await process.WaitForExitAsync(ct);
            try { await drainError; } catch { /* ignore */ }
            return (process.ExitCode, lines);
        }
        catch (Win32Exception)
        {
            return (-1, lines);
        }
    }

    private static ProcessStartInfo BaseStartInfo(string workingDirectory, string[] args)
    {
        var psi = new ProcessStartInfo("git")
        {
            WorkingDirectory = workingDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        // A hostile repo could set core.fsmonitor to a command that runs on every git call. Disable it.
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("core.fsmonitor=false");
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);
        return psi;
    }

    public static bool IsRepository(string path) =>
        Directory.Exists(Path.Combine(path, ".git"));
}
