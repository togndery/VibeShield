using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace VibeShield.Scanners.Git
{
    public static class GitRunner
    {
        public static async Task<(int ExitCode, string Output)> RunAsync(
            string workingDirectory, CancellationToken ct, params string[] args)
        {
            var psi = new ProcessStartInfo("git")
            {
                WorkingDirectory = workingDirectory,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add("core.fsmonitor=false");
            foreach (var arg in args)
                psi.ArgumentList.Add(arg);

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

        public static bool IsRepository(string path) =>
            Directory.Exists(Path.Combine(path, ".git"));
    }
}
