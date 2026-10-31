using System;
using System.Collections.Generic;
using System.Text;

namespace VibeShield.Scanners.Files
{
    public static class ProjectFileWalker
    {
        public const long MaxFileSize = 1_000_000;

        private static readonly HashSet<string> SkippedDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", ".git", "bin", "obj", "dist", "build", "out",
        ".next", ".nuxt", ".vercel", ".svelte-kit", "coverage",
        ".venv", "venv", "__pycache__", ".idea", ".vs"
    };

        private static readonly HashSet<string> SkippedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
        ".woff", ".woff2", ".ttf", ".eot",
        ".mp4", ".mp3", ".wav", ".pdf", ".zip", ".gz",
        ".exe", ".dll", ".so", ".dylib"
    };

        private static readonly HashSet<string> SkippedFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"
    };

        private static readonly EnumerationOptions Options = new()
        {
            RecurseSubdirectories = false,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };

        public static IEnumerable<string> Enumerate(string root)
        {
            var pending = new Stack<string>();
            pending.Push(root);

            while (pending.Count > 0)
            {
                var dir = pending.Pop();

                foreach (var sub in Directory.EnumerateDirectories(dir, "*", Options))
                {
                    if (!SkippedDirectories.Contains(Path.GetFileName(sub)))
                        pending.Push(sub);
                }

                foreach (var file in Directory.EnumerateFiles(dir, "*", Options))
                {
                    if (ShouldScan(file))
                        yield return file;
                }
            }
        }

        private static bool ShouldScan(string path)
        {
            if (SkippedFiles.Contains(Path.GetFileName(path)))
                return false;

            if (SkippedExtensions.Contains(Path.GetExtension(path)))
                return false;

            return new FileInfo(path).Length <= MaxFileSize;
        }
    }
}
