using System;
using System.Collections.Generic;
using System.Text;
using VibeShield.Scanners.Files;

namespace VibeShield.Tests
{
    public class ProjectFileWalkerTests : IDisposable
    {
        private readonly string _root = Directory.CreateTempSubdirectory("vibeshield-").FullName;

        private void Create(string relativePath)
        {
            var full = Path.Combine(_root, relativePath);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, "content");
        }

        [Fact]
        public void Enumerate_IncludesSourceAndEnv_SkipsNoise()
        {
            Create("src/app.ts");
            Create(".env");
            Create("node_modules/react/index.js");
            Create(".git/config");
            Create("public/logo.png");
            Create("package-lock.json");

            var files = ProjectFileWalker.Enumerate(_root)
                .Select(f => Path.GetRelativePath(_root, f).Replace('\\', '/'))
                .Order(StringComparer.Ordinal)
                .ToList();

            Assert.Equal([".env", "src/app.ts"], files);
        }

        public void Dispose() => Directory.Delete(_root, recursive: true);
    }
}
