using System;
using System.Collections.Generic;
using System.Text.Json;

namespace VibeShield.Scanners.Dependencies
{
    public record PackageRef (string name , string version);
    public static class NpmManifestReader
    {
        private const string NodeModules = "node_modules/";

        public static IReadOnlyList<PackageRef> Read(string projectRoot)
        {
            var lockPath = Path.Combine(projectRoot, "package-lock.json");
            if(File.Exists(lockPath)) 
                return FromLockFile(File.ReadAllText(lockPath));

            var packagePath = Path.Combine(projectRoot, "package.json");
            if (File.Exists(packagePath))
                return FromPackageJson(File.ReadAllText(packagePath));

            return [];
        }
        public static IReadOnlyList<PackageRef> FromLockFile(string json)
        {
            using var doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("packages", out var packages))
                return [];

            var result = new HashSet<PackageRef>();
            foreach (var entry in packages.EnumerateObject())
            {
                var index = entry.Name.LastIndexOf(NodeModules, StringComparison.Ordinal);
                if (index < 0)
                    continue;

                if (!entry.Value.TryGetProperty("version", out var version)
                    || version.ValueKind != JsonValueKind.String)
                    continue;

                var name = entry.Name[(index + NodeModules.Length)..];
                result.Add(new PackageRef(name, version.GetString()!));
            }

            return result.ToList();
        }

        public static IReadOnlyList<PackageRef> FromPackageJson(string json)
        {
            using var doc = JsonDocument.Parse(json);
            var result = new List<PackageRef>();

            foreach (var section in new[] { "dependencies", "devDependencies" })
            {
                if (!doc.RootElement.TryGetProperty(section, out var deps)
                    || deps.ValueKind != JsonValueKind.Object)
                    continue;

                foreach (var dep in deps.EnumerateObject())
                {
                    if (dep.Value.ValueKind != JsonValueKind.String)
                        continue;

                    var version = CleanVersion(dep.Value.GetString());
                    if (version is not null)
                        result.Add(new PackageRef(dep.Name, version));
                }
            }

            return result;
        }

        public static string? CleanVersion(string? range)
        {
            if (string.IsNullOrWhiteSpace(range))
                return null;

            var version = range.Trim().TrimStart('^', '~', '>', '<', '=', 'v', ' ');
            if (version.Length == 0 || !char.IsDigit(version[0]))
                return null;

            return version.Split(' ')[0];
        }
    }
}
