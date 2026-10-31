using VibeShield.Scanners.Dependencies;

namespace VibeShield.Tests;

public class NpmManifestReaderTests
{
    [Fact]
    public void FromLockFile_ReadsScopedAndNestedPackages()
    {
        const string json = """
        {
          "lockfileVersion": 3,
          "packages": {
            "": { "name": "my-app", "version": "1.0.0" },
            "node_modules/react": { "version": "18.2.0" },
            "node_modules/@supabase/supabase-js": { "version": "2.39.0" },
            "node_modules/next/node_modules/postcss": { "version": "8.4.31" }
          }
        }
        """;

        var packages = NpmManifestReader.FromLockFile(json);

        Assert.Equal(3, packages.Count);
        Assert.Contains(new PackageRef("react", "18.2.0"), packages);
        Assert.Contains(new PackageRef("@supabase/supabase-js", "2.39.0"), packages);
        Assert.Contains(new PackageRef("postcss", "8.4.31"), packages);
    }

    [Fact]
    public void FromPackageJson_ReadsBothSections_SkipsNonVersions()
    {
        const string json = """
        {
          "dependencies": { "next": "^14.0.0", "my-lib": "workspace:*" },
          "devDependencies": { "typescript": "~5.3.2", "eslint": "latest" }
        }
        """;

        var packages = NpmManifestReader.FromPackageJson(json);

        Assert.Equal(
            [new PackageRef("next", "14.0.0"), new PackageRef("typescript", "5.3.2")],
            packages);
    }

    [Theory]
    [InlineData("^1.2.3", "1.2.3")]
    [InlineData(">=2.0.0 <3.0.0", "2.0.0")]
    [InlineData("v4.1.0", "4.1.0")]
    [InlineData("latest", null)]
    [InlineData("git+https://github.com/x/y.git", null)]
    [InlineData("", null)]
    public void CleanVersion_ExtractsMinimumVersion(string range, string? expected)
    {
        Assert.Equal(expected, NpmManifestReader.CleanVersion(range));
    }
}

