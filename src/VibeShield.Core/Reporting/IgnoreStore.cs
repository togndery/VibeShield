using System.Text.Json;

namespace VibeShield.Core.Reporting;

// Remembers which findings the user chose to ignore, per project or site ("scope").
// Stored locally as JSON; failures to read or write are swallowed so a scan never crashes.
public sealed class IgnoreStore
{
    private sealed record Entry(string Note, DateTime At);

    private readonly string _path;
    private readonly Dictionary<string, Dictionary<string, Entry>> _byScope;

    public IgnoreStore() : this(DefaultPath()) { }

    public IgnoreStore(string path)
    {
        _path = path;
        _byScope = Load(path);
    }

    private static string DefaultPath() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "VibeScan", "ignores.json");

    public bool IsIgnored(string scope, string fingerprint) =>
        _byScope.TryGetValue(scope, out var inScope) && inScope.ContainsKey(fingerprint);

    public HashSet<string> IgnoredIn(string scope) =>
        _byScope.TryGetValue(scope, out var inScope)
            ? new HashSet<string>(inScope.Keys, StringComparer.Ordinal)
            : new HashSet<string>(StringComparer.Ordinal);

    public void Ignore(string scope, string fingerprint, string note = "")
    {
        if (!_byScope.TryGetValue(scope, out var inScope))
            _byScope[scope] = inScope = new Dictionary<string, Entry>(StringComparer.Ordinal);
        inScope[fingerprint] = new Entry(note, DateTime.Now);
        Save();
    }

    public void Unignore(string scope, string fingerprint)
    {
        if (_byScope.TryGetValue(scope, out var inScope) && inScope.Remove(fingerprint))
            Save();
    }

    private static Dictionary<string, Dictionary<string, Entry>> Load(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                var data = JsonSerializer.Deserialize<Dictionary<string, Dictionary<string, Entry>>>(File.ReadAllText(path));
                if (data is not null)
                    return data;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException) { }
        return new Dictionary<string, Dictionary<string, Entry>>(StringComparer.Ordinal);
    }

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            File.WriteAllText(_path, JsonSerializer.Serialize(_byScope));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }
}
