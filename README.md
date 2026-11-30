# SENTINEL

**Local, read-only security scanner for apps built fast with AI.**

Apps shipped quickly, often AI-assisted, tend to leak API keys, expose
databases, and pull in vulnerable dependencies. SENTINEL finds those holes
before attackers do. It runs entirely on your machine and never modifies your
code: it is read-only, and the only thing that ever touches the network is
package names sent to public vulnerability feeds.

## What it scans

- **Exposed secrets** - API keys, tokens and `.env` values across your code,
  plus a scan of your git history for secrets that were committed and later
  removed, and an entropy scan for high-randomness strings.
- **Open or misconfigured databases** - live checks for Supabase and Firebase;
  MySQL, SQL Server and MongoDB reviewed locally.
- **Vulnerable dependencies** - npm packages cross-checked against the live
  [OSV.dev](https://osv.dev) feed, with the exact fixed version.
- **Web, stack and config exposure** - common misconfigurations and leaks.
- **Security score and PDF report** - a prioritized summary you can share.

## Two ways to run it

- **SENTINEL desktop app** - a Windows (WPF) UI with scan and results screens.
- **CLI** - `VibeShield.Cli`, for terminals and CI pipelines.

## Privacy

Read-only and local by design. SENTINEL does not change your files and does not
upload your code. The only outbound calls are to public vulnerability feeds
(such as OSV.dev), and they carry package names only.

## Requirements

- [.NET 10 SDK](https://dotnet.microsoft.com/download)
- Windows for the desktop app. The core, scanners and CLI are standard .NET.

## Build and run

```bash
git clone https://github.com/togndery/VibeShield.git
cd VibeShield

# build everything
dotnet build VibeShield.slnx

# run the desktop app (Windows)
dotnet run --project src/VibeShield.App

# run the CLI against a project folder
dotnet run --project src/VibeShield.Cli -- /path/to/your/app

# run the tests
dotnet test
```

## Project layout

| Project | Purpose |
|---|---|
| `VibeShield.App` | Desktop UI (WPF, MVVM) |
| `VibeShield.Cli` | Command-line scanner |
| `VibeShield.Core` | Shared models and scan engine |
| `VibeShield.Scanners` | Secrets, Database, Dependencies, Git, Web, Stack, Config, Files |
| `VibeShield.Reports` | PDF report generation |
| `VibeShield.Tests` | Unit tests |

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.
Please also read our [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting a security issue

If you find a vulnerability in SENTINEL itself, please do not open a public
issue. See [SECURITY.md](SECURITY.md) for private disclosure.

## License

[MIT](LICENSE). Use it, build on it, ship it.
