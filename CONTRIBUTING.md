# Contributing to SENTINEL

Thanks for your interest in improving SENTINEL. This guide covers how to set up,
make changes, and submit them.

## Getting set up

1. Install the [.NET 10 SDK](https://dotnet.microsoft.com/download).
2. Fork and clone the repo.
3. Build and test:
   ```bash
   dotnet build VibeShield.slnx
   dotnet test
   ```

## Making changes

- Create a branch from `main`: `git checkout -b my-change`.
- Keep pull requests focused: one logical change per PR.
- Add or update tests for any behavior you change. New scanners and new secret
  rules should come with tests.
- Make sure `dotnet build` and `dotnet test` pass before opening the PR. CI runs
  both on every pull request.

## Adding a new secret rule

Secret detection lives in `src/VibeShield.Scanners/Secrets`. A new rule is a
pattern plus metadata in `SecretRules`, with a matching test in
`tests/VibeShield.Tests`. Please include a realistic (but fake) example in the
test so we can see it matches and does not create false positives.

## Adding a new scanner

Scanners implement the shared scanner contract in `VibeShield.Scanners` and are
registered with the scan engine in `VibeShield.Core`. Keep scanners read-only:
SENTINEL must never modify a user's project.

## Code style

- Nullable reference types and implicit usings are on; keep them clean.
- Match the style of the surrounding code.

## Reporting bugs and requesting features

Use the GitHub issue templates. For security vulnerabilities in SENTINEL
itself, follow [SECURITY.md](SECURITY.md) instead of filing a public issue.
