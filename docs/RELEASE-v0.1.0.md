# develapp.labyrinth 0.1.0

First package release of the Labyrinth SAST engine.

- Package: `develapp.labyrinth` 0.1.0 (net8.0), pushed to the private DevelApp GitHub Packages feed by `.github/workflows/publish-nuget.yml` via the `release/v0.1.0` branch push.
- Content: the Labyrinth engine (pattern parser, rule compiler, expression compiler, taint engine, reporting, baselines), the binary rule pack format (`LabyrinthRulePack`), and the `ScanHost` host adapter (namespace `Minotaur.Labyrinth`), synced with Minotaur main as of 2026-12-12 (#290/#295/#301 engine shapes included).
- StepLexer/StepParser remain pinned NuGet dependencies (1.100.1); they are not part of this package.
- Consumers: add the org feed (`https://nuget.pkg.github.com/DevelApp-ai/index.json`) to `NuGet.config` with `NUGET_AUTH_TOKEN` authentication, then `PackageReference Include="develapp.labyrinth" Version="0.1.0"`.
