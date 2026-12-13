# develapp.labyrinth 0.1.1

Bug-fix release of the Labyrinth SAST engine: closes the last two
Minotaur#278 corpus gaps, taking the rule-pack corpus to 37/37.

- Package: `develapp.labyrinth` 0.1.1 (net8.0), pushed to the private
  DevelApp GitHub Packages feed by `.github/workflows/publish-nuget.yml`
  via the `release/v0.1.1` branch push.
- Content: 0.1.0 plus PR #30:
  - **ScanHost structural data-flow edges**: every node's Receiver and
    Arguments flow into the consuming node (`ConnectInto` recurses
    through unregistered Expression wrappers), so a taint source used
    directly as a sink argument (`pickle.loads(request.args[...])`)
    reaches the sink even though document order places the call first —
    fixes `python-pickle-deserialization`.
  - **Split-tag XML element reading**:
    `LabyrinthExpressionCompiler.TrySplitXmlElement` accepts elements
    tiled as `<` name `>` ... `<` `/` name `>` in any open/close
    combination, alongside whole-tag literals — fixes
    `common-xml-hardcoded-password` (paired with Minotaur-Grammars #317,
    whose XML grammar content tokens no longer cross `<` and CDATA
    sections lex as one prioritized whole-section token).
  - Real-grammar regression tests (`LabyrinthCorpusGapTests`) and CI
    annotations for test and dotnet-format failures.
- Corpus: the two remaining cases now pass; the corpus goes 37/37 with
  this engine against Minotaur-Grammars main (verified by the Minotaur
  repo's engine-run lane after the PackageReference pin bump).
- StepLexer/StepParser remain pinned NuGet dependencies (1.100.1); they
  are not part of this package.
- Consumers: bump `PackageReference Include="develapp.labyrinth"` to
  `0.1.1`; feed setup unchanged (org feed
  `https://nuget.pkg.github.com/DevelApp-ai/index.json` with
  `NUGET_AUTH_TOKEN`).
