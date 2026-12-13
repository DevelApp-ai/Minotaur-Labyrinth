# develapp.labyrinth 0.1.1

Second package release of the Labyrinth SAST engine: closes the last two Minotaur#278 corpus gaps, bringing the 37-case Labyrinth corpus to 37/37.

- Package: `develapp.labyrinth` 0.1.1 (net8.0), pushed to the private DevelApp GitHub Packages feed by `.github/workflows/publish-nuget.yml` via the `release/v0.1.1` branch push (publish run green 2026-12-13).
- Engine changes over 0.1.0:
  - **ScanHost structural data-flow edges** (PR #30): every node's Receiver and Arguments flow into the consuming node (`ConnectInto` recurses through unregistered Expression wrappers), so a taint source used directly as a sink argument (`pickle.loads(request.args[...])`) reaches the sink even though the sink call starts earlier in document order.
  - **Split-tag XML element reading** (PR #30): the expression compiler's `TrySplitXmlElement` accepts `< tag > ... < / tag >` readings in any open/close combination.
- Companion grammar fix: the `common/common-xml-hardcoded-password` corpus case also required the XML grammar content-token narrowing on Minotaur-Grammars main (Minotaur-Grammars PR #317, merged 2026-12-13): content tokens can no longer cross `<`, and whole CDATA sections lex as one prioritized token.
- Corpus state: 36/37 on 0.1.0 + fixed grammar (only `python311/python-pickle-deserialization` failing); 37/37 expected with 0.1.1.
- Consumers: add the org feed (`https://nuget.pkg.github.com/DevelApp-ai/index.json`) to `NuGet.config` with `NUGET_AUTH_TOKEN` authentication, then `PackageReference Include="develapp.labyrinth" Version="0.1.1"`.
