using Minotaur.Labyrinth;
using Xunit;
using Xunit.Abstractions;

namespace Minotaur.Tests.Labyrinth;

/// <summary>
/// Real-grammar regression tests for the two corpus cases that were still
/// failing after the pattern-v3 surface work (Minotaur#278, tracked in
/// Minotaur-Labyrinth #9): the xml element-content search rule
/// (common-xml-hardcoded-password) and the python pickle taint rule
/// (python-pickle-deserialization). Both run against the REAL target grammars
/// downloaded at build time, mirroring what `labyrinth verify-corpus` does
/// in CI, so an engine-source regression here is caught before a package
/// release re-runs the corpus.
/// </summary>
public sealed class LabyrinthCorpusGapTests
{
    private readonly ITestOutputHelper _output;

    public LabyrinthCorpusGapTests(ITestOutputHelper output) => _output = output;

    private static (string Content, string Name) LoadTarget(string dirName)
    {
        var root = ScanHost.FindGrammarsRoot();
        var target = ScanHost.ResolveTarget(dirName);
        var path = ScanHost.GrammarFilePath(root, target);
        Assert.True(File.Exists(path), $"grammar file not found: {path}");
        return (File.ReadAllText(path), target.Directory);
    }

    private static string Dump(LabyrinthPatternAst ast) =>
        string.Join(" | ", ast.Nodes.Select(n => $"{n.Kind}:{n.TokenType}:{n.Value}"));

    private static string Dump(IEnumerable<ILabyrinthMatchNode> nodes) =>
        string.Join(" | ", nodes.Select(n => $"{n.NodeType}:{n.Name}#{n.Arguments.Count}"));

    [Fact]
    public void Xml_ElementContent_PatternTokenizesAsWholeTags()
    {
        var (grammarContent, grammarName) = LoadTarget("xml");
        using var parser = new LabyrinthPatternParser(grammarContent, grammarName);
        var ast = parser.ParsePattern("<password>$SECRET</password>");
        Assert.True(
            ast.Nodes.Count == 3
            && ast.Nodes[0].Kind == LabyrinthPatternNodeKind.Literal && ast.Nodes[0].Value == "<password>"
            && ast.Nodes[1].Kind == LabyrinthPatternNodeKind.Metavariable
            && ast.Nodes[2].Kind == LabyrinthPatternNodeKind.Literal && ast.Nodes[2].Value == "</password>",
            "pattern tokenization: " + Dump(ast));
    }

    [Fact]
    public void Xml_ElementContent_PatternCompiles()
    {
        var (grammarContent, grammarName) = LoadTarget("xml");
        using var parser = new LabyrinthPatternParser(grammarContent, grammarName);
        var ast = parser.ParsePattern("<password>$SECRET</password>");
        _output.WriteLine("pattern AST: " + Dump(ast));
        var matcher = new LabyrinthExpressionCompiler().Compile("corpus-gap-xml", ast);
        Assert.NotNull(matcher);
    }

    [Fact]
    public void Xml_ElementContent_SearchRuleFindsVulnerableLine2()
    {
        var (grammarContent, grammarName) = LoadTarget("xml");
        using var parser = new LabyrinthPatternParser(grammarContent, grammarName);
        var ruleSet = new LabyrinthRuleSet();
        ruleSet.Rules.Add(new LabyrinthRule
        {
            Id = "common-xml-hardcoded-password",
            Severity = "ERROR",
            Message = "Hardcoded password in an XML config file; move secrets to a secret store.",
            Type = "search",
            Pattern = "<password>$SECRET</password>",
        });

        var vulnerable = "<config>\n  <password>hunter2</password>\n</config>\n";
        var graph = ScanHost.BuildGraph(vulnerable, "vulnerable.xml", grammarContent, grammarName, out var nodes);
        _output.WriteLine("nodes: " + Dump(nodes));
        var findings = ScanHost.RunRules(ruleSet, grammarContent, grammarName, graph, nodes, "vulnerable.xml");
        Assert.True(
            findings.Any(f => f.Sink is ILabyrinthFindingLocation loc && loc.StartLine == 2),
            "no finding at line 2; findings: "
                + string.Join(", ", findings.Select(f => f.Sink is ILabyrinthFindingLocation l ? $"{f.RuleId}@{l.StartLine}" : f.RuleId)));

        var safe = "<config>\n  <user>admin</user>\n</config>\n";
        var safeGraph = ScanHost.BuildGraph(safe, "safe.xml", grammarContent, grammarName, out var safeNodes);
        Assert.Empty(ScanHost.RunRules(ruleSet, grammarContent, grammarName, safeGraph, safeNodes, "safe.xml"));
    }

    [Fact]
    public void Python311_Pickle_CaseFindsVulnerableLine6()
    {
        var (grammarContent, grammarName) = LoadTarget("python311");
        using var parser = new LabyrinthPatternParser(grammarContent, grammarName);
        var ruleSet = new LabyrinthRuleSet();
        ruleSet.Rules.Add(new LabyrinthRule
        {
            Id = "python-pickle-deserialization",
            Severity = "ERROR",
            Message = "pickle.loads on untrusted request data can execute arbitrary code; use a safe format like JSON.",
            Type = "taint",
            Sources = new[] { "request.data", "request.args[$DATA]" }
                .Select(x => new LabyrinthPatternEntry { Pattern = x }).ToList(),
            Sinks = new[] { "pickle.loads($DATA)", "pickle.loads(request.args[$DATA])" }
                .Select(x => new LabyrinthPatternEntry { Pattern = x }).ToList(),
        });

        var vulnerable = "# CWE-502 insecure deserialization: pickle.loads on request data\nimport pickle\nfrom flask import request\n\ndef upload():\n    return pickle.loads(request.args[\"payload\"])\n";
        var graph = ScanHost.BuildGraph(vulnerable, "vulnerable.py", grammarContent, grammarName, out var nodes);
        _output.WriteLine("nodes: " + Dump(nodes));
        var findings = ScanHost.RunRules(ruleSet, grammarContent, grammarName, graph, nodes, "vulnerable.py");
        Assert.True(
            findings.Any(f => f.Sink is ILabyrinthFindingLocation loc && loc.StartLine == 6),
            "no finding at line 6; findings: "
                + string.Join(", ", findings.Select(f => f.Sink is ILabyrinthFindingLocation l ? $"{f.RuleId}@{l.StartLine}" : f.RuleId)));

        var safe = "# CWE-502 safe variant: JSON instead of pickle\nimport json\nfrom flask import request\n\ndef upload():\n    return json.loads(request.data)\n";
        var safeGraph = ScanHost.BuildGraph(safe, "safe.py", grammarContent, grammarName, out var safeNodes);
        Assert.Empty(ScanHost.RunRules(ruleSet, grammarContent, grammarName, safeGraph, safeNodes, "safe.py"));
    }

    [Fact]
    public void Python311_ArgumentFlowsIntoEnclosingCall()
    {
        // The structural DFG edge the pickle fix adds: an argument node flows
        // into the call node that consumes it, even though document order
        // places the call first.
        var (grammarContent, grammarName) = LoadTarget("python311");
        var source = "def f():\n    return g(request.args[\"q\"])\n";
        var graph = ScanHost.BuildGraph(source, "f.py", grammarContent, grammarName, out var nodes);
        var index = nodes.First(n => n.NodeType == "IndexAccess");
        var call = nodes.First(n => n.NodeType == "FunctionCall" && n.Name == "g");
        Assert.Contains(call, graph.Successors(index));
    }
}
