using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Onnx.Tests;

/// <summary>
/// Tests that run the real GLiNER model. Skipped unless <c>KYOTO_GLINER_ONNX_MODEL_PATH</c>,
/// <c>KYOTO_GLINER_TOKENIZER_PATH</c> and <c>KYOTO_GLINER_CONFIG_PATH</c> point at the model files
/// (in the Kyoto repository: <c>./bootstrap-models.sh gliner</c>, then <c>source models/env.sh</c>).
/// </summary>
public class GlinerNerModelTests
{
    private static GlinerNerOptions Options(bool flatNer = false, int maxSpanWidth = 12) => new()
    {
        ModelPath = Environment.GetEnvironmentVariable("KYOTO_GLINER_ONNX_MODEL_PATH")!,
        TokenizerPath = Environment.GetEnvironmentVariable("KYOTO_GLINER_TOKENIZER_PATH")!,
        ConfigPath = Environment.GetEnvironmentVariable("KYOTO_GLINER_CONFIG_PATH")!,
        FlatNer = flatNer,
        MaxSpanWidth = maxSpanWidth,
    };

    // every entity must be found wherever the text happens to be split: before the session's
    // windows overlapped, the names sitting on a cut were returned as a fragment or not at all
    [GlinerModelFact]
    public void ShouldFindEveryEntity_InATextManyWindowsLong()
    {
        const string paragraph =
            "On 3 March 2031 Maria Gonzalez from Northwind Traders met Peter Novak in Lisbon to review " +
            "the contract and the delivery schedule for the coming quarter. ";
        var text = string.Concat(Enumerable.Repeat(paragraph, 40));
        using var recognizer = new GlinerNerRecognizer(Options());
        using var engine = new PiiEngine(extraRecognizers: [recognizer]);

        var redacted = engine.Anonymize(text).Text;

        redacted.Should().NotContainAny("Maria", "Gonzalez", "Northwind", "Traders", "Peter", "Novak", "Lisbon", "March");
    }

    [GlinerModelFact]
    public void ShouldFindNamesBrokenUpBySoftHyphens()
    {
        const string text = "The con\u00ADtract was signed by Pe\u00ADter No\u00ADvak and Ma\u00ADria Gon\u00ADza\u00ADlez in Lis\u00ADbon.";
        using var recognizer = new GlinerNerRecognizer(Options());
        using var engine = new PiiEngine(extraRecognizers: [recognizer]);

        var redacted = engine.Anonymize(text).Text.Replace("\u00AD", string.Empty, StringComparison.Ordinal);

        redacted.Should().NotContainAny("Peter", "Novak", "Maria", "Gonzalez", "Lisbon", "Pe", "vak");
    }

    [GlinerModelFact]
    public void ShouldReportOffsetsInTheOriginalText_WhenItHoldsInvisibleCharacters()
    {
        const string text = "\uFEFFThe con\u00ADtract was signed by Pe\u00ADter No\u00ADvak in Lis\u00ADbon.";
        using var recognizer = new GlinerNerRecognizer(Options());

        var results = recognizer.Analyze(text, ["PERSON", "LOCATION"]);

        results.Select(r => (r.EntityType, text[r.Start..r.End])).Should().BeEquivalentTo(
            [("PERSON", "Pe\u00ADter No\u00ADvak"), ("LOCATION", "Lis\u00ADbon")]);
    }

    [GlinerModelTheory]
    [InlineData("राहुल शर्मा दिल्ली में रहते हैं।", "राहुल शर्मा")] // Devanagari
    [InlineData("முருகன் செல்வம் சென்னையில் வசிக்கிறார்.", "முருகன் செல்வம்")] // Tamil
    [InlineData("রহিম উদ্দিন ঢাকায় থাকেন।", "রহিম উদ্দিন")] // Bengali
    [InlineData("Please contact 𝗝𝗼𝗵𝗻 𝗦𝗺𝗶𝘁𝗵 in Berlin tomorrow.", "𝗝𝗼𝗵𝗻 𝗦𝗺𝗶𝘁𝗵")] // outside the BMP
    public void ShouldFindNames_InScriptsAndCharactersTheWordSplitterUsedToBreak(string text, string name)
    {
        using var recognizer = new GlinerNerRecognizer(Options());

        var people = recognizer.Analyze(text, ["PERSON"]);

        people.Select(r => text[r.Start..r.End]).Should().Contain(name);
    }

    [GlinerModelFact]
    public void ShouldRedactTheWiderSpan_ThatAFlatDecodeLosesToTheNarrowerOne()
    {
        const string text = "Her name is Maria Gonzalez-Novak (née Schmidt).";
        using var nested = new GlinerNerRecognizer(Options());
        using var flat = new GlinerNerRecognizer(Options(flatNer: true));
        using var engine = new PiiEngine(extraRecognizers: [nested]);

        engine.Anonymize(text).Text.Should().NotContainAny("Maria", "Gonzalez", "Novak", "Schmidt");
        flat.Analyze(text, ["PERSON"]).Select(r => text[r.Start..r.End]).Should().Equal("Maria Gonzalez-Novak");
    }

    [GlinerModelFact]
    public void ShouldAcceptASpanWidthBelowTheExportedOne()
    {
        // used to fail inside ONNX Runtime on every call
        const string text = "The meeting with Maria Gonzalez took place in Lisbon.";
        using var narrow = new GlinerNerRecognizer(Options(maxSpanWidth: 1));

        var results = narrow.Analyze(text, []);

        results.Should().NotBeEmpty();
        results.Select(r => text[r.Start..r.End]).Should().OnlyContain(word => !word.Contains(' '));
    }

    [GlinerModelFact]
    public async Task ShouldStopBetweenForwardPasses_WhenCancelled()
    {
        var text = string.Concat(Enumerable.Repeat("Maria Gonzalez met Peter Novak in Lisbon to review the contract. ", 400));
        using var recognizer = new GlinerNerRecognizer(Options());
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));

        var act = async () => await Task.Run(() => recognizer.AnalyzeAsync(text, [], cts.Token).AsTask());

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [GlinerModelFact]
    public void ShouldRunForANonEnglishEngine()
    {
        using var recognizer = new GlinerNerRecognizer(Options());
        using var engine = new PiiEngine(new PiiOptions { Language = "de" }, extraRecognizers: [recognizer]);

        var redacted = engine.Anonymize("Klaus Müller arbeitet bei der Siemens AG in München.").Text;

        redacted.Should().NotContainAny("Klaus", "Müller", "Siemens", "München");
    }

    [GlinerModelFact]
    public void DisposingARecognizerTwice_ShouldNotBreakAnotherOneSharingTheSession()
    {
        var first = new GlinerNerRecognizer(Options());
        using var second = new GlinerNerRecognizer(Options());

        first.Dispose();
        first.Dispose();

        second.Analyze("Maria Gonzalez lives in Lisbon.", []).Should().NotBeEmpty();
    }
}

/// <summary>Theory that is skipped unless the GLiNER model files are configured.</summary>
public sealed class GlinerModelTheoryAttribute : TheoryAttribute
{
    /// <summary>Initializes a new instance of the <see cref="GlinerModelTheoryAttribute"/> class.</summary>
    public GlinerModelTheoryAttribute()
    {
        if (new GlinerModelFactAttribute().Skip is { } skip)
        {
            Skip = skip;
        }
    }
}

/// <summary>Fact that is skipped unless the GLiNER model files are configured.</summary>
public sealed class GlinerModelFactAttribute : FactAttribute
{
    /// <summary>Initializes a new instance of the <see cref="GlinerModelFactAttribute"/> class.</summary>
    public GlinerModelFactAttribute()
    {
        string[] variables = ["KYOTO_GLINER_ONNX_MODEL_PATH", "KYOTO_GLINER_TOKENIZER_PATH", "KYOTO_GLINER_CONFIG_PATH"];
        if (variables.Any(v => !File.Exists(Environment.GetEnvironmentVariable(v))))
        {
            Skip = "Set KYOTO_GLINER_ONNX_MODEL_PATH, KYOTO_GLINER_TOKENIZER_PATH and KYOTO_GLINER_CONFIG_PATH to run the GLiNER model tests.";
        }
    }
}
