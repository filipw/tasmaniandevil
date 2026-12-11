using FluentAssertions;
using Kyoto;
using TasmanianDevil.Analyzer;
using Xunit;

namespace TasmanianDevil.Onnx.Tests;

/// <summary>
/// Model-free tests for what <see cref="GlinerNerRecognizer"/> does around inference: what it hands
/// to the model and how it maps what comes back, option validation, language registration,
/// cancellation and disposal. Inference is replaced by a stub that "detects" fixed names. Long texts,
/// invisible characters and nested spans are the session's business and are tested with the real
/// model in <see cref="GlinerNerModelTests"/>.
/// </summary>
public class GlinerNerRobustnessTests
{
    private static readonly string[] All = [];

    private static GlinerNerOptions Options(int maxChunkChars = 1200) =>
        new() { ModelPath = "m", TokenizerPath = "t", ConfigPath = "c", MaxChunkChars = maxChunkChars };

    // a stand-in for the model: reports every occurrence of the given names in the text it is handed
    private static Func<string, IReadOnlyList<string>, CancellationToken, IReadOnlyList<NerSpan>> Finds(List<string>? seen, params string[] names) =>
        (text, _, _) =>
        {
            seen?.Add(text);
            var spans = new List<NerSpan>();
            foreach (var name in names)
            {
                for (var i = text.IndexOf(name, StringComparison.Ordinal); i >= 0; i = text.IndexOf(name, i + 1, StringComparison.Ordinal))
                {
                    spans.Add(new NerSpan(i, i + name.Length, "person", 0.9f));
                }
            }

            return spans;
        };

    [Fact]
    public void ShouldHandTheWholeTextToTheModelOnce_AndReportEachEntityAtItsOffset()
    {
        // long, and with invisible characters: splitting and cleaning are the session's job now, so
        // the recognizer must pass the text through untouched and take the offsets as they come
        var text = string.Concat(Enumerable.Range(0, 300).Select(i => $"Row {i}: Peter\u00AD Novak signed, then left the building. "));
        var seen = new List<string>();
        using var recognizer = new GlinerNerRecognizer(Finds(seen, "Peter\u00AD Novak"), Options(maxChunkChars: 400));

        var results = recognizer.Analyze(text, All);

        seen.Should().ContainSingle().Which.Should().BeSameAs(text);
        results.Should().HaveCount(300);
        results.Should().OnlyContain(r => text.Substring(r.Start, r.End - r.Start) == "Peter\u00AD Novak" && r.EntityType == "PERSON");
        results.Select(r => r.Start).Should().OnlyHaveUniqueItems().And.BeInAscendingOrder();
    }

    [Fact]
    public void ShouldKeepNestedSpans_AndDropSpansTheTextCannotHold()
    {
        const string text = "Her name is Maria Gonzalez-Novak (née Schmidt).";
        var inner = text.IndexOf("Maria", StringComparison.Ordinal);
        using var recognizer = new GlinerNerRecognizer(
            (_, _, _) =>
            [
                new NerSpan(inner, inner + "Maria Gonzalez-Novak".Length, "person", 0.95f),
                new NerSpan(inner, text.Length - 1, "person", 0.62f),
                new NerSpan(-1, 4, "person", 0.9f),
                new NerSpan(10, text.Length + 1, "person", 0.9f),
                new NerSpan(7, 7, "person", 0.9f),
                new NerSpan(0, 3, "animal", 0.9f),
            ],
            Options());

        var results = recognizer.Analyze(text, All);

        results.Select(r => text[r.Start..r.End]).Should().Equal("Maria Gonzalez-Novak", "Maria Gonzalez-Novak (née Schmidt)");
        using var engine = new PiiEngine(extraRecognizers: [recognizer]);
        engine.Anonymize(text).Text.Should().Be("Her name is <PERSON>.");
    }

    [Fact]
    public void ShouldBeRegisteredForEveryLanguage_ByDefault()
    {
        using var recognizer = new GlinerNerRecognizer(Finds(null, "Klaus Müller"), Options());
        using var engine = new PiiEngine(new PiiOptions { Language = "de" }, extraRecognizers: [recognizer]);

        engine.Anonymize("Klaus Müller arbeitet hier.").Text.Should().Be("<PERSON> arbeitet hier.");
    }

    [Fact]
    public void Engine_ShouldRejectAnExtraRecognizerItWouldNeverRun()
    {
        using var recognizer = new GlinerNerRecognizer(Finds(null, "Klaus Müller"), Options(), supportedLanguage: "en");

        var act = () => new PiiEngine(new PiiOptions { Language = "de" }, extraRecognizers: [recognizer]);

        act.Should().Throw<ArgumentException>().WithMessage("*'en'*'de'*");
    }

    [Fact]
    public void Dispose_ShouldBeIdempotent_AndAnalyzeAfterwardsShouldThrow()
    {
        var recognizer = new GlinerNerRecognizer(Finds(null, "x"), Options());

        recognizer.Dispose();
        recognizer.Dispose();

        var act = () => recognizer.Analyze("some text", All);
        act.Should().Throw<ObjectDisposedException>();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldGiveTheModelTheCallersCancellationToken()
    {
        using var cts = new CancellationTokenSource();
        var calls = 0;
        using var recognizer = new GlinerNerRecognizer(
            (_, _, ct) =>
            {
                calls++;
                ct.Should().Be(cts.Token);
                cts.Cancel();
                ct.ThrowIfCancellationRequested();
                return [];
            },
            Options());

        var act = async () => await recognizer.AnalyzeAsync("some words", All, cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        calls.Should().Be(1);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldNotCallTheModel_WhenAlreadyCancelled()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var calls = 0;
        using var recognizer = new GlinerNerRecognizer((_, _, _) => { calls++; return []; }, Options());

        var act = async () => await recognizer.AnalyzeAsync("some words", All, cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        calls.Should().Be(0);
    }

    [Theory]
    [InlineData(float.NaN, 384, 12, 1200)]
    [InlineData(-0.1f, 384, 12, 1200)]
    [InlineData(0.5f, 0, 12, 1200)]
    [InlineData(0.5f, 16, 12, 1200)]
    [InlineData(0.5f, 384, 0, 1200)]
    [InlineData(0.5f, 384, -3, 1200)]
    [InlineData(0.5f, 384, 12, 0)]
    [InlineData(0.5f, 384, 12, -5)]
    public void ShouldRejectOptionValuesThatSilentlyBreakDetection(float threshold, int maxTokens, int spanWidth, int chunkChars)
    {
        var options = new GlinerNerOptions
        {
            ModelPath = "m", TokenizerPath = "t", ConfigPath = "c",
            NerThreshold = threshold, MaxTokenLength = maxTokens, MaxSpanWidth = spanWidth, MaxChunkChars = chunkChars,
        };

        var act = () => new GlinerNerRecognizer(Finds(null, "x"), options);

        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public void ShouldRejectAnEmptyOrNullLabelMap()
    {
        var empty = new GlinerNerOptions { ModelPath = "m", TokenizerPath = "t", ConfigPath = "c", EntityLabelMap = new Dictionary<string, string>() };
        var missing = new GlinerNerOptions { ModelPath = "m", TokenizerPath = "t", ConfigPath = "c", EntityLabelMap = null! };

        var withEmpty = () => new GlinerNerRecognizer(Finds(null, "x"), empty);
        var withNull = () => new GlinerNerRecognizer(Finds(null, "x"), missing);

        withEmpty.Should().Throw<ArgumentException>();
        withNull.Should().Throw<ArgumentException>();
    }
}
