using FluentAssertions;
using Kyoto;
using TasmanianDevil.Analyzer;
using Xunit;

namespace TasmanianDevil.Onnx.Tests;

/// <summary>
/// Regression tests for the medium and low review findings in the ONNX NER add-on: ownership and
/// disposal (ADDON-7), spans the text cannot hold or that cut a surrogate pair (ADDON-12), argument
/// validation (ADDON-14) and the model name reported with a result (ADDON-15). Inference is replaced
/// by a stub except where a test is marked as needing the model.
/// </summary>
public class AddonMediumLowTests
{
    private static readonly string[] All = [];

    // "Hi " + U+1F600 (two code units, at 3 and 4) + " Maximilian"
    private const string EmojiText = "Hi 😀 Maximilian";

    private static GlinerNerOptions Options(string modelPath = "m") =>
        new() { ModelPath = modelPath, TokenizerPath = "t", ConfigPath = "c" };

    private static GlinerNerRecognizer Returning(params NerSpan[] spans) => new((_, _, _) => spans, Options());

    // ---- ADDON-12: a span the text cannot hold is not dropped, it fails the analysis -------------

    [Theory]
    [InlineData(4, 16)] // starts between the two halves of the emoji
    [InlineData(0, 4)]  // ends between them
    [InlineData(4, 5)]  // only the low half
    [InlineData(3, 4)]  // only the high half
    public void Analyze_ShouldThrow_WhenASpanCutsASurrogatePair(int start, int end)
    {
        using var recognizer = Returning(new NerSpan(6, 16, "person", 0.9f), new NerSpan(start, end, "person", 0.9f));

        var act = () => recognizer.Analyze(EmojiText, All);

        act.Should().ThrowExactly<InvalidOperationException>().Which.Message.Should().Contain("surrogate").And.NotContain("Maximilian");
    }

    [Theory]
    [InlineData(-1, 4)]
    [InlineData(10, 17)]
    [InlineData(7, 7)]
    [InlineData(9, 6)]
    [InlineData(int.MaxValue, int.MaxValue)]
    public void Analyze_ShouldThrow_WhenASpanIsNotARangeOfTheText(int start, int end)
    {
        // these used to be dropped without a word, hiding whatever the model had found there
        using var recognizer = Returning(new NerSpan(6, 16, "person", 0.9f), new NerSpan(start, end, "person", 0.9f));

        var act = () => recognizer.Analyze(EmojiText, All);

        act.Should().ThrowExactly<InvalidOperationException>();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldThrow_WhenASpanHasNoScore()
    {
        // clamping leaves NaN as it is, and the engine drops a NaN score without a word
        using var recognizer = Returning(new NerSpan(6, 16, "person", float.NaN));

        var act = async () => await recognizer.AnalyzeAsync(EmojiText, All);

        await act.Should().ThrowExactlyAsync<InvalidOperationException>();
    }

    [Theory]
    [InlineData(3, 5)]  // exactly the emoji
    [InlineData(0, 5)]  // up to and including it
    [InlineData(3, 16)] // from it to the end
    [InlineData(6, 16)] // the name after it
    public void Analyze_ShouldAcceptSpansThatKeepTheSurrogatePairWhole(int start, int end)
    {
        using var recognizer = Returning(new NerSpan(start, end, "person", 0.9f));

        var results = recognizer.Analyze(EmojiText, All);

        results.Should().ContainSingle().Which.Should().Match<RecognizerResult>(r => r.Start == start && r.End == end && r.EntityType == "PERSON");
    }

    [Fact]
    public void Analyze_ShouldFindANameInASentence_AndNothingInOrdinaryProse()
    {
        const string sentence = "Please call Maximilian Testperson tomorrow morning.";
        const string prose = "The meeting was moved to room 12 on the third floor.";
        using var recognizer = new GlinerNerRecognizer(
            (text, _, _) => text.IndexOf("Maximilian Testperson", StringComparison.Ordinal) is var at and >= 0
                ? [new NerSpan(at, at + "Maximilian Testperson".Length, "person", 0.9f)]
                : [],
            Options());

        var found = recognizer.Analyze(sentence, All);

        found.Should().ContainSingle();
        sentence[found[0].Start..found[0].End].Should().Be("Maximilian Testperson");
        recognizer.Analyze(prose, All).Should().BeEmpty();
    }

    // ---- ADDON-7: ownership and disposal --------------------------------------------------------

    [Fact]
    public async Task Dispose_ShouldBeIdempotent_AndEveryUseAfterwardsShouldThrow()
    {
        var calls = 0;
        var recognizer = new GlinerNerRecognizer((_, _, _) => { calls++; return []; }, Options());

        recognizer.Dispose();
        recognizer.Dispose();

        FluentActions.Invoking(() => recognizer.Analyze("some text", All)).Should().Throw<ObjectDisposedException>();
        FluentActions.Invoking(() => recognizer.Analyze("   ", All)).Should().Throw<ObjectDisposedException>();
        await FluentActions.Awaiting(async () => await recognizer.AnalyzeAsync("some text", All)).Should().ThrowAsync<ObjectDisposedException>();
        calls.Should().Be(0);
    }

    [GlinerModelFact]
    public void Dispose_ShouldNotReleaseASessionTheRecognizerWasHanded()
    {
        var options = new GlinerNerOptions
        {
            ModelPath = Environment.GetEnvironmentVariable("KYOTO_GLINER_ONNX_MODEL_PATH")!,
            TokenizerPath = Environment.GetEnvironmentVariable("KYOTO_GLINER_TOKENIZER_PATH")!,
            ConfigPath = Environment.GetEnvironmentVariable("KYOTO_GLINER_CONFIG_PATH")!,
        };
        using var session = GlinerModelSession.Acquire(
            options.ModelPath, options.TokenizerPath, options.ConfigPath, options.MaxTokenLength, options.MaxSpanWidth, options.MaxChunkChars);
        var first = new GlinerNerRecognizer(session, options);
        using var second = new GlinerNerRecognizer(session, options);

        first.Dispose();

        // the handle is the caller's: still usable directly and through the other recognizer
        second.Analyze("Maria Gonzalez lives in Lisbon.", All).Should().NotBeEmpty();
        session.Predict("Maria Gonzalez lives in Lisbon.", ["person"], 0.5f, false, CancellationToken.None).Should().NotBeEmpty();
    }

    // ---- ADDON-14: arguments are validated up front ---------------------------------------------

    [Fact]
    public void Ctor_ShouldThrowArgumentNullException_ForNullOptions()
    {
        FluentActions.Invoking(() => new GlinerNerRecognizer(null!)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("options");
        FluentActions.Invoking(() => new GlinerNerRecognizer((_, _, _) => [], null!)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("options");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    public void Ctor_ShouldThrowArgumentException_ForAnEmptyLanguage(string? language)
    {
        var act = () => new GlinerNerRecognizer((_, _, _) => [], Options(), supportedLanguage: language!);

        act.Should().Throw<ArgumentException>().WithParameterName("supportedLanguage");
    }

    [Fact]
    public void Ctor_ShouldThrowArgumentOutOfRangeException_ForANaNThreshold()
    {
        // NaN compares false with every score, so it used to suppress every span without a word
        var options = new GlinerNerOptions { ModelPath = "m", TokenizerPath = "t", ConfigPath = "c", NerThreshold = float.NaN };

        FluentActions.Invoking(() => new GlinerNerRecognizer((_, _, _) => [], options)).Should().ThrowExactly<ArgumentOutOfRangeException>().WithMessage("*NerThreshold*");
    }

    // ---- ADDON-15: the reported model is the configured one -------------------------------------

    [Theory]
    [InlineData("/models/my-own-export.onnx", "my-own-export")]
    [InlineData("gliner-multi-pii-fp16.onnx", "gliner-multi-pii-fp16")]
    public void Analyze_ShouldReportTheConfiguredModelFile_NotAHardCodedName(string modelPath, string expected)
    {
        using var recognizer = new GlinerNerRecognizer((_, _, _) => [new NerSpan(6, 16, "person", 0.9f)], Options(modelPath));

        var result = recognizer.Analyze(EmojiText, All).Should().ContainSingle().Subject;

        result.RecognitionMetadata!["model"].Should().Be(expected);
        result.RecognitionMetadata["modelLabel"].Should().Be("person");
    }
}
