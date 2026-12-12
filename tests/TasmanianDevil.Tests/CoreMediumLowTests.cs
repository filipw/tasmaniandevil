using FluentAssertions;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Anonymizer;
using TasmanianDevil.Anonymizer.Operators;
using TasmanianDevil.Recognizers.Generic;
using Xunit;

namespace TasmanianDevil.Tests;

/// <summary>
/// Regression tests for the medium and low findings of the 2026-12-11 review in the analyzer core
/// and the <see cref="PiiEngine"/> facade (CORE-5, 6, 10, 14, 15, 16 and the engine side of ADDON-7).
/// Context matching (CORE-7, 8, 9, 12, 18) is covered in <see cref="LemmaContextEnhancerTests"/>.
/// </summary>
public class CoreMediumLowTests
{
    // CORE-5: an identifier typeset with another script's digits, fullwidth forms, no-break spaces
    // or typographic dashes is the same identifier

    [Theory]
    [InlineData("card ４１１１ １１１１ １１１１ １１１１ on file", PiiEntities.CreditCard, "４１１１ １１１１ １１１１ １１１１")]
    [InlineData("card 4111 1111 1111 1111 on file", PiiEntities.CreditCard, "4111 1111 1111 1111")]
    [InlineData("card 4111–1111–1111–1111 on file", PiiEntities.CreditCard, "4111–1111–1111–1111")]
    [InlineData("my SSN is 856–45–6789.", PiiEntities.UsSsn, "856–45–6789")]
    [InlineData("my SSN is 856‑45‑6789.", PiiEntities.UsSsn, "856‑45‑6789")]
    [InlineData("my SSN is 856 45 6789.", PiiEntities.UsSsn, "856 45 6789")]
    [InlineData("IBAN ES91 2100 0418 4502 0005 1332 please", PiiEntities.IbanCode, "ES91 2100 0418 4502 0005 1332")]
    [InlineData("IBAN ＧＢ８２ WEST 1234 5698 7654 32 please", PiiEntities.IbanCode, "ＧＢ８２ WEST 1234 5698 7654 32")]
    [InlineData("mail jane＠example．com now", PiiEntities.EmailAddress, "jane＠example．com")]
    [InlineData("server １９２.168.1.10 is down", PiiEntities.IpAddress, "１９２.168.1.10")]
    public void ShouldDetectIdentifiersWrittenWithTypographicVariants(string text, string entityType, string expected)
    {
        using var engine = new PiiEngine();

        var results = engine.Analyze(text);

        results.Should().Contain(r => r.EntityType == entityType && text.Substring(r.Start, r.End - r.Start) == expected);
    }

    [Fact]
    public void ShouldRedactTheOriginalCharacters_NotTheFoldedOnes()
    {
        using var engine = new PiiEngine();

        var redacted = engine.Anonymize("card ４１１１ 1111–1111–1111 on file").Text;

        redacted.Should().Be("card <CREDIT_CARD> on file");
    }

    // CORE-6: a request that selects nothing is an error, not "no PII found"

    [Theory]
    [InlineData("EN")]
    [InlineData("en-US")]
    [InlineData("en-gb")]
    public void Analyze_ShouldServeALanguageWrittenInAnotherCaseOrWithARegion(string language)
    {
        var analyzer = new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry("en"));

        analyzer.Analyze("mail jane@example.com", language).Should().Contain(r => r.EntityType == PiiEntities.EmailAddress);
    }

    [Theory]
    [InlineData("fr")]
    [InlineData("english")]
    [InlineData("e")]
    public async Task Analyze_ShouldThrow_WhenNoRecognizerServesTheLanguage(string language)
    {
        var analyzer = new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry("en"));

        var sync = () => analyzer.Analyze("mail jane@example.com", language);
        var asynchronous = async () => await analyzer.AnalyzeAsync("mail jane@example.com", language);

        sync.Should().Throw<ArgumentException>().WithMessage("*language*").And.Message.Should().NotContain("jane");
        await asynchronous.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public void Analyze_ShouldNotServeAPrimaryLanguageFromARegionalRecognizer()
    {
        var analyzer = new AnalyzerEngine(new RecognizerRegistry([new EmailRecognizer(supportedLanguage: "en-US")]));

        var act = () => analyzer.Analyze("mail jane@example.com", "en");

        act.Should().Throw<ArgumentException>();
        analyzer.Analyze("mail jane@example.com", "en-us").Should().ContainSingle();
    }

    [Theory]
    [InlineData("EMAIL")]
    [InlineData("email_address")]
    [InlineData("PERSON")]
    [InlineData("")]
    public void ShouldThrow_WhenARequestedEntityIsOneNothingDetects(string entity)
    {
        var analyzer = new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry("en"));

        var perCall = () => analyzer.Analyze("mail jane@example.com", entities: [PiiEntities.EmailAddress, entity]);
        var atConstruction = () => new PiiEngine(new PiiOptions { Entities = [PiiEntities.EmailAddress, entity] });

        perCall.Should().Throw<ArgumentException>().WithParameterName("entities");
        atConstruction.Should().Throw<ArgumentException>().WithParameterName("options");
    }

    [Fact]
    public void ShouldAcceptAnEntityOnlyAnExtraRecognizerDetects()
    {
        using var engine = new PiiEngine(
            new PiiOptions { Entities = ["CITY"] },
            extraRecognizers: [new PatternRecognizer("CITY", denyList: ["Lisbon"])]);

        engine.Analyze("in Lisbon, mail jane@example.com").Should().ContainSingle().Which.EntityType.Should().Be("CITY");
    }

    [Theory]
    [InlineData("germany")]
    [InlineData(" de")]
    [InlineData("DEU")]
    [InlineData("")]
    [InlineData(null)]
    public void ShouldThrow_OnACountryCodeThatHasNoPack(string? country)
    {
        var viaOptions = () => new PiiEngine(new PiiOptions { Countries = [country!] });
        var viaFactory = () => PiiRecognizers.CreateForCountry(country!);

        viaOptions.Should().Throw<ArgumentException>();
        viaFactory.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData("DE", "de")]
    [InlineData("De", "de")]
    [InlineData("gb", "uk")]
    [InlineData("GB", "uk")]
    public void ShouldAcceptACountryCodeInAnyCase_AndTheGbAlias(string country, string expectedPack)
    {
        var recognizers = PiiRecognizers.CreateForCountry(country);

        recognizers.Should().NotBeEmpty().And.OnlyContain(r => r.CountryCode == expectedPack);
        PiiRecognizers.SupportedCountries.Should().Contain(expectedPack);
    }

    [Fact]
    public void EveryCountryConstant_ShouldHaveAPack()
    {
        var constants = typeof(PiiCountries).GetFields().Select(f => (string)f.GetRawConstantValue()!).ToList();

        constants.Should().BeEquivalentTo(PiiRecognizers.SupportedCountries);
        constants.Should().OnlyContain(code => PiiRecognizers.CreateForCountry(code).Count > 0);
    }

    // CORE-10

    [Theory]
    [InlineData("John", "John Smith")]
    [InlineData("John Smith", "John")]
    public void DenyList_ShouldPreferTheLongestEntry_WhateverTheOrder(string first, string second)
    {
        var recognizer = new PatternRecognizer("NAME", denyList: [first, second, first]);
        const string text = "ask John Smith or John";

        var results = recognizer.Analyze(text, []);

        results.Select(r => text[r.Start..r.End]).Should().Equal("John Smith", "John");
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void DenyList_ShouldRejectAnEmptyEntry(string? entry)
    {
        var act = () => new PatternRecognizer("NAME", denyList: ["John", entry!]);

        act.Should().Throw<ArgumentException>().WithParameterName("denyList");
    }

    // CORE-14

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void AllowList_ShouldRejectAnEmptyEntry_InEitherMode(string? entry)
    {
        var analyzer = new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry());

        var exact = () => analyzer.Analyze("mail jane@example.com", allowList: ["a@b.com", entry!]);
        var regex = () => analyzer.Analyze("mail jane@example.com", allowList: ["a@b.com", entry!], allowListMatch: AllowListMatch.Regex);
        var atConstruction = () => new PiiEngine(new PiiOptions { AllowList = [entry!], AllowListMatch = AllowListMatch.Regex });

        exact.Should().Throw<ArgumentException>().WithParameterName("allowList");
        regex.Should().Throw<ArgumentException>().WithParameterName("allowList");
        atConstruction.Should().Throw<ArgumentException>().WithParameterName("options");
    }

    [Fact]
    public void AllowList_ShouldRejectAnInvalidRegex_WithoutEchoingIt()
    {
        var analyzer = new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry());

        var act = () => analyzer.Analyze("mail jane@example.com", allowList: ["ok", "jane@secret-corp[.com"], allowListMatch: AllowListMatch.Regex);

        act.Should().Throw<ArgumentException>().WithMessage("*entry 1*").And.Message.Should().NotContain("secret-corp");
    }

    [Fact]
    public void AllowList_ShouldKeepEachRegexEntryToItself()
    {
        var analyzer = new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry());

        // "^a@b\.com$|x" joined with "y$" must not turn into "... x|y$" sharing anchors or options
        var results = analyzer.Analyze(
            "mail a@b.com and jane@example.com",
            allowList: [@"^a@b\.com$", @"(?x) never \s matches"],
            allowListMatch: AllowListMatch.Regex);

        results.Where(r => r.EntityType == PiiEntities.EmailAddress).Should().ContainSingle();
    }

    [Fact]
    public void AllowList_ShouldFollowAListThatIsChangedBetweenCalls()
    {
        var analyzer = new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry());
        var allowList = new List<string> { @"a@b\.com" };
        const string text = "mail a@b.com and c@d.com";

        var first = analyzer.Analyze(text, entities: [PiiEntities.EmailAddress], allowList: allowList, allowListMatch: AllowListMatch.Regex);
        allowList[0] = @"c@d\.com";
        var second = analyzer.Analyze(text, entities: [PiiEntities.EmailAddress], allowList: allowList, allowListMatch: AllowListMatch.Regex);
        var third = analyzer.Analyze(text, entities: [PiiEntities.EmailAddress], allowList: allowList, allowListMatch: AllowListMatch.Exact);

        first.Select(r => text[r.Start..r.End]).Should().Equal("c@d.com");
        second.Select(r => text[r.Start..r.End]).Should().Equal("a@b.com");
        third.Should().HaveCount(2, "as exact terms the entries match nothing");
    }

    [Fact]
    public void AllowList_ShouldExemptEverythingInsideAnAllowedValue_OnRandomSpans()
    {
        // compares the sorted lookup with the plain definition: a detection is dropped when its text
        // is allowed, or when it lies inside a detection whose text is allowed
        var random = new Random(5);
        for (var round = 0; round < 400; round++)
        {
            var text = string.Concat(Enumerable.Range(0, 60).Select(_ => (char)('a' + random.Next(4))));
            var spans = Enumerable.Range(0, random.Next(1, 25))
                .Select(_ =>
                {
                    var start = random.Next(0, text.Length - 1);
                    return (Start: start, End: Math.Min(text.Length, start + random.Next(1, 12)));
                })
                .Distinct()
                .ToList();
            var allowList = spans.Where(_ => random.Next(4) == 0).Select(s => text[s.Start..s.End]).Distinct().ToList();
            if (allowList.Count == 0)
            {
                continue;
            }

            // one entity type per span so that nothing is removed as a duplicate first
            var recognizers = spans.Select((s, i) => (EntityRecognizer)new FixedSpanRecognizer($"E{i}", s.Start, s.End)).ToList();
            var analyzer = new AnalyzerEngine(new RecognizerRegistry(recognizers));

            var actual = analyzer.Analyze(text, allowList: allowList).Select(r => (r.Start, r.End)).OrderBy(s => s).ToList();

            var allowed = spans.Where(s => allowList.Contains(text[s.Start..s.End])).ToList();
            var expected = spans
                .Where(s => !allowed.Any(a => s.Start >= a.Start && s.End <= a.End))
                .OrderBy(s => s)
                .ToList();
            actual.Should().Equal(expected);
        }
    }

    // CORE-15

    [Fact]
    public async Task ShouldReturnOnlyTheRequestedEntityTypes_EvenFromARecognizerThatReportsMore()
    {
        var analyzer = new AnalyzerEngine(new RecognizerRegistry([new TwoEntityRecognizer()]));

        var sync = analyzer.Analyze("anything", entities: ["FIRST"]);
        var asynchronous = await analyzer.AnalyzeAsync("anything", entities: ["FIRST"]);
        var all = analyzer.Analyze("anything");

        sync.Should().ContainSingle().Which.EntityType.Should().Be("FIRST");
        asynchronous.Should().ContainSingle().Which.EntityType.Should().Be("FIRST");
        all.Should().HaveCount(2);
    }

    // CORE-16

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(40)]
    [InlineData(1.01)]
    [InlineData(-0.1)]
    [InlineData(double.PositiveInfinity)]
    public void ShouldRejectAScoreThresholdThatWouldSwitchDetectionOff(double threshold)
    {
        var analyzer = new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry());

        var viaOptions = () => new PiiEngine(new PiiOptions { ScoreThreshold = threshold });
        var viaAnalyzer = () => new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry(), defaultScoreThreshold: threshold);
        var perCall = () => analyzer.Analyze("mail jane@example.com", scoreThreshold: threshold);

        viaOptions.Should().Throw<ArgumentException>();
        viaAnalyzer.Should().Throw<ArgumentOutOfRangeException>();
        perCall.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void ShouldAcceptTheEndsOfTheThresholdRange(double threshold)
    {
        using var engine = new PiiEngine(new PiiOptions { ScoreThreshold = threshold });

        engine.Analyze("mail jane@example.com").Should().Contain(r => r.EntityType == PiiEntities.EmailAddress);
    }

    [Theory]
    [InlineData(7.5)]
    [InlineData(-1)]
    [InlineData(double.NaN)]
    public void Pattern_ShouldRejectAScoreOutsideZeroToOne(double score)
    {
        var act = () => new Pattern("p", @"\d+", score);

        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Theory]
    [InlineData("(unclosed")]
    [InlineData("[a-")]
    [InlineData("")]
    public void Pattern_ShouldRejectAnInvalidRegex_WhenItIsCreated(string regex)
    {
        var act = () => new Pattern("p", regex, 0.5);

        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void ShouldRejectNullArguments_WhereTheyAreGiven()
    {
        var analyzer = new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry());

        ((Func<object>)(() => new AnalyzerEngine(null!))).Should().Throw<ArgumentNullException>();
        ((Func<object>)(() => new RecognizerRegistry([null!]))).Should().Throw<ArgumentException>();
        ((Action)(() => new RecognizerRegistry().AddRecognizer(null!))).Should().Throw<ArgumentNullException>();
        ((Action)(() => analyzer.Analyze(null!))).Should().Throw<ArgumentNullException>();
        ((Action)(() => analyzer.Analyze("x", language: null!))).Should().Throw<ArgumentException>();
        ((Func<object>)(() => new PatternRecognizer(null!, patterns: [new Pattern("p", "x", 0.5)]))).Should().Throw<ArgumentException>();
        ((Func<object>)(() => new PatternRecognizer("E", patterns: [null!]))).Should().Throw<ArgumentException>();
        ((Func<object>)(() => new PatternRecognizer("E", patterns: [new Pattern("p", "x", 0.5)], context: ["ok", " "]))).Should().Throw<ArgumentException>();
        ((Func<object>)(() => new PatternRecognizer("E", denyList: ["x"], denyListScore: 2))).Should().Throw<ArgumentOutOfRangeException>();
        ((Func<object>)(() => new PatternRecognizer("E", denyList: ["x"], timeout: TimeSpan.Zero))).Should().Throw<ArgumentOutOfRangeException>();
        ((Func<object>)(() => new PiiEngine(new PiiOptions { Language = " " }))).Should().Throw<ArgumentException>();
    }

    [Fact]
    public async Task Engine_ShouldRejectNullText_AndAcceptEmptyText()
    {
        using var engine = new PiiEngine();

        ((Action)(() => engine.Analyze(null!))).Should().Throw<ArgumentNullException>();
        ((Action)(() => engine.Anonymize(null!))).Should().Throw<ArgumentNullException>();
        ((Action)(() => engine.Deidentify(null!))).Should().Throw<ArgumentNullException>();
        await ((Func<Task>)(async () => await engine.AnalyzeAsync(null!))).Should().ThrowAsync<ArgumentNullException>();
        await ((Func<Task>)(async () => await engine.AnonymizeAsync(null!))).Should().ThrowAsync<ArgumentNullException>();

        engine.Analyze(string.Empty).Should().BeEmpty();
        engine.Anonymize(string.Empty).Text.Should().BeEmpty();
        (await engine.AnonymizeAsync(string.Empty)).Text.Should().BeEmpty();
    }

    [Fact]
    public void AnEmptyRegistry_ShouldDetectNothing_RatherThanThrow()
    {
        var analyzer = new AnalyzerEngine(new RecognizerRegistry());

        analyzer.Analyze("mail jane@example.com").Should().BeEmpty();
    }

    [Fact]
    public void Replacement_ShouldRemoveTheDetectedText_WhenItIsEmpty()
    {
        using var removing = new PiiEngine(new PiiOptions { Replacement = string.Empty });
        using var standard = new PiiEngine(new PiiOptions { Replacement = null });

        removing.Anonymize("mail jane@example.com now").Text.Should().Be("mail  now");
        standard.Anonymize("mail jane@example.com now").Text.Should().Be("mail <EMAIL_ADDRESS> now");
    }

    [Fact]
    public void ShouldRejectAMisconfiguredOperator_WhenTheEngineIsCreated()
    {
        var unknownOperator = () => new PiiEngine(new PiiOptions
        {
            Operators = new Dictionary<string, OperatorConfig> { [PiiEntities.UsSsn] = new("scramble") },
        });
        var missingKey = () => new PiiEngine(new PiiOptions
        {
            Operators = new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("encrypt") },
        });
        var unknownParameter = () => new PiiEngine(new PiiOptions
        {
            Operators = new Dictionary<string, OperatorConfig>
            {
                ["DEFAULT"] = new("mask", new Dictionary<string, object> { ["masking_character"] = "*" }),
            },
        });

        unknownOperator.Should().Throw<ArgumentException>().WithParameterName("options");
        missingKey.Should().Throw<ArgumentException>().WithParameterName("options");
        unknownParameter.Should().Throw<ArgumentException>().WithParameterName("options");
    }

    // ADDON-7, engine side

    [Fact]
    public async Task Engine_ShouldRefuseEveryOperation_AfterDispose()
    {
        var engine = new PiiEngine();
        engine.Dispose();
        engine.Dispose();

        ((Action)(() => engine.Analyze("x"))).Should().Throw<ObjectDisposedException>();
        ((Action)(() => engine.Anonymize(string.Empty))).Should().Throw<ObjectDisposedException>();
        ((Action)(() => engine.Deidentify("x"))).Should().Throw<ObjectDisposedException>();
        ((Action)(() => engine.AnonymizeJson("{}"))).Should().Throw<ObjectDisposedException>();
        ((Action)(() => engine.AnonymizeCsv(["a"], []))).Should().Throw<ObjectDisposedException>();
        ((Action)(() => engine.AnonymizeBatch(["x"]))).Should().Throw<ObjectDisposedException>();
        await ((Func<Task>)(async () => await engine.AnalyzeAsync("x"))).Should().ThrowAsync<ObjectDisposedException>();
        await ((Func<Task>)(async () => await engine.AnonymizeAsync("x"))).Should().ThrowAsync<ObjectDisposedException>();
        await ((Func<Task>)(async () => await engine.AnonymizeJsonAsync("{}"))).Should().ThrowAsync<ObjectDisposedException>();
        await ((Func<Task>)(async () => await engine.AnonymizeBatchAsync(["x"]))).Should().ThrowAsync<ObjectDisposedException>();
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 0)]
    public void Engine_ShouldDisposeExtraRecognizers_OnlyWhenItOwnsThem(bool disposeRecognizers, int expectedDisposals)
    {
        var recognizer = new DisposableRecognizer();
        var engine = new PiiEngine(extraRecognizers: [recognizer], disposeRecognizers: disposeRecognizers);

        engine.Dispose();
        engine.Dispose();

        recognizer.Disposals.Should().Be(expectedDisposals);
    }

    [Fact]
    public void Engine_ShouldLeaveARecognizerSharedWithAnotherEngineUsable()
    {
        var recognizer = new DisposableRecognizer();
        var first = new PiiEngine(extraRecognizers: [recognizer], disposeRecognizers: false);
        using var second = new PiiEngine(extraRecognizers: [recognizer], disposeRecognizers: false);

        first.Dispose();

        second.Analyze("anything").Should().Contain(r => r.EntityType == "DISPOSABLE");
    }

    private sealed class FixedSpanRecognizer(string entityType, int start, int end) : EntityRecognizer([entityType])
    {
        public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities) =>
            [new RecognizerResult(entityType, start, end, 0.9)];
    }

    private sealed class TwoEntityRecognizer() : EntityRecognizer(["FIRST", "SECOND"])
    {
        public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities) =>
            [new RecognizerResult("FIRST", 0, 3, 0.9), new RecognizerResult("SECOND", 4, 8, 0.9)];
    }

    private sealed class DisposableRecognizer() : EntityRecognizer(["DISPOSABLE"]), IDisposable
    {
        public int Disposals { get; private set; }

        public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities)
        {
            ObjectDisposedException.ThrowIf(Disposals > 0, this);
            return [new RecognizerResult("DISPOSABLE", 0, 1, 0.9)];
        }

        public void Dispose() => Disposals++;
    }
}
