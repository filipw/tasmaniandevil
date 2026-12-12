using TasmanianDevil.Analyzer;
using TasmanianDevil.Analyzer.Context;
using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Tests;

public class LemmaContextEnhancerTests
{
    private static PatternRecognizer Recognizer(params string[] context) =>
        new("TEST", patterns: [new Pattern("value", @"\bVALUE\b", 0.3)], context: context);

    private static AnalyzerEngine Engine(LemmaContextAwareEnhancer enhancer, PatternRecognizer recognizer) =>
        new(new RecognizerRegistry([recognizer]), enhancer, defaultScoreThreshold: 0);

    [Fact]
    public void ShouldBoost_WhenSurroundingWordSharesStemWithContext()
    {
        // "agreed" stems to "agre", as does the context word "agree"; raw forms differ
        var enhancer = new LemmaContextAwareEnhancer(contextMatchingMode: ContextMatchingMode.WholeWord);
        var engine = Engine(enhancer, Recognizer("agree"));

        var boosted = engine.Analyze("the agreed VALUE here");
        var plain = Engine(new LemmaContextAwareEnhancer(contextMatchingMode: ContextMatchingMode.WholeWord), Recognizer("unrelated"))
            .Analyze("the agreed VALUE here");

        boosted.Should().ContainSingle();
        boosted[0].Score.Should().BeGreaterThan(plain[0].Score);
        boosted[0].RecognitionMetadata![RecognizerResult.IsScoreEnhancedByContextKey].Should().Be(true);
    }

    [Fact]
    public void ShouldFindALongContextWordInsideACompound_InCompoundModeOnly()
    {
        var compound = Engine(new LemmaContextAwareEnhancer(contextMatchingMode: ContextMatchingMode.Compound), Recognizer("nummer"))
            .Analyze("meine Steuernummer VALUE");
        var wholeWord = Engine(new LemmaContextAwareEnhancer(contextMatchingMode: ContextMatchingMode.WholeWord), Recognizer("nummer"))
            .Analyze("meine Steuernummer VALUE");

        compound[0].Score.Should().BeGreaterThan(0.3);
        wholeWord[0].Score.Should().Be(0.3);
    }

    [Theory]
    [InlineData("us", "our customer VALUE")]
    [InlineData("pan", "the company VALUE")]
    [InlineData("ip", "shipping VALUE")]
    [InlineData("lic", "public application VALUE")]
    [InlineData("ort", "we support VALUE")]
    [InlineData("card", "a creditcard VALUE")]
    [InlineData("pass", "password VALUE")]
    public void ShouldNeverFindAShortContextWordInsideAnotherWord(string contextWord, string text)
    {
        var results = Engine(new LemmaContextAwareEnhancer(), Recognizer(contextWord)).Analyze(text);

        results[0].Score.Should().Be(0.3);
    }

    [Theory]
    [InlineData("us", "US VALUE")]
    [InlineData("pan", "PAN: VALUE")]
    [InlineData("ssn", "user_ssn=VALUE")]
    [InlineData("ssn", "'ssn' VALUE")]
    [InlineData("ssn", "customerSsn VALUE")]
    [InlineData("card", "cards VALUE")] // an inflection is the same word
    public void ShouldFindAShortContextWordAsAWholeWord(string contextWord, string text)
    {
        var results = Engine(new LemmaContextAwareEnhancer(), Recognizer(contextWord)).Analyze(text);

        results[0].Score.Should().BeGreaterThan(0.3);
    }

    [Theory]
    [InlineData("st.-nr", "St.-Nr. VALUE")]
    [InlineData("steuer-nr", "Steuer-Nr.: VALUE")]
    [InlineData("passport#", "Passport # VALUE")]
    [InlineData("lic#", "LIC# VALUE")]
    [InlineData("date of birth", "date of birth: VALUE")]
    [InlineData("n\u00FAmero de identidad de extranjero", "N\u00FAmero de Identidad de Extranjero VALUE")]
    [InlineData("driving licence", "driving licences VALUE")]
    public void ShouldMatchAnEntryWrittenWithPunctuationOrSeveralWords(string contextWord, string text)
    {
        var results = Engine(new LemmaContextAwareEnhancer(), Recognizer(contextWord)).Analyze(text);

        results[0].Score.Should().BeGreaterThan(0.3);
    }

    [Theory]
    [InlineData("date of birth", "birth date of VALUE")] // the words must be consecutive and in order
    [InlineData("st.-nr", "St. Peter Nr. VALUE")]
    public void ShouldNotMatchAMultiWordEntry_WhenItsWordsAreNotConsecutive(string contextWord, string text)
    {
        var results = Engine(new LemmaContextAwareEnhancer(), Recognizer(contextWord)).Analyze(text);

        results[0].Score.Should().Be(0.3);
    }

    [Theory]
    [InlineData("f\u00FChrerschein", "Fu\u0308hrerschein VALUE")] // decomposed
    [InlineData("stra\u00DFe", "STRASSE VALUE")]
    [InlineData("strasse", "Hauptstra\u00DFe VALUE")]
    [InlineData("telefono", "Tel\u00E9fono VALUE")]
    public void ShouldIgnoreDiacriticsAndEncodingForm(string contextWord, string text)
    {
        var results = Engine(new LemmaContextAwareEnhancer(), Recognizer(contextWord)).Analyze(text);

        results[0].Score.Should().BeGreaterThan(0.3);
    }

    [Fact]
    public void ShouldNotLetADetectionVouchForItself()
    {
        // the context word is part of the detected value, not of what surrounds it
        var recognizer = new PatternRecognizer("TEST", patterns: [new Pattern("p", @"myurl\.org", 0.3)], context: ["myurl"]);

        var results = Engine(new LemmaContextAwareEnhancer(contextSuffixCount: 3), recognizer).Analyze("see myurl.org now");

        results[0].Score.Should().Be(0.3);
    }

    [Fact]
    public void ShouldUseTheTextBeforeTheMatch_WhenTheMatchBeginsInsideAWord()
    {
        var recognizer = new PatternRecognizer("TEST", patterns: [new Pattern("p", "VALUE", 0.3)], context: ["ssn"]);

        var results = Engine(new LemmaContextAwareEnhancer(), recognizer).Analyze("ssnVALUE");

        results[0].Score.Should().BeGreaterThan(0.3);
    }

    [Fact]
    public void ShouldNotCountStopWordsTowardsTheWindow()
    {
        var enhancer = new LemmaContextAwareEnhancer(contextPrefixCount: 2);

        Engine(enhancer, Recognizer("bank")).Analyze("bank of the one VALUE")[0].Score.Should().BeGreaterThan(0.3);
        Engine(enhancer, Recognizer("bank")).Analyze("bank one two VALUE")[0].Score.Should().Be(0.3);
    }

    [Theory]
    [InlineData(double.NaN, 0.4, 5, 0)]
    [InlineData(1.5, 0.4, 5, 0)]
    [InlineData(0.35, -0.1, 5, 0)]
    [InlineData(0.35, 0.4, -1, 0)]
    [InlineData(0.35, 0.4, 5, -1)]
    public void ShouldRejectSettingsThatCannotWork(double factor, double minScore, int prefix, int suffix)
    {
        var act = () => new LemmaContextAwareEnhancer(factor, minScore, prefix, suffix);

        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Fact]
    public void ShouldRespectPrefixWindow_WhenContextWordIsFarFromMatch()
    {
        // bank sits three keyword tokens before the match
        var narrow = Engine(new LemmaContextAwareEnhancer(contextPrefixCount: 1), Recognizer("bank"))
            .Analyze("bank one two VALUE");
        var wide = Engine(new LemmaContextAwareEnhancer(contextPrefixCount: 5), Recognizer("bank"))
            .Analyze("bank one two VALUE");

        narrow[0].Score.Should().Be(0.3);
        wide[0].Score.Should().BeGreaterThan(0.3);
    }

    [Fact]
    public void ShouldUseSuffixWindow_WhenContextWordFollowsMatch()
    {
        var noSuffix = Engine(new LemmaContextAwareEnhancer(contextSuffixCount: 0), Recognizer("account"))
            .Analyze("VALUE account");
        var withSuffix = Engine(new LemmaContextAwareEnhancer(contextSuffixCount: 2), Recognizer("account"))
            .Analyze("VALUE account");

        noSuffix[0].Score.Should().Be(0.3);
        withSuffix[0].Score.Should().BeGreaterThan(0.3);
    }

    [Fact]
    public void ShouldNotDoubleBoost_WhenEnhancingTwice()
    {
        var enhancer = new LemmaContextAwareEnhancer();
        var recognizer = Recognizer("account");
        var results = recognizer.Analyze("VALUE", []);
        foreach (var r in results)
        {
            r.RecognitionMetadata![RecognizerResult.RecognizerIdentifierKey] = recognizer.Id;
        }

        enhancer.EnhanceUsingContext("the account VALUE", results, [recognizer]);
        var afterFirst = results[0].Score;
        enhancer.EnhanceUsingContext("the account VALUE", results, [recognizer]);

        results[0].Score.Should().Be(afterFirst);
    }

    [Fact]
    public void ShouldFoldInExternalContext_WhenProvided()
    {
        var enhancer = new LemmaContextAwareEnhancer();
        var engine = Engine(enhancer, Recognizer("account"));

        var withExternal = engine.Analyze("VALUE", context: ["account"]);
        var withoutExternal = engine.Analyze("VALUE");

        withExternal[0].Score.Should().BeGreaterThan(withoutExternal[0].Score);
    }

    // a label written with inner capitals is split into its parts ("customerSsn" -> "customer",
    // "ssn"), but it is still also the one word it was written as
    [Theory]
    [InlineData("idnr", "meine IdNr. VALUE")]
    [InlineData("idnr", "meine idnr VALUE")]
    [InlineData("IdNr", "meine idnr: VALUE")]
    [InlineData("IdNr", "meine IDNR VALUE")]
    [InlineData("IdNr", "meine IdNr VALUE")]
    [InlineData("ust-idnr", "USt-IdNr. VALUE")]
    [InlineData("ustidnr", "Ihre UStIdNr: VALUE")]
    [InlineData("npa", "nPA VALUE")]
    [InlineData("email", "eMail VALUE")]
    [InlineData("ssn", "customerSsn VALUE")]
    [InlineData("passport", "myPassportNo VALUE")]
    public void ShouldMatchAWordWrittenWithInnerCapitals_AsAWholeAndByItsParts(string contextEntry, string text)
    {
        foreach (var mode in Enum.GetValues<ContextMatchingMode>())
        {
            var results = Engine(new LemmaContextAwareEnhancer(contextMatchingMode: mode), Recognizer(contextEntry)).Analyze(text);

            results.Should().ContainSingle().Which.Score.Should().BeGreaterThan(0.3, $"'{contextEntry}' labels the value in '{text}' ({mode})");
        }
    }

    [Theory]
    [InlineData("idnr", "the Id VALUE")]              // a part is not the whole
    [InlineData("us", "customerStatus VALUE")]        // short entries still need a whole word
    [InlineData("pan", "companyName VALUE")]
    [InlineData("urlvalue", "see myUrlVALUE")]        // the value's own text is never its context
    [InlineData("idvalue", "see IdVALUE")]
    public void ShouldNotMatchAcrossInnerCapitals_WhatIsNotThere(string contextEntry, string text)
    {
        foreach (var mode in Enum.GetValues<ContextMatchingMode>())
        {
            var recognizer = new PatternRecognizer("TEST", patterns: [new Pattern("value", "VALUE", 0.3)], context: [contextEntry]);
            var results = Engine(new LemmaContextAwareEnhancer(contextMatchingMode: mode), recognizer).Analyze(text);

            results.Should().ContainSingle().Which.Score.Should().Be(0.3, $"'{contextEntry}' is not in '{text}' ({mode})");
        }
    }
}
