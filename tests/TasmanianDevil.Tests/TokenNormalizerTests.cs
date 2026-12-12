using TasmanianDevil.Analyzer.Context;
using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Tests;

public class TokenNormalizerTests
{
    private static readonly EnglishTokenNormalizer Normalizer = new();

    [Theory]
    [InlineData("caresses", "caress")]
    [InlineData("ponies", "poni")]
    [InlineData("cats", "cat")]
    [InlineData("agreed", "agre")]
    [InlineData("plastered", "plaster")]
    [InlineData("motoring", "motor")]
    [InlineData("sing", "sing")]
    [InlineData("happy", "happi")]
    [InlineData("relational", "relat")]
    [InlineData("conditional", "condit")]
    [InlineData("rational", "ration")]
    [InlineData("digitizer", "digit")]
    [InlineData("security", "secur")]
    public void ShouldStem_WhenWordHasSuffix(string input, string expected)
    {
        Normalizer.Normalize(input).Should().Be(expected);
    }

    [Fact]
    public void ShouldLowercase_WhenNormalizing()
    {
        Normalizer.Normalize("RUNNING").Should().Be("run");
    }

    [Fact]
    public void ShouldReturnDigitsUnchanged_WhenTokenHasNoLetters()
    {
        Normalizer.Normalize("234567890").Should().Be("234567890");
    }

    [Theory]
    [InlineData("the", true)]
    [InlineData("is", true)]
    [InlineData("and", true)]
    [InlineData("passport", false)]
    [InlineData("account", false)]
    public void ShouldIdentifyStopWords(string token, bool expected)
    {
        Normalizer.IsStopWord(token).Should().Be(expected);
    }

    [Theory]
    [InlineData("St.-Nr. 75/123", new[] { "St", "Nr", "75", "123" })] // punctuation separates and is dropped
    [InlineData("customer_ssn=1", new[] { "customer", "ssn", "1" })] // so does the underscore
    [InlineData("customerSsn passportNumber", new[] { "customer", "Ssn", "passport", "Number" })] // and a camelCase hump
    [InlineData("IPv4 SSNNumber", new[] { "IPv4", "SSNNumber" })] // only lower-to-upper splits
    [InlineData("don't 'ssn' rock'n", new[] { "don't", "ssn", "rock'n" })] // an apostrophe stays only between letters
    [InlineData("F\u00FChrerschein Fu\u0308hrerschein", new[] { "F\u00FChrerschein", "Fu\u0308hrerschein" })] // marks belong to the word
    [InlineData("\uD835\uDDDD\uD835\uDDFC x", new[] { "\uD835\uDDDD\uD835\uDDFC", "x" })] // letters outside the BMP
    [InlineData(" \t\n.,;", new string[0])]
    public void ShouldSplitIntoWords(string text, string[] expected)
    {
        Normalizer.Tokenize(text).Select(t => t.Token).Should().Equal(expected);
    }

    [Theory]
    [InlineData("F\u00FChrerschein", "fuhrerschein")]
    [InlineData("Fu\u0308hrerschein", "fuhrerschein")] // decomposed input folds the same
    [InlineData("STRASSE", "strasse")]
    [InlineData("Stra\u00DFe", "strasse")]
    [InlineData("\uFF30\uFF21\uFF2E", "pan")] // fullwidth
    [InlineData("Tel\u00E9fono", "telefono")]
    [InlineData("driver\u2019s", "driver's")]
    public void ShouldFoldCaseDiacriticsAndCompatibilityForms(string token, string expected)
    {
        Normalizer.Fold(token).Should().Be(expected);
    }

    [Fact]
    public void ShouldReportOffsets_WhenTokenizing()
    {
        var tokens = Normalizer.Tokenize("my ssn is 234-56-7890");

        tokens.Select(t => t.Token).Should().Equal("my", "ssn", "is", "234", "56", "7890");

        var first = tokens[0];
        first.Start.Should().Be(0);
        first.End.Should().Be(2);

        // offsets must map back to the original text
        foreach (var (token, start, end) in tokens)
        {
            "my ssn is 234-56-7890"[start..end].Should().Be(token);
        }
    }
}
