using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Spain;

/// <summary>
/// Recognizes the Spanish NIE (foreigner identity number) - <c>X</c>, <c>Y</c> or <c>Z</c>, seven
/// digits and a control letter - using regex plus the mod-23 control letter, where the leading
/// X/Y/Z counts as 0/1/2.
/// </summary>
/// <remarks>
/// The number is written as one token (<c>X1234567L</c>) or with hyphens (<c>X-1234567-L</c>), in any
/// case; with spaces between the parts (<c>X 1234567 L</c>) it must be in capitals, because "y" is
/// the Spanish word for "and". A candidate whose control letter is wrong is dropped; one whose letter
/// is right is promoted to full confidence.
/// </remarks>
public sealed class EsNieRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "NIE",
            @"\b(?:[XYZ]-?(?:[0-9]{7}|[0-9]\.[0-9]{3}\.[0-9]{3})-?[A-Z]|(?-i:[XYZ][ -]?(?:[0-9]{7}|[0-9]\.[0-9]{3}\.[0-9]{3})[ -]?[A-Z]))\b",
            0.5),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "número de identidad de extranjero", "número de identificación de extranjero", "NIE",
    ];

    /// <summary>Initializes a new instance of the <see cref="EsNieRecognizer"/> class.</summary>
    public EsNieRecognizer(string supportedEntity = "ES_NIE", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "es")
    {
    }

    /// <summary>
    /// Returns <c>true</c> when <paramref name="patternText"/> is X, Y or Z, seven ASCII digits and
    /// the right control letter - optionally separated by dots, spaces or hyphens - and <c>false</c>
    /// for everything else. Never throws.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText) =>
        EsNifRecognizer.TryReadNumber(patternText, prefixed: true, out var number, out var letter) &&
        letter == EsNifRecognizer.ControlLetters[number % EsNifRecognizer.ControlLetters.Length];
}
