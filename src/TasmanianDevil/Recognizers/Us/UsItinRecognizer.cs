using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Us;

/// <summary>
/// Recognizes US Individual Taxpayer Identification Numbers using regex.
/// </summary>
public sealed class UsItinRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "Itin (very weak)",
            @"\b9\d{2}[- ](5\d|6[0-5]|7\d|8[0-8]|9([0-2]|[4-9]))\d{4}\b|\b9\d{2}(5\d|6[0-5]|7\d|8[0-8]|9([0-2]|[4-9]))[- ]\d{4}\b",
            0.05),
        new Pattern(
            "Itin (weak)",
            @"\b9\d{2}(5\d|6[0-5]|7\d|8[0-8]|9([0-2]|[4-9]))\d{4}\b",
            0.3),
        new Pattern(
            "Itin (medium)",
            @"\b9\d{2}[- ](5\d|6[0-5]|7\d|8[0-8]|9([0-2]|[4-9]))[- ]\d{4}\b",
            0.5),
    ];

    // "individual", "payer" and a bare "tax" ("income tax 912701234 dollars") are not evidence of a
    // taxpayer number; the phrases that name one are
    private static readonly IReadOnlyList<string> DefaultContext =
        ["itin", "tin", "taxpayer", "taxid", "tax id", "tax identification", "tax number"];

    /// <summary>Initializes a new instance of the <see cref="UsItinRecognizer"/> class.</summary>
    public UsItinRecognizer(string supportedEntity = "US_ITIN", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "us")
    {
    }
}
