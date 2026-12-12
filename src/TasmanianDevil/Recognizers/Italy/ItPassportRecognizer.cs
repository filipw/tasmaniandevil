using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Italy;

/// <summary>
/// Recognizes the Italian passport number (2 letters followed by 7 digits) using regex. The pattern
/// is very weak; context words are needed to surface a match above the score threshold.
/// </summary>
public sealed class ItPassportRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("Passport (very weak)", @"\b[A-Z]{2}[0-9]{7}\b", 0.01),
    ];

    // words that name the document. "italiano", "estero", "viaggio", "documento" and "dogana" used to
    // be listed too, but they stand next to booking, ticket and customs references of the same shape
    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "passaporto", "passaporti", "documento di viaggio", "passport", "travel document",
    ];

    /// <summary>Initializes a new instance of the <see cref="ItPassportRecognizer"/> class.</summary>
    public ItPassportRecognizer(string supportedEntity = "IT_PASSPORT", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "it")
    {
    }
}
