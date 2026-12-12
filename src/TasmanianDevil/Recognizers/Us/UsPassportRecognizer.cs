using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Us;

/// <summary>
/// Recognizes US passport numbers using regex. The patterns are weak; context words are needed to
/// surface a match above the score threshold.
/// </summary>
public sealed class UsPassportRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("Passport (very weak)", @"(\b[0-9]{9}\b)", 0.05),
        new Pattern("Passport Next Generation (very weak)", @"(\b[A-Z][0-9]{8}\b)", 0.1),
    ];

    // any nine digits match, so only words that name a passport count as evidence: "us", "united",
    // "states", "travel" and "document" on their own turn order and invoice numbers into passports
    private static readonly IReadOnlyList<string> DefaultContext = ["passport", "travel document"];

    /// <summary>Initializes a new instance of the <see cref="UsPassportRecognizer"/> class.</summary>
    public UsPassportRecognizer(string supportedEntity = "US_PASSPORT", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "us")
    {
    }
}
