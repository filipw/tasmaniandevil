using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Uk;

/// <summary>
/// Recognizes UK passport numbers using regex. The number is nine digits; the shape has no check
/// digit of its own and is that of any nine-digit number, so the base score is far below the default
/// threshold and a context word (<c>passport</c>) is needed to surface a match.
/// </summary>
/// <remarks>
/// A second, equally weak pattern matches two letters followed by seven digits. That is not the
/// format HM Passport Office documents; it is kept because numbers of this shape are what most other
/// countries print in a passport, and next to the word "passport" such a token is a passport number
/// whichever country issued it.
/// </remarks>
public sealed class UkPassportRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("UK Passport (9 digits, context required)", @"\b[0-9]{9}\b", 0.05),
        new Pattern("Passport (2 letters + 7 digits, context required)", @"\b[A-Z]{2}[0-9]{7}\b", 0.1),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "passport", "passport number", "passport no", "travel document", "hmpo",
    ];

    /// <summary>Initializes a new instance of the <see cref="UkPassportRecognizer"/> class.</summary>
    public UkPassportRecognizer(string supportedEntity = "UK_PASSPORT", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "uk")
    {
    }
}
