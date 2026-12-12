using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Uk;

/// <summary>
/// Recognizes UK National Insurance Numbers (NINO) using regex over the valid prefix-letter rules.
/// The groups may be run together or separated by single spaces or hyphens (<c>AB123456C</c>,
/// <c>AB 12 34 56 C</c>, <c>AB-12-34-56-C</c>).
/// </summary>
public sealed class UkNinoRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "NINO (medium)",
            @"\b(?!bg|gb|nk|kn|nt|tn|zz)[a-ceghj-pr-tw-z][a-ceghj-npr-tw-z][ -]?[0-9]{2}[ -]?[0-9]{2}[ -]?[0-9]{2}[ -]?[a-d]\b",
            0.5),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "national insurance", "ni number", "ni no", "nino", "insurance number",
    ];

    /// <summary>Initializes a new instance of the <see cref="UkNinoRecognizer"/> class.</summary>
    public UkNinoRecognizer(string supportedEntity = "UK_NINO", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "uk")
    {
    }
}
