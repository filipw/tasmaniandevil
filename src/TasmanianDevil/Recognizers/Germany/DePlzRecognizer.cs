using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Germany;

/// <summary>
/// Recognizes German postal codes (Postleitzahl, PLZ). The base score is very low because a bare
/// 5-digit number is highly ambiguous; context words are needed to surface a match.
/// </summary>
/// <remarks>
/// Context is looked for in the words before the number only, so a postcode is found after its label
/// (<c>PLZ 10115</c>) or after a street (<c>Hauptstraße 5, 10115 Berlin</c>), but not when the only
/// evidence follows it (<c>10115 (PLZ)</c>) or when the street is abbreviated (<c>Hauptstr. 5</c>).
/// </remarks>
public sealed class DePlzRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "Postleitzahl (5 digits, context required)",
            @"\b(?!01000\b|99999\b)(?:0[1-9][0-9]{3}|[1-9][0-9]{4})\b",
            0.05),
    ];

    // words that name a postcode or an address. Words that merely name a place ("Ort", "Stadt",
    // "Dorf", "Gemeinde", "Bundesland") are left out: they stand next to counts in ordinary prose
    // ("vor Ort waren 20000 Besucher", "die Stadt hat 50000 Einwohner")
    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "plz", "postleitzahl", "adresse", "anschrift", "wohnort", "wohnhaft", "hausnummer", "hausnr",
        "postfach", "straße", "allee", "gasse",
        "postal code", "postcode", "zip code",
    ];

    /// <summary>Initializes a new instance of the <see cref="DePlzRecognizer"/> class.</summary>
    public DePlzRecognizer(string supportedEntity = "DE_PLZ", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "de")
    {
    }
}
