using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.TheNetherlands;

/// <summary>
/// Recognizes Dutch postal codes (postcode): four digits followed by two letters, e.g. <c>1234 AB</c>.
/// </summary>
/// <remarks>
/// <para>
/// The shape carries no checksum and collides with part numbers ("Model 5500 XT") and, when case is
/// ignored, with any year or amount followed by a two-letter word ("in 2023 is", "1200 kg"). The
/// letters are therefore matched as capitals, which is how a postcode is written; the all-lowercase
/// form is accepted only without the space (<c>1234ab</c>).
/// </para>
/// <para>
/// The base score is deliberately below the default threshold: a context word naming a postcode or an
/// address (<c>postcode</c>, <c>adres</c>, a street name ending in <c>straat</c>, ...) is required to
/// surface a match.
/// </para>
/// </remarks>
public sealed class NlPostcodeRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        // the combinations SA, SD and SS are not issued
        new Pattern(
            "Postcode (4 digits + 2 capital letters, context required)",
            @"\b[1-9][0-9]{3} ?(?-i:(?!SA|SD|SS)[A-Z]{2})\b",
            0.1),
        new Pattern(
            "Postcode (4 digits + 2 lowercase letters, no space, context required)",
            @"\b[1-9][0-9]{3}(?-i:(?!sa|sd|ss)[a-z]{2})\b",
            0.1),
    ];

    // words that name a postcode or an address. Words that merely name a place ("stad", "dorp",
    // "gemeente", "plaats", "provincie") are left out: they stand next to years and counts in
    // ordinary prose
    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "postcode", "postadres", "adres", "woonplaats", "woonachtig", "huisnummer", "postbus",
        "straat", "straatnaam", "gracht", "singel", "plein",
        "postal code", "zip code", "address",
    ];

    /// <summary>Initializes a new instance of the <see cref="NlPostcodeRecognizer"/> class.</summary>
    public NlPostcodeRecognizer(string supportedEntity = "NL_POSTCODE", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "nl")
    {
    }
}
