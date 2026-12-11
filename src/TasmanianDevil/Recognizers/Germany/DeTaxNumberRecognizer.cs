using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Germany;

/// <summary>
/// Recognizes the German Steuernummer (Finanzamt tax number) in the unified 13-digit federal format
/// and in the regional notations it is commonly written in.
/// </summary>
/// <remarks>
/// <para>
/// The federal (ELSTER) format is a four-digit Bundesfinanzamtsnummer, a literal <c>0</c>, and eight
/// further digits. The first two digits of the Bundesfinanzamtsnummer identify the federal state and
/// can only be 10 (Saarland), 11 (Berlin), 21 (Schleswig-Holstein), 22 (Hamburg), 23 (Niedersachsen),
/// 24 (Bremen), 26 (Hessen), 27 (Rheinland-Pfalz), 28 (Baden-Württemberg), 30 (Brandenburg),
/// 31 (Sachsen-Anhalt), 32 (Sachsen), 40 (Mecklenburg-Vorpommern), 41 (Thüringen),
/// 5x (Nordrhein-Westfalen) or 9x (Bayern).
/// </para>
/// <para>
/// The regional notations are 10 or 11 digits grouped by slashes (<c>181/815/08155</c>,
/// <c>133/8150/8159</c>, <c>21/815/08150</c>), as five and five (<c>93815/08152</c>), or by spaces
/// (<c>75 815 08152</c>).
/// </para>
/// <para>
/// None of these shapes is distinctive - a 13-digit run is just as likely to be a millisecond
/// timestamp or a barcode - and the check digit scheme differs per state, so every pattern is scored
/// below the default threshold and a match only surfaces next to a context word such as
/// <c>Steuernummer</c>, <c>Steuer-Nr.</c>, <c>St.-Nr.</c> or <c>Finanzamt</c>.
/// </para>
/// </remarks>
public sealed class DeTaxNumberRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "Steuernummer ELSTER (bundeseinheitlich, 13-stellig)",
            @"\b(?:1[01]|2[1-46-8]|3[0-2]|4[01]|[59][0-9])[0-9]{2}0[0-9]{8}\b",
            0.3),
        new Pattern(
            "Steuernummer mit Schrägstrich (2/3/5, 3/3/5, 3/4/4)",
            @"(?<![\w/])(?:[0-9]{2,3}/[0-9]{3}/[0-9]{5}|[0-9]{3}/[0-9]{4}/[0-9]{4})(?![\w/])",
            0.3),
        new Pattern(
            "Steuernummer mit Schrägstrich (allgemein)",
            @"(?<![\w/])[0-9]{2,3}/[0-9]{3,4}/[0-9]{4,5}(?![\w/])",
            0.2),
        new Pattern(
            "Steuernummer mit Schrägstrich (5/5)",
            @"(?<![\w/])[0-9]{5}/[0-9]{5}(?![\w/])",
            0.2),
        new Pattern(
            "Steuernummer mit Leerzeichen (2-3 3 5)",
            @"(?<![\w/])[0-9]{2,3} [0-9]{3} [0-9]{5}(?![\w/])",
            0.15),
    ];

    // Context entries are matched against tokens, and the tokenizer splits on punctuation, so an
    // entry such as "steuer-nr" or "st.-nr" can never match. "Steuer-Nr." is covered by the single
    // word "steuer". For the abbreviation "St.-Nr." neither "st" nor "nr" is safe as a single word
    // (both are substrings of ordinary words), so it is listed as phrases: with the punctuation
    // tokens spelled out, which is how adjacent tokens are joined, and as the bare "st nr".
    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "steuernummer", "steuernr", "stnr", "steuer", "st nr", "st . nr", "st - nr", "st . - nr",
        "finanzamt", "umsatzsteuer", "einkommensteuer", "körperschaftsteuer", "gewerbesteuer",
        "steuerveranlagung", "steuerbescheid",
    ];

    /// <summary>Initializes a new instance of the <see cref="DeTaxNumberRecognizer"/> class.</summary>
    /// <param name="supportedEntity">The entity type to report. Defaults to <c>DE_TAX_NUMBER</c>.</param>
    /// <param name="supportedLanguage">The analysis language this recognizer is registered for.</param>
    public DeTaxNumberRecognizer(string supportedEntity = "DE_TAX_NUMBER", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "de")
    {
    }
}
