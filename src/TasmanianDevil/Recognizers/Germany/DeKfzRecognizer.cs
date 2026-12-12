using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Germany;

/// <summary>
/// Recognizes German vehicle registration plates (KFZ-Kennzeichen): a district code of one to three
/// letters, one or two recognition letters, a number of up to four digits without a leading zero, and
/// an optional <c>E</c> (electric) or <c>H</c> (historic) suffix - <c>B-AB 1234</c>, <c>M AB 123</c>,
/// <c>HH-XY 12E</c>.
/// </summary>
/// <remarks>
/// A plate is written in capitals. Matching it without regard to case turns ordinary prose into
/// plates (<c>is at 50</c>, <c>mit ca 80</c>, <c>log-in 3</c>), so the letters are matched as capitals
/// only. The shape is still that of many abbreviations followed by a number, so the score is below
/// the default threshold and a context word (<c>Kennzeichen</c>, <c>Kfz</c>, ...) is required.
/// </remarks>
public sealed class DeKfzRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "KFZ-Kennzeichen",
            @"(?<![\w-])(?-i:[A-ZÄÖÜ]{1,3}[ -][A-Z]{1,2}[ -]?[1-9][0-9]{0,3}[EH]?)(?![\w-])",
            0.3),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "kennzeichen", "kfz", "kraftfahrzeugkennzeichen", "nummernschild", "zulassung", "fahrzeug",
        "auto", "pkw", "lkw", "fahrzeugschein", "fahrzeugbrief", "zulassungsbescheinigung",
        "license plate", "licence plate", "number plate", "registration plate", "vehicle registration",
    ];

    /// <summary>Initializes a new instance of the <see cref="DeKfzRecognizer"/> class.</summary>
    public DeKfzRecognizer(string supportedEntity = "DE_KFZ", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "de")
    {
    }
}
