using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Uk;

/// <summary>
/// Recognizes UK vehicle registration numbers across the current, prefix and suffix formats using
/// regex. A current-format match with an impossible age identifier (00 or 50) is dropped; every other
/// match keeps its pattern score, which is below the default threshold, so a context word is required.
/// Plates are matched in capitals, or in any case when written without a separator.
/// </summary>
public sealed class UkVehicleRegistrationRecognizer : PatternRecognizer
{
    // A plate is written in capitals, with or without a separator. Ignoring case on the separated
    // forms turns ordinary prose into plates ("the car was 3 m long", "an Audi A4 was"), so those are
    // matched as capitals only; lowercase is accepted when the plate is typed as one token (ab51abc).
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "UK Vehicle Registration (current)",
            @"\b(?:(?-i:[A-HJ-PR-Y]{2}(?:0[1-9]|[1-7][0-9])[- ]?[A-HJ-PR-Z]{3})|[A-HJ-PR-Y]{2}(?:0[1-9]|[1-7][0-9])[A-HJ-PR-Z]{3})\b",
            0.3),
        new Pattern(
            "UK Vehicle Registration (prefix)",
            @"\b(?:(?-i:[A-HJ-NPR-TV-Y][0-9]{1,3}[- ]?[A-HJ-PR-Y][A-HJ-PR-Z]{2})|[A-HJ-NPR-TV-Y][0-9]{1,3}[A-HJ-PR-Y][A-HJ-PR-Z]{2})\b",
            0.2),
        new Pattern(
            "UK Vehicle Registration (suffix)",
            @"\b(?:(?-i:[A-HJ-PR-Z]{3}[- ]?[0-9]{1,3}[- ]?[A-HJ-NPR-TV-Y])|[A-HJ-PR-Z]{3}[0-9]{1,3}[A-HJ-NPR-TV-Y])\b",
            0.15),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "vehicle", "registration", "number plate", "numberplate", "licence plate", "license plate",
        "reg", "vrn", "vrm", "dvla", "v5c", "logbook", "mot", "car",
    ];

    private static readonly IReadOnlyList<(string, string)> ReplacementPairs = [("-", ""), (" ", "")];

    /// <summary>Initializes a new instance of the <see cref="UkVehicleRegistrationRecognizer"/> class.</summary>
    public UkVehicleRegistrationRecognizer(string supportedEntity = "UK_VEHICLE_REGISTRATION", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "uk")
    {
    }

    /// <summary>
    /// Checks the two-digit age identifier of a current-format plate. An identifier outside 01-49 /
    /// 51-99 drops the match (<c>false</c>). An identifier inside the range proves nothing - the
    /// pattern already nearly enforces it, and ordinary text such as "FY24 was" or "SW19 the" has the
    /// same shape - so the validator abstains (<c>null</c>) and the match keeps its below-threshold
    /// pattern score, which means it needs a context word. Never returns <c>true</c>, and never throws.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText)
    {
        if (string.IsNullOrEmpty(patternText))
        {
            return null;
        }

        var value = SanitizeValue(patternText, ReplacementPairs);

        // only the current format (7 chars, two leading letters, two ASCII digits) carries an age
        // identifier; prefix/suffix formats keep their base pattern score
        if (value.Length != 7 ||
            !char.IsLetter(value[0]) || !char.IsLetter(value[1]) ||
            !char.IsAsciiDigit(value[2]) || !char.IsAsciiDigit(value[3]))
        {
            return null;
        }

        // March registrations use 01-49, September registrations 51-99
        var age = ((value[2] - '0') * 10) + (value[3] - '0');
        return age is 0 or 50 ? false : null;
    }
}
