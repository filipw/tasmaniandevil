using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Germany;

/// <summary>
/// Recognizes German identity document serial numbers - Personalausweis (nPA) and Reisepass alike -
/// in their bare nine-character form and in the ten-character form that carries the ICAO 9303 check
/// digit.
/// </summary>
/// <remarks>
/// <para>
/// German ID card and passport serials use one and the same format: nine characters, the first a
/// letter, drawn from a restricted alphabet (<c>C F G H J K L M N P R T V W X Y Z</c> plus the digits;
/// the vowels and the visually ambiguous letters are excluded). The check digit is <em>not</em> one of
/// those nine characters: it is a separate tenth digit, computed with the ICAO 9303 weights 7-3-1
/// over all nine. The official Mustermann specimens are <c>L01X00T47</c> + <c>1</c>,
/// <c>C01X00T47</c> + <c>8</c> and <c>T22000129</c> + <c>3</c>.
/// </para>
/// <para>
/// The nine-character form therefore cannot be validated at all, and its shape collides with ticket
/// ids, part numbers and the like (<c>T12345678</c>), so it is scored below the default threshold and
/// only surfaces next to a context word. The ten-character form is dropped when its check digit is
/// wrong; when it is right the match keeps the pattern score, which clears the default threshold
/// without context but is not snapped to full confidence - a mod-10 digit passes by chance for one
/// candidate in ten.
/// </para>
/// <para>
/// A valid number carries no signal about which document it belongs to, so this recognizer reports a
/// single <c>DE_ID_DOCUMENT</c> entity rather than claiming both an ID card and a passport for the
/// same span.
/// </para>
/// </remarks>
public sealed class DeIdDocumentRecognizer : PatternRecognizer
{
    private const string SerialLetters = "CFGHJKLMNPRTVWXYZ";

    private const int SerialLength = 9;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "Ausweis-/Reisepassnummer (9 Zeichen + ICAO-Prüfziffer)",
            @"\b[CFGHJKLMNPRTVWXYZ][CFGHJKLMNPRTVWXYZ0-9]{8}[0-9]\b",
            0.5),
        new Pattern(
            "Ausweis-/Reisepassnummer (9 Zeichen, ohne Prüfziffer)",
            @"\b[CFGHJKLMNPRTVWXYZ][CFGHJKLMNPRTVWXYZ0-9]{8}\b",
            0.2),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        // Personalausweis. "ausweis" is also found inside its compounds (Personalausweisnummer);
        // "nPA" is listed as it is written too, because a capital inside a word starts a new word
        "ausweis", "nPA", "npa", "identity card", "id card", "national id",

        // Reisepass. "pass" is short, so it only matches as a word of its own (Pass-Nr.) and never
        // inside "password"; its compounds are listed
        "pass", "reisepass", "reisepassnummer", "reisepassnr", "passnummer", "passnr", "passport",

        // shared
        "dokumentennummer", "dokumentennr", "seriennummer", "mrz",
    ];

    /// <summary>Initializes a new instance of the <see cref="DeIdDocumentRecognizer"/> class.</summary>
    /// <param name="supportedEntity">The entity type to report. Defaults to <c>DE_ID_DOCUMENT</c>.</param>
    /// <param name="supportedLanguage">The analysis language this recognizer is registered for.</param>
    public DeIdDocumentRecognizer(string supportedEntity = "DE_ID_DOCUMENT", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "de")
    {
    }

    /// <summary>
    /// Validates a candidate serial. Returns <c>false</c> for anything that is not a nine-character
    /// serial or a nine-character serial followed by its correct ICAO check digit, and <c>null</c>
    /// (keep the pattern score) otherwise. Never returns <c>true</c>: neither form justifies full
    /// confidence on its own.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        var text = patternText.Trim().ToUpperInvariant();
        if (text.Length is not (SerialLength or SerialLength + 1) || !IsSerial(text.AsSpan(0, SerialLength)))
        {
            return false;
        }

        // the bare serial carries no check digit, so there is nothing to verify: abstain and let the
        // (below-threshold) pattern score stand, which makes the match depend on context
        if (text.Length == SerialLength)
        {
            return null;
        }

        // ten characters: the tenth is the ICAO check digit over the nine before it
        return IcaoCheckDigit.Validate(text) ? null : false;
    }

    private static bool IsSerial(ReadOnlySpan<char> serial)
    {
        if (!SerialLetters.Contains(serial[0], StringComparison.Ordinal))
        {
            return false;
        }

        foreach (var c in serial[1..])
        {
            if (!char.IsAsciiDigit(c) && !SerialLetters.Contains(c, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }
}
