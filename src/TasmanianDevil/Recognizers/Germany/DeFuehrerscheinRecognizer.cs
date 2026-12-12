using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Germany;

/// <summary>
/// Recognizes German driving licence numbers (field 5 of the card licence, FeV Anlage 8) by shape,
/// with an optional mod-11 check character test.
/// </summary>
/// <remarks>
/// <para>
/// The number has eleven characters, e.g. <c>B072RRE2I55</c>:
/// </para>
/// <list type="bullet">
/// <item><description>1-4: the key of the issuing authority (Behördenschlüssel) - a character for the
/// federal state, two digits for the district, and one further alphanumeric character;</description></item>
/// <item><description>5-9: the authority's running number, counted in digits and capital letters;</description></item>
/// <item><description>10: a check character, a digit or <c>X</c>;</description></item>
/// <item><description>11: the issue count of the document (1 for the first card, then 2, 3, ...; a
/// letter after 9).</description></item>
/// </list>
/// <para>
/// The check character is the weighted sum of the first nine characters modulo 11, with weights
/// 9, 8, ..., 1, digits counting as themselves and letters as A=10 ... Z=35; a remainder of 10 is
/// written <c>X</c>. A mod-11 check passes by chance for one candidate in eleven, and plain
/// eleven-digit numbers fit the shape as well, so a passing check never promotes a match: every
/// match stays below the default threshold and needs a context word.
/// </para>
/// <para>
/// By default a failing check does not drop the match either. The algorithm is documented only in
/// secondary sources, and numbers are routinely mistyped or quoted as placeholders
/// (<c>J010ABCD123</c>), so dropping would cost recall. Pass <c>strictChecksum: true</c> to drop
/// matches whose check character is wrong.
/// </para>
/// </remarks>
public sealed class DeFuehrerscheinRecognizer : PatternRecognizer
{
    private const int NumberLength = 11;

    private const int CheckedLength = 9;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        // the documented form: the federal state is a letter
        new Pattern(
            "Führerscheinnummer (11 Zeichen, Behördenschlüssel mit Buchstabe)",
            @"\b[A-Z][0-9]{2}[A-Z0-9]{6}[0-9X][A-Z0-9]\b",
            0.3),

        // same shape with a leading digit: this also fits every eleven-digit number, so it is weaker
        new Pattern(
            "Führerscheinnummer (11 Zeichen, Behördenschlüssel mit Ziffer)",
            @"\b[0-9]{3}[A-Z0-9]{6}[0-9X][A-Z0-9]\b",
            0.05),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        // the long words are also found inside their compounds (Führerscheinnummer, Führerschein-Nr.)
        "führerschein", "fuehrerschein", "fahrerlaubnis", "fev", "kba", "kraftfahrt-bundesamt",
        "driving licence", "driving license", "driver's licence", "driver's license",
        "drivers licence", "drivers license", "licence number", "license number",
    ];

    private readonly bool _strictChecksum;

    /// <summary>Initializes a new instance of the <see cref="DeFuehrerscheinRecognizer"/> class.</summary>
    /// <param name="supportedEntity">The entity type to report. Defaults to <c>DE_FUEHRERSCHEIN</c>.</param>
    /// <param name="supportedLanguage">The analysis language this recognizer is registered for.</param>
    /// <param name="strictChecksum">
    /// When <c>true</c>, a match whose mod-11 check character is wrong is dropped. The default keeps it.
    /// </param>
    public DeFuehrerscheinRecognizer(
        string supportedEntity = "DE_FUEHRERSCHEIN",
        string supportedLanguage = "en",
        bool strictChecksum = false)
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "de")
    {
        _strictChecksum = strictChecksum;
    }

    /// <summary>
    /// Returns whether the tenth character of <paramref name="number"/> is the correct mod-11 check
    /// character for the nine before it. Case-insensitive; returns <c>false</c> for anything that is
    /// not eleven ASCII letters or digits.
    /// </summary>
    /// <param name="number">The candidate licence number.</param>
    internal static bool HasValidCheckCharacter(string number)
    {
        ArgumentNullException.ThrowIfNull(number);

        if (number.Length != NumberLength || !char.IsAsciiLetterOrDigit(number[^1]))
        {
            return false;
        }

        var total = 0;
        for (var i = 0; i < CheckedLength; i++)
        {
            var c = number[i];
            int value;
            if (char.IsAsciiDigit(c))
            {
                value = c - '0';
            }
            else if (char.IsAsciiLetter(c))
            {
                value = char.ToUpperInvariant(c) - 'A' + 10;
            }
            else
            {
                return false;
            }

            total += value * (CheckedLength - i);
        }

        var remainder = total % 11;
        var expected = remainder == 10 ? 'X' : (char)('0' + remainder);
        return char.ToUpperInvariant(number[CheckedLength]) == expected;
    }

    /// <summary>
    /// Returns <c>false</c> (drop) only in strict mode and only when the check character is wrong;
    /// otherwise <c>null</c>, so the match keeps its below-threshold pattern score. Never returns
    /// <c>true</c>.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        return _strictChecksum && !HasValidCheckCharacter(patternText.Trim()) ? false : null;
    }
}
