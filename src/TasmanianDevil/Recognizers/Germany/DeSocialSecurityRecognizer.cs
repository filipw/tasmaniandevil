using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Germany;

/// <summary>
/// Recognizes the German Rentenversicherungsnummer (12-character pension insurance id) using regex
/// plus the digit-cross-sum check digit and birth date structural validation.
/// </summary>
public sealed class DeSocialSecurityRecognizer : PatternRecognizer
{
    private const int NumberLength = 12;

    private const int LetterIndex = 8;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "Rentenversicherungsnummer (strict)",
            @"\b[0-9]{2}(0[1-9]|[12][0-9]|3[01]|5[1-9]|[67][0-9]|8[01])(0[1-9]|1[0-2])[0-9]{2}[A-Z][0-9]{3}\b",
            0.5),
        new Pattern("Rentenversicherungsnummer (relaxed)", @"\b[0-9]{8}[A-Z][0-9]{3}\b", 0.3),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "rentenversicherungsnummer", "sozialversicherungsnummer", "versicherungsnummer", "rvnr",
        "svnr", "sv-nummer", "rente", "rentenversicherung", "deutsche rentenversicherung", "drv",
        "sozialversicherung", "sozialversicherungsausweis", "rentenausweis",
    ];

    private static readonly int[] Weights = [2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1];

    /// <summary>Initializes a new instance of the <see cref="DeSocialSecurityRecognizer"/> class.</summary>
    /// <param name="supportedEntity">The entity type to report. Defaults to <c>DE_SOCIAL_SECURITY</c>.</param>
    /// <param name="supportedLanguage">The analysis language this recognizer is registered for.</param>
    public DeSocialSecurityRecognizer(string supportedEntity = "DE_SOCIAL_SECURITY", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "de")
    {
    }

    /// <summary>
    /// Validates the structure, the birth date fields and the check digit. Total: any input that is
    /// not eight ASCII digits, an ASCII letter and three ASCII digits yields <c>false</c> rather than
    /// an exception - including digits from other scripts, which <c>\d</c> and
    /// <see cref="char.IsDigit(char)"/> would accept.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText)
    {
        if (string.IsNullOrEmpty(patternText))
        {
            return false;
        }

        var text = patternText.Trim().ToUpperInvariant();
        if (!HasValidStructure(text))
        {
            return false;
        }

        // birth day (01-31, or 51-81 with +50 supplement) and month (01-12) are structural invariants
        var day = ((text[2] - '0') * 10) + (text[3] - '0');
        var month = ((text[4] - '0') * 10) + (text[5] - '0');
        if (!((day is >= 1 and <= 31) || (day is >= 51 and <= 81)) || month is < 1 or > 12)
        {
            return false;
        }

        // replace the surname letter with its two-digit ordinal (A=01..Z=26), yielding twelve data
        // digits; the last character of the number is the check digit
        var letterValue = text[LetterIndex] - 'A' + 1;
        Span<int> effective =
        [
            text[0] - '0', text[1] - '0', text[2] - '0', text[3] - '0',
            text[4] - '0', text[5] - '0', text[6] - '0', text[7] - '0',
            letterValue / 10, letterValue % 10,
            text[9] - '0', text[10] - '0',
        ];
        var checkDigit = text[11] - '0';

        var total = 0;
        for (var i = 0; i < effective.Length; i++)
        {
            var product = effective[i] * Weights[i];
            total += (product / 10) + (product % 10);
        }

        return total % 10 == checkDigit;
    }

    private static bool HasValidStructure(string text)
    {
        if (text.Length != NumberLength)
        {
            return false;
        }

        for (var i = 0; i < text.Length; i++)
        {
            var ok = i == LetterIndex ? char.IsAsciiLetterUpper(text[i]) : char.IsAsciiDigit(text[i]);
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }
}
