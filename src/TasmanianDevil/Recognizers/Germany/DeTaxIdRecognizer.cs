using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Germany;

/// <summary>
/// Recognizes the German Steueridentifikationsnummer (IdNr, the 11-digit personal tax id) using regex
/// plus the ISO 7064 Mod 11,10 check digit and the digit-repetition structural rule. The number is
/// written as one run of digits or grouped the way the tax office prints it, <c>86 095 742 719</c>.
/// </summary>
/// <remarks>
/// The two checks together are passed by about one arbitrary 11-digit number in 270. That is enough
/// to discard a candidate that fails them, but not enough to call a bare 11-digit number a tax id: in
/// a file of order or account numbers it would still redact a steady trickle of them. A passing
/// number therefore keeps its below-threshold pattern score and needs a context word
/// (<c>Steuer-ID</c>, <c>IdNr.</c>, <c>Identifikationsnummer</c>, <c>TIN</c>, ...) to surface.
/// </remarks>
public sealed class DeTaxIdRecognizer : PatternRecognizer
{
    private const int NumberLength = 11;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "Steueridentifikationsnummer (11 digits, check digit, context required)",
            @"\b[1-9][0-9](?: ?[0-9]{3}){3}\b",
            0.3),
    ];

    // "IdNr" is listed in both spellings because a capital inside a word starts a new word: the text
    // "IdNr." is the two words "Id Nr", the text "IDNR" is one
    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "identifikationsnummer", "identifikationsnr", "identifikations-nr", "steuer-id", "steuerid",
        "steuerliche identifikation", "IdNr", "idnr", "id-nr", "steuernummer", "bzst",
        "tax id", "tax identification number", "tin",
    ];

    /// <summary>Initializes a new instance of the <see cref="DeTaxIdRecognizer"/> class.</summary>
    public DeTaxIdRecognizer(string supportedEntity = "DE_TAX_ID", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "de")
    {
    }

    /// <summary>
    /// Rejects (<c>false</c>) anything that is not eleven ASCII digits, optionally separated by
    /// spaces, that start with 1-9, satisfy the digit-repetition rule and carry the right check digit;
    /// abstains (<c>null</c>) otherwise, so the match keeps its below-threshold pattern score. Never
    /// returns <c>true</c>, and never throws.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText)
    {
        if (string.IsNullOrEmpty(patternText))
        {
            return false;
        }

        Span<char> digits = stackalloc char[NumberLength];
        var count = 0;
        foreach (var c in patternText)
        {
            if (c == ' ')
            {
                continue;
            }

            if (!char.IsAsciiDigit(c) || count == NumberLength)
            {
                return false;
            }

            digits[count++] = c;
        }

        if (count != NumberLength || digits[0] == '0' || !HasValidDigitDistribution(digits[..10]))
        {
            return false;
        }

        return Iso7064Mod1110.ComputeCheckDigit(digits[..10]) == digits[10] - '0' ? null : false;
    }

    /// <summary>
    /// Applies the IdNr uniqueness rule to the first ten digits: exactly one digit is repeated, and
    /// it appears either twice, or - for numbers issued from 2016 - three times but never in three
    /// consecutive positions. Every other digit appears at most once.
    /// </summary>
    private static bool HasValidDigitDistribution(ReadOnlySpan<char> digits)
    {
        var counts = new int[10];
        foreach (var c in digits)
        {
            counts[c - '0']++;
        }

        var repeated = -1;
        foreach (var digit in Enumerable.Range(0, 10))
        {
            switch (counts[digit])
            {
                case <= 1:
                    continue;
                case 2 or 3 when repeated < 0:
                    repeated = digit;
                    continue;
                default:
                    // a second repeated digit, or one appearing four or more times
                    return false;
            }
        }

        // exactly one digit must repeat - an all-distinct run of ten digits is not a valid IdNr
        if (repeated < 0)
        {
            return false;
        }

        if (counts[repeated] != 3)
        {
            return true;
        }

        // a digit occurring three times may not occupy three consecutive positions
        var wanted = (char)('0' + repeated);
        for (var i = 0; i + 2 < digits.Length; i++)
        {
            if (digits[i] == wanted && digits[i + 1] == wanted && digits[i + 2] == wanted)
            {
                return false;
            }
        }

        return true;
    }
}
