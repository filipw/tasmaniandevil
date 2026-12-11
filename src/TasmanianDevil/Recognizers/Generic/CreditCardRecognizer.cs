using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Generic;

/// <summary>
/// Recognizes payment card numbers (12 to 19 digits, optionally grouped) using a regex plus the Luhn
/// checksum.
/// </summary>
public sealed class CreditCardRecognizer : PatternRecognizer
{
    private const int MinDigits = 12;
    private const int MaxDigits = 19;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        // a 4-digit issuer group - Visa 4, Mastercard 51-55 and 2221-2720, Maestro 50/56-69, Amex/
        // Diners/JCB 3, Discover/UnionPay 6, UATP 1 - then two to four groups of 3-7 digits, each
        // optionally preceded by one separator. That covers 4-4-4-4, 4-6-5, 4-6-4, 4-4-4-4-3 and plain
        // digit runs. The pattern is deliberately generous about how many groups follow:
        // RefineMatchLength then picks the longest leading part that is a valid card number.
        new Pattern(
            "All Credit Cards (weak)",
            @"\b(?!1[0-9]{12}(?![0-9]))(?:[13-6][0-9]{3}|2[2-7][0-9]{2})(?:[- . ‐-–]?[0-9]{3,7}){2,4}\b",
            0.3),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
        ["credit", "card", "visa", "mastercard", "cc", "amex", "discover", "jcb", "diners", "maestro", "instapayment"];

    /// <summary>Initializes a new instance of the <see cref="CreditCardRecognizer"/> class.</summary>
    public CreditCardRecognizer(string supportedEntity = "CREDIT_CARD", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage)
    {
    }

    /// <inheritdoc />
    /// <remarks>Candidates are at most a few dozen characters long, so rescanning stays linear.</remarks>
    protected override bool RescanRejectedMatches => true;

    /// <inheritdoc />
    /// <remarks>
    /// A card number followed by another group of digits (a CVV, an expiry year) matches the regex as
    /// one longer candidate that fails the checksum. Rather than lose the card, fall back to the
    /// longest leading run of whole groups that is a valid card number. A candidate is never cut in
    /// the middle of a group of digits.
    /// </remarks>
    protected override int RefineMatchLength(string matchText)
    {
        if (IsCardNumber(matchText))
        {
            return matchText.Length;
        }

        for (var i = matchText.Length - 1; i > 0; i--)
        {
            if (!char.IsAsciiDigit(matchText[i]) && IsCardNumber(matchText.AsSpan(0, i)))
            {
                return i;
            }
        }

        return matchText.Length;
    }

    /// <inheritdoc />
    public override bool? ValidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);
        return IsCardNumber(patternText);
    }

    // 12-19 ASCII digits (separators ignored) that pass the Luhn checksum
    private static bool IsCardNumber(ReadOnlySpan<char> candidate)
    {
        Span<int> digits = stackalloc int[MaxDigits];
        var count = 0;
        foreach (var c in candidate)
        {
            if (!char.IsAsciiDigit(c))
            {
                // anything that is not a digit can only be one of the separators the pattern allows
                if (char.IsLetter(c))
                {
                    return false;
                }

                continue;
            }

            if (count == MaxDigits)
            {
                return false;
            }

            digits[count++] = c - '0';
        }

        if (count < MinDigits)
        {
            return false;
        }

        var checksum = 0;
        for (var i = count - 1; i >= 0; i -= 2)
        {
            checksum += digits[i];
        }

        for (var i = count - 2; i >= 0; i -= 2)
        {
            var doubled = digits[i] * 2;
            checksum += doubled / 10 + doubled % 10;
        }

        return checksum % 10 == 0;
    }
}
