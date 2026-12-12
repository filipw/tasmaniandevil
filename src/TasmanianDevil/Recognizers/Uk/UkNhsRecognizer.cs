using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Uk;

/// <summary>
/// Recognizes UK NHS numbers (ten digits, written <c>943 476 5919</c>) using regex plus the mod-11
/// check digit.
/// </summary>
/// <remarks>
/// The check digit is a single mod-11 digit, which one in eleven arbitrary ten-digit numbers passes -
/// order numbers and North American phone numbers (<c>401-023-2137</c>) included. It is therefore
/// used only to <em>reject</em>: a failing check drops the match, a passing one abstains and leaves
/// the below-threshold pattern score in place, so a context word (<c>NHS</c>, <c>CHI number</c>, ...)
/// is needed to surface a match.
/// </remarks>
public sealed class UkNhsRecognizer : PatternRecognizer
{
    private const int NumberLength = 10;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("NHS (10 digits, mod 11, context required)", @"\b[0-9]{3}[- ]?[0-9]{3}[- ]?[0-9]{4}\b", 0.1),
    ];

    // the same ten-digit number is the CHI number in Scotland and the Health and Care number in
    // Northern Ireland
    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "nhs", "national health service", "health services authority", "health authority",
        "chi number", "chi no", "health and care number", "h&c number",
    ];

    /// <summary>Initializes a new instance of the <see cref="UkNhsRecognizer"/> class.</summary>
    public UkNhsRecognizer(string supportedEntity = "UK_NHS", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "uk")
    {
    }

    /// <summary>
    /// Rejects (<c>false</c>) anything that is not ten ASCII digits with a correct mod-11 check digit,
    /// and a number made of one repeated digit; abstains (<c>null</c>) otherwise, so the match keeps
    /// its below-threshold pattern score. Never returns <c>true</c>, and never throws.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText)
    {
        if (string.IsNullOrEmpty(patternText))
        {
            return false;
        }

        // weights 10..2 over the first nine digits and 1 for the check digit; valid iff the sum is
        // divisible by 11
        var total = 0;
        var count = 0;
        var first = '\0';
        var repeated = true;
        foreach (var c in patternText)
        {
            if (c is ' ' or '-')
            {
                continue;
            }

            if (!char.IsAsciiDigit(c) || count == NumberLength)
            {
                return false;
            }

            if (count == 0)
            {
                first = c;
            }

            repeated &= c == first;
            total += (c - '0') * (NumberLength - count);
            count++;
        }

        // every repdigit passes the arithmetic (the weights sum to 55) and none is issued
        if (count != NumberLength || repeated || total % 11 != 0)
        {
            return false;
        }

        return null;
    }
}
