using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.India;

/// <summary>
/// Recognizes the Indian UIDAI Aadhaar number (12 digits, written plain or as <c>2341 2341 2346</c>)
/// using regex plus the Verhoeff check digit, rejecting palindromes and numbers not starting with 2-9.
/// </summary>
/// <remarks>
/// The Verhoeff digit is a single check digit: one arbitrary 12-digit number in ten passes it. It is
/// therefore used only to <em>reject</em>. A number that passes keeps its very low pattern score and
/// needs a context word (<c>Aadhaar</c>, <c>UIDAI</c>, ...) to surface.
/// </remarks>
public sealed class InAadhaarRecognizer : PatternRecognizer
{
    private const int NumberLength = 12;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("Aadhaar (12 digits, context required)", @"\b[0-9]{12}\b", 0.01),

        // not the first or last three groups of a longer grouped number, such as a card number
        new Pattern(
            "Aadhaar (4-4-4, context required)",
            @"\b(?<![0-9][- :])[0-9]{4}[- :][0-9]{4}[- :][0-9]{4}\b(?![- :][0-9])",
            0.01),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "aadhaar", "aadhar", "adhaar", "adhar", "uidai", "\u0906\u0927\u093E\u0930",
    ];

    /// <summary>Initializes a new instance of the <see cref="InAadhaarRecognizer"/> class.</summary>
    public InAadhaarRecognizer(string supportedEntity = "IN_AADHAAR", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "in")
    {
    }

    /// <summary>
    /// Rejects (<c>false</c>) anything that is not twelve ASCII digits starting with 2-9, a
    /// palindrome, and a number whose Verhoeff check digit is wrong; abstains (<c>null</c>) otherwise,
    /// so the match keeps its below-threshold pattern score. Never returns <c>true</c>, and never
    /// throws.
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
            if (c is ' ' or '-' or ':')
            {
                continue;
            }

            // ASCII digits only: the Verhoeff tables are indexed by digit value
            if (!char.IsAsciiDigit(c) || count == NumberLength)
            {
                return false;
            }

            digits[count++] = c;
        }

        if (count != NumberLength || digits[0] < '2' || IsPalindrome(digits))
        {
            return false;
        }

        return VerhoeffChecksum.IsValid(digits) ? null : false;
    }

    private static bool IsPalindrome(ReadOnlySpan<char> value)
    {
        for (int i = 0, j = value.Length - 1; i < j; i++, j--)
        {
            if (value[i] != value[j])
            {
                return false;
            }
        }

        return true;
    }
}
