using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Us;

/// <summary>
/// Recognizes US DEA registration numbers (the number a prescriber's medical licence to handle
/// controlled substances is identified by) using regex plus the DEA check digit.
/// </summary>
/// <remarks>
/// Two letters and seven digits is also what an order or part number looks like, and the check digit
/// is one that an arbitrary number passes one time in ten. Validation is therefore only used to
/// <em>reject</em>: a failing check digit drops the match, while a passing one abstains and leaves
/// the pattern score in place, so a context word (<c>DEA</c>, <c>prescriber</c>, ...) is still
/// needed to reach the detection threshold.
/// </remarks>
public sealed class MedicalLicenseRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        // a registrant-type letter, then the first letter of the registrant's name (or 9 for a
        // business), then six digits and the check digit
        new Pattern("USA DEA Certificate Number (weak)", @"\b[ABCDEFGHJKLMPRSTUX][A-Z9][0-9]{7}\b", 0.35),
    ];

    // "medical" and "certificate" on their own ("gift certificate AB1234563") are not evidence
    private static readonly IReadOnlyList<string> DefaultContext =
        ["dea", "prescriber", "medical license", "medical licence"];

    /// <summary>Initializes a new instance of the <see cref="MedicalLicenseRecognizer"/> class.</summary>
    public MedicalLicenseRecognizer(string supportedEntity = "MEDICAL_LICENSE", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "us")
    {
    }

    /// <summary>
    /// Rejects a value whose check digit is wrong; abstains (returns <c>null</c>) when it is right,
    /// so the match keeps its pattern score and still requires supporting context.
    /// </summary>
    public override bool? ValidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        if (patternText.Length != 9)
        {
            return false;
        }

        var digits = patternText.AsSpan(2);
        if (digits.ContainsAnyExceptInRange('0', '9'))
        {
            return false;
        }

        // check digit = last digit of (d1 + d3 + d5) + 2 * (d2 + d4 + d6)
        var odd = (digits[0] - '0') + (digits[2] - '0') + (digits[4] - '0');
        var even = (digits[1] - '0') + (digits[3] - '0') + (digits[5] - '0');

        // abstain rather than promote: a passing one-digit checksum is not evidence enough on its own
        return (odd + (2 * even)) % 10 == digits[6] - '0' ? null : false;
    }
}
