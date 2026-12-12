using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Us;

/// <summary>
/// Recognizes US National Provider Identifiers (NPI) using regex plus a Luhn checksum computed over
/// the CMS "80840" prefixed value.
/// </summary>
/// <remarks>
/// An NPI is ten plain digits starting with 1 or 2, and the Luhn check digit is one that an arbitrary
/// number passes one time in ten. Validation is therefore only used to <em>reject</em>: a failing
/// checksum drops the match, while a passing one abstains and leaves the low pattern score in place,
/// so a context word (<c>npi</c>, <c>provider</c>, ...) is still needed to reach the detection
/// threshold.
/// </remarks>
public sealed class UsNpiRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("NPI (weak)", @"\b[12]\d{9}\b", 0.1),
        new Pattern("NPI (grouped)", @"\b[12]\d{3}[ -]\d{3}[ -]\d{3}\b", 0.3),
    ];

    // "provider" on its own is not listed: context words are compared by stem, and it has the stem
    // of "provide" ("please provide 1234567893")
    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "npi", "national provider", "provider id", "provider identifier", "provider number", "taxonomy",
    ];

    private static readonly IReadOnlyList<(string, string)> ReplacementPairs = [("-", ""), (" ", "")];

    /// <summary>Initializes a new instance of the <see cref="UsNpiRecognizer"/> class.</summary>
    public UsNpiRecognizer(string supportedEntity = "US_NPI", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "us")
    {
    }

    /// <summary>
    /// Rejects a value whose checksum fails; abstains (returns <c>null</c>) when it passes, so the
    /// match keeps its pattern score and still requires supporting context.
    /// </summary>
    public override bool? ValidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        var value = SanitizeValue(patternText, ReplacementPairs);
        if (value.Length != 10 || !value.All(char.IsAsciiDigit))
        {
            return false;
        }

        // prepend the CMS "80840" namespace prefix then run a standard Luhn checksum
        var prefixed = "80840" + value;
        var checksum = 0;
        for (var i = 0; i < prefixed.Length; i++)
        {
            var digit = prefixed[prefixed.Length - 1 - i] - '0';
            if (i % 2 == 1)
            {
                var doubled = digit * 2;
                checksum += doubled > 9 ? doubled - 9 : doubled;
            }
            else
            {
                checksum += digit;
            }
        }

        // abstain rather than promote: a passing one-digit checksum is not evidence enough on its own
        return checksum % 10 == 0 ? null : false;
    }

    /// <inheritdoc />
    public override bool? InvalidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        var value = SanitizeValue(patternText, ReplacementPairs);
        if (value.Length <= 1)
        {
            return null;
        }

        // reject degenerate patterns where every body digit is identical
        var body = value[..^1];
        return body.All(c => c == body[0]) ? true : null;
    }
}
