using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Us;

/// <summary>
/// Recognizes American Bankers Association (ABA) routing transit numbers using regex, the Federal
/// Reserve prefix ranges and the weighted mod-10 checksum.
/// </summary>
/// <remarks>
/// A routing number is nine plain digits and its checksum is a single digit, which one arbitrary
/// number in ten passes. Validation is therefore only used to <em>reject</em>: a wrong prefix or
/// checksum drops the match, while a valid one abstains and leaves the low pattern score in place,
/// so a context word (<c>routing</c>, <c>aba</c>, ...) is still needed to reach the detection
/// threshold.
/// </remarks>
public sealed class AbaRoutingRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("ABA routing number (weak)", @"\b[0123678]\d{8}\b", 0.05),
        new Pattern("ABA routing number", @"\b[0123678]\d{3}-\d{4}-\d\b", 0.3),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
        ["aba", "routing", "rtn", "abarouting", "bankrouting"];

    private static readonly int[] Weights = [3, 7, 1, 3, 7, 1, 3, 7, 1];

    /// <summary>Initializes a new instance of the <see cref="AbaRoutingRecognizer"/> class.</summary>
    public AbaRoutingRecognizer(string supportedEntity = "ABA_ROUTING_NUMBER", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "us")
    {
    }

    /// <summary>
    /// Rejects a value whose prefix is not one the Federal Reserve assigns or whose checksum fails;
    /// abstains (returns <c>null</c>) otherwise, so the match keeps its pattern score and still
    /// requires supporting context.
    /// </summary>
    public override bool? ValidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        Span<int> digits = stackalloc int[9];
        var count = 0;
        foreach (var c in patternText)
        {
            if (c == '-')
            {
                continue;
            }

            if (!char.IsAsciiDigit(c) || count == digits.Length)
            {
                return false;
            }

            digits[count++] = c - '0';
        }

        if (count != digits.Length)
        {
            return false;
        }

        // the first two digits: 00 US government, 01-12 the Federal Reserve districts, 21-32 thrift
        // institutions, 61-72 electronic transactions, 80 traveller's cheques
        var prefix = (digits[0] * 10) + digits[1];
        var assigned = prefix is <= 12 or (>= 21 and <= 32) or (>= 61 and <= 72) or 80;
        if (!assigned)
        {
            return false;
        }

        var sum = 0;
        var total = 0;
        for (var i = 0; i < digits.Length; i++)
        {
            sum += digits[i] * Weights[i];
            total += digits[i];
        }

        // all zeros passes the checksum but is not a routing number
        if (total == 0 || sum % 10 != 0)
        {
            return false;
        }

        // abstain rather than promote: a passing one-digit checksum is not evidence enough on its own
        return null;
    }
}
