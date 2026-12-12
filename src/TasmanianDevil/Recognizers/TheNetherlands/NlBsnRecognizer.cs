using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.TheNetherlands;

/// <summary>
/// Recognizes Dutch social security numbers (BSN, burgerservicenummer) using regex plus the 11-proef
/// checksum.
/// </summary>
/// <remarks>
/// <para>
/// A BSN is a nine-digit number that may start with zero; older numbers are also written with the
/// leading zero left off, as eight digits. It is written plain (<c>123456782</c>), in the 4-2-3
/// grouping (<c>1234.56.782</c>) or in threes (<c>123 456 782</c>), with dots, spaces or hyphens.
/// </para>
/// <para>
/// The 11-proef is a mod-11 check that roughly one in eleven arbitrary numbers passes - far too weak
/// to promote a match to full confidence, which would redact ordinary invoice and order numbers.
/// Validation is therefore used only to <em>reject</em>: a failing checksum drops the match, while a
/// passing one abstains and leaves the low base score in place, so a context word (<c>bsn</c>,
/// <c>burgerservicenummer</c>, ...) is needed to clear the detection threshold. This mirrors how
/// <c>US_SSN</c> treats a bare nine-digit run.
/// </para>
/// </remarks>
public sealed class NlBsnRecognizer : PatternRecognizer
{
    private const int NumberLength = 9;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        // not directly after or before a further group of digits, so three groups are never cut out
        // of a longer number
        new Pattern(
            "BSN (8-9 digits, 11-proef, context required)",
            @"(?<!\w)(?<![0-9][.-])(?:[0-9]{8,9}|[0-9]{4}[ .-][0-9]{2}[ .-][0-9]{3}|[0-9]{3}[ .-][0-9]{3}[ .-][0-9]{3})(?!\w)(?![.-][0-9])",
            0.05),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "bsn", "bsnnummer", "burgerservicenummer", "burgerservicenr", "burger service nummer",
        "sofinummer", "sofinr", "sofi-nummer", "sociaal-fiscaal nummer", "persoonsgebonden nummer",
        "sociaalverzekeringsnummer", "socialezekerheidsnummer", "citizen service number",
    ];

    /// <summary>Initializes a new instance of the <see cref="NlBsnRecognizer"/> class.</summary>
    public NlBsnRecognizer(string supportedEntity = "NL_BSN", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "nl")
    {
    }

    /// <summary>
    /// Rejects a value whose 11-proef checksum fails; abstains (returns <c>null</c>) when it passes,
    /// so the match keeps its low base score and still requires supporting context. Total: any input
    /// that is not eight or nine ASCII digits, optionally grouped by spaces, dots or hyphens, yields
    /// <c>false</c>.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText)
    {
        if (string.IsNullOrEmpty(patternText))
        {
            return false;
        }

        // an eight-digit BSN is the nine-digit one with its leading zero left off
        Span<int> digits = stackalloc int[NumberLength];
        var count = 0;
        foreach (var c in patternText)
        {
            if (c is ' ' or '.' or '-')
            {
                continue;
            }

            if (!char.IsAsciiDigit(c) || count == NumberLength)
            {
                return false;
            }

            digits[count++] = c - '0';
        }

        if (count < NumberLength - 1)
        {
            return false;
        }

        if (count == NumberLength - 1)
        {
            digits[..count].CopyTo(digits[1..]);
            digits[0] = 0;
        }

        // 11-proef: weights 9 8 7 6 5 4 3 2 over the first eight digits, then minus the ninth
        var sum = -digits[NumberLength - 1];
        var any = digits[NumberLength - 1] != 0;
        for (var i = 0; i < NumberLength - 1; i++)
        {
            sum += digits[i] * (NumberLength - i);
            any |= digits[i] != 0;
        }

        // all zeros passes the arithmetic but is not a number. Otherwise abstain rather than promote:
        // a passing mod-11 check is not evidence enough on its own
        return any && sum % 11 == 0 ? null : false;
    }
}
