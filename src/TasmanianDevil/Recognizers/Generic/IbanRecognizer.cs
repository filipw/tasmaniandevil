using System.Numerics;
using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Generic;

/// <summary>
/// Recognizes IBAN codes: a regex finds candidates, the country code fixes how long the IBAN is, and
/// the ISO 7064 mod-97 checksum confirms it.
/// </summary>
public sealed class IbanRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "IBAN Generic",
            @"\b[A-Z]{2}[0-9]{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,3})?\b",
            0.5),
    ];

    private static readonly IReadOnlyList<string> DefaultContext = ["iban", "bank", "transaction"];

    private static readonly IReadOnlyList<(string, string)> ReplacementPairs = [("-", ""), (" ", "")];

    // IBAN length by country (SWIFT IBAN registry, plus the countries that issue IBANs outside it).
    // The candidate regex cannot know where an IBAN stops - an IBAN followed by a word looks like an
    // IBAN with more groups - so the length comes from here.
    private static readonly Dictionary<string, int> Lengths = new(StringComparer.Ordinal)
    {
        ["AD"] = 24, ["AE"] = 23, ["AL"] = 28, ["AT"] = 20, ["AZ"] = 28, ["BA"] = 20, ["BE"] = 16, ["BG"] = 22,
        ["BH"] = 22, ["BI"] = 27, ["BR"] = 29, ["BY"] = 28, ["CH"] = 21, ["CR"] = 22, ["CY"] = 28, ["CZ"] = 24,
        ["DE"] = 22, ["DJ"] = 27, ["DK"] = 18, ["DO"] = 28, ["EE"] = 20, ["EG"] = 29, ["ES"] = 24, ["FI"] = 18,
        ["FK"] = 18, ["FO"] = 18, ["FR"] = 27, ["GB"] = 22, ["GE"] = 22, ["GI"] = 23, ["GL"] = 18, ["GR"] = 27,
        ["GT"] = 28, ["HR"] = 21, ["HU"] = 28, ["IE"] = 22, ["IL"] = 23, ["IQ"] = 23, ["IS"] = 26, ["IT"] = 27,
        ["JO"] = 30, ["KW"] = 30, ["KZ"] = 20, ["LB"] = 28, ["LC"] = 32, ["LI"] = 21, ["LT"] = 20, ["LU"] = 20,
        ["LV"] = 21, ["LY"] = 25, ["MC"] = 27, ["MD"] = 24, ["ME"] = 22, ["MK"] = 19, ["MN"] = 20, ["MR"] = 27,
        ["MT"] = 31, ["MU"] = 30, ["NI"] = 28, ["NL"] = 18, ["NO"] = 15, ["OM"] = 23, ["PK"] = 24, ["PL"] = 28,
        ["PS"] = 29, ["PT"] = 25, ["QA"] = 29, ["RO"] = 24, ["RS"] = 22, ["RU"] = 33, ["SA"] = 24, ["SC"] = 31,
        ["SD"] = 18, ["SE"] = 24, ["SI"] = 19, ["SK"] = 24, ["SM"] = 27, ["SO"] = 23, ["ST"] = 25, ["SV"] = 28,
        ["TL"] = 23, ["TN"] = 24, ["TR"] = 26, ["UA"] = 29, ["VA"] = 22, ["VG"] = 24, ["XK"] = 20, ["YE"] = 30,

        // not in the registry but issued in IBAN format
        ["AO"] = 25, ["BF"] = 28, ["BJ"] = 28, ["CF"] = 27, ["CG"] = 27, ["CI"] = 28, ["CM"] = 27, ["CV"] = 25,
        ["DZ"] = 26, ["GA"] = 27, ["GQ"] = 27, ["GW"] = 25, ["HN"] = 28, ["IR"] = 26, ["KM"] = 27, ["MA"] = 28,
        ["MG"] = 27, ["ML"] = 28, ["MZ"] = 25, ["NE"] = 28, ["SN"] = 28, ["TD"] = 27, ["TG"] = 28,
    };

    /// <summary>Initializes a new instance of the <see cref="IbanRecognizer"/> class.</summary>
    public IbanRecognizer(string supportedEntity = "IBAN_CODE", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage)
    {
    }

    /// <inheritdoc />
    /// <remarks>Candidates are at most a few dozen characters long, so rescanning stays linear.</remarks>
    protected override bool RescanRejectedMatches => true;

    /// <inheritdoc />
    /// <remarks>
    /// Cuts a candidate back to its country's IBAN length when the regex ran on into the following
    /// text ("ES91 2100 0418 4502 0005 1332 and ..."). The cut is only made between groups: a
    /// candidate with more characters attached directly to the IBAN is not an IBAN.
    /// </remarks>
    protected override int RefineMatchLength(string matchText)
    {
        if (matchText.Length < 2 || !Lengths.TryGetValue(matchText[..2].ToUpperInvariant(), out var length))
        {
            return matchText.Length;
        }

        var count = 0;
        for (var i = 0; i < matchText.Length; i++)
        {
            if (!char.IsAsciiLetterOrDigit(matchText[i]))
            {
                continue;
            }

            if (++count == length)
            {
                var next = i + 1;
                return next < matchText.Length && !char.IsAsciiLetterOrDigit(matchText[next]) ? next : matchText.Length;
            }
        }

        return matchText.Length;
    }

    /// <inheritdoc />
    public override bool? ValidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        var iban = SanitizeValue(patternText, ReplacementPairs).ToUpperInvariant();
        if (iban.Length < 4 || !Lengths.TryGetValue(iban[..2], out var length) || iban.Length != length)
        {
            return false;
        }

        return IsValidChecksum(iban);
    }

    private static bool IsValidChecksum(string iban)
    {
        // move the first four characters to the end, then map letters to numbers (A=10 .. Z=35)
        var rearranged = iban[4..] + iban[..4];
        var numeric = new System.Text.StringBuilder(rearranged.Length * 2);
        foreach (var c in rearranged)
        {
            if (c >= '0' && c <= '9')
            {
                numeric.Append(c);
            }
            else if (c >= 'A' && c <= 'Z')
            {
                numeric.Append((c - 'A' + 10).ToString(System.Globalization.CultureInfo.InvariantCulture));
            }
            else
            {
                return false;
            }
        }

        return BigInteger.TryParse(numeric.ToString(), out var value) && value % 97 == 1;
    }
}
