using System.Diagnostics.CodeAnalysis;
using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Generic;

/// <summary>
/// Recognizes hardware addresses - 48-bit MAC addresses and 64-bit EUI-64 identifiers - in colon,
/// hyphen and Cisco dot notation. An address is only matched whole: six groups out of a longer run
/// of groups (an EUI-64, an IPv6 address) are not reported as a MAC address.
/// </summary>
/// <remarks>
/// An address written with decimal digits only (<c>12:34:56:78:90:12</c>, <c>1234.5678.9012</c>) is
/// reported with a low score, so it needs a context word (<c>mac</c>, <c>ethernet</c>, ...) to reach
/// the detection threshold: fewer than one real address in a hundred has no hex letter in it, while
/// groups of digits are also how lottery numbers, timecodes and serial numbers are written.
/// </remarks>
public sealed class MacAddressRecognizer : PatternRecognizer
{
    private const double Score = 0.6;
    private const double DigitsOnlyScore = 0.2;

    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string Hex = "[0-9A-Fa-f]";

    // six or eight two-digit groups with the same separator throughout. The lookarounds keep the
    // match off a longer run of groups: not right after "<hex group>:" or "::", and not followed by
    // another group. A key written without a space ("mac:00:1a:...") is not a hex group.
    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string GroupsStart = "(?<![0-9A-Za-z])(?<!(?<![0-9A-Za-z])" + Hex + "{1,4}[:-])(?<!::)";

    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string Groups =
        Hex + "{2}([:-])(?:" + Hex + @"{2}\1){4}" + Hex + @"{2}(?:\1" + Hex + @"{2}\1" + Hex + "{2})?" +
        "(?![0-9A-Za-z])(?![:-]" + Hex + "{1,4}(?![0-9A-Za-z]))(?!::)";

    // three or four four-digit groups separated by dots
    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string DottedStart = "(?<![0-9A-Za-z.])";

    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string Dotted =
        Hex + @"{4}\." + Hex + @"{4}\." + Hex + @"{4}(?:\." + Hex + "{4})?" +
        @"(?![0-9A-Za-z])(?!\.[0-9A-Za-z])";

    // a hex letter somewhere in the address (the longest form is 23 characters)
    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string HasLetter = "(?=[0-9:.-]{0,22}[A-Fa-f])";

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("MAC_COLON_OR_HYPHEN", GroupsStart + HasLetter + Groups, Score),
        new Pattern("MAC_CISCO_DOT", DottedStart + HasLetter + Dotted, Score),
        new Pattern("MAC_COLON_OR_HYPHEN (decimal digits only)", GroupsStart + Groups, DigitsOnlyScore),
        new Pattern("MAC_CISCO_DOT (decimal digits only)", DottedStart + Dotted, DigitsOnlyScore),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "mac", "mac address", "hardware address", "physical address", "ethernet", "ether", "hwaddr", "lladdr",
        "bssid", "bluetooth", "eui",
    ];

    /// <summary>Initializes a new instance of the <see cref="MacAddressRecognizer"/> class.</summary>
    public MacAddressRecognizer(string supportedEntity = "MAC_ADDRESS", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage)
    {
    }

    /// <inheritdoc />
    public override bool? InvalidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        // the broadcast address and the all-zero address identify nothing
        char? only = null;
        foreach (var c in patternText)
        {
            if (c is ':' or '-' or '.')
            {
                continue;
            }

            var digit = char.ToUpperInvariant(c);
            if (digit is not ('0' or 'F') || (only is { } seen && seen != digit))
            {
                return false;
            }

            only = digit;
        }

        return true;
    }
}
