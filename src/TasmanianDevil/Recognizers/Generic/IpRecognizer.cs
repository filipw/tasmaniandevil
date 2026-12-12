using System.Globalization;
using System.Net;
using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Generic;

/// <summary>
/// Recognizes IPv4 and IPv6 addresses (including CIDR suffixes) using regex, validating each match
/// by parsing it as an IP address. Zero-padded IPv4 octets (<c>010.001.002.003</c>) are accepted and
/// read as decimal.
/// </summary>
public sealed class IpRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "IPv4_mapped",
            @"(?<![\w:])::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:/(?:12[0-8]|1[01]\d|[1-9]?\d))?\b",
            0.6),
        new Pattern(
            "IPv4_embedded",
            @"(?<![\w:])(?:(?:[0-9A-Fa-f]{1,4}:){1,5}:(?:[0-9A-Fa-f]{1,4}:){0,4}|(?:[0-9A-Fa-f]{1,4}:){6})(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:/(?:12[0-8]|1[01]\d|[1-9]?\d))?\b",
            0.6),
        new Pattern(
            "IPv4",
            @"\b(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?:/(?:[0-2]?\d|3[0-2]))?\b",
            0.6),
        new Pattern(
            "IPv6",
            @"(?<![\w:])(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,7}:|:(?::[0-9A-Fa-f]{1,4}){1,7}|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}|:(?::[0-9A-Fa-f]{1,4}){1,6})(?:%[0-9a-zA-Z]+)?(?:/(?:12[0-8]|1[01]\d|[1-9]?\d))?(?![\w:]|\.\d)",
            0.6),
        new Pattern(
            "IPv6_unspecified",
            @"(?<![\w:])::(?:/(?:12[0-8]|1[01]\d|[1-9]?\d))?(?![\w:])",
            0.1),
    ];

    private static readonly IReadOnlyList<string> DefaultContext = ["ip", "ipv4", "ipv6"];

    /// <summary>Initializes a new instance of the <see cref="IpRecognizer"/> class.</summary>
    public IpRecognizer(string supportedEntity = "IP_ADDRESS", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage)
    {
    }

    /// <inheritdoc />
    /// <remarks>
    /// The octets of a dotted quad are read as decimal numbers, with or without leading zeros:
    /// <c>192.168.001.009</c> is the address 192.168.1.9. (Some C libraries read a zero-padded octet
    /// as octal; text that pads addresses, as logs and fixed-width reports do, means decimal.)
    /// </remarks>
    public override bool? InvalidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        // strip an optional CIDR prefix and IPv6 zone id, then validate the address part
        var address = patternText.AsSpan();
        var slash = address.IndexOf('/');
        if (slash >= 0)
        {
            address = address[..slash];
        }

        var percent = address.IndexOf('%');
        if (percent >= 0)
        {
            address = address[..percent];
        }

        // a dotted quad, on its own or as the tail of an IPv6 address
        var colon = address.LastIndexOf(':');
        if (address.Contains('.'))
        {
            if (!IsDottedQuad(address[(colon + 1)..]))
            {
                return true;
            }

            if (colon < 0)
            {
                return false;
            }

            // the quad is fine; let the parser check the IPv6 part around it
            return !IPAddress.TryParse(string.Concat(address[..(colon + 1)], "0.0.0.0"), out _);
        }

        return !IPAddress.TryParse(address, out _);
    }

    // four decimal numbers of one to three digits, each at most 255
    private static bool IsDottedQuad(ReadOnlySpan<char> text)
    {
        var octets = 0;
        while (true)
        {
            var dot = text.IndexOf('.');
            var octet = dot < 0 ? text : text[..dot];
            if (octet.Length is 0 or > 3 || octet.ContainsAnyExceptInRange('0', '9') || int.Parse(octet, CultureInfo.InvariantCulture) > 255)
            {
                return false;
            }

            octets++;
            if (dot < 0)
            {
                return octets == 4;
            }

            text = text[(dot + 1)..];
        }
    }
}
