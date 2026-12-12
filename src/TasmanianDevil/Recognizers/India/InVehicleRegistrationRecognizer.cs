using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.India;

/// <summary>
/// Recognizes Indian vehicle registration numbers across the historical and current formats using
/// regex, with validation against the state / RTO-district code map and the diplomatic mission codes.
/// </summary>
/// <remarks>
/// <para>
/// A current-format number is written as one token (<c>MH12AB1234</c>) or with its groups separated
/// by spaces or hyphens (<c>MH 12 AB 1234</c>, <c>MH-12-AB-1234</c>). The separated form is matched
/// in capitals only - ignoring case there turns "at 10 am 2024" into a plate - and scores below the
/// default threshold unless its state and district codes are valid or a context word is near.
/// </para>
/// <para>
/// Validation promotes a match whose state and RTO-district codes are both known. For a diplomatic
/// plate (<c>77CD1234</c>) it only rejects: an unknown mission code drops the match, a known one
/// leaves the pattern score as it is, because nearly every one- or two-digit code is known.
/// </para>
/// </remarks>
public sealed class InVehicleRegistrationRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("India Vehicle Registration (Very Weak)", @"\b[A-Z]{1}(?!0000)[0-9]{4}\b", 0.01),
        new Pattern("India Vehicle Registration (Very Weak)", @"\b[A-Z]{2}(?!0000)[0-9]{4}\b", 0.01),
        new Pattern("India Vehicle Registration (Very Weak)", @"\b(I)(?!00000)[0-9]{5}\b", 0.01),
        new Pattern("India Vehicle Registration (Weak)", @"\b[A-Z]{3}(?!0000)[0-9]{4}\b", 0.20),
        new Pattern("India Vehicle Registration (Medium)", @"\b[0-9]{1,3}(CD|CC|UN)[1-9]{1}[0-9]{1,3}\b", 0.40),
        new Pattern("India Vehicle Registration", @"\b[A-Z]{2}[0-9]{1}[A-Z]{1,3}(?!0000)[0-9]{4}\b", 0.50),
        new Pattern("India Vehicle Registration", @"\b[A-Z]{2}[0-9]{2}[A-Z]{1,2}(?!0000)[0-9]{4}\b", 0.50),
        new Pattern(
            "India Vehicle Registration (separated)",
            @"\b(?-i:[A-Z]{2}[ -]?[0-9]{1,2}[ -]?(?:[A-Z][ -]?)?[A-Z]{1,2}[ -]?(?!0000)[0-9]{4})\b",
            0.30),
        new Pattern("India Vehicle Registration", @"\b[2-9]{1}[1-9]{1}[ -]?(BH)[ -]?(?!0000)[0-9]{4}[ -]?[A-HJ-NP-Z]{2}\b", 0.85),
        new Pattern("India Vehicle Registration", @"\b(?!00)[0-9]{2}(A|B|C|D|E|F|H|K|P|R|X)[0-9]{6}[A-Z]{1}\b", 0.85),
    ];

    // "registration" and "plate" on their own are left out: a conference registration or a lab plate
    // has a reference of the same shape as the old short formats
    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "rto", "vehicle", "number plate", "numberplate", "license plate", "licence plate",
        "registration plate", "car registration", "bike registration", "car number", "vahan",
    ];

    private static readonly IReadOnlyList<(string, string)> ReplacementPairs = [("-", ""), (" ", ""), (":", "")];

    private static readonly HashSet<int> ForeignMissionCodes =
    [
        84, 85, 89, 93, 94, 95, 97, 98, 99, 102, 104, 105, 106, 109, 111, 112, 113, 117, 119, 120,
        121, 122, 123, 125, 126, 128, 133, 134, 135, 137, 141, 145, 147, 149, 152, 153, 155, 156,
        157, 159, 160,
    ];

    private static readonly string[] DiplomaticCodes = ["CC", "CD", "UN"];

    private static readonly HashSet<string> TwoFactorRegistrationPrefix =
    [
        // union territories
        "AN", "CH", "DH", "DL", "JK", "LA", "LD", "PY",
        // states
        "AP", "AR", "AS", "BR", "CG", "GA", "GJ", "HR", "HP", "JH", "KA", "KL", "MP", "MH", "MN",
        "ML", "MZ", "NL", "OD", "PB", "RJ", "SK", "TN", "TS", "TR", "UP", "UK", "WB", "UT",
        // old states
        "UL", "OR", "UA",
        // old union territories
        "CT", "DN",
        // non-standard
        "DD",
    ];

    private static readonly Dictionary<string, HashSet<string>> StateRtoDistrictMap = BuildDistrictMap();

    /// <summary>Initializes a new instance of the <see cref="InVehicleRegistrationRecognizer"/> class.</summary>
    public InVehicleRegistrationRecognizer(string supportedEntity = "IN_VEHICLE_REGISTRATION", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "in")
    {
    }

    /// <summary>
    /// Promotes (<c>true</c>) a match whose state and RTO-district codes are valid, rejects
    /// (<c>false</c>) a diplomatic plate whose mission code is unknown, and abstains (<c>null</c>)
    /// otherwise. Total: it never throws, whatever the input - digits from other scripts are simply
    /// not treated as digits.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText)
    {
        if (string.IsNullOrEmpty(patternText))
        {
            return null;
        }

        var value = SanitizeValue(patternText, ReplacementPairs).ToUpperInvariant();

        if (DiplomaticMission(value) is { } mission)
        {
            // a known mission code proves little - every code up to 80 is one - so it never promotes
            return mission is (>= 1 and <= 80) || ForeignMissionCodes.Contains(mission) ? null : false;
        }

        if (value.Length < 8)
        {
            return null;
        }

        var firstTwo = value[..2];
        if (!TwoFactorRegistrationPrefix.Contains(firstTwo))
        {
            return null;
        }

        // ASCII digits only: char.IsDigit also accepts digits from other scripts, which the district
        // map does not contain and which the invariant-culture parser rejects
        if (char.IsAsciiDigit(value[2]))
        {
            var distCode = char.IsAsciiDigit(value[3]) ? value[2..4] : value[2..3];
            if (TryParseAsciiNumber(value.AsSpan(value.Length - 4), out var reg) &&
                reg is > 0 and <= 9999 &&
                StateRtoDistrictMap.TryGetValue(firstTwo, out var districts) &&
                districts.Contains(distCode))
            {
                return true;
            }
        }

        return null;
    }

    // the mission code of a diplomatic plate - one to three digits, then CD, CC or UN, then the
    // serial - or null when the value is not one
    private static int? DiplomaticMission(string value)
    {
        var digits = 0;
        while (digits < value.Length && char.IsAsciiDigit(value[digits]))
        {
            digits++;
        }

        if (digits is < 1 or > 3 || value.Length < digits + 3)
        {
            return null;
        }

        var code = value.AsSpan(digits, 2);
        var serial = value.AsSpan(digits + 2);
        foreach (var diplomatic in DiplomaticCodes)
        {
            if (code.SequenceEqual(diplomatic) &&
                TryParseAsciiNumber(serial, out _) &&
                TryParseAsciiNumber(value.AsSpan(0, digits), out var mission))
            {
                return mission;
            }
        }

        return null;
    }

    // parses a non-empty run of ASCII digits; false for anything else (other scripts, signs,
    // whitespace, overflow) instead of throwing
    private static bool TryParseAsciiNumber(ReadOnlySpan<char> text, out int value)
    {
        value = 0;
        if (text.IsEmpty)
        {
            return false;
        }

        foreach (var c in text)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        return int.TryParse(
            text,
            System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture,
            out value);
    }

    // two-digit zero-padded codes from..to inclusive, minus the excluded values
    private static IEnumerable<string> Pad2(int from, int to, params int[] except)
    {
        var skip = new HashSet<int>(except);
        for (var i = from; i <= to; i++)
        {
            if (!skip.Contains(i))
            {
                yield return i.ToString("D2", System.Globalization.CultureInfo.InvariantCulture);
            }
        }
    }

    // unpadded codes from..to inclusive
    private static IEnumerable<string> Plain(int from, int to)
    {
        for (var i = from; i <= to; i++)
        {
            yield return i.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    private static Dictionary<string, HashSet<string>> BuildDistrictMap() => new()
    {
        ["AN"] = ["01"],
        ["AP"] = ["39", "40"],
        ["AR"] = [.. Pad2(1, 22, 18, 21)],
        ["AS"] = [.. Pad2(1, 34, 21)],
        ["BR"] = [.. Pad2(1, 11), "19", "21", "22", .. Pad2(24, 34), "37", "38", "39", "43", "44", "45", "46", "50", "51", "52", "53", "55", "56"],
        ["CG"] = [.. Pad2(1, 30)],
        ["CH"] = [.. Pad2(1, 4)],
        ["DD"] = [.. Pad2(1, 3)],
        ["DN"] = ["09"],
        ["DL"] = [.. Plain(1, 13)],
        ["GA"] = [.. Pad2(1, 12)],
        ["GJ"] = [.. Plain(1, 39)],
        ["HP"] = [.. Pad2(1, 99, 21)],
        ["HR"] = [.. Pad2(1, 99, 21)],
        ["JH"] = [.. Pad2(1, 24, 21)],
        ["JK"] = [.. Pad2(1, 22, 21)],
        ["KA"] = [.. Pad2(1, 71, 21)],
        ["KL"] = [.. Pad2(1, 99, 21)],
        ["LA"] = ["01", "02"],
        ["LD"] = [.. Pad2(1, 9)],
        ["MH"] = [.. Pad2(1, 51, 21)],
        ["ML"] = [.. Pad2(1, 10)],
        ["MN"] = [.. Pad2(1, 7)],
        ["MP"] = [.. Pad2(1, 71, 21)],
        ["MZ"] = [.. Pad2(1, 8)],
        ["NL"] = [.. Pad2(1, 10)],
        ["OD"] = [.. Pad2(1, 35, 21)],
        ["OR"] = [.. Pad2(1, 31, 21)],
        ["PB"] = [.. Pad2(1, 99, 21)],
        ["PY"] = [.. Pad2(1, 5)],
        ["RJ"] = [.. Pad2(1, 58, 21)],
        ["SK"] = [.. Pad2(1, 8)],
        ["TN"] = [.. Pad2(1, 99, 21)],
        ["TR"] = [.. Pad2(1, 8)],
        ["TS"] = [.. Pad2(1, 38, 21)],
        ["UK"] = [.. Pad2(1, 20)],
        ["UP"] = [.. Pad2(11, 96)],
        ["WB"] = [.. Pad2(1, 98, 21)],
    };
}
