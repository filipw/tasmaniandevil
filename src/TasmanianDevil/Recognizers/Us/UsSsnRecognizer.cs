using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Us;

/// <summary>
/// Recognizes US Social Security Numbers using regex plus pruning of impossible values.
/// </summary>
public sealed class UsSsnRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("SSN1 (very weak)", @"\b([0-9]{5})-([0-9]{4})\b", 0.05),
        new Pattern("SSN2 (very weak)", @"\b([0-9]{3})-([0-9]{6})\b", 0.05),
        new Pattern("SSN3 (very weak)", @"\b(([0-9]{3})-([0-9]{2})-([0-9]{4}))\b", 0.05),
        new Pattern("SSN4 (very weak)", @"\b[0-9]{9}\b", 0.05),
        new Pattern("SSN5 (medium)", @"\b([0-9]{3})[- .]([0-9]{2})[- .]([0-9]{4})\b", 0.5),
    ];

    // "social" is how the number is referred to in speech ("my social is ..."); "security" on its
    // own ("security code", "security deposit") says nothing about the number that follows
    private static readonly IReadOnlyList<string> DefaultContext = ["ssn", "ssns", "ss#", "social", "soc sec", "ssid"];

    // numbers printed in advertisements and SSA leaflets, never issued to a person
    private static readonly string[] BlacklistedSamples = ["123456789", "078051120", "219099999"];

    /// <summary>Initializes a new instance of the <see cref="UsSsnRecognizer"/> class.</summary>
    public UsSsnRecognizer(string supportedEntity = "US_SSN", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "us")
    {
    }

    /// <inheritdoc />
    public override bool? InvalidateResult(string patternText)
    {
        // delimiters must be consistent
        var delimiters = patternText.Where(c => c is '.' or '-' or ' ').Distinct().Count();
        if (delimiters > 1)
        {
            return true;
        }

        var onlyDigits = new string(patternText.Where(char.IsDigit).ToArray());
        if (onlyDigits.Length == 0)
        {
            return true;
        }

        // cannot be all the same digit
        if (onlyDigits.All(c => c == onlyDigits[0]))
        {
            return true;
        }

        // area 000, 666 and 900-999 are never issued. 9xx is where ITINs live: without this an ITIN
        // is reported as an SSN as well, with the same score
        if (onlyDigits.StartsWith("000", StringComparison.Ordinal) ||
            onlyDigits.StartsWith("666", StringComparison.Ordinal) ||
            onlyDigits[0] == '9')
        {
            return true;
        }

        // group cannot be all zeros
        if (onlyDigits.Length >= 9 &&
            (onlyDigits[3..5] == "00" || onlyDigits[5..] == "0000"))
        {
            return true;
        }

        foreach (var sample in BlacklistedSamples)
        {
            if (onlyDigits.StartsWith(sample, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
