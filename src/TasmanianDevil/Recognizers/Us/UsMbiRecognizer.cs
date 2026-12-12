using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Us;

/// <summary>
/// Recognizes US Medicare Beneficiary Identifiers (MBI) using regex over the CMS position-specific
/// character rules. An MBI is written as eleven characters in a row or in groups of 4-3-4 separated
/// by hyphens or spaces (<c>1EG4-TE5-MK73</c>, <c>1EG4 TE5 MK73</c>).
/// </summary>
public sealed class UsMbiRecognizer : PatternRecognizer
{
    // valid letters: A-Z excluding S, L, O, I, B, Z
    private const string ValidLetters = "ACDEFGHJKMNPQRTUVWXY";
    private const string ValidAlphanumeric = "0-9ACDEFGHJKMNPQRTUVWXY";

    // the first character is 1-9, never 0
    private const string First = "[1-9]";
    private const string Num = "[0-9]";
    private const string Alpha = "[" + ValidLetters + "]";
    private const string Alphanum = "[" + ValidAlphanumeric + "]";

    private const string Group1 = First + Alpha + Alphanum + Num;
    private const string Group2 = Alpha + Alphanum + Num;
    private const string Group3 = Alpha + Alpha + Num + Num;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("MBI (weak)", @"\b" + Group1 + Group2 + Group3 + @"\b", 0.3),

        // the same separator in both places
        new Pattern("MBI (medium)", @"\b" + Group1 + "([- ])" + Group2 + @"\1" + Group3 + @"\b", 0.5),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
        ["medicare", "mbi", "beneficiary", "cms", "medicaid", "hic", "hicn"];

    /// <summary>Initializes a new instance of the <see cref="UsMbiRecognizer"/> class.</summary>
    public UsMbiRecognizer(string supportedEntity = "US_MBI", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "us")
    {
    }
}
