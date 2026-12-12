using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Us;

/// <summary>
/// Recognizes US bank account numbers using regex. The pattern is intentionally weak; context words
/// (e.g. "account", "bank") are needed to surface a match above the score threshold.
/// </summary>
public sealed class UsBankRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("Bank Account (weak)", @"\b[0-9]{8,17}\b", 0.05),
    ];

    // "check", "save" and "debit" are ordinary words ("check 12345678 rows", "save 12345678 points").
    // The account types they stood for cannot be listed instead: context words are compared by stem,
    // and "checking" and "savings" have the stems of "check" and "saved". A checking or savings
    // account is still found through "account".
    private static readonly IReadOnlyList<string> DefaultContext = ["account", "acct", "bank"];

    /// <summary>Initializes a new instance of the <see cref="UsBankRecognizer"/> class.</summary>
    public UsBankRecognizer(string supportedEntity = "US_BANK_NUMBER", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "us")
    {
    }
}
