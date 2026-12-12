using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.India;

/// <summary>
/// Recognizes the Indian Voter ID (EPIC number): three letters followed by seven digits. The number
/// has no public check digit and its shape is that of countless order, invoice and booking references
/// (<c>INV1234567</c>, <c>ORD1234567</c>), so the score is below the default threshold and a context
/// word (<c>voter</c>, <c>EPIC</c>, ...) is required.
/// </summary>
public sealed class InVoterRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("Voter ID (3 letters + 7 digits, context required)", @"\b[A-Z]{3}[0-9]{7}\b", 0.3),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "voter", "epic", "elector", "election card", "\u092E\u0924\u0926\u093E\u0924\u093E",
    ];

    /// <summary>Initializes a new instance of the <see cref="InVoterRecognizer"/> class.</summary>
    public InVoterRecognizer(string supportedEntity = "IN_VOTER", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "in")
    {
    }
}
