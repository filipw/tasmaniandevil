using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.India;

/// <summary>
/// Recognizes the Indian Permanent Account Number (PAN), a ten-character alphanumeric code, using regex.
/// </summary>
/// <remarks>
/// A PAN is five letters, four digits and a letter; the fourth letter encodes the holder type. Only
/// that shape is matched: with a valid holder-type letter it clears the default threshold on its own,
/// with any other fourth letter it needs a context word. An earlier catch-all pattern ("any ten
/// characters, with a letter and four digits somewhere") used lookaheads that were not confined to
/// the candidate, so it matched any ten-letter word whenever four digits appeared later in the
/// document and scanned the rest of the text from every position. It has been removed rather than
/// bounded, because even a bounded version turns every ten-character reference near the letters
/// "pan" into a PAN.
/// </remarks>
public sealed class InPanRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("PAN (High)", @"\b([A-Za-z]{3}[AaBbCcFfGgHhJjLlPpTt]{1}[A-Za-z]{1}[0-9]{4}[A-Za-z]{1})\b", 0.5),
        new Pattern("PAN (Medium)", @"\b([A-Za-z]{5}[0-9]{4}[A-Za-z]{1})\b", 0.1),
    ];

    private static readonly IReadOnlyList<string> DefaultContext = ["permanent account number", "pan"];

    /// <summary>Initializes a new instance of the <see cref="InPanRecognizer"/> class.</summary>
    public InPanRecognizer(string supportedEntity = "IN_PAN", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "in")
    {
    }
}
