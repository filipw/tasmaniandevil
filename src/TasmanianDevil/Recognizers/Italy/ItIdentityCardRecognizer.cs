using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Italy;

/// <summary>
/// Recognizes the Italian identity card number (paper-based and electronic CIE formats) using regex.
/// The patterns are very weak; context words are needed to surface a match above the score threshold.
/// </summary>
public sealed class ItIdentityCardRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        // written with a space the letters must be capitals: "di 1234567" is two words of a sentence
        new Pattern("Paper-based Identity Card (very weak)", @"\b(?:[A-Z]{2}|(?-i:[A-Z]{2}) )[0-9]{7}\b", 0.01),
        new Pattern("Electronic Identity Card (CIE) 2.0 (very weak)", @"\b[0-9]{7}[A-Z]{2}\b", 0.01),
        new Pattern("Electronic Identity Card (CIE) 3.0 (very weak)", @"\b[A-Z]{2}[0-9]{5}[A-Z]{2}\b", 0.01),
    ];

    // "identità" also finds "carta d'identità" and "documento d'identità". The bare words "carta",
    // "documento" and "elettronica" are left out: "fattura elettronica n. AB1234567" is an invoice
    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "identità", "cie", "documento di riconoscimento", "espatrio", "identity card", "id card",
    ];

    /// <summary>Initializes a new instance of the <see cref="ItIdentityCardRecognizer"/> class.</summary>
    public ItIdentityCardRecognizer(string supportedEntity = "IT_IDENTITY_CARD", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "it")
    {
    }
}
