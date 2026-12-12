using System.Text.RegularExpressions;
using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Germany;

/// <summary>
/// Recognizes the German Umsatzsteuer-Identifikationsnummer ("DE" + 9 digits) using regex plus a
/// heuristic ISO 7064 Mod 11,10 check digit. The check digit is not published, so by default a
/// checksum mismatch abstains (keeps the pattern score) rather than dropping the match; set
/// <c>strictChecksum</c> to drop on mismatch.
/// </summary>
/// <remarks>
/// Written as one token the number is matched in any case (<c>DE123456788</c>, <c>de123456788</c>).
/// Written in groups (<c>DE 123 456 788</c>) the prefix must be in capitals: "de" is an ordinary word
/// in Spanish, French, Dutch and Portuguese, and "de 612 345 678" is a phone number. The grouped
/// form scores below the default threshold unless its check digit is right or a context word is
/// near.
/// </remarks>
public sealed partial class DeVatIdRecognizer : PatternRecognizer
{
    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("USt-IdNr. (DE + 9 digits)", @"\bDE[0-9]{9}\b", 0.5),
        new Pattern(
            "USt-IdNr. (with separators)",
            @"\b(?-i:DE)[ .-]?[0-9]{3}[ .-]?[0-9]{3}[ .-]?[0-9]{3}\b",
            0.3),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        // "ust-id" also finds "USt-IdNr." and "UStIdNr": a capital inside a word starts a new word,
        // so those are read as "USt Id Nr"
        "umsatzsteuer-identifikationsnummer", "umsatzsteueridentifikationsnummer",
        "ust-identifikationsnummer", "ust-id", "ust-idnr", "ustid", "ustidnr", "umsatzsteuer-id",
        "mehrwertsteuer", "mwst", "vat", "bzst", "bundeszentralamt für steuern", "finanzamt",
    ];

    private readonly bool _strictChecksum;

    /// <summary>Initializes a new instance of the <see cref="DeVatIdRecognizer"/> class.</summary>
    /// <param name="supportedEntity">The entity type to report. Defaults to <c>DE_VAT_ID</c>.</param>
    /// <param name="supportedLanguage">The analysis language this recognizer is registered for.</param>
    /// <param name="strictChecksum">When true, a checksum mismatch drops the match instead of abstaining.</param>
    public DeVatIdRecognizer(string supportedEntity = "DE_VAT_ID", string supportedLanguage = "en", bool strictChecksum = false)
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "de")
    {
        _strictChecksum = strictChecksum;
    }

    /// <inheritdoc />
    public override bool? ValidateResult(string patternText)
    {
        if (string.IsNullOrEmpty(patternText))
        {
            return false;
        }

        var normalized = SeparatorRegex().Replace(patternText.ToUpperInvariant(), "");
        if (normalized.Length != 11 || !normalized.StartsWith("DE", StringComparison.Ordinal))
        {
            return false;
        }

        // ASCII digits only: the arithmetic below is on character codes
        var digits = normalized[2..];
        if (!digits.All(char.IsAsciiDigit))
        {
            return false;
        }

        if (Iso7064Mod1110.ComputeCheckDigit(digits.AsSpan(0, 8)) == digits[8] - '0')
        {
            return true;
        }

        // checksum mismatch: strict mode rejects, default mode abstains to preserve recall
        return _strictChecksum ? false : null;
    }

    [GeneratedRegex(@"[\s.\-]")]
    private static partial Regex SeparatorRegex();
}
