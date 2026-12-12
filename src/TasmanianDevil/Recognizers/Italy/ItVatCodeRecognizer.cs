using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Italy;

/// <summary>
/// Recognizes the Italian VAT code (Partita IVA, 11 digits) using regex plus its Luhn check digit.
/// </summary>
/// <remarks>
/// <para>
/// The number is written bare (<c>07643520567</c>) or, as an EU VAT number, with the country prefix
/// (<c>IT07643520567</c>); the prefix is then part of the match.
/// </para>
/// <para>
/// The check digit is a single Luhn digit, which one arbitrary 11-digit number in ten passes. It is
/// therefore used only to <em>reject</em>: a failing check drops the match, a passing one keeps the
/// pattern score. For a bare number that score is below the default threshold, so a context word
/// (<c>partita IVA</c>, <c>P.IVA</c>, ...) is needed; with the <c>IT</c> prefix attached the number
/// clears the threshold on its own. A prefix written apart (<c>IT 07643520567</c>) is not taken as
/// one: "IT" followed by eleven digits is also the IT department and a phone number.
/// </para>
/// </remarks>
public sealed class ItVatCodeRecognizer : PatternRecognizer
{
    private const int NumberLength = 11;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern("Partita IVA (IT prefix)", @"\bIT[0-9]{11}\b", 0.5),

        new Pattern("Partita IVA (11 digits, context required)", @"\b[0-9]{11}\b", 0.1),
    ];

    // a company's codice fiscale is its partita IVA, so that label is listed here too
    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "partita iva", "p.iva", "piva", "p.i", "pi", "iva", "vat", "codice fiscale", "c.f", "cf",
    ];

    /// <summary>Initializes a new instance of the <see cref="ItVatCodeRecognizer"/> class.</summary>
    public ItVatCodeRecognizer(string supportedEntity = "IT_VAT_CODE", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "it")
    {
    }

    /// <summary>
    /// Rejects (<c>false</c>) anything that is not eleven ASCII digits, optionally prefixed with
    /// <c>IT</c>, with a correct check digit, and the all-zero number; abstains (<c>null</c>)
    /// otherwise, so the match keeps its pattern score.
    /// Never returns <c>true</c>, and never throws.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText)
    {
        if (string.IsNullOrEmpty(patternText))
        {
            return false;
        }

        var text = patternText.AsSpan();
        if (text.StartsWith("IT", StringComparison.OrdinalIgnoreCase))
        {
            text = text[2..];
        }

        Span<int> digits = stackalloc int[NumberLength];
        var count = 0;
        var any = false;
        foreach (var c in text)
        {
            if (!char.IsAsciiDigit(c) || count == NumberLength)
            {
                return false;
            }

            any |= c != '0';
            digits[count++] = c - '0';
        }

        // an all-zero value passes the checksum arithmetic but is not a valid VAT code
        if (count != NumberLength || !any)
        {
            return false;
        }

        // Luhn: the digits in even positions (2nd, 4th, ...) are doubled
        var sum = 0;
        for (var i = 0; i < NumberLength - 1; i++)
        {
            var value = digits[i];
            if (i % 2 == 1)
            {
                value *= 2;
                if (value > 9)
                {
                    value -= 9;
                }
            }

            sum += value;
        }

        return (10 - (sum % 10)) % 10 == digits[NumberLength - 1] ? null : false;
    }
}
