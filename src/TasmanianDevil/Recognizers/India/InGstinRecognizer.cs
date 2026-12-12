using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.India;

/// <summary>
/// Recognizes the Indian Goods and Services Tax Identification Number (GSTIN) of a regular taxpayer,
/// a 15-character code, using regex plus its check character.
/// </summary>
/// <remarks>
/// <para>
/// The number is a two-digit state code (01-38, 97 for "other territory", 99 for the centre
/// jurisdiction), the holder's ten-character PAN (five letters, four digits, a letter), an entity
/// number (1-9, then A-Z), the letter <c>Z</c> and a check character.
/// </para>
/// <para>
/// The check character is a Luhn-style sum over the first fourteen characters in base 36: each
/// character counts as its value (0-9, A=10 ... Z=35) times 1 or 2 alternately from the left, the two
/// base-36 digits of every product are added up, and the check character is the value that brings the
/// total to a multiple of 36. A candidate whose check character is wrong is dropped. One that is
/// right is promoted to full confidence: the shape is distinctive in itself, and only one token in 36
/// that has it also carries the right character.
/// </para>
/// </remarks>
public sealed class InGstinRecognizer : PatternRecognizer
{
    private const int NumberLength = 15;

    private const string Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        new Pattern(
            "GSTIN",
            @"\b(?:0[1-9]|[12][0-9]|3[0-8]|97|99)[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b",
            0.5),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
    [
        "gstin", "gst", "goods and services tax", "tax identification",
    ];

    /// <summary>Initializes a new instance of the <see cref="InGstinRecognizer"/> class.</summary>
    public InGstinRecognizer(string supportedEntity = "IN_GSTIN", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "in")
    {
    }

    /// <summary>
    /// Returns <c>true</c> for a well-formed GSTIN whose check character is right and <c>false</c>
    /// for everything else. Case-insensitive, and total: it never throws, whatever the input.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText)
    {
        if (patternText is null || patternText.Length != NumberLength)
        {
            return false;
        }

        Span<char> gstin = stackalloc char[NumberLength];
        for (var i = 0; i < NumberLength; i++)
        {
            // ASCII only: ToUpperInvariant would also map letters of other scripts
            var c = patternText[i];
            if (!char.IsAsciiLetterOrDigit(c))
            {
                return false;
            }

            gstin[i] = char.ToUpperInvariant(c);
        }

        return HasValidStructure(gstin) && ComputeCheckCharacter(gstin[..(NumberLength - 1)]) == gstin[NumberLength - 1];
    }

    /// <summary>
    /// Computes the check character for the first fourteen characters of a GSTIN, which must be
    /// ASCII digits and capital letters.
    /// </summary>
    internal static char ComputeCheckCharacter(ReadOnlySpan<char> body)
    {
        var sum = 0;
        for (var i = 0; i < body.Length; i++)
        {
            var c = body[i];
            var value = c <= '9' ? c - '0' : c - 'A' + 10;
            var product = value * (i % 2 == 0 ? 1 : 2);
            sum += (product / Alphabet.Length) + (product % Alphabet.Length);
        }

        return Alphabet[(Alphabet.Length - (sum % Alphabet.Length)) % Alphabet.Length];
    }

    private static bool HasValidStructure(ReadOnlySpan<char> gstin)
    {
        if (!char.IsAsciiDigit(gstin[0]) || !char.IsAsciiDigit(gstin[1]))
        {
            return false;
        }

        var state = ((gstin[0] - '0') * 10) + (gstin[1] - '0');
        if (state is not ((>= 1 and <= 38) or 97 or 99))
        {
            return false;
        }

        // the embedded PAN: five letters, four digits, a letter
        for (var i = 2; i < 12; i++)
        {
            var ok = i is >= 7 and <= 10 ? char.IsAsciiDigit(gstin[i]) : char.IsAsciiLetterUpper(gstin[i]);
            if (!ok)
            {
                return false;
            }
        }

        // entity number (never 0), the fixed Z; the check character is compared by the caller
        return gstin[12] != '0' && gstin[13] == 'Z';
    }
}
