using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Spain;

/// <summary>
/// Recognizes the Spanish NIF / DNI number - eight digits (seven when the leading zero is left off)
/// and a control letter - using regex plus the mod-23 control letter.
/// </summary>
/// <remarks>
/// <para>
/// The number is written as one token (<c>12345678Z</c>), with a hyphen or a space before the letter
/// (<c>12345678-Z</c>, <c>12345678 Z</c>), and with the digits grouped by dots or spaces
/// (<c>12.345.678-Z</c>, <c>12 345 678 Z</c>). A letter that stands apart from the digits must be a
/// capital: "12345678 a" is a number followed by the preposition "a".
/// </para>
/// <para>
/// A candidate whose control letter is wrong is dropped; one whose letter is right is promoted to
/// full confidence. The letter is one of 23, and the shape - digits closed by a letter - is not that
/// of a plain number.
/// </para>
/// </remarks>
public sealed class EsNifRecognizer : PatternRecognizer
{
    /// <summary>The control-letter lookup table indexed by (number mod 23).</summary>
    internal const string ControlLetters = "TRWAGMYFPDXBNJZSQVHLCKE";

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        // not the tail of a NIE (X-1234567-L) or of a longer dotted number
        new Pattern(
            "NIF",
            @"\b(?<![XYZ]-|(?-i:[XYZ]) |[0-9]\.)(?:[0-9]{7,8}|[0-9]{1,2}\.[0-9]{3}\.[0-9]{3}|[0-9]{1,2} [0-9]{3} [0-9]{3})(?:-?[A-Z]|(?-i: [A-Z]))\b",
            0.5),
    ];

    private static readonly IReadOnlyList<string> DefaultContext =
        ["documento nacional de identidad", "DNI", "NIF", "identificación fiscal"];

    /// <summary>Initializes a new instance of the <see cref="EsNifRecognizer"/> class.</summary>
    public EsNifRecognizer(string supportedEntity = "ES_NIF", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage, countryCode: "es")
    {
    }

    /// <summary>
    /// Returns <c>true</c> when <paramref name="patternText"/> is seven or eight ASCII digits -
    /// optionally grouped by dots, spaces or hyphens - followed by the right control letter, and
    /// <c>false</c> for everything else. Never throws.
    /// </summary>
    /// <param name="patternText">The matched text.</param>
    public override bool? ValidateResult(string patternText) =>
        TryReadNumber(patternText, prefixed: false, out var number, out var letter) &&
        letter == ControlLetters[number % ControlLetters.Length];

    /// <summary>
    /// Reads a NIF (<paramref name="prefixed"/> false: 7-8 digits and a letter) or a NIE (true: X, Y
    /// or Z, seven digits and a letter), ignoring dots, spaces and hyphens. For a NIE the prefix
    /// counts as the leading digit 0, 1 or 2 of <paramref name="number"/>.
    /// </summary>
    internal static bool TryReadNumber(string? text, bool prefixed, out int number, out char letter)
    {
        number = 0;
        letter = '\0';
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        var digits = 0;
        var hasPrefix = false;
        foreach (var raw in text)
        {
            if (raw is ' ' or '.' or '-')
            {
                continue;
            }

            // nothing may follow the control letter
            if (letter != '\0')
            {
                return false;
            }

            var c = char.ToUpperInvariant(raw);
            if (char.IsAsciiDigit(c))
            {
                // at most eight digits, so the number cannot overflow
                if (++digits > 8)
                {
                    return false;
                }

                number = (number * 10) + (c - '0');
            }
            else if (prefixed && !hasPrefix && digits == 0 && c is 'X' or 'Y' or 'Z')
            {
                hasPrefix = true;
                number = c - 'X';
            }
            else if (char.IsAsciiLetterUpper(c) && digits > 0)
            {
                letter = c;
            }
            else
            {
                return false;
            }
        }

        if (letter == '\0')
        {
            return false;
        }

        return prefixed ? hasPrefix && digits == 7 : digits is 7 or 8;
    }
}
