namespace TasmanianDevil.Analyzer;

/// <summary>
/// Folds non-ASCII decimal digits (Arabic-Indic, Devanagari, fullwidth, ...) to their ASCII
/// equivalents. Regex <c>\d</c> and <see cref="char.IsDigit(char)"/> accept every Unicode decimal
/// digit, but checksum validators do ASCII arithmetic, so recognizers match against the folded text:
/// that both keeps validators from failing on digits they cannot parse and stops an identifier from
/// slipping through simply because it was typed with another script's digits.
/// </summary>
internal static class AsciiDigits
{
    /// <summary>
    /// Returns <paramref name="text"/> with every non-ASCII decimal digit in the Basic Multilingual
    /// Plane replaced by its ASCII digit. The replacement is one UTF-16 code unit for one, so every
    /// offset into the result is also a valid offset into the original. Returns the same instance when
    /// there is nothing to fold.
    /// </summary>
    public static string Fold(string text)
    {
        var first = IndexOfNonAsciiDigit(text);
        if (first < 0)
        {
            return text;
        }

        return string.Create(text.Length, (text, first), static (span, state) =>
        {
            var (source, start) = state;
            source.AsSpan().CopyTo(span);
            for (var i = start; i < span.Length; i++)
            {
                var c = span[i];
                if (c > 0x7F && char.IsDigit(c))
                {
                    span[i] = (char)('0' + (int)char.GetNumericValue(c));
                }
            }
        });
    }

    private static int IndexOfNonAsciiDigit(string text)
    {
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c > 0x7F && char.IsDigit(c))
            {
                return i;
            }
        }

        return -1;
    }
}
