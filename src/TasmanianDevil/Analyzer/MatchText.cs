namespace TasmanianDevil.Analyzer;

/// <summary>
/// Prepares text for pattern matching by folding the characters that only differ typographically
/// from the ASCII ones patterns are written with:
/// <list type="bullet">
/// <item>decimal digits of any script (Arabic-Indic, Devanagari, fullwidth, ...) become <c>0-9</c>;</item>
/// <item>fullwidth forms of ASCII letters and punctuation become their ASCII counterparts;</item>
/// <item>no-break, thin, ideographic and the other space characters become a space;</item>
/// <item>hyphens, dashes and the minus sign become <c>-</c>.</item>
/// </list>
/// Regex <c>\d</c> and <see cref="char.IsDigit(char)"/> accept every Unicode decimal digit, but
/// checksum validators do ASCII arithmetic, and separators are matched literally, so without folding
/// an identifier slips through simply for being typed with another script's digits or typeset with
/// an en dash or a no-break space.
/// </summary>
internal static class MatchText
{
    /// <summary>
    /// Returns <paramref name="text"/> folded as described on the class. Every replacement is one
    /// UTF-16 code unit for one, so every offset into the result is also a valid offset into the
    /// original. Only characters in the Basic Multilingual Plane are folded. Returns the same instance
    /// when there is nothing to fold.
    /// </summary>
    public static string Fold(string text)
    {
        var first = -1;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c > 0x7F && FoldChar(c) != c)
            {
                first = i;
                break;
            }
        }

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
                if (c > 0x7F)
                {
                    span[i] = FoldChar(c);
                }
            }
        });
    }

    private static char FoldChar(char c)
    {
        // fullwidth ASCII block, digits included
        if (c is >= '！' and <= '～')
        {
            return (char)(c - 0xFEE0);
        }

        switch (c)
        {
            case ' ' or ' ' or (>= ' ' and <= ' ') or ' ' or ' ' or '　':
                return ' ';
            case (>= '‐' and <= '―') or '−' or '﹘' or '﹣':
                return '-';
        }

        return char.IsDigit(c) ? (char)('0' + (int)char.GetNumericValue(c)) : c;
    }
}
