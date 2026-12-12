namespace TasmanianDevil.Anonymizer;

/// <summary>
/// The one place a span is checked against the text it claims to describe. Every violation is an
/// <see cref="ArgumentException"/> that names offsets and lengths only, never text.
/// </summary>
internal static class SpanGuard
{
    /// <summary>
    /// Throws unless <c>[start, end)</c> lies inside <paramref name="text"/>, runs forwards, and
    /// neither edge falls between the two halves of a surrogate pair.
    /// </summary>
    /// <remarks>
    /// A span that cuts a surrogate pair is rejected rather than widened: it means the offsets were
    /// counted in another unit (code points, bytes), in which case every later offset is wrong too
    /// and widening this one would hide that the wrong text is about to be replaced.
    /// </remarks>
    public static void Validate(string text, int start, int end, bool allowEmpty, string paramName)
    {
        string? problem = null;
        if (start < 0 || end < 0)
        {
            problem = "offsets must not be negative";
        }
        else if (start > end)
        {
            problem = "the start lies after the end";
        }
        else if (end > text.Length)
        {
            problem = "the span runs past the end of the text";
        }
        else if (start == end && !allowEmpty)
        {
            problem = "the span is empty";
        }
        else if (SplitsSurrogatePair(text, start) || SplitsSurrogatePair(text, end))
        {
            problem = "the span cuts a surrogate pair in half (offsets must be UTF-16 code units)";
        }

        if (problem is not null)
        {
            throw new ArgumentException(
                $"Invalid span, start: {start}, end: {end}, text length: {text.Length}: {problem}.", paramName);
        }
    }

    private static bool SplitsSurrogatePair(string text, int index) =>
        index > 0 && index < text.Length && char.IsHighSurrogate(text[index - 1]) && char.IsLowSurrogate(text[index]);
}
