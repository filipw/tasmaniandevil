using System.Globalization;

namespace TasmanianDevil.Azure;

/// <summary>A slice of the analyzed text, in UTF-16 code units (plain <see cref="string"/> indices).</summary>
/// <param name="Start">Index of the chunk's first UTF-16 code unit in the original text.</param>
/// <param name="Length">Chunk length in UTF-16 code units.</param>
internal readonly record struct AzureTextChunk(int Start, int Length)
{
    /// <summary>Exclusive end index of the chunk in the original text.</summary>
    public int End => Start + Length;
}

/// <summary>
/// Splits a text into documents the Azure AI Language service accepts and merges the per-document
/// entities back into one list. Positions are UTF-16 indices throughout; sizes are counted in Unicode
/// scalar values.
/// </summary>
/// <remarks>
/// The service limit is expressed in "text elements", but the service does not count them the way
/// this runtime's <see cref="StringInfo"/> does. Measured against the live service, it uses the older
/// definition - a surrogate pair or a base character with its combining marks is one element - and
/// has no notion of extended grapheme clusters: an emoji ZWJ sequence, a flag or a run of Hangul jamo
/// is one text element here and several there, so a chunk sized by <see cref="StringInfo"/> can be
/// rejected as too large. A text element of either definition is at least one scalar value, so
/// counting scalar values never exceeds the service's count, whatever its exact rules are. The price
/// is somewhat smaller chunks for text with many combining marks.
/// </remarks>
internal static class AzureTextChunker
{
    // how far back from the hard limit (in scalar values) a whitespace cut is looked for
    private const int MaxWhitespaceLookback = 256;

    /// <summary>
    /// Splits <paramref name="text"/> into consecutive chunks of at most
    /// <paramref name="maxTextElements"/> Unicode scalar values, each sharing at least
    /// <paramref name="overlapTextElements"/> scalar values with its predecessor. Cuts fall between
    /// grapheme clusters and prefer whitespace near the limit. A text within the limit yields exactly
    /// one chunk covering all of it (an empty text included).
    /// </summary>
    /// <remarks>
    /// Requires <c>maxTextElements &gt;= 1</c> and <c>0 &lt;= overlapTextElements &lt;= maxTextElements / 2</c>.
    /// An entity of up to <paramref name="overlapTextElements"/> scalar values that straddles a cut
    /// then lies entirely inside the following chunk. A single grapheme cluster with more scalar values
    /// than the limit (possible only with absurd inputs or tiny limits) is cut between scalar values.
    /// </remarks>
    public static List<AzureTextChunk> Split(string text, int maxTextElements, int overlapTextElements)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxTextElements, 1);
        ArgumentOutOfRangeException.ThrowIfNegative(overlapTextElements);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(overlapTextElements, maxTextElements / 2);

        // a scalar value is at least one UTF-16 code unit, so this is a cheap sufficient check that
        // keeps the common short-text path free of any Unicode segmentation work
        if (text.Length <= maxTextElements)
        {
            return [new AzureTextChunk(0, text.Length)];
        }

        // starts[k] is the UTF-16 index of cut position k; before[k] is the number of scalar values in
        // front of it. Both have one extra entry for the end of the text.
        var (starts, before) = MeasureCutPositions(text, maxTextElements);
        var count = starts.Length - 1;
        if (before[count] <= maxTextElements)
        {
            return [new AzureTextChunk(0, text.Length)];
        }

        var lookback = Math.Min(MaxWhitespaceLookback, maxTextElements / 4);
        var chunks = new List<AzureTextChunk>();
        var start = 0;

        while (before[count] - before[start] > maxTextElements)
        {
            // the last cut position the budget reaches: beyond start because no unit is larger than
            // the budget, and before the end of the text because the rest does not fit
            var end = LastAtOrBelow(before, before[start] + maxTextElements);

            // prefer a cut between words: keep the hard cut if it already falls next to whitespace,
            // otherwise back up to just after the nearest whitespace, giving up at most `lookback`
            // scalar values of the budget (so the chunk stays well above the overlap)
            if (!IsWhiteSpace(text, starts[end]) && !IsWhiteSpace(text, starts[end - 1]))
            {
                for (var k = end - 2; k > start && before[end] - before[k + 1] <= lookback; k--)
                {
                    if (IsWhiteSpace(text, starts[k]))
                    {
                        end = k + 1;
                        break;
                    }
                }
            }

            chunks.Add(new AzureTextChunk(starts[start], starts[end] - starts[start]));

            // step back far enough to share the overlap, but always move forward
            var next = end;
            while (next > start + 1 && before[end] - before[next] < overlapTextElements)
            {
                next--;
            }

            start = next;
        }

        chunks.Add(new AzureTextChunk(starts[start], text.Length - starts[start]));
        return chunks;
    }

    // Cut positions are the grapheme cluster boundaries. A cluster that alone exceeds the budget
    // contributes a cut position before each of its scalar values instead, so every unit fits.
    private static (int[] Starts, int[] Before) MeasureCutPositions(string text, int maxScalars)
    {
        var clusters = StringInfo.ParseCombiningCharacters(text);
        var starts = new List<int>(clusters.Length + 1);
        var before = new List<int>(clusters.Length + 1);
        var scalars = 0;

        for (var c = 0; c < clusters.Length; c++)
        {
            var from = clusters[c];
            var to = c + 1 < clusters.Length ? clusters[c + 1] : text.Length;

            var size = 0;
            for (var i = from; i < to; i += ScalarLength(text, i, to))
            {
                size++;
            }

            if (size <= maxScalars)
            {
                starts.Add(from);
                before.Add(scalars);
                scalars += size;
                continue;
            }

            for (var i = from; i < to; i += ScalarLength(text, i, to))
            {
                starts.Add(i);
                before.Add(scalars++);
            }
        }

        starts.Add(text.Length);
        before.Add(scalars);
        return ([.. starts], [.. before]);
    }

    // UTF-16 length of the scalar value at index: 2 for a well-formed surrogate pair, otherwise 1
    private static int ScalarLength(string text, int index, int end) =>
        char.IsHighSurrogate(text[index]) && index + 1 < end && char.IsLowSurrogate(text[index + 1]) ? 2 : 1;

    // the largest index whose value is at most the limit; values are non-decreasing
    private static int LastAtOrBelow(int[] values, int limit)
    {
        var low = 0;
        var high = values.Length - 1;
        while (low < high)
        {
            var middle = low + (high - low + 1) / 2;
            if (values[middle] <= limit)
            {
                low = middle;
            }
            else
            {
                high = middle - 1;
            }
        }

        return low;
    }

    /// <summary>
    /// Merges per-chunk entity lists (already shifted to offsets in the original text) into one list
    /// ordered by offset, combining what the overlap between chunks produced twice: two entities of the
    /// same category that come from different chunks and overlap (identical spans included) are the
    /// same entity seen through two windows, so they become one entity covering both spans with the
    /// higher confidence. Taking the union rather than the longer of the two matters for an entity
    /// longer than the overlap: each chunk then sees only part of it, and neither part may be dropped.
    /// Entities from the same chunk are never merged with each other.
    /// </summary>
    /// <param name="text">The analyzed text the offsets refer to.</param>
    /// <param name="chunks">The chunks the entity lists belong to, in text order.</param>
    /// <param name="entitiesPerChunk">One entity list per chunk, parallel to <paramref name="chunks"/>.</param>
    public static List<AzurePiiEntity> Merge(
        string text, IReadOnlyList<AzureTextChunk> chunks, IReadOnlyList<IReadOnlyList<AzurePiiEntity>> entitiesPerChunk)
    {
        var kept = new List<(AzurePiiEntity Entity, int Chunk)>();

        // chunk ends only ever increase, so everything kept from earlier chunks ends at or before this
        var previousEnd = 0;

        for (var c = 0; c < chunks.Count; c++)
        {
            foreach (var candidate in entitiesPerChunk[c])
            {
                // only an entity that starts inside the region shared with an earlier chunk can
                // collide with something already kept
                var entity = candidate.Offset < previousEnd ? Absorb(kept, candidate, c, text) : candidate;
                kept.Add((entity, c));
            }

            previousEnd = Math.Max(previousEnd, chunks[c].End);
        }

        return [.. kept.Select(k => k.Entity).OrderBy(e => e.Offset).ThenBy(e => e.Length)];
    }

    // removes the kept entities from other chunks that are the same entity as the candidate and
    // returns the candidate grown to cover them
    private static AzurePiiEntity Absorb(List<(AzurePiiEntity Entity, int Chunk)> kept, AzurePiiEntity candidate, int chunk, string text)
    {
        var current = candidate;
        bool grew;
        do
        {
            grew = false;
            for (var i = kept.Count - 1; i >= 0; i--)
            {
                var (existing, existingChunk) = kept[i];
                if (existingChunk == chunk
                    || !string.Equals(existing.Category, current.Category, StringComparison.Ordinal)
                    || !Overlaps(existing, current))
                {
                    continue;
                }

                var union = Union(existing, current, text);
                grew |= union.Offset < current.Offset || union.Length > current.Length;
                current = union;
                kept.RemoveAt(i);
            }
        }
        while (grew);

        return current;
    }

    private static AzurePiiEntity Union(AzurePiiEntity a, AzurePiiEntity b, string text)
    {
        var start = Math.Min(a.Offset, b.Offset);
        var end = Math.Max(a.Offset + a.Length, b.Offset + b.Length);
        var confidence = Math.Max(a.ConfidenceScore, b.ConfidenceScore);
        var longer = a.Length >= b.Length ? a : b;

        // one of the two already covers both: keep what the service said about it
        if (longer.Offset == start && longer.Length == end - start)
        {
            return longer with { ConfidenceScore = confidence };
        }

        return new AzurePiiEntity(text[start..end], longer.Category, longer.Subcategory, start, end - start, confidence);
    }

    private static bool Overlaps(AzurePiiEntity a, AzurePiiEntity b) =>
        a.Offset < b.Offset + b.Length && b.Offset < a.Offset + a.Length;

    private static bool IsWhiteSpace(string text, int index) => char.IsWhiteSpace(text[index]);

    /// <summary>
    /// Whether the span <c>[offset, offset + length)</c> is a non-empty range inside a text of
    /// <paramref name="textLength"/> UTF-16 code units. Written so that a huge
    /// <paramref name="length"/> cannot overflow <c>offset + length</c> and slip past the check.
    /// </summary>
    public static bool IsValidSpan(int offset, int length, int textLength) =>
        offset >= 0 && length > 0 && offset <= textLength && length <= textLength - offset;

    /// <summary>
    /// Whether <paramref name="index"/> lies between the two halves of a surrogate pair, i.e. is not a
    /// position a span of <paramref name="text"/> can start or end at. Next to an unpaired surrogate
    /// there is nothing to split, so that is not counted.
    /// </summary>
    public static bool SplitsSurrogatePair(string text, int index) =>
        index > 0 && index < text.Length && char.IsLowSurrogate(text[index]) && char.IsHighSurrogate(text[index - 1]);
}
