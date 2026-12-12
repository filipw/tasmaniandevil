using System.Text;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Anonymizer.Operators;

namespace TasmanianDevil.Anonymizer;

/// <summary>
/// Applies anonymization operators to detected PII spans. Overlapping detections are first resolved
/// into disjoint spans, so every operator receives exactly the text it replaces - which is what makes
/// a reversible operator (<c>encrypt</c>) restore the original exactly.
/// <para>
/// An engine keeps no per-call state and can be shared across threads, including while operators are
/// being registered.
/// </para>
/// </summary>
public sealed class AnonymizerEngine
{
    private const string DefaultOperator = "replace";

    // how much of a span an operator is known to leave readable; see Anonymize
    private const int KeepsText = 0;
    private const int KeepsPartOfText = 1;
    private const int ReplacesText = 2;

    private readonly OperatorsFactory _operatorsFactory = new();

    /// <summary>Registers or replaces an anonymize operator on this engine.</summary>
    /// <exception cref="ArgumentException">
    /// <paramref name="op"/> is a reverse operator (<see cref="OperatorType.Deanonymize"/>); register
    /// it on a <see cref="DeanonymizerEngine"/>.
    /// </exception>
    public void AddOperator(IOperator op)
    {
        ArgumentNullException.ThrowIfNull(op);
        if (op.Type != OperatorType.Anonymize)
        {
            throw new ArgumentException(
                $"Operator '{op.Name}' is of type '{op.Type}' and cannot be used to anonymize. Register it on a {nameof(DeanonymizerEngine)}.",
                nameof(op));
        }

        _operatorsFactory.AddOperator(op);
    }

    /// <summary>Returns the names of available anonymize operators.</summary>
    public IReadOnlyCollection<string> GetAnonymizers() => _operatorsFactory.GetAnonymizers();

    /// <summary>
    /// Anonymizes <paramref name="text"/> using the detected <paramref name="analyzerResults"/>.
    /// <para>
    /// <b>Overlapping detections</b> are resolved into spans that never intersect, and every character
    /// covered by a detection stays covered by a span. Which detection gets contested text is decided
    /// in this order:
    /// </para>
    /// <list type="number">
    /// <item><description>
    /// <em>Redaction wins.</em> A detection whose operator replaces the value beats one whose operator
    /// leaves it readable, whatever their scores and whichever contains the other: <c>keep</c> yields
    /// to everything, <c>mask</c> (which shows part of the value) yields to everything except
    /// <c>keep</c>. The weaker detection keeps only the text outside the stronger one, in as many
    /// pieces as that leaves. So <c>URL = keep</c> never exposes a card number or an e-mail address
    /// detected inside the URL. Every other operator - including <c>custom</c> and operators you
    /// register - is taken to replace the whole value.
    /// </description></item>
    /// <item><description>
    /// Between detections on the same footing: intersecting results of the same entity type are
    /// merged; a result fully contained in another is dropped, because the wider span covers it (of
    /// two results with identical offsets the higher score survives, and on equal scores the entity
    /// type that sorts last, ordinally); and where two results of different types partially overlap,
    /// the higher-scoring one keeps its whole span (the earlier one on equal scores) and the other
    /// keeps only the part outside it.
    /// </description></item>
    /// </list>
    /// <para>
    /// <b>Operators</b> are looked up by entity type in <paramref name="operators"/> as that map
    /// compares its keys, falling back to its <see cref="OperatorConfig.DefaultKey"/> entry and then
    /// to <c>replace</c>. Every entry of the map is validated before anything else happens, whether
    /// or not the text contains its entity type.
    /// </para>
    /// </summary>
    /// <param name="text">The text to anonymize.</param>
    /// <param name="analyzerResults">The detections to act on.</param>
    /// <param name="operators">Per-entity operators (with an optional <c>DEFAULT</c>). Defaults to <c>replace</c>.</param>
    /// <param name="mergeEntitiesWithSpaces">When true (default), merge adjacent same-type spans separated only by spaces.</param>
    /// <exception cref="ArgumentException">
    /// An operator is unknown or misconfigured, or a result is unusable: its offsets are negative,
    /// inverted, empty, outside <paramref name="text"/> or cut a surrogate pair in half, it has no
    /// entity type, or its score is not a number.
    /// </exception>
    public EngineResult Anonymize(
        string text,
        IReadOnlyList<RecognizerResult> analyzerResults,
        IReadOnlyDictionary<string, OperatorConfig>? operators = null,
        bool mergeEntitiesWithSpaces = true)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(analyzerResults);

        // configuration first: a bad operator must not go unnoticed until its entity type shows up
        var operatorMap = new OperatorMap(operators, _operatorsFactory, OperatorType.Anonymize, DefaultOperator, nameof(operators));

        var spans = ResolveSpans(text, analyzerResults, operatorMap);
        if (mergeEntitiesWithSpaces)
        {
            spans = MergeEntitiesWithSpacesBetween(text, spans);
        }

        return Operate(text, spans, operatorMap);
    }

    // turns arbitrary (overlapping, nested, duplicate, unsorted) detections into disjoint spans ordered
    // by start. Every step is a sort plus a single sweep.
    private static List<Span> ResolveSpans(string text, IReadOnlyList<RecognizerResult> analyzerResults, OperatorMap operatorMap)
    {
        // one list per footing; almost always only the last one is used
        var byFooting = new List<Span>?[ReplacesText + 1];
        foreach (var result in analyzerResults)
        {
            ArgumentNullException.ThrowIfNull(result, nameof(analyzerResults));
            SpanGuard.Validate(text, result.Start, result.End, allowEmpty: false, nameof(analyzerResults));
            if (string.IsNullOrEmpty(result.EntityType))
            {
                throw new ArgumentException("Invalid analyzer result: it has no entity type.", nameof(analyzerResults));
            }

            // every comparison with NaN is false, which would let two overlapping spans each yield
            // the overlap to the other
            if (double.IsNaN(result.Score))
            {
                throw new ArgumentException("Invalid analyzer result: its score is not a number.", nameof(analyzerResults));
            }

            var footing = Footing(operatorMap.Find(result.EntityType)!.Operator);
            (byFooting[footing] ??= new List<Span>(analyzerResults.Count))
                .Add(new Span(result.EntityType, result.Start, result.End, result.Score));
        }

        // strongest first: each weaker footing only gets the text the stronger ones left
        List<Span>? resolved = null;
        for (var footing = ReplacesText; footing >= KeepsText; footing--)
        {
            if (byFooting[footing] is not { } spans)
            {
                continue;
            }

            spans = ResolveEqualFooting(spans);
            resolved = resolved is null ? spans : PlaceAround(resolved, spans);
        }

        return resolved ?? [];
    }

    // only the built-in operators are known quantities; anything else is assumed to replace the value
    private static int Footing(IOperator op) => op switch
    {
        KeepOperator => KeepsText,
        MaskOperator => KeepsPartOfText,
        _ => ReplacesText,
    };

    private static List<Span> ResolveEqualFooting(List<Span> spans)
    {
        if (spans.Count < 2)
        {
            return spans;
        }

        spans = MergeSameType(spans);
        spans = DropContained(spans);
        return SeparateOverlaps(spans);
    }

    // fits weaker spans around the ones already placed: a weaker span keeps whatever lies outside
    // them, in as many pieces as that leaves. Both lists are disjoint and ordered by start, and so
    // is the result; one pass over each.
    private static List<Span> PlaceAround(List<Span> placed, List<Span> weaker)
    {
        var result = new List<Span>(placed.Count + weaker.Count);
        var next = 0;

        foreach (var span in weaker)
        {
            var start = span.Start;
            while (next < placed.Count && placed[next].Start < span.End)
            {
                var taken = placed[next];
                if (taken.End > start)
                {
                    if (taken.Start > start)
                    {
                        result.Add(span with { Start = start, End = taken.Start });
                    }

                    start = Math.Min(taken.End, span.End);

                    // it reaches past this span: leave it for the weaker spans that follow
                    if (taken.End > span.End)
                    {
                        break;
                    }
                }

                result.Add(taken);
                next++;
            }

            if (start < span.End)
            {
                result.Add(span with { Start = start });
            }
        }

        for (; next < placed.Count; next++)
        {
            result.Add(placed[next]);
        }

        return result;
    }

    // step 1: intersecting results of the same entity type become one span with the higher score
    private static List<Span> MergeSameType(List<Span> spans)
    {
        spans.Sort(static (a, b) =>
        {
            var byType = string.CompareOrdinal(a.EntityType, b.EntityType);
            if (byType != 0)
            {
                return byType;
            }

            var byStart = a.Start.CompareTo(b.Start);
            return byStart != 0 ? byStart : a.End.CompareTo(b.End);
        });

        var merged = new List<Span>(spans.Count);
        foreach (var span in spans)
        {
            if (merged.Count > 0)
            {
                var last = merged[^1];
                if (string.Equals(last.EntityType, span.EntityType, StringComparison.Ordinal) && span.Start < last.End)
                {
                    merged[^1] = last with { End = Math.Max(last.End, span.End), Score = Math.Max(last.Score, span.Score) };
                    continue;
                }
            }

            merged.Add(span);
        }

        return merged;
    }

    // step 2: a span lying wholly inside another is dropped. Among spans with identical indices the
    // highest score survives; a tie on score too is broken by entity type, so the surviving type is
    // stable rather than dependent on recognizer registration order.
    private static List<Span> DropContained(List<Span> spans)
    {
        spans.Sort(static (a, b) =>
        {
            var byStart = a.Start.CompareTo(b.Start);
            if (byStart != 0)
            {
                return byStart;
            }

            var byLength = b.End.CompareTo(a.End);
            if (byLength != 0)
            {
                return byLength;
            }

            var byScore = b.Score.CompareTo(a.Score);
            return byScore != 0 ? byScore : string.CompareOrdinal(b.EntityType, a.EntityType);
        });

        // every earlier span starts at or before the current one, so the current span is contained in
        // one of them exactly when it does not reach past the furthest end seen so far
        var kept = new List<Span>(spans.Count);
        var furthestEnd = -1;
        foreach (var span in spans)
        {
            if (span.End <= furthestEnd)
            {
                continue;
            }

            kept.Add(span);
            furthestEnd = span.End;
        }

        return kept;
    }

    // step 3: what is left can only overlap partially. Each span yields to every higher-scoring span
    // it overlaps (earlier start wins a tie) and keeps the rest. Nothing a detection covered is given
    // up - only re-attributed to the stronger detection.
    //
    // DropContained leaves the spans ordered by start with strictly increasing ends, so a stronger
    // span to the left can only take a prefix and one to the right only a suffix, and the nearest
    // stronger span on each side takes the most. Finding those is one monotonic-stack pass each way.
    private static List<Span> SeparateOverlaps(List<Span> spans)
    {
        var count = spans.Count;
        var starts = new int[count];
        var ends = new int[count];
        var stack = new Stack<int>();

        // nearest span to the left that wins against this one: higher score, or equal score (it
        // starts earlier)
        for (var i = 0; i < count; i++)
        {
            while (stack.Count > 0 && spans[stack.Peek()].Score < spans[i].Score)
            {
                stack.Pop();
            }

            starts[i] = stack.Count > 0 ? Math.Max(spans[i].Start, spans[stack.Peek()].End) : spans[i].Start;
            stack.Push(i);
        }

        // nearest span to the right that wins: strictly higher score
        stack.Clear();
        for (var i = count - 1; i >= 0; i--)
        {
            while (stack.Count > 0 && spans[stack.Peek()].Score <= spans[i].Score)
            {
                stack.Pop();
            }

            ends[i] = stack.Count > 0 ? Math.Min(spans[i].End, spans[stack.Peek()].Start) : spans[i].End;
            stack.Push(i);
        }

        var result = new List<Span>(count);
        for (var i = 0; i < count; i++)
        {
            // a span squeezed out from both sides is fully covered by its stronger neighbours
            if (starts[i] < ends[i])
            {
                result.Add(spans[i] with { Start = starts[i], End = ends[i] });
            }
        }

        return result;
    }

    private static List<Span> MergeEntitiesWithSpacesBetween(string text, List<Span> spans)
    {
        var merged = new List<Span>(spans.Count);
        foreach (var span in spans)
        {
            if (merged.Count > 0)
            {
                var last = merged[^1];
                if (string.Equals(last.EntityType, span.EntityType, StringComparison.Ordinal) &&
                    IsOnlySpaces(text, last.End, span.Start))
                {
                    merged[^1] = span with { Start = last.Start };
                    continue;
                }
            }

            merged.Add(span);
        }

        return merged;
    }

    // one or more space characters and nothing else: a line break between two values keeps them apart
    private static bool IsOnlySpaces(string text, int start, int end)
    {
        if (start >= end)
        {
            return false;
        }

        for (var i = start; i < end; i++)
        {
            if (text[i] != ' ')
            {
                return false;
            }
        }

        return true;
    }

    private static EngineResult Operate(string text, List<Span> spans, OperatorMap operatorMap)
    {
        var output = new StringBuilder(text.Length);
        var result = new EngineResult();
        var cursor = 0;

        foreach (var span in spans)
        {
            output.Append(text, cursor, span.Start - cursor);

            var resolved = operatorMap.Find(span.EntityType)!;
            var op = resolved.Operator;
            var changedText = op.Operate(text[span.Start..span.End], resolved.Parameters)
                ?? throw new InvalidOperationException(
                    $"Operator '{op.Name}' returned null for entity '{span.EntityType}'. An operator must return the replacement text (use an empty string to remove the value).");

            var start = output.Length;
            output.Append(changedText);
            result.AddItem(new OperatorResult(start, output.Length, span.EntityType, changedText, op.Name));

            cursor = span.End;
        }

        output.Append(text, cursor, text.Length - cursor);
        result.SetText(output.ToString());
        return result;
    }

    private readonly record struct Span(string EntityType, int Start, int End, double Score);
}
