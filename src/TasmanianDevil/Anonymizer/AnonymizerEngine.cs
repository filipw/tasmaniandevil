using System.Text;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Anonymizer.Operators;

namespace TasmanianDevil.Anonymizer;

/// <summary>
/// Applies anonymization operators to detected PII spans. Overlapping detections are first resolved
/// into disjoint spans, so every operator receives exactly the text it replaces - which is what makes
/// a reversible operator (<c>encrypt</c>) restore the original exactly.
/// </summary>
public sealed class AnonymizerEngine
{
    private const string DefaultOperator = "replace";

    private readonly OperatorsFactory _operatorsFactory = new();

    /// <summary>Registers or replaces an operator on this engine.</summary>
    public void AddOperator(IOperator op) => _operatorsFactory.AddOperator(op);

    /// <summary>Returns the names of available anonymize operators.</summary>
    public IReadOnlyCollection<string> GetAnonymizers() => _operatorsFactory.GetAnonymizers();

    /// <summary>
    /// Anonymizes <paramref name="text"/> using the detected <paramref name="analyzerResults"/>.
    /// Overlaps are resolved as follows: intersecting results of the same entity type are merged; a
    /// result fully contained in another is dropped (the wider span covers it); and where two results
    /// of different types partially overlap, the higher-scoring one keeps its whole span and the other
    /// keeps only the part outside it. The resulting spans never intersect, and every character
    /// covered by a detection is still covered by a span.
    /// </summary>
    /// <param name="text">The text to anonymize.</param>
    /// <param name="analyzerResults">The detections to act on.</param>
    /// <param name="operators">Per-entity operators (with an optional <c>DEFAULT</c>). Defaults to <c>replace</c>.</param>
    /// <param name="mergeEntitiesWithSpaces">When true (default), merge adjacent same-type spans separated only by spaces.</param>
    /// <exception cref="ArgumentException">A result's offsets fall outside <paramref name="text"/>.</exception>
    public EngineResult Anonymize(
        string text,
        IReadOnlyList<RecognizerResult> analyzerResults,
        IReadOnlyDictionary<string, OperatorConfig>? operators = null,
        bool mergeEntitiesWithSpaces = true)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(analyzerResults);

        var spans = ResolveSpans(text, analyzerResults);
        if (mergeEntitiesWithSpaces)
        {
            spans = MergeEntitiesWithSpacesBetween(text, spans);
        }

        return Operate(text, spans, EnsureDefaultOperator(operators));
    }

    // turns arbitrary (overlapping, nested, duplicate, unsorted) detections into disjoint spans ordered
    // by start. Every step is a sort plus a single sweep.
    private static List<Span> ResolveSpans(string text, IReadOnlyList<RecognizerResult> analyzerResults)
    {
        var spans = new List<Span>(analyzerResults.Count);
        foreach (var result in analyzerResults)
        {
            ArgumentNullException.ThrowIfNull(result, nameof(analyzerResults));
            if (result.Start < 0 || result.End > text.Length || result.Start > result.End)
            {
                throw new ArgumentException(
                    $"Invalid analyzer result, start: {result.Start} and end: {result.End}, while text length is only {text.Length}.",
                    nameof(analyzerResults));
            }

            // an empty span has nothing to replace
            if (result.Start < result.End)
            {
                spans.Add(new Span(result.EntityType, result.Start, result.End, result.Score));
            }
        }

        if (spans.Count < 2)
        {
            return spans;
        }

        spans = MergeSameType(spans);
        spans = DropContained(spans);
        return SeparateOverlaps(spans);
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

    private EngineResult Operate(string text, List<Span> spans, IReadOnlyDictionary<string, OperatorConfig> operatorsMetadata)
    {
        var output = new StringBuilder(text.Length);
        var result = new EngineResult();
        var cursor = 0;

        foreach (var span in spans)
        {
            output.Append(text, cursor, span.Start - cursor);

            var config = GetOperatorConfig(span.EntityType, operatorsMetadata);
            var op = _operatorsFactory.Create(config.OperatorName, OperatorType.Anonymize);
            var parameters = new Dictionary<string, object>(config.Parameters)
            {
                [OperatorParams.EntityType] = span.EntityType,
            };

            op.Validate(parameters);
            var changedText = op.Operate(text[span.Start..span.End], parameters)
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

    private static OperatorConfig GetOperatorConfig(string entityType, IReadOnlyDictionary<string, OperatorConfig> operatorsMetadata) =>
        operatorsMetadata.TryGetValue(entityType, out var config) ? config : operatorsMetadata["DEFAULT"];

    private static IReadOnlyDictionary<string, OperatorConfig> EnsureDefaultOperator(IReadOnlyDictionary<string, OperatorConfig>? operators)
    {
        var defaultOperator = new OperatorConfig(DefaultOperator);
        if (operators is null || operators.Count == 0)
        {
            return new Dictionary<string, OperatorConfig> { ["DEFAULT"] = defaultOperator };
        }

        if (operators.ContainsKey("DEFAULT"))
        {
            return operators;
        }

        var copy = new Dictionary<string, OperatorConfig>(operators) { ["DEFAULT"] = defaultOperator };
        return copy;
    }

    private readonly record struct Span(string EntityType, int Start, int End, double Score);
}
