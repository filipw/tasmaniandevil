using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Collections.Immutable;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Anonymizer;
using TasmanianDevil.Anonymizer.Operators;

namespace TasmanianDevil.Batch;

/// <summary>
/// Runs an <see cref="AnonymizerEngine"/> over many values at once, pairing each text with its
/// analyzer results. Provides a list form (aligned by position) and a keyed form (aligned by key),
/// the natural companions to <see cref="BatchAnalyzerEngine"/>. Anonymization itself is synchronous,
/// so the same methods follow both <c>Analyze</c> and <c>AnalyzeAsync</c>.
/// <para>
/// A batch is validated as a whole before anything is anonymized: a null text, a null or missing
/// detection list, or a null detection throws <see cref="ArgumentException"/> giving its position
/// (never a key or a value). A record is never returned un-redacted because its detections were
/// missing.
/// </para>
/// <para>
/// Processing is sequential. The wrapped <see cref="AnonymizerEngine"/> keeps no mutable per-call
/// state, so a single instance may be shared across threads if a caller wants to parallelize externally.
/// </para>
/// </summary>
public sealed class BatchAnonymizerEngine
{
    private readonly AnonymizerEngine _anonymizer;

    /// <summary>Initializes a new instance of the <see cref="BatchAnonymizerEngine"/> class.</summary>
    /// <param name="anonymizer">The anonymization engine. Defaults to a fresh <see cref="AnonymizerEngine"/>.</param>
    public BatchAnonymizerEngine(AnonymizerEngine? anonymizer = null)
    {
        _anonymizer = anonymizer ?? new AnonymizerEngine();
    }

    /// <summary>
    /// Anonymizes each text in <paramref name="texts"/> using the matching entry in
    /// <paramref name="analyzerResults"/> (aligned by position), returning one result per input.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The two lists differ in length; an entry of either is null; or a detection list contains a
    /// null or has offsets outside its text.
    /// </exception>
    public IReadOnlyList<EngineResult> Anonymize(
        IReadOnlyList<string> texts,
        IReadOnlyList<IReadOnlyList<RecognizerResult>> analyzerResults,
        IReadOnlyDictionary<string, OperatorConfig>? operators = null,
        bool mergeEntitiesWithSpaces = true)
    {
        ArgumentNullException.ThrowIfNull(texts);
        ArgumentNullException.ThrowIfNull(analyzerResults);
        if (texts.Count != analyzerResults.Count)
            throw new ArgumentException(
                $"texts ({texts.Count}) and analyzerResults ({analyzerResults.Count}) must have the same length.",
                nameof(analyzerResults));

        for (var i = 0; i < texts.Count; i++)
        {
            if (texts[i] is null)
            {
                throw new ArgumentException($"texts[{i}] is null.", nameof(texts));
            }

            ValidateDetections(analyzerResults[i], $"analyzerResults[{i}]", nameof(analyzerResults));
        }

        var results = new List<EngineResult>(texts.Count);
        for (var i = 0; i < texts.Count; i++)
        {
            results.Add(_anonymizer.Anonymize(texts[i], analyzerResults[i], operators, mergeEntitiesWithSpaces));
        }

        return results;
    }

    /// <summary>
    /// Anonymizes each value in <paramref name="texts"/> using the analyzer results under the same
    /// key, preserving the keys. Every key in <paramref name="texts"/> must have a detection list in
    /// <paramref name="analyzerResults"/> (an empty one when nothing was detected). The returned
    /// dictionary compares keys the way <paramref name="texts"/> does when that is a
    /// <see cref="Dictionary{TKey,TValue}"/>, <see cref="ConcurrentDictionary{TKey,TValue}"/>,
    /// <see cref="ImmutableDictionary{TKey,TValue}"/> or <see cref="FrozenDictionary{TKey,TValue}"/>,
    /// and ordinally otherwise.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// A value in <paramref name="texts"/> is null; a key in <paramref name="texts"/> has no entry,
    /// or a null entry, in <paramref name="analyzerResults"/>; or a detection list contains a null
    /// or has offsets outside its text.
    /// </exception>
    public IReadOnlyDictionary<string, EngineResult> Anonymize(
        IReadOnlyDictionary<string, string> texts,
        IReadOnlyDictionary<string, IReadOnlyList<RecognizerResult>> analyzerResults,
        IReadOnlyDictionary<string, OperatorConfig>? operators = null,
        bool mergeEntitiesWithSpaces = true)
    {
        ArgumentNullException.ThrowIfNull(texts);
        ArgumentNullException.ThrowIfNull(analyzerResults);

        var position = 0;
        foreach (var (key, value) in texts)
        {
            var entry = BatchKeys.Describe(nameof(texts), position);
            if (value is null)
            {
                throw new ArgumentException(entry + " has a null value.", nameof(texts));
            }

            // a missing key must not mean "no detections": that would return the record un-redacted
            if (!analyzerResults.TryGetValue(key, out var detections))
            {
                throw new ArgumentException(
                    entry + " has no detection list in analyzerResults. Every key in texts needs one (empty when nothing was detected).",
                    nameof(analyzerResults));
            }

            ValidateDetections(detections, "The detection list for " + char.ToLowerInvariant(entry[0]) + entry[1..], nameof(analyzerResults));
            position++;
        }

        var results = new Dictionary<string, EngineResult>(texts.Count, BatchKeys.ComparerOf(texts));
        foreach (var (key, value) in texts)
        {
            results[key] = _anonymizer.Anonymize(value, analyzerResults[key], operators, mergeEntitiesWithSpaces);
        }

        return results;
    }

    private static void ValidateDetections(IReadOnlyList<RecognizerResult>? detections, string description, string parameterName)
    {
        if (detections is null)
        {
            throw new ArgumentException(description + " is null.", parameterName);
        }

        for (var i = 0; i < detections.Count; i++)
        {
            if (detections[i] is null)
            {
                throw new ArgumentException(description + $" contains a null at index {i}.", parameterName);
            }
        }
    }
}
