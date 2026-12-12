using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Collections.Immutable;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Analyzer.Context;

namespace TasmanianDevil.Batch;

/// <summary>
/// Runs an <see cref="AnalyzerEngine"/> over many values at once - a list of strings or a keyed
/// dictionary of records - returning results aligned with the input. For keyed records the words of
/// the key are added to the detection context, so a value under <c>email</c> - or
/// <c>customer_email</c>, or <c>customerEmail</c> - is scored as if "email" appeared nearby. Use the
/// <c>Async</c> methods when the analyzer contains async-only recognizers (remote detectors).
/// <para>
/// A batch is validated as a whole before anything is analyzed: a null entry throws
/// <see cref="ArgumentException"/> giving its position (never a key or a value), so a bad record can
/// neither surface as a <see cref="NullReferenceException"/> half-way through nor be skipped.
/// </para>
/// <para>
/// Processing is sequential. The wrapped <see cref="AnalyzerEngine"/> keeps no mutable per-call state,
/// so a single instance may be shared across threads if a caller wants to parallelize externally.
/// </para>
/// </summary>
public sealed class BatchAnalyzerEngine
{
    private readonly AnalyzerEngine _analyzer;

    /// <summary>Initializes a new instance of the <see cref="BatchAnalyzerEngine"/> class.</summary>
    /// <param name="analyzer">The detection engine to run over each value. Required.</param>
    public BatchAnalyzerEngine(AnalyzerEngine analyzer)
    {
        ArgumentNullException.ThrowIfNull(analyzer);
        _analyzer = analyzer;
    }

    /// <summary>
    /// Analyzes each string in <paramref name="texts"/>, returning one result list per input in the
    /// same order. Empty and white-space-only entries yield an empty result list.
    /// </summary>
    /// <exception cref="ArgumentException">An entry of <paramref name="texts"/> is null.</exception>
    /// <exception cref="InvalidOperationException">The analyzer contains an async-only recognizer; use the <c>Async</c> overload.</exception>
    public IReadOnlyList<IReadOnlyList<RecognizerResult>> Analyze(
        IEnumerable<string> texts,
        string language = "en",
        IReadOnlyList<string>? entities = null,
        double? scoreThreshold = null,
        IReadOnlyList<string>? allowList = null,
        AllowListMatch allowListMatch = AllowListMatch.Exact)
    {
        var list = Validated(texts);

        var results = new List<IReadOnlyList<RecognizerResult>>(list.Count);
        foreach (var text in list)
        {
            results.Add(string.IsNullOrWhiteSpace(text)
                ? []
                : _analyzer.Analyze(text, language, entities, scoreThreshold, allowList, allowListMatch));
        }

        return results;
    }

    /// <summary>
    /// Analyzes each value in <paramref name="records"/>, preserving the keys. The words of each
    /// record's key are added to its detection context. Empty and white-space-only values yield an
    /// empty result list. The returned dictionary compares keys the way <paramref name="records"/>
    /// does when that is a <see cref="Dictionary{TKey,TValue}"/>, <see cref="ConcurrentDictionary{TKey,TValue}"/>,
    /// <see cref="ImmutableDictionary{TKey,TValue}"/> or <see cref="FrozenDictionary{TKey,TValue}"/>,
    /// and ordinally otherwise.
    /// </summary>
    /// <exception cref="ArgumentException">A value in <paramref name="records"/> is null.</exception>
    /// <exception cref="InvalidOperationException">The analyzer contains an async-only recognizer; use the <c>Async</c> overload.</exception>
    public IReadOnlyDictionary<string, IReadOnlyList<RecognizerResult>> Analyze(
        IReadOnlyDictionary<string, string> records,
        string language = "en",
        IReadOnlyList<string>? entities = null,
        double? scoreThreshold = null,
        IReadOnlyList<string>? allowList = null,
        AllowListMatch allowListMatch = AllowListMatch.Exact)
    {
        Validate(records);

        var results = new Dictionary<string, IReadOnlyList<RecognizerResult>>(records.Count, BatchKeys.ComparerOf(records));
        foreach (var (key, value) in records)
        {
            results[key] = string.IsNullOrWhiteSpace(value)
                ? []
                : _analyzer.Analyze(value, language, entities, scoreThreshold, allowList, allowListMatch, KeyContext.From(key));
        }

        return results;
    }

    /// <summary>
    /// Asynchronous counterpart to the list overload of <c>Analyze</c>, with identical results; awaits
    /// async recognizers.
    /// </summary>
    /// <exception cref="ArgumentException">An entry of <paramref name="texts"/> is null.</exception>
    public async ValueTask<IReadOnlyList<IReadOnlyList<RecognizerResult>>> AnalyzeAsync(
        IEnumerable<string> texts,
        string language = "en",
        IReadOnlyList<string>? entities = null,
        double? scoreThreshold = null,
        IReadOnlyList<string>? allowList = null,
        AllowListMatch allowListMatch = AllowListMatch.Exact,
        CancellationToken ct = default)
    {
        var list = Validated(texts);

        var results = new List<IReadOnlyList<RecognizerResult>>(list.Count);
        foreach (var text in list)
        {
            results.Add(string.IsNullOrWhiteSpace(text)
                ? []
                : await _analyzer.AnalyzeAsync(text, language, entities, scoreThreshold, allowList, allowListMatch, ct: ct).ConfigureAwait(false));
        }

        return results;
    }

    /// <summary>
    /// Asynchronous counterpart to the keyed overload of <c>Analyze</c>, with identical results; awaits
    /// async recognizers.
    /// </summary>
    /// <exception cref="ArgumentException">A value in <paramref name="records"/> is null.</exception>
    public async ValueTask<IReadOnlyDictionary<string, IReadOnlyList<RecognizerResult>>> AnalyzeAsync(
        IReadOnlyDictionary<string, string> records,
        string language = "en",
        IReadOnlyList<string>? entities = null,
        double? scoreThreshold = null,
        IReadOnlyList<string>? allowList = null,
        AllowListMatch allowListMatch = AllowListMatch.Exact,
        CancellationToken ct = default)
    {
        Validate(records);

        var results = new Dictionary<string, IReadOnlyList<RecognizerResult>>(records.Count, BatchKeys.ComparerOf(records));
        foreach (var (key, value) in records)
        {
            results[key] = string.IsNullOrWhiteSpace(value)
                ? []
                : await _analyzer.AnalyzeAsync(value, language, entities, scoreThreshold, allowList, allowListMatch, KeyContext.From(key), ct).ConfigureAwait(false);
        }

        return results;
    }

    // the whole batch is checked before the first analysis, so a null never surfaces after work has
    // been done on the records before it
    private static IReadOnlyList<string> Validated(IEnumerable<string> texts)
    {
        ArgumentNullException.ThrowIfNull(texts);

        var list = texts as IReadOnlyList<string> ?? [.. texts];
        for (var i = 0; i < list.Count; i++)
        {
            if (list[i] is null)
            {
                throw new ArgumentException($"texts[{i}] is null.", nameof(texts));
            }
        }

        return list;
    }

    private static void Validate(IReadOnlyDictionary<string, string> records)
    {
        ArgumentNullException.ThrowIfNull(records);

        var position = 0;
        foreach (var (_, value) in records)
        {
            if (value is null)
            {
                throw new ArgumentException(BatchKeys.Describe(nameof(records), position) + " has a null value.", nameof(records));
            }

            position++;
        }
    }
}

/// <summary>Helpers shared by the keyed batch overloads.</summary>
internal static class BatchKeys
{
    /// <summary>
    /// The key comparer of <paramref name="source"/> when its type exposes one, so that a result
    /// keyed like a case-insensitive input can be looked up the same way; ordinal otherwise, which
    /// can never merge two keys the source kept apart.
    /// </summary>
    public static IEqualityComparer<string> ComparerOf<TValue>(IReadOnlyDictionary<string, TValue> source) => source switch
    {
        Dictionary<string, TValue> dictionary => dictionary.Comparer,
        ConcurrentDictionary<string, TValue> concurrent => concurrent.Comparer,
        ImmutableDictionary<string, TValue> immutable => immutable.KeyComparer,
        FrozenDictionary<string, TValue> frozen => frozen.Comparer,
        _ => StringComparer.Ordinal,
    };

    /// <summary>Names a record by its position, since a key may itself be personal data.</summary>
    public static string Describe(string parameter, int position) =>
        $"Entry {position} of {parameter} (in enumeration order)";
}
