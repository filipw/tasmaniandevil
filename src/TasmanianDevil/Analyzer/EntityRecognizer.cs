namespace TasmanianDevil.Analyzer;

/// <summary>
/// Base class for all PII recognizers. A recognizer detects one or more entity types in text and
/// returns <see cref="RecognizerResult"/>s.
/// </summary>
public abstract class EntityRecognizer
{
    /// <summary>Minimum possible confidence score.</summary>
    public const double MinScore = 0;

    /// <summary>Maximum possible confidence score.</summary>
    public const double MaxScore = 1.0;

    /// <summary>
    /// The <see cref="SupportedLanguage"/> of a recognizer that applies to every analysis language.
    /// </summary>
    public const string AnyLanguage = "*";

    private static int _idCounter;

    /// <summary>Initializes a new instance of the <see cref="EntityRecognizer"/> class.</summary>
    /// <exception cref="ArgumentException">
    /// No entity type is given, an entity type or context word is null or empty, or the language is empty.
    /// </exception>
    protected EntityRecognizer(
        IReadOnlyList<string> supportedEntities,
        string? name = null,
        string supportedLanguage = "en",
        IReadOnlyList<string>? context = null,
        string? countryCode = null)
    {
        ArgumentNullException.ThrowIfNull(supportedEntities);
        if (supportedEntities.Count == 0 || supportedEntities.Any(string.IsNullOrWhiteSpace))
        {
            throw new ArgumentException("A recognizer needs at least one entity type, and none may be empty.", nameof(supportedEntities));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(supportedLanguage);
        if (context is not null && context.Any(string.IsNullOrWhiteSpace))
        {
            throw new ArgumentException("A context word must not be null or empty.", nameof(context));
        }

        SupportedEntities = supportedEntities;
        SupportedLanguage = supportedLanguage;
        Name = name ?? GetType().Name;
        Context = context;
        CountryCode = countryCode;
        Id = $"{Name}_{Interlocked.Increment(ref _idCounter)}";
    }

    /// <summary>The entity types this recognizer can detect.</summary>
    public IReadOnlyList<string> SupportedEntities { get; }

    /// <summary>
    /// The language this recognizer supports, or <see cref="AnyLanguage"/> for a recognizer that is
    /// not tied to one (a multilingual model) and runs whatever language is being analyzed.
    /// </summary>
    public string SupportedLanguage { get; }

    /// <summary>The recognizer's display name.</summary>
    public string Name { get; }

    /// <summary>A process-unique identifier for this recognizer instance.</summary>
    public string Id { get; }

    /// <summary>Context words that, when found near a match, boost its confidence.</summary>
    public IReadOnlyList<string>? Context { get; }

    /// <summary>
    /// ISO 3166-1 alpha-2 country code (lowercase) for a country-specific recognizer, or <c>null</c>
    /// for a generic recognizer.
    /// </summary>
    public string? CountryCode { get; }

    /// <summary>Analyzes <paramref name="text"/> for the requested <paramref name="entities"/>.</summary>
    public abstract IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities);

    /// <summary>
    /// When <c>true</c>, this recognizer only produces results via <see cref="AnalyzeAsync"/> (e.g. it
    /// calls a remote service) and its synchronous <see cref="Analyze"/> returns nothing. The
    /// synchronous <see cref="AnalyzerEngine.Analyze"/> therefore refuses to run when such a recognizer
    /// is selected - silently skipping it would leave whatever it detects un-redacted - and callers
    /// must use <see cref="AnalyzerEngine.AnalyzeAsync"/> instead.
    /// </summary>
    public virtual bool RequiresAsync => false;

    /// <summary>
    /// Asynchronously analyzes <paramref name="text"/> for the requested <paramref name="entities"/>.
    /// The default implementation wraps <see cref="Analyze"/>, so purely synchronous recognizers need
    /// no override; recognizers that call out (e.g. a remote HTTP detector) override this instead and
    /// set <see cref="RequiresAsync"/> to <c>true</c>.
    /// </summary>
    public virtual ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(
        string text, IReadOnlyList<string> entities, CancellationToken ct = default) =>
        new(Analyze(text, entities));

    /// <summary>
    /// Removes duplicate and contained results, keeping the highest-scoring non-contained spans: a
    /// result is dropped when a result of the same entity type with an equal or higher score already
    /// covers its whole span.
    /// </summary>
    public static List<RecognizerResult> RemoveDuplicates(IEnumerable<RecognizerResult> results)
    {
        // sort by descending score, then start, then descending span length
        var sorted = results
            .Where(r => r.Score != 0)
            .OrderByDescending(r => r.Score)
            .ThenBy(r => r.Start)
            .ThenByDescending(r => r.End - r.Start)
            .ToList();

        // per entity type, the kept spans that no other kept span contains, ordered by start. Their
        // ends are then strictly increasing too, so "is this span covered by a kept one" is a single
        // binary search rather than a scan of everything kept so far.
        var frontiers = new Dictionary<string, List<(int Start, int End)>>(StringComparer.Ordinal);
        var filtered = new List<RecognizerResult>(sorted.Count);

        foreach (var result in sorted)
        {
            if (!frontiers.TryGetValue(result.EntityType, out var frontier))
            {
                frontier = [];
                frontiers[result.EntityType] = frontier;
            }

            // index of the first kept span starting after this one; the span just before it is the
            // only candidate that can contain this result
            var after = UpperBoundByStart(frontier, result.Start);
            if (after > 0 && frontier[after - 1].End >= result.End)
            {
                continue;
            }

            // this result is kept: evict the frontier spans it contains, then take their place
            var first = after;
            if (first > 0 && frontier[first - 1].Start == result.Start)
            {
                first--;
            }

            var last = first;
            while (last < frontier.Count && frontier[last].End <= result.End)
            {
                last++;
            }

            frontier.RemoveRange(first, last - first);
            frontier.Insert(first, (result.Start, result.End));
            filtered.Add(result);
        }

        return filtered;
    }

    private static int UpperBoundByStart(List<(int Start, int End)> spans, int start)
    {
        var lo = 0;
        var hi = spans.Count;
        while (lo < hi)
        {
            var mid = (lo + hi) >>> 1;
            if (spans[mid].Start <= start)
            {
                lo = mid + 1;
            }
            else
            {
                hi = mid;
            }
        }

        return lo;
    }

    /// <summary>Applies the given search/replace pairs to <paramref name="text"/> in order.</summary>
    public static string SanitizeValue(string text, IReadOnlyList<(string Search, string Replacement)> replacementPairs)
    {
        foreach (var (search, replacement) in replacementPairs)
        {
            text = text.Replace(search, replacement, StringComparison.Ordinal);
        }

        return text;
    }
}
