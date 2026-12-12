using System.Text.RegularExpressions;
using TasmanianDevil.Analyzer.Context;

namespace TasmanianDevil.Analyzer;

/// <summary>How an allow-list entry is interpreted.</summary>
public enum AllowListMatch
{
    /// <summary>Allow only results whose text exactly equals an allow-list entry.</summary>
    Exact,

    /// <summary>Allow results whose text matches any allow-list entry interpreted as a regex.</summary>
    Regex,
}

/// <summary>
/// Orchestrates PII detection: runs recognizers, enhances scores using context, removes duplicates
/// and low-scoring results, and applies allow-lists.
/// <para>
/// A request that could not detect anything by construction is an error rather than an empty result:
/// a language no recognizer serves, an entity type no recognizer for that language produces, a score
/// threshold that is not a number between 0 and 1, or an unusable allow-list entry all throw
/// <see cref="ArgumentException"/>.
/// </para>
/// </summary>
public sealed class AnalyzerEngine
{
    private readonly RecognizerRegistry _registry;
    private readonly IContextAwareEnhancer _contextAwareEnhancer;
    private readonly double _defaultScoreThreshold;

    // the recognizers and entity types a request resolves to; requests overwhelmingly repeat the
    // same language and entity list (once per JSON value or CSV cell), so the last one is kept
    private volatile Selection? _lastSelection;

    // compiled allow-lists, per list instance: building the regex on every call cost more than the
    // analysis of a short value
    private readonly System.Runtime.CompilerServices.ConditionalWeakTable<IReadOnlyList<string>, AllowList> _allowLists = new();

    /// <summary>Initializes a new instance of the <see cref="AnalyzerEngine"/> class.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="defaultScoreThreshold"/> is not a number between 0 and 1.</exception>
    public AnalyzerEngine(
        RecognizerRegistry registry,
        IContextAwareEnhancer? contextAwareEnhancer = null,
        double defaultScoreThreshold = 0)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ValidateThreshold(defaultScoreThreshold, nameof(defaultScoreThreshold));

        _registry = registry;
        _contextAwareEnhancer = contextAwareEnhancer ?? new LemmaContextAwareEnhancer();
        _defaultScoreThreshold = defaultScoreThreshold;
    }

    /// <summary>The recognizer registry backing this engine.</summary>
    public RecognizerRegistry Registry => _registry;

    /// <summary>Detects PII entities in <paramref name="text"/> for the given <paramref name="language"/>.</summary>
    /// <param name="text">The text to analyze.</param>
    /// <param name="language">The language of the text; selects the recognizers (see <see cref="RecognizerRegistry.GetRecognizers"/>).</param>
    /// <param name="entities">Entity types to detect, or null or empty for every supported one. Only these are returned.</param>
    /// <param name="scoreThreshold">Minimum score of a returned result (0 to 1); null uses the engine's default.</param>
    /// <param name="allowList">Values exempt from detection.</param>
    /// <param name="allowListMatch">How <paramref name="allowList"/> entries are interpreted.</param>
    /// <param name="context">Additional context words that apply to the whole text (a field name, a column header).</param>
    /// <exception cref="ArgumentException">
    /// No recognizer serves <paramref name="language"/>, an entry of <paramref name="entities"/> is not
    /// an entity type any recognizer for that language produces, <paramref name="scoreThreshold"/> is
    /// out of range, or an <paramref name="allowList"/> entry is null, empty or not a valid regex.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// A selected recognizer is async-only (<see cref="EntityRecognizer.RequiresAsync"/>). Running
    /// without it would silently skip whatever it detects, so use <see cref="AnalyzeAsync"/> instead.
    /// </exception>
    /// <exception cref="RecognizerTimeoutException">A recognizer pattern exceeded its match timeout.</exception>
    public IReadOnlyList<RecognizerResult> Analyze(
        string text,
        string language = "en",
        IReadOnlyList<string>? entities = null,
        double? scoreThreshold = null,
        IReadOnlyList<string>? allowList = null,
        AllowListMatch allowListMatch = AllowListMatch.Exact,
        IReadOnlyList<string>? context = null)
    {
        ArgumentNullException.ThrowIfNull(text);

        var selection = Select(language, entities);
        var threshold = EffectiveThreshold(scoreThreshold);
        var allowed = GetAllowList(allowList, allowListMatch);

        foreach (var recognizer in selection.Recognizers)
        {
            if (recognizer.RequiresAsync)
            {
                throw new InvalidOperationException(
                    $"Recognizer '{recognizer.Name}' only produces results asynchronously, so a synchronous " +
                    "analysis would silently skip its detections. Use the async API (AnalyzeAsync, " +
                    "AnonymizeAsync, AnonymizeJsonAsync, AnonymizeCsvAsync, AnonymizeBatchAsync) instead.");
            }
        }

        var results = new List<RecognizerResult>();
        foreach (var recognizer in selection.Recognizers)
        {
            Collect(recognizer.Analyze(text, selection.Entities), recognizer, selection, results);
        }

        return PostProcess(text, results, selection.Recognizers, threshold, allowed, context);
    }

    /// <summary>
    /// Asynchronously detects PII entities in <paramref name="text"/>, awaiting each recognizer in turn
    /// (sequentially). Synchronous recognizers resolve their <see cref="EntityRecognizer.AnalyzeAsync"/>
    /// call synchronously, so mixing sync and async recognizers in one registry costs nothing extra for
    /// the sync ones. Parameters and argument validation are those of <see cref="Analyze"/>.
    /// </summary>
    /// <exception cref="ArgumentException">See <see cref="Analyze"/>.</exception>
    /// <exception cref="RecognizerTimeoutException">A recognizer pattern exceeded its match timeout.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was cancelled.</exception>
    public ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(
        string text,
        string language = "en",
        IReadOnlyList<string>? entities = null,
        double? scoreThreshold = null,
        IReadOnlyList<string>? allowList = null,
        AllowListMatch allowListMatch = AllowListMatch.Exact,
        IReadOnlyList<string>? context = null,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(text);

        // argument errors surface here, on the call, not on the await
        var selection = Select(language, entities);
        var threshold = EffectiveThreshold(scoreThreshold);
        var allowed = GetAllowList(allowList, allowListMatch);

        return Run();

        async ValueTask<IReadOnlyList<RecognizerResult>> Run()
        {
            var results = new List<RecognizerResult>();
            foreach (var recognizer in selection.Recognizers)
            {
                ct.ThrowIfCancellationRequested();
                Collect(await recognizer.AnalyzeAsync(text, selection.Entities, ct).ConfigureAwait(false), recognizer, selection, results);
            }

            ct.ThrowIfCancellationRequested();
            return PostProcess(text, results, selection.Recognizers, threshold, allowed, context);
        }
    }

    /// <summary>
    /// Checks the arguments of an analysis request without analyzing anything, so a component that
    /// will issue the same request many times can fail when it is configured.
    /// </summary>
    internal void ValidateRequest(
        string language,
        IReadOnlyList<string>? entities,
        double? scoreThreshold,
        IReadOnlyList<string>? allowList,
        AllowListMatch allowListMatch)
    {
        Select(language, entities);
        EffectiveThreshold(scoreThreshold);
        GetAllowList(allowList, allowListMatch);
    }

    private Selection Select(string language, IReadOnlyList<string>? entities)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(language);

        var last = _lastSelection;
        if (last is not null && last.Matches(_registry.Version, language, entities))
        {
            return last;
        }

        var forLanguage = _registry.GetRecognizers(language);
        if (forLanguage.Count == 0 && _registry.Recognizers.Count > 0)
        {
            var known = _registry.Recognizers.Select(r => r.SupportedLanguage).Distinct(StringComparer.OrdinalIgnoreCase);
            throw new ArgumentException(
                $"No recognizer is registered for language '{language}' (registered: {string.Join(", ", known)}), so nothing would be detected.",
                nameof(language));
        }

        var supported = forLanguage.SelectMany(r => r.SupportedEntities).Distinct(StringComparer.Ordinal).ToList();

        Selection selection;
        if (entities is null || entities.Count == 0)
        {
            selection = new Selection(_registry.Version, language, null, forLanguage, supported, null);
        }
        else
        {
            var unknown = entities.Where(e => e is null || !supported.Contains(e, StringComparer.Ordinal)).ToList();
            if (unknown.Count > 0)
            {
                throw new ArgumentException(
                    $"No recognizer for language '{language}' detects: {string.Join(", ", unknown.Select(e => e ?? "(null)"))}. " +
                    "Entity types are case-sensitive (see PiiEntities); a requested type that nothing detects would silently never be redacted.",
                    nameof(entities));
            }

            var requested = new HashSet<string>(entities, StringComparer.Ordinal);
            selection = new Selection(
                _registry.Version,
                language,
                [.. entities],
                _registry.GetRecognizers(language, entities),
                [.. entities],
                requested);
        }

        _lastSelection = selection;
        return selection;
    }

    private static void Collect(
        IReadOnlyList<RecognizerResult> current,
        EntityRecognizer recognizer,
        Selection selection,
        List<RecognizerResult> results)
    {
        if (current is null || current.Count == 0)
        {
            return;
        }

        foreach (var result in current)
        {
            // a recognizer for several entity types may report one that was not asked for
            if (selection.Requested is not null && !selection.Requested.Contains(result.EntityType))
            {
                continue;
            }

            result.RecognitionMetadata ??= new Dictionary<string, object>();
            result.RecognitionMetadata.TryAdd(RecognizerResult.RecognizerIdentifierKey, recognizer.Id);
            result.RecognitionMetadata.TryAdd(RecognizerResult.RecognizerNameKey, recognizer.Name);
            results.Add(result);
        }
    }

    private double EffectiveThreshold(double? scoreThreshold)
    {
        if (scoreThreshold is not { } threshold)
        {
            return _defaultScoreThreshold;
        }

        ValidateThreshold(threshold, nameof(scoreThreshold));
        return threshold;
    }

    // NaN compares false with everything, so "score >= NaN" would drop every detection; a threshold
    // above 1 does the same. Both are configuration mistakes, not a request to detect nothing.
    internal static void ValidateThreshold(double threshold, string parameterName)
    {
        if (!(threshold >= EntityRecognizer.MinScore && threshold <= EntityRecognizer.MaxScore))
        {
            throw new ArgumentOutOfRangeException(parameterName, "A score threshold must be between 0 and 1.");
        }
    }

    private List<RecognizerResult> PostProcess(
        string text,
        List<RecognizerResult> results,
        IReadOnlyList<EntityRecognizer> recognizers,
        double threshold,
        AllowList? allowList,
        IReadOnlyList<string>? context)
    {
        var enhanced = _contextAwareEnhancer.EnhanceUsingContext(text, results, recognizers, context).ToList();

        var deduped = EntityRecognizer.RemoveDuplicates(enhanced);
        var thresholded = deduped.Where(r => r.Score >= threshold).ToList();

        return allowList is null ? thresholded : RemoveAllowList(thresholded, allowList, text);
    }

    private static List<RecognizerResult> RemoveAllowList(List<RecognizerResult> results, AllowList allowList, string text)
    {
        var allowed = new List<(int Start, int End)>();
        var kept = new List<RecognizerResult>(results.Count);

        foreach (var result in results)
        {
            if (allowList.IsAllowed(text[result.Start..result.End]))
            {
                allowed.Add((result.Start, result.End));
            }
            else
            {
                kept.Add(result);
            }
        }

        if (allowed.Count == 0)
        {
            return kept;
        }

        // an allow-listed value must be exempt as a whole: recognizers routinely detect a narrower
        // entity inside a wider one (the URL "acme.com" inside the address "support@acme.com"), and
        // matching only each span's own text would redact part of a value the caller exempted.
        // Sorted by start with a running maximum of the ends, "is this span inside an allowed one"
        // is one binary search instead of a scan of every allowed span.
        allowed.Sort();
        var furthestEnd = new int[allowed.Count];
        var furthest = 0;
        for (var i = 0; i < allowed.Count; i++)
        {
            furthest = Math.Max(furthest, allowed[i].End);
            furthestEnd[i] = furthest;
        }

        return kept.Where(r => !Covered(r)).ToList();

        bool Covered(RecognizerResult result)
        {
            // last allowed span starting at or before the result
            var lo = 0;
            var hi = allowed.Count;
            while (lo < hi)
            {
                var mid = (lo + hi) >>> 1;
                if (allowed[mid].Start <= result.Start)
                {
                    lo = mid + 1;
                }
                else
                {
                    hi = mid;
                }
            }

            return lo > 0 && furthestEnd[lo - 1] >= result.End;
        }
    }

    private AllowList? GetAllowList(IReadOnlyList<string>? entries, AllowListMatch match)
    {
        if (!Enum.IsDefined(match))
        {
            throw new ArgumentOutOfRangeException(nameof(match));
        }

        if (entries is null || entries.Count == 0)
        {
            return null;
        }

        if (_allowLists.TryGetValue(entries, out var cached) && cached.IsFor(entries, match))
        {
            return cached;
        }

        var built = AllowList.Build(entries, match);
        _allowLists.AddOrUpdate(entries, built);
        return built;
    }

    private sealed class Selection(
        int version,
        string language,
        string[]? requestedEntities,
        IReadOnlyList<EntityRecognizer> recognizers,
        IReadOnlyList<string> entities,
        HashSet<string>? requested)
    {
        /// <summary>The recognizers to run.</summary>
        public IReadOnlyList<EntityRecognizer> Recognizers { get; } = recognizers;

        /// <summary>The entity types handed to each recognizer.</summary>
        public IReadOnlyList<string> Entities { get; } = entities;

        /// <summary>The entity types the caller restricted the request to, or null for all.</summary>
        public HashSet<string>? Requested { get; } = requested;

        public bool Matches(int registryVersion, string forLanguage, IReadOnlyList<string>? forEntities)
        {
            if (registryVersion != version || !string.Equals(forLanguage, language, StringComparison.Ordinal))
            {
                return false;
            }

            if (forEntities is null || forEntities.Count == 0)
            {
                return requestedEntities is null;
            }

            // compared by content: the caller may reuse and change one list instance
            if (requestedEntities is null || requestedEntities.Length != forEntities.Count)
            {
                return false;
            }

            for (var i = 0; i < requestedEntities.Length; i++)
            {
                if (!string.Equals(requestedEntities[i], forEntities[i], StringComparison.Ordinal))
                {
                    return false;
                }
            }

            return true;
        }
    }

    private sealed class AllowList
    {
        private readonly string[] _entries;
        private readonly AllowListMatch _match;
        private readonly HashSet<string>? _exact;
        private readonly Regex? _regex;

        private AllowList(string[] entries, AllowListMatch match, HashSet<string>? exact, Regex? regex)
        {
            _entries = entries;
            _match = match;
            _exact = exact;
            _regex = regex;
        }

        public static AllowList Build(IReadOnlyList<string> allowList, AllowListMatch match)
        {
            var copy = new string[allowList.Count];
            for (var i = 0; i < copy.Length; i++)
            {
                // an empty entry matches every value as a regex and no value as an exact term;
                // either way it is not what the caller meant. Entries are never echoed: an
                // allow-list holds the very names and numbers a caller wants left alone.
                if (string.IsNullOrEmpty(allowList[i]))
                {
                    throw new ArgumentException($"Allow-list entry {i} is null or empty.", nameof(allowList));
                }

                copy[i] = allowList[i];
            }

            if (match != AllowListMatch.Regex)
            {
                return new AllowList(copy, match, new HashSet<string>(copy, StringComparer.Ordinal), null);
            }

            for (var i = 0; i < copy.Length; i++)
            {
                try
                {
                    _ = new Regex(copy[i], RegexOptions.None, PatternRecognizer.DefaultTimeout);
                }
                catch (ArgumentException)
                {
                    throw new ArgumentException($"Allow-list entry {i} is not a valid regular expression.", nameof(allowList));
                }
            }

            // each entry in a group of its own, so one entry's alternation or inline options cannot
            // leak into the next
            var regex = new Regex(
                string.Join("|", copy.Select(entry => $"(?:{entry})")),
                PatternRecognizer.DefaultRegexOptions,
                PatternRecognizer.DefaultTimeout);

            return new AllowList(copy, match, null, regex);
        }

        // the caller may reuse one list instance and change its content between calls
        public bool IsFor(IReadOnlyList<string> entries, AllowListMatch match)
        {
            if (match != _match || entries.Count != _entries.Length)
            {
                return false;
            }

            for (var i = 0; i < _entries.Length; i++)
            {
                if (!string.Equals(entries[i], _entries[i], StringComparison.Ordinal))
                {
                    return false;
                }
            }

            return true;
        }

        public bool IsAllowed(string value)
        {
            if (_exact is not null)
            {
                return _exact.Contains(value);
            }

            try
            {
                return _regex!.IsMatch(value);
            }
            catch (RegexMatchTimeoutException)
            {
                // cannot confirm the term is exempt, so keep the detection (fail safe: redact)
                return false;
            }
        }
    }
}
