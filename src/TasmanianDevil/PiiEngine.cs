using TasmanianDevil.Analyzer;
using TasmanianDevil.Analyzer.Context;
using TasmanianDevil.Anonymizer;
using TasmanianDevil.Anonymizer.Operators;
using TasmanianDevil.Batch;
using TasmanianDevil.Structured;

namespace TasmanianDevil;

/// <summary>
/// A ready-to-use facade over the PII analyzer, anonymizer, deanonymizer, and the structured and
/// batch engines, configured once from a single <see cref="PiiOptions"/>. Use this for direct PII work:
/// free text, reversible de-identification, structured JSON/CSV, and batch. Construct it once and
/// reuse it; the underlying engines build their recognizer registry eagerly and are safe to share
/// across threads.
/// <para>
/// Every operation has a synchronous and an <c>Async</c> form. When the engine contains an async-only
/// recognizer (a remote or Azure detector) the synchronous forms throw
/// <see cref="InvalidOperationException"/> rather than run without it - use the <c>Async</c> forms.
/// </para>
/// </summary>
public sealed class PiiEngine : IDisposable
{
    private readonly PiiOptions _options;
    private readonly AnalyzerEngine _analyzer;
    private readonly AnonymizerEngine _anonymizer;
    private readonly DeanonymizerEngine _deanonymizer;
    private readonly StructuredEngine _structured;
    private readonly BatchAnalyzerEngine _batchAnalyzer;
    private readonly BatchAnonymizerEngine _batchAnonymizer;
    private readonly List<IDisposable> _ownedRecognizers = [];

    /// <summary>Initializes a new instance of the <see cref="PiiEngine"/> class.</summary>
    /// <param name="options">Detection/anonymization configuration. Defaults to all entities, replace operator.</param>
    /// <param name="analyzer">Optional custom analyzer engine. Defaults to the registry built from <paramref name="options"/>.</param>
    /// <param name="anonymizer">Optional custom anonymizer engine.</param>
    /// <param name="extraRecognizers">
    /// Additional recognizers (e.g. an async remote detector) to add to the registry built from
    /// <paramref name="options"/>. Ignored when <paramref name="analyzer"/> is supplied - compose them
    /// into that analyzer's registry instead.
    /// </param>
    public PiiEngine(
        PiiOptions? options = null,
        AnalyzerEngine? analyzer = null,
        AnonymizerEngine? anonymizer = null,
        IEnumerable<EntityRecognizer>? extraRecognizers = null)
    {
        _options = options ?? new PiiOptions();
        _analyzer = analyzer ?? BuildDefaultAnalyzer(_options, extraRecognizers);
        _anonymizer = anonymizer ?? new AnonymizerEngine();
        _deanonymizer = new DeanonymizerEngine();
        _structured = new StructuredEngine(
            _analyzer,
            _anonymizer,
            _options.Language,
            _options.ScoreThreshold,
            _options.Entities,
            _options.AllowList,
            _options.AllowListMatch,
            _options.MergeEntitiesWithSpaces);
        _batchAnalyzer = new BatchAnalyzerEngine(_analyzer);
        _batchAnonymizer = new BatchAnonymizerEngine(_anonymizer);

        // extra recognizers may own unmanaged or pooled resources (an HttpClient behind a remote
        // detector, an ONNX session behind the NER bridge); dispose what was handed to us
        if (analyzer is null && extraRecognizers is not null)
        {
            _ownedRecognizers.AddRange(_analyzer.Registry.Recognizers.OfType<IDisposable>());
        }
    }

    /// <summary>
    /// Disposes any <see cref="IDisposable"/> recognizer passed via <c>extraRecognizers</c> (e.g. a
    /// remote detector owning an <see cref="System.Net.Http.HttpClient"/>, or the ONNX NER bridge).
    /// Recognizers reached through a caller-supplied analyzer are left alone, since that analyzer's
    /// lifetime belongs to the caller.
    /// </summary>
    public void Dispose()
    {
        foreach (var disposable in _ownedRecognizers)
        {
            disposable.Dispose();
        }

        _ownedRecognizers.Clear();
    }

    /// <summary>Creates a <see cref="PiiEngine"/> for the given language and optional country packs.</summary>
    /// <param name="language">Analysis language. Defaults to <c>en</c>.</param>
    /// <param name="countries">Optional country packs to enable (e.g. <c>uk</c>, <c>de</c>).</param>
    public static PiiEngine Create(string language = "en", params string[] countries) =>
        new(new PiiOptions { Language = language, Countries = countries is { Length: > 0 } ? countries : null });

    private static AnalyzerEngine BuildDefaultAnalyzer(PiiOptions options, IEnumerable<EntityRecognizer>? extraRecognizers)
    {
        var registry = PiiRecognizers.CreateRegistry(options.Language, options.Countries);
        if (extraRecognizers is not null)
        {
            foreach (var recognizer in extraRecognizers)
            {
                ArgumentNullException.ThrowIfNull(recognizer, nameof(extraRecognizers));

                // the registry selects recognizers by language, so one registered for another
                // language would be accepted here and then never run
                if (recognizer.SupportedLanguage != options.Language &&
                    recognizer.SupportedLanguage != EntityRecognizer.AnyLanguage)
                {
                    throw new ArgumentException(
                        $"Recognizer '{recognizer.Name}' is registered for language '{recognizer.SupportedLanguage}', but this engine " +
                        $"analyzes '{options.Language}' and would never run it. Create the recognizer for '{options.Language}' " +
                        $"(or for EntityRecognizer.AnyLanguage if it is not language-specific).",
                        nameof(extraRecognizers));
                }

                registry.AddRecognizer(recognizer);
            }
        }

        return new AnalyzerEngine(registry, new LemmaContextAwareEnhancer(contextMatchingMode: options.ContextMatchingMode));
    }

    /// <summary>Detects PII entities in <paramref name="text"/> without transforming it.</summary>
    public IReadOnlyList<RecognizerResult> Analyze(string text) =>
        string.IsNullOrEmpty(text)
            ? []
            : _analyzer.Analyze(text, _options.Language, _options.Entities, _options.ScoreThreshold, _options.AllowList, _options.AllowListMatch);

    /// <summary>
    /// Asynchronously detects PII entities in <paramref name="text"/> without transforming it. Awaits
    /// any async recognizers in the registry (e.g. a remote detector); when none are present this
    /// completes synchronously.
    /// </summary>
    public ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(string text, CancellationToken ct = default) =>
        string.IsNullOrEmpty(text)
            ? new([])
            : _analyzer.AnalyzeAsync(text, _options.Language, _options.Entities, _options.ScoreThreshold, _options.AllowList, _options.AllowListMatch, ct: ct);

    /// <summary>Detects and anonymizes PII in <paramref name="text"/> using the configured operators.</summary>
    public EngineResult Anonymize(string text)
    {
        if (string.IsNullOrEmpty(text))
            return new EngineResult(text ?? string.Empty);

        var results = Analyze(text);
        return _anonymizer.Anonymize(text, results, _options.BuildOperators(), _options.MergeEntitiesWithSpaces);
    }

    /// <summary>Asynchronously detects and anonymizes PII in <paramref name="text"/> using the configured operators.</summary>
    public async ValueTask<EngineResult> AnonymizeAsync(string text, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(text))
            return new EngineResult(text ?? string.Empty);

        var results = await AnalyzeAsync(text, ct).ConfigureAwait(false);
        return _anonymizer.Anonymize(text, results, _options.BuildOperators(), _options.MergeEntitiesWithSpaces);
    }

    /// <summary>
    /// Anonymizes <paramref name="text"/> and returns a <see cref="PiiDeidentificationResult"/> whose
    /// items can be persisted and later passed to <see cref="Reidentify"/> to restore the original
    /// (when the configured operators are reversible, e.g. <c>encrypt</c>).
    /// </summary>
    public PiiDeidentificationResult Deidentify(string text) =>
        PiiDeidentificationResult.FromEngineResult(Anonymize(text));

    /// <summary>Asynchronous counterpart to <see cref="Deidentify"/>.</summary>
    public async ValueTask<PiiDeidentificationResult> DeidentifyAsync(string text, CancellationToken ct = default) =>
        PiiDeidentificationResult.FromEngineResult(await AnonymizeAsync(text, ct).ConfigureAwait(false));

    /// <summary>
    /// Reverses a prior <see cref="Deidentify"/> using the supplied reverse operators (default
    /// <c>decrypt</c>; supply the same key the spans were encrypted with).
    /// </summary>
    public EngineResult Reidentify(
        PiiDeidentificationResult deidentified,
        IReadOnlyDictionary<string, OperatorConfig> reverseOperators)
    {
        ArgumentNullException.ThrowIfNull(deidentified);
        return _deanonymizer.Deanonymize(deidentified.AnonymizedText, deidentified.Items, reverseOperators);
    }

    /// <summary>Redacts PII in the string values of a JSON document. See <see cref="StructuredEngine.AnonymizeJson"/>.</summary>
    public string AnonymizeJson(string json, JsonRedactionScope? scope = null, bool writeIndented = false) =>
        _structured.AnonymizeJson(json, scope, _options.BuildOperators(), writeIndented);

    /// <summary>Asynchronous counterpart to <see cref="AnonymizeJson"/>; awaits async recognizers.</summary>
    public ValueTask<string> AnonymizeJsonAsync(
        string json, JsonRedactionScope? scope = null, bool writeIndented = false, CancellationToken ct = default) =>
        _structured.AnonymizeJsonAsync(json, scope, _options.BuildOperators(), writeIndented, ct);

    /// <summary>Redacts PII in tabular data, cell by cell. See <see cref="StructuredEngine.AnonymizeCsv"/>.</summary>
    /// <remarks>
    /// When <paramref name="csvOptions"/> is supplied but leaves
    /// <see cref="StructuredCsvOptions.Operators"/> unset, the operators configured on this engine's
    /// <see cref="PiiOptions"/> are still used - passing csvOptions to select columns never silently
    /// discards your operator configuration.
    /// </remarks>
    public StructuredCsvResult AnonymizeCsv(
        IReadOnlyList<string> header,
        IEnumerable<IReadOnlyList<string>> rows,
        StructuredCsvOptions? csvOptions = null) =>
        _structured.AnonymizeCsv(header, rows, WithEngineOperators(csvOptions));

    /// <summary>Asynchronous counterpart to <see cref="AnonymizeCsv"/>; awaits async recognizers.</summary>
    public ValueTask<StructuredCsvResult> AnonymizeCsvAsync(
        IReadOnlyList<string> header,
        IEnumerable<IReadOnlyList<string>> rows,
        StructuredCsvOptions? csvOptions = null,
        CancellationToken ct = default) =>
        _structured.AnonymizeCsvAsync(header, rows, WithEngineOperators(csvOptions), ct);

    private StructuredCsvOptions WithEngineOperators(StructuredCsvOptions? csvOptions)
    {
        csvOptions ??= new StructuredCsvOptions();
        return csvOptions.Operators is null
            ? csvOptions with { Operators = _options.BuildOperators() }
            : csvOptions;
    }

    /// <summary>Anonymizes each text in <paramref name="texts"/>, returning one result per input in order.</summary>
    public IReadOnlyList<EngineResult> AnonymizeBatch(IEnumerable<string> texts)
    {
        ArgumentNullException.ThrowIfNull(texts);
        var list = texts as IReadOnlyList<string> ?? texts.ToList();
        var detections = _batchAnalyzer.Analyze(list, _options.Language, _options.Entities, _options.ScoreThreshold, _options.AllowList, _options.AllowListMatch);
        return _batchAnonymizer.Anonymize(list, detections, _options.BuildOperators(), _options.MergeEntitiesWithSpaces);
    }

    /// <summary>Anonymizes each value in <paramref name="records"/>, preserving the keys.</summary>
    public IReadOnlyDictionary<string, EngineResult> AnonymizeBatch(IReadOnlyDictionary<string, string> records)
    {
        ArgumentNullException.ThrowIfNull(records);
        var detections = _batchAnalyzer.Analyze(records, _options.Language, _options.Entities, _options.ScoreThreshold, _options.AllowList, _options.AllowListMatch);
        return _batchAnonymizer.Anonymize(records, detections, _options.BuildOperators(), _options.MergeEntitiesWithSpaces);
    }

    /// <summary>Asynchronous counterpart to the list overload of <c>AnonymizeBatch</c>; awaits async recognizers.</summary>
    public async ValueTask<IReadOnlyList<EngineResult>> AnonymizeBatchAsync(IEnumerable<string> texts, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(texts);
        var list = texts as IReadOnlyList<string> ?? texts.ToList();
        var detections = await _batchAnalyzer
            .AnalyzeAsync(list, _options.Language, _options.Entities, _options.ScoreThreshold, _options.AllowList, _options.AllowListMatch, ct)
            .ConfigureAwait(false);
        return _batchAnonymizer.Anonymize(list, detections, _options.BuildOperators(), _options.MergeEntitiesWithSpaces);
    }

    /// <summary>Asynchronous counterpart to the keyed overload of <c>AnonymizeBatch</c>; awaits async recognizers.</summary>
    public async ValueTask<IReadOnlyDictionary<string, EngineResult>> AnonymizeBatchAsync(
        IReadOnlyDictionary<string, string> records, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(records);
        var detections = await _batchAnalyzer
            .AnalyzeAsync(records, _options.Language, _options.Entities, _options.ScoreThreshold, _options.AllowList, _options.AllowListMatch, ct)
            .ConfigureAwait(false);
        return _batchAnonymizer.Anonymize(records, detections, _options.BuildOperators(), _options.MergeEntitiesWithSpaces);
    }
}
