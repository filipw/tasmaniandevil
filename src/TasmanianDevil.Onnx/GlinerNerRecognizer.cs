using Kyoto;
using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Onnx;

/// <summary>
/// Offline, multilingual named-entity recognizer that detects the span entity types regex cannot
/// catch - <c>PERSON</c>, <c>LOCATION</c>, <c>ORGANIZATION</c>, <c>DATE_TIME</c> - and feeds them into
/// the analyzer as ordinary <see cref="RecognizerResult"/>s, so overlap resolution and anonymization
/// treat them uniformly with the regex/checksum entities.
/// <para>
/// Wraps a zero-shot span NER model (mDeBERTa-v3 backbone, label-conditioned span scoring) via a
/// pooled <see cref="GlinerModelSession"/>. The model carries its own confidence, so this recognizer
/// declares no surface-form context words and no country code. The model must be downloaded
/// separately: in the <see href="https://github.com/filipw/kyoto">Kyoto</see> repository run
/// <c>./bootstrap-models.sh gliner</c>, which fetches the three files and writes the
/// <c>KYOTO_GLINER_*</c> paths to <c>models/env.sh</c>.
/// </para>
/// <para>
/// By default the recognizer is registered for every analysis language
/// (<see cref="EntityRecognizer.AnyLanguage"/>). Long text is analyzed by the session in overlapping
/// windows, so an entity is not lost where the text is split. Known limits of the model and its word
/// splitter: text written without spaces between words (Chinese, Japanese, Thai) is not segmented and
/// is detected poorly; an entity longer than twelve words is reported in pieces; and inference is slow
/// (roughly two thousand characters per second on a laptop CPU), so very large inputs take minutes.
/// </para>
/// <para>
/// Ownership: the recognizer acquires its own handle on the pooled session and releases it in
/// <see cref="Dispose"/>; the model itself stays loaded for as long as any other recognizer uses it.
/// <see cref="Dispose"/> may be called any number of times; using a disposed recognizer throws
/// <see cref="ObjectDisposedException"/>.
/// </para>
/// </summary>
public sealed class GlinerNerRecognizer : EntityRecognizer, IDisposable
{
    private readonly GlinerModelSession? _session;
    private readonly bool _ownsSession;
    private readonly Func<string, IReadOnlyList<string>, CancellationToken, IReadOnlyList<NerSpan>> _predict;
    private readonly GlinerNerOptions _options;
    private readonly string _modelName;
    private int _disposed;

    // reverse map: TasmanianDevil entity type -> every model prompt label mapped to it. A list, not
    // a single label: mapping several labels onto one entity type (e.g. person + individual ->
    // PERSON) is legitimate, and keeping only the last would silently drop the others from the prompt.
    private readonly Dictionary<string, List<string>> _entityToLabel;

    // forward map: model prompt label -> TasmanianDevil entity type (e.g. person -> PERSON)
    private readonly Dictionary<string, string> _labelToEntity;

    /// <summary>
    /// Creates a new NER recognizer. Loads (or reuses a pooled) ONNX session, the mDeBERTa
    /// SentencePiece tokenizer, and the model <c>config.json</c> from the paths in
    /// <paramref name="options"/>.
    /// </summary>
    /// <param name="options">Model paths, threshold, span width, and the label map.</param>
    /// <param name="supportedLanguage">Analysis language this recognizer is registered for. The model
    /// is multilingual, so the default is <see cref="EntityRecognizer.AnyLanguage"/>: the recognizer
    /// runs whatever language the engine analyzes. Pass a language code to restrict it to one.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="options"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">Thrown when a required path is missing or an option is invalid.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when a numeric option is out of range.</exception>
    /// <exception cref="FileNotFoundException">Thrown when a configured file does not exist.</exception>
    public GlinerNerRecognizer(GlinerNerOptions options, string supportedLanguage = AnyLanguage)
        : base(BuildSupportedEntities(options, supportedLanguage), name: "GlinerNerRecognizer", supportedLanguage: supportedLanguage, context: null, countryCode: null)
    {
        var modelPath = OnnxFileValidation.RequireFile(options.ModelPath, nameof(options.ModelPath), "NER ONNX model");
        var tokenizerPath = OnnxFileValidation.RequireFile(options.TokenizerPath, nameof(options.TokenizerPath), "mDeBERTa SentencePiece tokenizer");
        var configPath = OnnxFileValidation.RequireFile(options.ConfigPath, nameof(options.ConfigPath), "NER config.json");

        ValidateOptions(options);

        _options = options;
        _modelName = ModelNameOf(options);
        BuildLabelMaps(options, out _labelToEntity, out _entityToLabel);

        // acquired last, so nothing above can throw and strand a handle; this handle is ours to release
        _session = GlinerModelSession.Acquire(modelPath, tokenizerPath, configPath, options.MaxTokenLength, options.MaxSpanWidth, options.MaxChunkChars);
        _ownsSession = true;
        _predict = PredictWithSession;
    }

    /// <summary>
    /// Internal constructor for testing - accepts a pre-built session.
    /// <para>
    /// Contract: <paramref name="session"/> must be non-null before any call to
    /// <see cref="Analyze"/> that reaches the model. Tests may pass <c>null</c> only to exercise the
    /// metadata surface (supported entities, country code, context) or the early-exit paths in
    /// <see cref="Analyze"/> (empty/whitespace text, no requested entity supported), which never touch
    /// the session.
    /// </para>
    /// <para>
    /// The <paramref name="session"/> stays the caller's: the recognizer did not acquire it and does
    /// not dispose it.
    /// </para>
    /// </summary>
    internal GlinerNerRecognizer(GlinerModelSession session, GlinerNerOptions options, string supportedLanguage = AnyLanguage)
        : base(BuildSupportedEntities(options, supportedLanguage), name: "GlinerNerRecognizer", supportedLanguage: supportedLanguage, context: null, countryCode: null)
    {
        ValidateOptions(options);
        _session = session;
        _predict = PredictWithSession;
        _options = options;
        _modelName = ModelNameOf(options);
        BuildLabelMaps(options, out _labelToEntity, out _entityToLabel);
    }

    /// <summary>
    /// Internal constructor for testing - inference is replaced by <paramref name="predict"/>, which
    /// receives the text, the prompt labels and the caller's cancellation token.
    /// </summary>
    internal GlinerNerRecognizer(
        Func<string, IReadOnlyList<string>, CancellationToken, IReadOnlyList<NerSpan>> predict,
        GlinerNerOptions options,
        string supportedLanguage = AnyLanguage)
        : base(BuildSupportedEntities(options, supportedLanguage), name: "GlinerNerRecognizer", supportedLanguage: supportedLanguage, context: null, countryCode: null)
    {
        ValidateOptions(options);
        _predict = predict;
        _options = options;
        _modelName = ModelNameOf(options);
        BuildLabelMaps(options, out _labelToEntity, out _entityToLabel);
    }

    // the model is whatever file the caller configured, so results are labelled with that file's
    // name rather than with the name of one particular export
    private static string ModelNameOf(GlinerNerOptions options) =>
        Path.GetFileNameWithoutExtension(options.ModelPath) is { Length: > 0 } name ? name : "gliner";

    private static List<string> BuildSupportedEntities(GlinerNerOptions options, string supportedLanguage)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(supportedLanguage);
        if (options.EntityLabelMap is not { Count: > 0 })
        {
            throw new ArgumentException("EntityLabelMap must map at least one model label to an entity type.", nameof(options));
        }

        return options.EntityLabelMap.Values.Distinct(StringComparer.Ordinal).ToList();
    }

    private IReadOnlyList<NerSpan> PredictWithSession(string text, IReadOnlyList<string> labels, CancellationToken ct) =>
        _session!.Predict(text, labels, _options.NerThreshold, _options.FlatNer, ct);

    // every one of these used to be accepted and then either suppressed all detections without a
    // word (a NaN threshold), shredded the text into one-word chunks, or failed on the first Analyze
    private static void ValidateOptions(GlinerNerOptions options)
    {
        if (float.IsNaN(options.NerThreshold) || options.NerThreshold is < 0f or > 1f)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "NerThreshold must be between 0.0 and 1.0.");
        }

        if (options.MaxTokenLength < GlinerNerOptions.MinTokenLength)
        {
            throw new ArgumentOutOfRangeException(nameof(options), $"MaxTokenLength must be at least {GlinerNerOptions.MinTokenLength}.");
        }

        if (options.MaxChunkChars < GlinerNerOptions.MinChunkChars)
        {
            throw new ArgumentOutOfRangeException(nameof(options), $"MaxChunkChars must be at least {GlinerNerOptions.MinChunkChars}.");
        }

        if (options.MaxSpanWidth < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxSpanWidth must be at least 1.");
        }

        foreach (var (label, entity) in options.EntityLabelMap)
        {
            if (string.IsNullOrWhiteSpace(label) || string.IsNullOrWhiteSpace(entity))
            {
                throw new ArgumentException("EntityLabelMap must not contain an empty label or entity type.", nameof(options));
            }
        }
    }

    // build the forward (label -> entity) and reverse (entity -> label) maps from the options.
    private static void BuildLabelMaps(
        GlinerNerOptions options,
        out Dictionary<string, string> labelToEntity,
        out Dictionary<string, List<string>> entityToLabel)
    {
        labelToEntity = new Dictionary<string, string>(StringComparer.Ordinal);
        entityToLabel = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var (label, entity) in options.EntityLabelMap)
        {
            labelToEntity[label] = entity;
            if (!entityToLabel.TryGetValue(entity, out var labels))
            {
                labels = [];
                entityToLabel[entity] = labels;
            }

            labels.Add(label);
        }
    }

    /// <inheritdoc />
    /// <exception cref="ObjectDisposedException">The recognizer has been disposed.</exception>
    /// <exception cref="InvalidOperationException">
    /// The model session returned a span that is not a range of <paramref name="text"/>, that cuts a
    /// surrogate pair in half, or that has no score.
    /// </exception>
    public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities) =>
        AnalyzeCore(text, entities, CancellationToken.None);

    /// <inheritdoc />
    /// <remarks>
    /// Inference itself is synchronous and runs on the calling thread;
    /// <paramref name="ct"/> is observed between the forward passes of a long text.
    /// </remarks>
    public override ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(
        string text, IReadOnlyList<string> entities, CancellationToken ct = default) =>
        new(AnalyzeCore(text, entities, ct));

    private List<RecognizerResult> AnalyzeCore(string text, IReadOnlyList<string> entities, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (string.IsNullOrWhiteSpace(text))
            return [];

        // only prompt the model for labels whose mapped entity type the engine actually requested
        var requested = entities is { Count: > 0 } ? new HashSet<string>(entities, StringComparer.Ordinal) : null;
        var activeLabels = new List<string>();
        foreach (var entity in SupportedEntities)
        {
            if (requested is null || requested.Contains(entity))
                activeLabels.AddRange(_entityToLabel[entity]);
        }

        if (activeLabels.Count == 0)
            return [];

        ct.ThrowIfCancellationRequested();

        var results = new List<RecognizerResult>();
        foreach (var span in _predict(text, activeLabels, ct))
        {
            if (!_labelToEntity.TryGetValue(span.Label, out var entityType))
                continue;

            // same rule the remote detectors apply: a span that is not a range of the analyzed
            // text, that cuts a surrogate pair in half or that has no score cannot be a detection in
            // this text. It means the offsets are wrong, and dropping it would hide what the model
            // found, so the analysis fails instead
            if (span.CharStart < 0 || span.CharEnd > text.Length || span.CharStart >= span.CharEnd
                || SplitsSurrogatePair(text, span.CharStart) || SplitsSurrogatePair(text, span.CharEnd)
                || float.IsNaN(span.Score))
            {
                throw new InvalidOperationException(
                    "The NER model session returned a span that does not fit the analyzed text, cuts a surrogate pair in half or has no score; refusing to treat the text as analyzed.");
            }

            results.Add(new RecognizerResult(
                entityType,
                span.CharStart,
                span.CharEnd,
                Math.Clamp(span.Score, MinScore, MaxScore),
                new Dictionary<string, object>
                {
                    [RecognizerResult.RecognizerNameKey] = Name,
                    [RecognizerResult.RecognizerIdentifierKey] = Id,
                    ["model"] = _modelName,
                    ["modelLabel"] = span.Label,
                }));
        }

        return results;
    }

    // whether index lies between the two halves of a surrogate pair
    private static bool SplitsSurrogatePair(string text, int index) =>
        index > 0 && index < text.Length && char.IsLowSurrogate(text[index]) && char.IsHighSurrogate(text[index - 1]);

    /// <summary>
    /// Releases this recognizer's handle on the pooled ONNX inference session. Safe to call more than
    /// once (for example through both a <c>using</c> and a <see cref="PiiEngine"/> that disposes it):
    /// the model stays loaded for as long as another recognizer still uses it.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && _ownsSession)
        {
            _session?.Dispose();
        }
    }
}
