using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Azure;

/// <summary>
/// An <see cref="EntityRecognizer"/> that delegates detection to Azure AI Language via
/// <see cref="AzurePiiClient"/>. Purely async: <see cref="Analyze"/> returns no results and
/// <see cref="RequiresAsync"/> is <c>true</c>, so the synchronous <c>AnalyzerEngine.Analyze</c> refuses
/// to run with this recognizer selected; only <see cref="AnalyzeAsync"/> (via
/// <c>AnalyzerEngine.AnalyzeAsync</c>) calls out to Azure.
/// </summary>
/// <remarks>
/// <para>
/// Fails closed by default: if Azure cannot be reached, rejects the request, times out or answers
/// with anything but a complete result, <see cref="AnalyzeAsync"/> throws, so a failed detection can
/// never be mistaken for "no PII found". <see cref="AzurePiiOptions.FailOpen"/> is an explicit opt-in
/// that swallows transient failures only (timeouts, 429/5xx after retries, network errors).
/// </para>
/// <para>
/// Ownership: a recognizer created from options alone creates its own <see cref="AzurePiiClient"/>
/// and disposes it; a recognizer handed a client never disposes that client, so one client can serve
/// several recognizers and is disposed by whoever created it. <see cref="Dispose"/> may be called any
/// number of times; using a disposed recognizer throws <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class AzurePiiRecognizer : EntityRecognizer, IDisposable
{
    private readonly AzurePiiClient _client;
    private readonly AzurePiiOptions _options;
    private readonly bool _ownsClient;
    private int _disposed;

    /// <summary>
    /// Initializes a new instance of the <see cref="AzurePiiRecognizer"/> class that creates its own
    /// <see cref="AzurePiiClient"/> from <paramref name="options"/> and disposes it in
    /// <see cref="Dispose"/>.
    /// </summary>
    /// <param name="options">Recognizer and transport configuration.</param>
    /// <param name="name">Optional display name. Defaults to the type name.</param>
    /// <param name="supportedLanguage">
    /// The analysis language this recognizer is registered for and sends to Azure. Defaults to
    /// <see cref="AzurePiiOptions.SupportedLanguage"/>.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">An option is missing or invalid.</exception>
    /// <exception cref="ArgumentOutOfRangeException">A numeric option (timeout, confidence threshold) is out of range.</exception>
    public AzurePiiRecognizer(AzurePiiOptions options, string? name = null, string? supportedLanguage = null)
        : this(CreateOwnedClient(options, supportedLanguage), options, name, supportedLanguage, ownsClient: true)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="AzurePiiRecognizer"/> class over an existing
    /// client. The <paramref name="client"/> stays the caller's: this recognizer never disposes it.
    /// </summary>
    /// <param name="client">The Azure PII client to delegate to.</param>
    /// <param name="options">Recognizer configuration; normally the options the client was created with.</param>
    /// <param name="name">Optional display name. Defaults to the type name.</param>
    /// <param name="supportedLanguage">
    /// The analysis language this recognizer is registered for and sends to Azure. Defaults to
    /// <see cref="AzurePiiOptions.SupportedLanguage"/>; callers that select the language elsewhere
    /// (e.g. a guardrail builder resolving it from the PII options) pass it here so the recognizer's
    /// language always matches the language the analyzer runs with - otherwise the registry would
    /// filter this recognizer out on a language mismatch.
    /// </param>
    /// <exception cref="ArgumentNullException">An argument is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">An option is missing or invalid.</exception>
    /// <exception cref="ArgumentOutOfRangeException">A numeric option (timeout, confidence threshold) is out of range.</exception>
    public AzurePiiRecognizer(AzurePiiClient client, AzurePiiOptions options, string? name = null, string? supportedLanguage = null)
        : this(client, options, name, supportedLanguage, ownsClient: false)
    {
    }

    private AzurePiiRecognizer(AzurePiiClient client, AzurePiiOptions options, string? name, string? supportedLanguage, bool ownsClient)
        : base(ValidatedEntities(client, options, supportedLanguage), name: name, supportedLanguage: supportedLanguage ?? options.SupportedLanguage)
    {
        _client = client;
        _options = options;
        _ownsClient = ownsClient;
    }

    // everything is checked before the base constructor reads the options, so a null argument is an
    // ArgumentNullException rather than a NullReferenceException
    private static IReadOnlyList<string> ValidatedEntities(AzurePiiClient client, AzurePiiOptions options, string? supportedLanguage)
    {
        ArgumentNullException.ThrowIfNull(client);
        AzurePiiOptions.ValidateForRecognizer(options, supportedLanguage);
        return options.SupportedEntities;
    }

    // the recognizer's own options are checked first: were they rejected after the client exists,
    // nobody would be left to dispose it
    private static AzurePiiClient CreateOwnedClient(AzurePiiOptions options, string? supportedLanguage)
    {
        AzurePiiOptions.ValidateForRecognizer(options, supportedLanguage);
        return new AzurePiiClient(options);
    }

    /// <inheritdoc />
    public override bool RequiresAsync => true;

    /// <summary>
    /// Disposes the <see cref="AzurePiiClient"/> if this recognizer created it (the constructor without
    /// a client); a client that was passed in is left alone. Safe to call more than once.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && _ownsClient)
        {
            _client.Dispose();
        }
    }

    /// <inheritdoc />
    /// <exception cref="ObjectDisposedException">The recognizer has been disposed.</exception>
    public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return [];
    }

    /// <summary>
    /// Sends <paramref name="text"/> to Azure AI Language and maps the returned entities to
    /// <see cref="RecognizerResult"/>s. A null, empty or whitespace-only text yields no results without
    /// any call to the service.
    /// </summary>
    /// <exception cref="AzurePiiException">
    /// Azure rejected the request or a document, or answered without a complete result.
    /// </exception>
    /// <exception cref="TimeoutException">
    /// The call did not complete within <see cref="AzurePiiOptions.Timeout"/> (and the caller's own
    /// token was not canceled).
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    /// <exception cref="ObjectDisposedException">The recognizer has been disposed.</exception>
    public override async ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(
        string text, IReadOnlyList<string> entities, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(entities);

        // nothing to detect, and Azure rejects blank documents - which fail-closed would turn into an
        // exception for perfectly ordinary input
        if (string.IsNullOrWhiteSpace(text))
        {
            return [];
        }

        // Azure's own category filter (AzurePiiOptions.PiiCategories) is fixed per client, not
        // per-call; still guard against being asked for nothing this recognizer supports
        var requested = FilterSupported(entities);
        if (requested.Count == 0)
        {
            return [];
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(_options.Timeout);

        AzurePiiDetectionResult detection;
        try
        {
            detection = await _client.DetectAsync(text, SupportedLanguage, timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // the caller's own token was canceled, not our internal timeout - always propagate
            throw;
        }
        catch (OperationCanceledException ex)
        {
            // our timeout (or the HttpClient's own) fired, not the caller: surfacing that as a
            // cancellation would look like a benign client abort to the host, so name it for what it is
            var timeout = new TimeoutException(
                timeoutCts.IsCancellationRequested
                    ? $"Azure AI Language PII detection did not complete within the configured timeout of {_options.Timeout}."
                    : "Azure AI Language PII detection was aborted by the HTTP transport before it completed.",
                ex);

            if (!_options.FailOpen)
            {
                throw timeout;
            }

            _options.OnError?.Invoke(timeout);
            return [];
        }
        catch (Exception ex) when (_options.FailOpen && AzureRetryPolicy.IsTransient(ex))
        {
            // explicit opt-in, transient conditions only: authentication/request errors, document
            // errors and malformed responses are not caught here and always propagate
            _options.OnError?.Invoke(ex);
            return [];
        }

        var results = MapResults(detection.Entities, requested, text);

        // only once the answer has been accepted: a warning on a rejected answer is beside the point
        if (_options.OnWarning is { } onWarning)
        {
            foreach (var warning in detection.Warnings)
            {
                onWarning(warning);
            }
        }

        return results;
    }

    private List<string> FilterSupported(IReadOnlyList<string> entities) =>
        entities.Count == 0
            ? [.. SupportedEntities]
            : [.. entities.Where(SupportedEntities.Contains)];

    private List<RecognizerResult> MapResults(IReadOnlyList<AzurePiiEntity> entities, IReadOnlyList<string> requested, string text)
    {
        var map = _options.CategoryMap ?? AzurePiiCategoryMap.Default;
        var allowed = new HashSet<string>(requested);
        var results = new List<RecognizerResult>(entities.Count);

        foreach (var entity in entities)
        {
            // the client validates spans per document; this is the last line of defence before the
            // anonymizer slices text[Start..End]. The check must not compute Offset + Length, which
            // overflows for a huge Length and passes
            if (!AzureTextChunker.IsValidSpan(entity.Offset, entity.Length, text.Length)
                || AzureTextChunker.SplitsSurrogatePair(text, entity.Offset)
                || AzureTextChunker.SplitsSurrogatePair(text, entity.Offset + entity.Length))
            {
                throw new AzurePiiException(
                    code: null,
                    "Azure AI Language returned an entity whose offset and length do not fit the analyzed text; refusing to treat the text as analyzed.");
            }

            if (_options.ConfidenceThreshold is { } threshold && entity.ConfidenceScore < threshold)
            {
                continue;
            }

            var type = map.TryGetValue(entity.Category, out var mapped) ? mapped : entity.Category;

            // a remote service should only ever answer for what was requested; drop anything else
            // rather than trust it, since AnalyzerEngine does not post-filter recognizer output
            if (!allowed.Contains(type))
            {
                continue;
            }

            var score = Math.Clamp(entity.ConfidenceScore, EntityRecognizer.MinScore, EntityRecognizer.MaxScore);
            results.Add(new RecognizerResult(type, entity.Offset, entity.Offset + entity.Length, score));
        }

        return results;
    }
}
