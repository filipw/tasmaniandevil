using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Remote;

/// <summary>
/// An <see cref="EntityRecognizer"/> that delegates detection to an out-of-process PII detector via
/// <see cref="IPiiDetectionClient"/>. Purely async: <see cref="Analyze"/> returns no results, so the
/// synchronous <c>AnalyzerEngine.Analyze</c> path silently skips this recognizer; only
/// <see cref="AnalyzeAsync"/> (via <c>AnalyzerEngine.AnalyzeAsync</c>) calls out to the remote service.
/// </summary>
/// <remarks>
/// Fails closed by default: if the remote detector cannot be reached, rejects the request, times out
/// or answers with anything but a contract-conforming result, <see cref="AnalyzeAsync"/> throws, so a
/// failed detection can never be mistaken for "no PII found". <see cref="RemotePiiOptions.FailOpen"/>
/// is an explicit opt-in that swallows transient failures only (timeouts, 429/5xx after retries,
/// network errors).
/// </remarks>
public sealed class RemotePiiRecognizer : EntityRecognizer, IDisposable
{
    private readonly IPiiDetectionClient _client;
    private readonly RemotePiiOptions _options;

    /// <summary>Initializes a new instance of the <see cref="RemotePiiRecognizer"/> class.</summary>
    /// <param name="client">The remote detection client to delegate to.</param>
    /// <param name="options">Recognizer and transport configuration.</param>
    /// <param name="name">Optional display name. Defaults to the type name.</param>
    /// <param name="supportedLanguage">
    /// The analysis language this recognizer is registered for and reports to the remote service.
    /// Defaults to <see cref="RemotePiiOptions.SupportedLanguage"/>; callers that select the language
    /// elsewhere (e.g. a guardrail builder resolving it from the PII options) pass it here so the
    /// recognizer's language always matches the language the analyzer runs with - otherwise the
    /// registry would filter this recognizer out on a language mismatch.
    /// </param>
    public RemotePiiRecognizer(IPiiDetectionClient client, RemotePiiOptions options, string? name = null, string? supportedLanguage = null)
        : base(options.SupportedEntities, name: name, supportedLanguage: supportedLanguage ?? options.SupportedLanguage)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(options);
        _client = client;
        _options = options;
    }

    /// <inheritdoc />
    public override bool RequiresAsync => true;

    /// <summary>
    /// Disposes the underlying client when it implements <see cref="IDisposable"/>. The single-argument
    /// client constructors create and own an <see cref="HttpClient"/>, so without this its handler and
    /// connection pool would leak; a client built from a caller-supplied
    /// <see cref="HttpClient"/> leaves that instance alone.
    /// </summary>
    public void Dispose() => (_client as IDisposable)?.Dispose();

    /// <inheritdoc />
    public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities) => [];

    /// <summary>
    /// Sends <paramref name="text"/> to the remote detector and maps the returned entities to
    /// <see cref="RecognizerResult"/>s. A null, empty or whitespace-only text yields no results without
    /// any call to the remote service.
    /// </summary>
    /// <exception cref="RemotePiiException">
    /// The detector rejected the request or answered without a contract-conforming result.
    /// </exception>
    /// <exception cref="TimeoutException">
    /// The call did not complete within <see cref="RemotePiiOptions.Timeout"/> (and the caller's own
    /// token was not canceled).
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    public override async ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(
        string text, IReadOnlyList<string> entities, CancellationToken ct = default)
    {
        // nothing to detect, and a detector may well reject a blank text - which fail-closed would
        // turn into an exception for perfectly ordinary input
        if (string.IsNullOrWhiteSpace(text))
        {
            return [];
        }

        var requested = FilterSupported(entities);
        if (requested.Count == 0)
        {
            return [];
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(_options.Timeout);

        try
        {
            var remoteEntities = await _client.DetectAsync(text, SupportedLanguage, requested, timeoutCts.Token).ConfigureAwait(false);
            return MapResults(remoteEntities, text, requested);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // the caller's own token was canceled, not our internal timeout - always propagate
            throw;
        }
        catch (OperationCanceledException ex)
        {
            // our timeout (or the transport's own) fired, not the caller: surfacing that as a
            // cancellation would look like a benign client abort to the host, so name it for what it is
            var timeout = new TimeoutException(
                timeoutCts.IsCancellationRequested
                    ? $"Remote PII detection did not complete within the configured timeout of {_options.Timeout}."
                    : "Remote PII detection was aborted by the transport before it completed.",
                ex);

            if (!_options.FailOpen)
            {
                throw timeout;
            }

            _options.OnError?.Invoke(timeout);
            return [];
        }
        catch (Exception ex) when (_options.FailOpen && RemoteRetryPolicy.IsTransient(ex))
        {
            // explicit opt-in, transient conditions only: authentication/request errors and
            // malformed responses are not caught here and always propagate
            _options.OnError?.Invoke(ex);
            return [];
        }
    }

    private List<string> FilterSupported(IReadOnlyList<string> entities) =>
        entities.Count == 0
            ? [.. SupportedEntities]
            : [.. entities.Where(SupportedEntities.Contains)];

    private List<RecognizerResult> MapResults(IReadOnlyList<RemotePiiEntity> entities, string text, IReadOnlyList<string> requested)
    {
        var allowed = new HashSet<string>(requested);
        var results = new List<RecognizerResult>(entities.Count);
        foreach (var entity in entities)
        {
            // an entity that does not fit the analyzed text, or has no type, means the detector's
            // answer does not describe this text. Dropping it would hide a detection, so fail closed.
            if (entity is null || string.IsNullOrEmpty(entity.Type) ||
                entity.Start < 0 || entity.End > text.Length || entity.Start >= entity.End)
            {
                throw new RemotePiiException(
                    "The remote PII detector returned an entity without a type or with offsets that do not fit the analyzed text; refusing to treat the text as analyzed.");
            }

            var type = _options.CategoryMap is not null && _options.CategoryMap.TryGetValue(entity.Type, out var mapped)
                ? mapped
                : entity.Type;

            // a remote service should only ever answer for what was requested; drop anything else
            // rather than trust it, since AnalyzerEngine does not post-filter recognizer output
            if (!allowed.Contains(type))
            {
                continue;
            }

            var score = Math.Clamp(entity.Score, EntityRecognizer.MinScore, EntityRecognizer.MaxScore);
            results.Add(new RecognizerResult(type, entity.Start, entity.End, score));
        }

        return results;
    }
}
