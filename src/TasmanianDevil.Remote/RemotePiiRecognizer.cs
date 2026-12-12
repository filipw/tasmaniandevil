using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Remote;

/// <summary>
/// An <see cref="EntityRecognizer"/> that delegates detection to an out-of-process PII detector via
/// <see cref="IPiiDetectionClient"/>. Purely async: <see cref="Analyze"/> returns no results and
/// <see cref="RequiresAsync"/> is <c>true</c>, so the synchronous <c>AnalyzerEngine.Analyze</c> refuses
/// to run with this recognizer selected; only <see cref="AnalyzeAsync"/> (via
/// <c>AnalyzerEngine.AnalyzeAsync</c>) calls out to the remote service.
/// </summary>
/// <remarks>
/// <para>
/// Fails closed by default: if the remote detector cannot be reached, rejects the request, times out
/// or answers with anything but a contract-conforming result, <see cref="AnalyzeAsync"/> throws, so a
/// failed detection can never be mistaken for "no PII found". <see cref="RemotePiiOptions.FailOpen"/>
/// is an explicit opt-in that swallows transient failures only (timeouts, 429/5xx after retries,
/// network errors).
/// </para>
/// <para>
/// Ownership: a recognizer created from options alone creates its own
/// <see cref="HttpPiiDetectionClient"/> and disposes it; a recognizer handed a client never disposes
/// that client, so one client can serve several recognizers and is disposed by whoever created it.
/// <see cref="Dispose"/> may be called any number of times; using a disposed recognizer throws
/// <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class RemotePiiRecognizer : EntityRecognizer, IDisposable
{
    private readonly IPiiDetectionClient _client;
    private readonly RemotePiiOptions _options;
    private readonly bool _ownsClient;
    private int _disposed;

    // canonical entity type -> the name(s) the detector knows it by: CategoryMap read backwards,
    // with a type no key maps to standing for itself
    private readonly Dictionary<string, string[]> _detectorTypes;

    /// <summary>
    /// Initializes a new instance of the <see cref="RemotePiiRecognizer"/> class that creates its own
    /// <see cref="HttpPiiDetectionClient"/> from <paramref name="options"/> (which must then have an
    /// <see cref="RemotePiiOptions.Endpoint"/>) and disposes it in <see cref="Dispose"/>.
    /// </summary>
    /// <param name="options">Recognizer and transport configuration.</param>
    /// <param name="name">Optional display name. Defaults to the type name.</param>
    /// <param name="supportedLanguage">
    /// The analysis language this recognizer is registered for and reports to the remote service.
    /// Defaults to <see cref="RemotePiiOptions.SupportedLanguage"/>.
    /// </param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">An option is missing or invalid.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The timeout is out of range.</exception>
    public RemotePiiRecognizer(RemotePiiOptions options, string? name = null, string? supportedLanguage = null)
        : this(CreateOwnedClient(options, supportedLanguage), options, name, supportedLanguage, ownsClient: true)
    {
    }

    /// <summary>
    /// Initializes a new instance of the <see cref="RemotePiiRecognizer"/> class over an existing
    /// client. The <paramref name="client"/> stays the caller's: this recognizer never disposes it,
    /// whether or not it implements <see cref="IDisposable"/>.
    /// </summary>
    /// <param name="client">The remote detection client to delegate to.</param>
    /// <param name="options">Recognizer configuration; for an <see cref="HttpPiiDetectionClient"/>, normally the options it was created with.</param>
    /// <param name="name">Optional display name. Defaults to the type name.</param>
    /// <param name="supportedLanguage">
    /// The analysis language this recognizer is registered for and reports to the remote service.
    /// Defaults to <see cref="RemotePiiOptions.SupportedLanguage"/>; callers that select the language
    /// elsewhere (e.g. a guardrail builder resolving it from the PII options) pass it here so the
    /// recognizer's language always matches the language the analyzer runs with - otherwise the
    /// registry would filter this recognizer out on a language mismatch.
    /// </param>
    /// <exception cref="ArgumentNullException">An argument is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">An option is missing or invalid.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The timeout is out of range.</exception>
    public RemotePiiRecognizer(IPiiDetectionClient client, RemotePiiOptions options, string? name = null, string? supportedLanguage = null)
        : this(client, options, name, supportedLanguage, ownsClient: false)
    {
    }

    private RemotePiiRecognizer(IPiiDetectionClient client, RemotePiiOptions options, string? name, string? supportedLanguage, bool ownsClient)
        : base(ValidatedEntities(client, options, supportedLanguage), name: name, supportedLanguage: supportedLanguage ?? options.SupportedLanguage)
    {
        _client = client;
        _options = options;
        _ownsClient = ownsClient;
        _detectorTypes = BuildDetectorTypes(options);
    }

    // everything is checked before the base constructor reads the options, so a null argument is an
    // ArgumentNullException rather than a NullReferenceException
    private static IReadOnlyList<string> ValidatedEntities(IPiiDetectionClient client, RemotePiiOptions options, string? supportedLanguage)
    {
        ArgumentNullException.ThrowIfNull(client);
        RemotePiiOptions.ValidateForRecognizer(options, supportedLanguage);
        return options.SupportedEntities;
    }

    // the recognizer's own options are checked first: were they rejected after the client exists,
    // nobody would be left to dispose it
    private static HttpPiiDetectionClient CreateOwnedClient(RemotePiiOptions options, string? supportedLanguage)
    {
        RemotePiiOptions.ValidateForRecognizer(options, supportedLanguage);
        BuildDetectorTypes(options);
        return new HttpPiiDetectionClient(options);
    }

    private static Dictionary<string, string[]> BuildDetectorTypes(RemotePiiOptions options)
    {
        var byCanonical = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var (detectorType, canonical) in options.CategoryMap ?? new Dictionary<string, string>())
        {
            if (!byCanonical.TryGetValue(canonical, out var names))
            {
                names = [];
                byCanonical[canonical] = names;
            }

            names.Add(detectorType);
        }

        var result = new Dictionary<string, string[]>(StringComparer.Ordinal);
        foreach (var entity in options.SupportedEntities)
        {
            if (byCanonical.TryGetValue(entity, out var names))
            {
                result[entity] = [.. names];
            }
            else if (options.CategoryMap?.ContainsKey(entity) == true)
            {
                // the detector's type of this name means something else here, and none of its types
                // means this: asking for it would bring back the wrong thing, or nothing, forever
                throw new ArgumentException(
                    $"RemotePiiOptions.SupportedEntities contains '{entity}', but CategoryMap renames the detector's '{entity}' to another type and maps nothing to '{entity}', so it could never be detected.",
                    nameof(options));
            }
            else
            {
                result[entity] = [entity];
            }
        }

        return result;
    }

    /// <inheritdoc />
    public override bool RequiresAsync => true;

    /// <summary>
    /// Disposes the <see cref="HttpPiiDetectionClient"/> if this recognizer created it (the constructor
    /// without a client); a client that was passed in is left alone. Safe to call more than once.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && _ownsClient)
        {
            (_client as IDisposable)?.Dispose();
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
    /// Sends <paramref name="text"/> to the remote detector and maps the returned entities to
    /// <see cref="RecognizerResult"/>s. A null, empty or whitespace-only text yields no results without
    /// any call to the remote service.
    /// </summary>
    /// <exception cref="RemotePiiException">
    /// The detector rejected the request or answered without a contract-conforming result (including
    /// an entity without a type or score, or with offsets that do not fit the text or cut a surrogate
    /// pair in half).
    /// </exception>
    /// <exception cref="TimeoutException">
    /// The call did not complete within <see cref="RemotePiiOptions.Timeout"/> (and the caller's own
    /// token was not canceled).
    /// </exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    /// <exception cref="ObjectDisposedException">The recognizer has been disposed.</exception>
    public override async ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(
        string text, IReadOnlyList<string> entities, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(entities);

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

        IReadOnlyList<RemotePiiEntity> remoteEntities;
        try
        {
            // the detector is asked in its own vocabulary; its answer is translated back below
            remoteEntities = await _client.DetectAsync(text, SupportedLanguage, ToDetectorTypes(requested), timeoutCts.Token).ConfigureAwait(false);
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

        return MapResults(remoteEntities, text, requested);
    }

    // the requested canonical types this recognizer supports, each once; all of them when none is named
    private HashSet<string> FilterSupported(IReadOnlyList<string> entities) =>
        entities.Count == 0
            ? new HashSet<string>(_detectorTypes.Keys, StringComparer.Ordinal)
            : new HashSet<string>(entities.Where(entity => entity is not null && _detectorTypes.ContainsKey(entity)), StringComparer.Ordinal);

    private List<string> ToDetectorTypes(HashSet<string> requested)
    {
        var types = new List<string>(requested.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);

        // in the order of SupportedEntities, so the request does not depend on hash ordering
        foreach (var entity in SupportedEntities)
        {
            if (!requested.Contains(entity))
            {
                continue;
            }

            foreach (var type in _detectorTypes[entity])
            {
                if (seen.Add(type))
                {
                    types.Add(type);
                }
            }
        }

        return types;
    }

    private List<RecognizerResult> MapResults(IReadOnlyList<RemotePiiEntity> entities, string text, HashSet<string> requested)
    {
        if (entities is null)
        {
            throw new RemotePiiException("The remote PII detection client returned no entity list; refusing to treat the text as analyzed.");
        }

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

            // a boundary inside a surrogate pair cannot be the edge of anything: it says the detector
            // counts in another unit than UTF-16 code units, and then none of its offsets can be trusted
            if (SplitsSurrogatePair(text, entity.Start) || SplitsSurrogatePair(text, entity.End))
            {
                throw new RemotePiiException(
                    "The remote PII detector returned an entity whose span cuts a surrogate pair in half (offsets must be UTF-16 code units); refusing to treat the text as analyzed.");
            }

            // clamping would leave NaN as it is, and the engine drops a NaN score without a word
            if (double.IsNaN(entity.Score))
            {
                throw new RemotePiiException(
                    "The remote PII detector returned an entity without a valid score; refusing to treat the text as analyzed.");
            }

            var type = _options.CategoryMap is not null && _options.CategoryMap.TryGetValue(entity.Type, out var mapped)
                ? mapped
                : entity.Type;

            // a remote service should only ever answer for what was requested; drop anything else
            // rather than trust it, since AnalyzerEngine does not post-filter recognizer output
            if (!requested.Contains(type))
            {
                continue;
            }

            var score = Math.Clamp(entity.Score, EntityRecognizer.MinScore, EntityRecognizer.MaxScore);
            results.Add(new RecognizerResult(type, entity.Start, entity.End, score));
        }

        return results;
    }

    // whether index lies between the two halves of a surrogate pair
    private static bool SplitsSurrogatePair(string text, int index) =>
        index > 0 && index < text.Length && char.IsLowSurrogate(text[index]) && char.IsHighSurrogate(text[index - 1]);
}
