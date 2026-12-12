namespace TasmanianDevil.Remote;

/// <summary>
/// Configures both <see cref="HttpPiiDetectionClient"/> (transport) and <see cref="RemotePiiRecognizer"/>
/// (recognizer behavior) for out-of-process PII detection.
/// </summary>
public sealed class RemotePiiOptions
{
    /// <summary>
    /// The entity types this remote detector can find (e.g. <c>[PiiEntities.Person, PiiEntities.Address]</c>).
    /// Drives registry selection: <c>AnalyzerEngine</c> only calls this recognizer when at least one
    /// requested entity is in this set, and the recognizer only asks the remote service for the
    /// intersection of what was requested and what it declares support for here (translated to the
    /// detector's own names when a <see cref="CategoryMap"/> is set).
    /// </summary>
    public required IReadOnlyList<string> SupportedEntities { get; init; }

    /// <summary>The analysis language this detector supports. Defaults to <c>en</c>.</summary>
    public string SupportedLanguage { get; init; } = "en";

    /// <summary>
    /// Base URL of the remote detection endpoint. Required when using <see cref="HttpPiiDetectionClient"/>;
    /// unused when a custom <see cref="IPiiDetectionClient"/> is supplied directly.
    /// </summary>
    public string? Endpoint { get; init; }

    /// <summary>
    /// Optional HTTP header name used to authenticate against the endpoint (e.g. <c>X-Api-Key</c>).
    /// Set together with <see cref="AuthHeaderValue"/>, or not at all.
    /// </summary>
    public string? AuthHeaderName { get; init; }

    /// <summary>The value sent for <see cref="AuthHeaderName"/>.</summary>
    public string? AuthHeaderValue { get; init; }

    /// <summary>
    /// Timeout for one whole <see cref="RemotePiiRecognizer.AnalyzeAsync"/> call - every retry
    /// included - enforced via a linked cancellation token independent of the caller's token. Defaults
    /// to 10 seconds. When it elapses the recognizer throws a <see cref="TimeoutException"/> (not an
    /// <see cref="OperationCanceledException"/>, which hosts commonly treat as a benign client abort),
    /// unless <see cref="FailOpen"/> is enabled. Must be positive and no longer than
    /// <see cref="int.MaxValue"/> milliseconds, or <see cref="System.Threading.Timeout.InfiniteTimeSpan"/>
    /// for no timeout of its own.
    /// </summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// How many times <see cref="HttpPiiDetectionClient"/> re-sends a request that failed with HTTP 429,
    /// a 5xx status or a transport-level <see cref="HttpRequestException"/>. Defaults to <c>2</c> (so at
    /// most three attempts); <c>0</c> disables retries. Other 4xx responses are never retried. The wait
    /// before a retry honours the response's <c>Retry-After</c> header (delta-seconds or HTTP-date) and
    /// otherwise backs off exponentially, in both cases capped by <see cref="MaxRetryDelay"/>. Unused by
    /// a custom <see cref="IPiiDetectionClient"/>.
    /// </summary>
    public int MaxRetries { get; init; } = 2;

    /// <summary>
    /// Upper bound on any single wait between retries, so a large or hostile <c>Retry-After</c> value
    /// cannot stall the caller. Defaults to 5 seconds. Retries are additionally bounded by the caller's
    /// cancellation token and, through <see cref="RemotePiiRecognizer"/>, by <see cref="Timeout"/>.
    /// </summary>
    public TimeSpan MaxRetryDelay { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// When <c>false</c> (default), every failure to obtain an answer from the remote detector
    /// propagates as an exception, so the caller can never mistake "detection did not run" for "no PII
    /// found".
    /// </summary>
    /// <remarks>
    /// <para>
    /// Setting this to <c>true</c> is an explicit opt-in to <b>leaking PII when the detector is
    /// unavailable</b>: on a transient failure - a timeout, HTTP 429 or 5xx once retries are exhausted,
    /// or a network error - <see cref="RemotePiiRecognizer"/> returns no results, and everything only
    /// the remote detector would have found (names, addresses, ...) is passed through un-redacted. Only
    /// local recognizers still apply. If you enable it, also set <see cref="OnError"/>; without it the
    /// degradation is completely silent.
    /// </para>
    /// <para>
    /// Regardless of this setting, non-transient failures always throw: authentication, authorization
    /// and other 4xx request errors (400, 401, 403, 404, ...), responses that do not follow the wire
    /// contract, and any exception from a custom <see cref="IPiiDetectionClient"/> that is not a
    /// <see cref="TimeoutException"/>, a transport-level or 429/5xx <see cref="HttpRequestException"/>,
    /// or a <see cref="RemotePiiException"/> flagged <see cref="RemotePiiException.IsTransient"/>. So
    /// does cancellation of the caller's own token.
    /// </para>
    /// </remarks>
    public bool FailOpen { get; init; }

    /// <summary>
    /// Optional remapping from the remote detector's entity type strings to canonical entity types
    /// (e.g. if a third-party service uses its own vocabulary): key = the detector's name, value = the
    /// canonical type. Types not present in the map pass through unchanged - the default assumption is
    /// that the remote service already speaks the canonical vocabulary (as a TasmanianDevil-based
    /// sidecar would).
    /// </summary>
    /// <remarks>
    /// The map works in both directions. A response type is translated to its canonical type, and the
    /// request asks the detector for its own names: a requested canonical type is sent as every key
    /// that maps to it (several detector names may map to one canonical type), or as itself when no
    /// key does. A supported entity type that the map makes unreachable - it is a key that is renamed
    /// to something else, and no key maps to it - is rejected when the recognizer is created.
    /// </remarks>
    public IReadOnlyDictionary<string, string>? CategoryMap { get; init; }

    /// <summary>
    /// When <c>true</c>, <see cref="HttpPiiDetectionClient"/> asks the remote service to also compute
    /// and return a redacted preview of the text (<c>includeRedactedText</c> on the wire request). The
    /// value, if returned, is parsed but intentionally not exposed anywhere - detection stays remote,
    /// redaction stays local. As of this release this is a forward-looking, currently-inert hook (no
    /// consumer reads the parsed value yet); enabling it only costs the remote service extra work with
    /// no observable effect. Defaults to <c>false</c>.
    /// </summary>
    public bool RequestRedactedTextPassthrough { get; init; }

    /// <summary>
    /// Optional callback invoked with the exception whenever a transient remote failure is swallowed
    /// because <see cref="FailOpen"/> is enabled. Use for logging/telemetry without imposing a logging
    /// dependency here. Not invoked for failures that propagate.
    /// </summary>
    public Action<Exception>? OnError { get; init; }

    /// <summary>What <see cref="HttpPiiDetectionClient"/> needs to be valid before it can send anything.</summary>
    internal static void ValidateForClient(RemotePiiOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.Endpoint))
        {
            throw new ArgumentException("RemotePiiOptions.Endpoint is required.", nameof(options));
        }

        // a header name without a value would send an empty credential, a value without a name none
        // at all: either way the detector would answer 401 on every call
        if (string.IsNullOrWhiteSpace(options.AuthHeaderName) != string.IsNullOrEmpty(options.AuthHeaderValue))
        {
            throw new ArgumentException("RemotePiiOptions.AuthHeaderName and AuthHeaderValue must be set together.", nameof(options));
        }

        if (options.MaxRetries < 0)
        {
            throw new ArgumentException("RemotePiiOptions.MaxRetries must not be negative.", nameof(options));
        }

        if (options.MaxRetryDelay < TimeSpan.Zero)
        {
            throw new ArgumentException("RemotePiiOptions.MaxRetryDelay must not be negative.", nameof(options));
        }
    }

    /// <summary>
    /// What <see cref="RemotePiiRecognizer"/> needs to be valid. Every one of these used to be accepted
    /// and then failed on the first call (a null list, a negative timeout).
    /// </summary>
    internal static void ValidateForRecognizer(RemotePiiOptions options, string? supportedLanguage)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.SupportedEntities is null || options.SupportedEntities.Any(string.IsNullOrWhiteSpace))
        {
            throw new ArgumentException("RemotePiiOptions.SupportedEntities is required and must not contain an empty entity type.", nameof(options));
        }

        if (string.IsNullOrWhiteSpace(supportedLanguage ?? options.SupportedLanguage))
        {
            throw new ArgumentException("The analysis language (RemotePiiOptions.SupportedLanguage or the supportedLanguage argument) must not be empty.", nameof(options));
        }

        // CancelAfter accepts neither a negative delay (other than the infinite one) nor one beyond
        // int.MaxValue milliseconds, and a zero timeout would fail every call
        if (options.Timeout != System.Threading.Timeout.InfiniteTimeSpan
            && (options.Timeout <= TimeSpan.Zero || options.Timeout.TotalMilliseconds > int.MaxValue))
        {
            throw new ArgumentOutOfRangeException(
                nameof(options), "RemotePiiOptions.Timeout must be positive and at most int.MaxValue milliseconds, or Timeout.InfiniteTimeSpan.");
        }

        if (options.CategoryMap is { } map && map.Any(pair => string.IsNullOrWhiteSpace(pair.Key) || string.IsNullOrWhiteSpace(pair.Value)))
        {
            throw new ArgumentException("RemotePiiOptions.CategoryMap must not contain an empty detector type or entity type.", nameof(options));
        }
    }
}
