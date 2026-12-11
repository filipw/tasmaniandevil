namespace TasmanianDevil.Azure;

/// <summary>The Azure AI Language processing domain, controlling which entity categories the service considers.</summary>
public enum AzurePiiDomain
{
    /// <summary>The general PII domain (default).</summary>
    None,

    /// <summary>Protected Health Information domain - broader clinical/health-related categories.</summary>
    Phi,
}

/// <summary>Configures both <see cref="AzurePiiClient"/> (transport) and <see cref="AzurePiiRecognizer"/> (recognizer behavior).</summary>
public sealed class AzurePiiOptions
{
    /// <summary>The Azure AI Language resource endpoint, e.g. <c>https://my-resource.cognitiveservices.azure.com</c>.</summary>
    public required string Endpoint { get; init; }

    /// <summary>
    /// The canonical entity types this recognizer declares support for (after <see cref="CategoryMap"/>
    /// is applied), e.g. <c>[PiiEntities.Person, PiiEntities.Address]</c>. Drives registry selection and
    /// filters the Azure response: any returned entity that doesn't map into this set is dropped.
    /// </summary>
    /// <remarks>
    /// These are <b>canonical TasmanianDevil</b> entity types (use the <see cref="PiiEntities"/>
    /// constants), not Azure category names - do not confuse this with
    /// <see cref="PiiCategories"/>, which takes Azure's own wire vocabulary.
    /// </remarks>
    public required IReadOnlyList<string> SupportedEntities { get; init; }

    /// <summary>The analysis language sent to Azure. Defaults to <c>en</c>.</summary>
    public string SupportedLanguage { get; init; } = "en";

    /// <summary>
    /// API key sent as the <c>Ocp-Apim-Subscription-Key</c> header. Mutually exclusive with
    /// <see cref="TokenProvider"/> - when both are set, <see cref="TokenProvider"/> wins.
    /// </summary>
    public string? SubscriptionKey { get; init; }

    /// <summary>
    /// Optional AAD bearer token provider, invoked per request. Lets callers plug in
    /// <c>DefaultAzureCredential</c> (or any other <c>TokenCredential</c>) without this package taking
    /// a dependency on <c>Azure.Identity</c>; the concrete wiring lives in the consuming layer.
    /// </summary>
    public Func<CancellationToken, ValueTask<string>>? TokenProvider { get; init; }

    /// <summary>The <c>:analyze-text</c> REST API version. Defaults to the GA <c>2024-11-01</c>.</summary>
    public string ApiVersion { get; init; } = "2024-11-01";

    /// <summary>The PII model version to request. Defaults to <c>latest</c>.</summary>
    public string ModelVersion { get; init; } = "latest";

    /// <summary>The processing domain. Defaults to <see cref="AzurePiiDomain.None"/> (general PII, not PHI).</summary>
    public AzurePiiDomain Domain { get; init; } = AzurePiiDomain.None;

    /// <summary>
    /// Azure entity category names to request (e.g. <c>["Person", "Address"]</c>). When null, Azure
    /// returns its default category set for the language.
    /// </summary>
    /// <remarks>
    /// These are <b>Azure AI Language category names</b> as they appear on the wire (e.g.
    /// <c>"Person"</c>, <c>"USSocialSecurityNumber"</c>), not TasmanianDevil entity types - putting
    /// <c>PiiEntities.Person</c> ("PERSON") here would filter the service down to nothing. Contrast
    /// <see cref="SupportedEntities"/>, which takes the canonical vocabulary.
    /// </remarks>
    public IReadOnlyList<string>? PiiCategories { get; init; }

    /// <summary>
    /// Minimum <c>confidenceScore</c> (applied client-side, after the response is received) for a
    /// returned entity to be kept. When null, every entity Azure returns is kept (subject to the
    /// analyzer's own overall score threshold downstream).
    /// </summary>
    public double? ConfidenceThreshold { get; init; }

    /// <summary>
    /// When <c>true</c> (default), tells Azure not to log the submitted text. A PII detector should not
    /// let the request text be retained server-side, so this defaults to <c>true</c> rather than the
    /// service default.
    /// </summary>
    public bool LoggingOptOut { get; init; } = true;

    /// <summary>
    /// Optional override for the Azure category -> canonical entity type mapping. Defaults to
    /// <see cref="AzurePiiCategoryMap.Default"/> when null.
    /// </summary>
    public IReadOnlyDictionary<string, string>? CategoryMap { get; init; }

    /// <summary>
    /// When <c>true</c>, <see cref="AzurePiiClient.DetectAsync"/> surfaces the <c>redactedText</c>
    /// field Azure includes in its response on <see cref="AzurePiiDetectionResult.RedactedText"/>.
    /// When <c>false</c> (default) it is dropped even though Azure still computes and returns it on the
    /// wire - detection stays remote, redaction stays local, so nothing in the recognizer path reads
    /// this value; it is purely a passthrough for callers using <see cref="AzurePiiClient"/> directly.
    /// For a text long enough to be split into several documents (see
    /// <see cref="MaxDocumentTextElements"/>) there is no single service-produced preview, so the value
    /// is rebuilt locally from the merged entity spans using the service's default masking (each UTF-16
    /// code unit of an entity replaced by <c>*</c>).
    /// </summary>
    public bool PassthroughRedactedText { get; init; }

    /// <summary>
    /// Maximum size of a single document sent to Azure. Defaults to <c>5120</c>, the documented limit
    /// (in text elements) for the synchronous PII endpoint. Longer texts are transparently split into
    /// overlapping chunks (between grapheme clusters, preferably at whitespace), and the offsets Azure
    /// returns are shifted back to indices into the original string.
    /// </summary>
    /// <remarks>
    /// Chunks are sized in Unicode scalar values, not with
    /// <see cref="System.Globalization.StringInfo.LengthInTextElements"/>: the live service counts an
    /// emoji ZWJ sequence, a flag or a run of Hangul jamo as several text elements where this runtime
    /// counts one, and rejects a chunk sized the .NET way. A text element is at least one scalar value
    /// under either definition, so a chunk within this many scalar values is always accepted. Must be
    /// at least 1.
    /// </remarks>
    public int MaxDocumentTextElements { get; init; } = 5120;

    /// <summary>
    /// How much consecutive chunks share when a text is split (see
    /// <see cref="MaxDocumentTextElements"/>), in Unicode scalar values. An entity no longer than this
    /// that straddles a cut is seen whole in at least one chunk; one that is longer is seen in parts,
    /// which are joined. Entities detected twice in the shared region are de-duplicated. Defaults to
    /// <c>512</c>. Must be between 0 and half of <see cref="MaxDocumentTextElements"/>.
    /// </summary>
    public int ChunkOverlapTextElements { get; init; } = 512;

    /// <summary>
    /// Maximum number of documents (chunks) sent in one request. Defaults to <c>5</c>, the documented
    /// per-request document limit for the PII feature; a text needing more chunks is sent as several
    /// sequential requests. Must be at least 1.
    /// </summary>
    public int MaxDocumentsPerRequest { get; init; } = 5;

    /// <summary>
    /// How many times <see cref="AzurePiiClient"/> re-sends a request that failed with HTTP 429, a 5xx
    /// status or a transport-level <see cref="HttpRequestException"/>. Defaults to <c>2</c> (so at most
    /// three attempts per request); <c>0</c> disables retries. Other 4xx responses are never retried.
    /// The wait before a retry honours the response's <c>Retry-After</c> header (delta-seconds or
    /// HTTP-date) and otherwise backs off exponentially, in both cases capped by
    /// <see cref="MaxRetryDelay"/>.
    /// </summary>
    public int MaxRetries { get; init; } = 2;

    /// <summary>
    /// Upper bound on any single wait between retries, so a large or hostile <c>Retry-After</c> value
    /// cannot stall the caller. Defaults to 5 seconds. Retries are additionally bounded by the caller's
    /// cancellation token and, through <see cref="AzurePiiRecognizer"/>, by <see cref="Timeout"/>.
    /// </summary>
    public TimeSpan MaxRetryDelay { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// When <c>false</c> (default), every failure to obtain a complete answer from Azure propagates as
    /// an exception, so the caller can never mistake "detection did not run" for "no PII found".
    /// </summary>
    /// <remarks>
    /// <para>
    /// Setting this to <c>true</c> is an explicit opt-in to <b>leaking PII when Azure is unavailable</b>:
    /// on a transient failure - a timeout, HTTP 429 or 5xx once retries are exhausted, or a network
    /// error - <see cref="AzurePiiRecognizer"/> returns no results, and everything only Azure would
    /// have detected (names, addresses, ...) is passed through un-redacted. Only local recognizers
    /// still apply. If you enable it, also set <see cref="OnError"/>; without it the degradation is
    /// completely silent.
    /// </para>
    /// <para>
    /// Regardless of this setting, non-transient failures always throw: authentication, authorization
    /// and other 4xx request errors (400, 401, 403, 404, ...), per-document errors reported by the
    /// service, and responses that do not have the expected shape. So does cancellation of the caller's
    /// own token.
    /// </para>
    /// </remarks>
    public bool FailOpen { get; init; }

    /// <summary>
    /// Timeout for one whole <see cref="AzurePiiRecognizer.AnalyzeAsync"/> call - every chunk request
    /// and every retry included - enforced via a linked cancellation token independent of the caller's
    /// token. Defaults to 10 seconds. When it elapses the recognizer throws a
    /// <see cref="TimeoutException"/> (not an <see cref="OperationCanceledException"/>, which hosts
    /// commonly treat as a benign client abort), unless <see cref="FailOpen"/> is enabled.
    /// </summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Optional callback invoked with the exception whenever a transient Azure failure is swallowed
    /// because <see cref="FailOpen"/> is enabled. Use for logging/telemetry without imposing a logging
    /// dependency here. Not invoked for failures that propagate.
    /// </summary>
    public Action<Exception>? OnError { get; init; }
}
