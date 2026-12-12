using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TasmanianDevil.Azure;

/// <summary>
/// Direct REST client for the Azure AI Language PII entity recognition endpoint
/// (<c>POST {Endpoint}/language/:analyze-text?api-version=...</c>, <c>PiiEntityRecognition</c> kind).
/// No dependency on <c>Azure.AI.TextAnalytics</c>/<c>Azure.AI.Language.Text</c> or <c>Azure.Identity</c> -
/// authentication is either a subscription key or an externally-supplied bearer token delegate.
/// </summary>
/// <remarks>
/// <para>
/// Texts longer than <see cref="AzurePiiOptions.MaxDocumentTextElements"/> are split into overlapping
/// chunks, sent as several documents (at most <see cref="AzurePiiOptions.MaxDocumentsPerRequest"/> per
/// request), and merged back with offsets relative to the original text.
/// </para>
/// <para>
/// The client never returns a partial or unverified result: HTTP 429/5xx and transport errors are
/// retried up to <see cref="AzurePiiOptions.MaxRetries"/> times, and any remaining non-success status,
/// per-document error or response that lacks a result for a submitted document throws an
/// <see cref="AzurePiiException"/>. So does an entity that is not what the text holds at its offset
/// (out of range, cutting a surrogate pair in half, or with a different <c>text</c>), and a warning
/// that means a document was not analyzed in full.
/// </para>
/// <para>
/// Ownership: a client created from options alone creates its own <see cref="HttpClient"/> and
/// disposes it; a client handed an <see cref="HttpClient"/> never disposes that instance.
/// <see cref="Dispose"/> may be called any number of times; using a disposed client throws
/// <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class AzurePiiClient : IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    // a warning that leaves the answer usable; every other warning fails the call
    private const string LongWordsWarning = "LongWordsInDocument";

    private readonly HttpClient _httpClient;
    private readonly AzurePiiOptions _options;
    private readonly bool _ownsClient;
    private int _disposed;

    /// <summary>Creates a client with a new <see cref="HttpClient"/> that it owns and disposes.</summary>
    /// <param name="options">Transport configuration.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// An option is missing or invalid, e.g. no credential, or an endpoint that is not HTTPS (and not loopback).
    /// </exception>
    public AzurePiiClient(AzurePiiOptions options) : this(options, httpClient: null)
    {
    }

    /// <summary>
    /// Creates a client over an existing <see cref="HttpClient"/> (e.g. from <c>IHttpClientFactory</c>).
    /// The <paramref name="httpClient"/> stays the caller's: this client never disposes it.
    /// </summary>
    /// <param name="httpClient">The HTTP client to send requests with.</param>
    /// <param name="options">Transport configuration.</param>
    /// <exception cref="ArgumentNullException">An argument is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">
    /// An option is missing or invalid, e.g. no credential, or an endpoint that is not HTTPS (and not loopback).
    /// </exception>
    public AzurePiiClient(HttpClient httpClient, AzurePiiOptions options)
        : this(options, httpClient ?? throw new ArgumentNullException(nameof(httpClient)))
    {
    }

    // options are validated before an owned HttpClient is created, so a rejected configuration
    // leaves nothing behind to dispose
    private AzurePiiClient(AzurePiiOptions options, HttpClient? httpClient)
    {
        AzurePiiOptions.ValidateForClient(options);

        _options = options;
        _httpClient = httpClient ?? new HttpClient();
        _ownsClient = httpClient is null;
    }

    /// <summary>How the wait before a retry is performed; replaceable so tests do not sleep.</summary>
    internal Func<TimeSpan, CancellationToken, Task> DelayAsync { get; set; } = static (delay, ct) => Task.Delay(delay, ct);

    /// <summary>Clock used to turn an HTTP-date <c>Retry-After</c> into a wait; replaceable for tests.</summary>
    internal TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>Detects PII entities in <paramref name="text"/> via the Azure AI Language REST API.</summary>
    /// <param name="text">The text to analyze. Sent to Azure as-is (raw, unredacted).</param>
    /// <param name="language">The analysis language (e.g. <c>en</c>).</param>
    /// <param name="ct">Cancellation token; also stops any pending retry.</param>
    /// <returns>
    /// The entities found in the whole text, with offsets relative to <paramref name="text"/>, and any
    /// warnings the service attached to an answer that was accepted. A text that is empty or only
    /// whitespace cannot contain PII and is answered without calling the service.
    /// </returns>
    /// <exception cref="AzurePiiException">
    /// The service answered with a non-success status (after retries), reported an error for any
    /// document, or returned a response that cannot be taken as a complete answer: no result for a
    /// submitted document, an entity that lacks a field or is not what the text holds at its offset,
    /// or a warning other than <c>LongWordsInDocument</c>.
    /// </exception>
    /// <exception cref="HttpRequestException">The request could not be sent (after retries).</exception>
    /// <exception cref="ObjectDisposedException">The client has been disposed.</exception>
    public async ValueTask<AzurePiiDetectionResult> DetectAsync(string text, string language, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(text);
        ArgumentException.ThrowIfNullOrWhiteSpace(language);

        var chunks = AzureTextChunker.Split(text, _options.MaxDocumentTextElements, _options.ChunkOverlapTextElements);

        // Azure rejects a blank document ("Document text is empty"), and a blank stretch cannot hold
        // PII anyway - never send one, so a long run of whitespace cannot fail an otherwise valid text
        var documents = new List<(string Id, AzureTextChunk Chunk)>(chunks.Count);
        foreach (var chunk in chunks)
        {
            if (!text.AsSpan(chunk.Start, chunk.Length).IsWhiteSpace())
            {
                documents.Add(((documents.Count + 1).ToString(CultureInfo.InvariantCulture), chunk));
            }
        }

        var entitiesPerDocument = new List<IReadOnlyList<AzurePiiEntity>>(documents.Count);
        var warnings = new List<AzurePiiWarning>();
        string? serviceRedactedText = null;

        for (var first = 0; first < documents.Count; first += _options.MaxDocumentsPerRequest)
        {
            var batch = documents.GetRange(first, Math.Min(_options.MaxDocumentsPerRequest, documents.Count - first));
            var results = await SendAsync(BuildRequest(text, language, batch), ct).ConfigureAwait(false);
            var byId = IndexDocuments(results, batch);

            foreach (var (id, chunk) in batch)
            {
                var document = byId[id];
                CollectWarnings(document, chunk, warnings);
                entitiesPerDocument.Add(MapEntities(document, chunk, text));
                serviceRedactedText = document.RedactedText;
            }
        }

        if (chunks.Count == 1)
        {
            // the single document is the whole text: hand back exactly what the service said (or, for
            // a blank text that was never sent, the text itself - there is nothing in it to redact)
            var sent = documents.Count == 1;
            var redactedText = sent ? serviceRedactedText : text;
            return new AzurePiiDetectionResult(
                sent ? entitiesPerDocument[0] : [],
                _options.PassthroughRedactedText ? redactedText : null)
            {
                Warnings = warnings,
            };
        }

        var merged = AzureTextChunker.Merge(text, [.. documents.Select(d => d.Chunk)], entitiesPerDocument);
        return new AzurePiiDetectionResult(merged, _options.PassthroughRedactedText ? Mask(text, merged) : null)
        {
            Warnings = warnings,
        };
    }

    private AzureAnalyzeTextRequest BuildRequest(string text, string language, List<(string Id, AzureTextChunk Chunk)> batch) => new()
    {
        Kind = "PiiEntityRecognition",
        Parameters = new AzurePiiTaskParameters
        {
            ModelVersion = _options.ModelVersion,
            Domain = _options.Domain == AzurePiiDomain.Phi ? "phi" : "none",
            PiiCategories = _options.PiiCategories,
            // correctness-critical: the service default (TextElements_v8) misaligns offsets
            // against .NET strings on surrogate-pair text - always request Utf16CodeUnit
            StringIndexType = "Utf16CodeUnit",
            LoggingOptOut = _options.LoggingOptOut,
        },
        AnalysisInput = new AzureAnalysisInput
        {
            Documents =
            [
                .. batch.Select(d => new AzureDocumentInput
                {
                    Id = d.Id,
                    Language = language,
                    // a single chunk always spans the whole text - no copy needed then
                    Text = d.Chunk.Length == text.Length ? text : text.Substring(d.Chunk.Start, d.Chunk.Length),
                }),
            ],
        },
    };

    // sends one request, retrying transient failures; returns only a response that has "results"
    private async ValueTask<AzurePiiResults> SendAsync(AzureAnalyzeTextRequest request, CancellationToken ct)
    {
        var uri = $"{_options.Endpoint.TrimEnd('/')}/language/:analyze-text?api-version={_options.ApiVersion}";

        for (var attempt = 0; ; attempt++)
        {
            // never start (or repeat) a request once the caller or the recognizer timeout gave up
            ct.ThrowIfCancellationRequested();

            TimeSpan delay;
            try
            {
                // a request message cannot be re-sent, and the token may have been refreshed
                using var httpRequest = new HttpRequestMessage(HttpMethod.Post, uri)
                {
                    Content = JsonContent.Create(request, options: JsonOptions),
                };

                await ApplyAuthAsync(httpRequest, ct).ConfigureAwait(false);

                using var response = await _httpClient.SendAsync(httpRequest, ct).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    return await ReadResultsAsync(response, ct).ConfigureAwait(false);
                }

                // only 429 and 5xx are worth repeating; 400/401/403/404 are configuration or request
                // errors that the same request will hit again
                var transient = AzureRetryPolicy.IsTransientStatus(response.StatusCode);
                if (!transient || attempt >= _options.MaxRetries)
                {
                    throw await CreateHttpErrorAsync(response, transient, ct).ConfigureAwait(false);
                }

                delay = AzureRetryPolicy.GetDelay(response, attempt, _options.MaxRetryDelay, TimeProvider);
            }
            catch (HttpRequestException ex) when (attempt < _options.MaxRetries && AzureRetryPolicy.IsTransient(ex) && !ct.IsCancellationRequested)
            {
                delay = AzureRetryPolicy.GetDelay(response: null, attempt, _options.MaxRetryDelay, TimeProvider);
            }

            await DelayAsync(delay, ct).ConfigureAwait(false);
        }
    }

    private static async ValueTask<AzurePiiResults> ReadResultsAsync(HttpResponseMessage response, CancellationToken ct)
    {
        AzureAnalyzeTextResponse? payload;
        try
        {
            payload = await response.Content.ReadFromJsonAsync<AzureAnalyzeTextResponse>(JsonOptions, ct).ConfigureAwait(false);
        }
        catch (JsonException ex)
        {
            // deliberately not chained: a JsonException message can quote fragments of the body
            throw new AzurePiiException(
                code: null,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Azure AI Language returned HTTP {(int)response.StatusCode} with a body that is not valid JSON for the expected response contract (line {ex.LineNumber}, byte {ex.BytePositionInLine})."));
        }

        if (payload?.Error is { } error)
        {
            throw CreateError(error, statusCode: null, isTransient: false, "Azure AI Language returned an error instead of results");
        }

        return payload?.Results
            ?? throw new AzurePiiException(code: null, "Azure AI Language returned a success response without the expected 'results' object.");
    }

    // fails unless the response accounts for every submitted document with a result and none with an error
    private static Dictionary<string, AzurePiiDocumentResult> IndexDocuments(AzurePiiResults results, List<(string Id, AzureTextChunk Chunk)> batch)
    {
        // Azure reports per-document failures (unsupported language, oversized text, ...) on an HTTP 200
        // in results.errors while still answering the other documents. One failed chunk means part of
        // the text was not analyzed, so it fails the whole call rather than yield a partial result
        if (results.Errors?.FirstOrDefault(e => e is not null) is { } documentError)
        {
            throw CreateError(documentError.Error, statusCode: null, isTransient: false, "Azure AI Language rejected a document");
        }

        var byId = new Dictionary<string, AzurePiiDocumentResult>(StringComparer.Ordinal);
        foreach (var document in results.Documents ?? [])
        {
            if (document?.Id is { } id)
            {
                byId.TryAdd(id, document);
            }
        }

        var missing = batch.Count(d => !byId.ContainsKey(d.Id));
        if (missing > 0)
        {
            throw new AzurePiiException(
                code: null,
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Azure AI Language returned no result for {missing} of the {batch.Count} submitted document(s); refusing to treat the text as analyzed."));
        }

        return byId;
    }

    // a warning says the document was answered with a caveat. The one caveat known to leave the answer
    // usable is passed on; "DocumentTruncated" means part of the document was never analyzed, and a
    // code this version does not know could mean the same, so neither may pass as a complete result
    private static void CollectWarnings(AzurePiiDocumentResult document, AzureTextChunk chunk, List<AzurePiiWarning> warnings)
    {
        foreach (var warning in document.Warnings ?? [])
        {
            var code = AzureErrorDetail.Sanitize(warning?.Code);
            if (!string.Equals(code, LongWordsWarning, StringComparison.Ordinal))
            {
                throw new AzurePiiException(
                    code,
                    code is null
                        ? "Azure AI Language attached a warning without a usable code to a document; refusing to treat the text as analyzed."
                        : $"Azure AI Language attached the warning '{code}' to a document, which is not known to leave the result complete; refusing to treat the text as analyzed.");
            }

            warnings.Add(new AzurePiiWarning(LongWordsWarning, chunk.Start, chunk.Length));
        }
    }

    private static List<AzurePiiEntity> MapEntities(AzurePiiDocumentResult document, AzureTextChunk chunk, string text)
    {
        // a document result always carries an "entities" array, empty when nothing was found; one
        // without it is not a statement that the document is clean
        if (document.Entities is not { } found)
        {
            throw new AzurePiiException(code: null, "Azure AI Language returned a document result without the expected 'entities' array.");
        }

        var entities = new List<AzurePiiEntity>(found.Count);
        foreach (var entity in found)
        {
            if (entity is null)
            {
                throw new AzurePiiException(code: null, "Azure AI Language returned a null entry in a document's entity list.");
            }

            if (string.IsNullOrEmpty(entity.Category))
            {
                throw new AzurePiiException(code: null, "Azure AI Language returned an entity without a category.");
            }

            // offsets are relative to the document the service saw. A span that does not lie inside
            // that document means the answer does not describe the text that was sent; dropping the
            // entity would hide a detection, so the whole call fails (the check also keeps the shift
            // below from overflowing)
            if (!AzureTextChunker.IsValidSpan(entity.Offset, entity.Length, chunk.Length))
            {
                throw new AzurePiiException(
                    code: null,
                    "Azure AI Language returned an entity whose offset and length do not fit the submitted document; refusing to treat the text as analyzed.");
            }

            // a boundary inside a surrogate pair cannot be the edge of anything: it says the offsets
            // are not the UTF-16 offsets that were asked for, and then none of them can be trusted
            var start = chunk.Start + entity.Offset;
            if (AzureTextChunker.SplitsSurrogatePair(text, start) || AzureTextChunker.SplitsSurrogatePair(text, start + entity.Length))
            {
                throw new AzurePiiException(
                    code: null,
                    "Azure AI Language returned an entity whose span cuts a surrogate pair in half; refusing to treat the text as analyzed.");
            }

            // the service says what it matched: when that is not what the text holds at the offset,
            // the span points at the wrong place and redacting it would leave the real value visible
            if (entity.Text is null || !text.AsSpan(start, entity.Length).SequenceEqual(entity.Text))
            {
                throw new AzurePiiException(
                    code: null,
                    "Azure AI Language returned an entity whose text is not the text at its offset in the submitted document; refusing to treat the text as analyzed.");
            }

            entities.Add(new AzurePiiEntity(
                entity.Text, entity.Category, entity.Subcategory, start, entity.Length, entity.ConfidenceScore));
        }

        return entities;
    }

    // the service's default redaction: every UTF-16 code unit of an entity becomes '*'
    private static string Mask(string text, List<AzurePiiEntity> entities) =>
        string.Create(text.Length, (text, entities), static (buffer, state) =>
        {
            state.text.CopyTo(buffer);
            foreach (var entity in state.entities)
            {
                buffer.Slice(entity.Offset, entity.Length).Fill('*');
            }
        });

    private static async ValueTask<AzurePiiException> CreateHttpErrorAsync(HttpResponseMessage response, bool isTransient, CancellationToken ct)
    {
        // best effort: the status alone is enough to fail, the service's error codes only add detail
        AzureErrorDetail? error = null;
        try
        {
            error = (await response.Content.ReadFromJsonAsync<AzureAnalyzeTextResponse>(JsonOptions, ct).ConfigureAwait(false))?.Error;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException or InvalidOperationException or IOException or HttpRequestException)
        {
        }

        return CreateError(
            error,
            response.StatusCode,
            isTransient,
            string.Create(CultureInfo.InvariantCulture, $"Azure AI Language request failed with HTTP {(int)response.StatusCode}"));
    }

    // builds "<summary> (<outer code> > <innermost code>)." from the service's error codes only -
    // never from its message or any other body text, the request text or the credential
    private static AzurePiiException CreateError(AzureErrorDetail? error, HttpStatusCode? statusCode, bool isTransient, string summary)
    {
        var (outer, innermost) = error?.Codes() ?? (null, null);
        var codes = string.Equals(outer, innermost, StringComparison.Ordinal) ? innermost : $"{outer} > {innermost}";
        return new AzurePiiException(innermost, codes is null ? summary + "." : $"{summary} ({codes}).", statusCode, isTransient, outer);
    }

    private async ValueTask ApplyAuthAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (_options.TokenProvider is not null)
        {
            var token = await _options.TokenProvider(ct).ConfigureAwait(false);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }
        else
        {
            request.Headers.TryAddWithoutValidation("Ocp-Apim-Subscription-Key", _options.SubscriptionKey);
        }
    }

    /// <summary>
    /// Disposes the <see cref="HttpClient"/> if this client created it; one that was passed in is left
    /// alone. Safe to call more than once.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0 && _ownsClient)
        {
            _httpClient.Dispose();
        }
    }
}
