using System.Globalization;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace TasmanianDevil.Remote;

/// <summary>
/// HTTP implementation of <see cref="IPiiDetectionClient"/> against the generic remote PII detection
/// wire contract: <c>POST {endpoint}</c> with request <c>{ "text", "language", "entities" }</c> and
/// response <c>{ "entities": [{ "type", "start", "end", "score" }] }</c>. Any JSON server implementing
/// this contract works - e.g. a small sidecar wrapping TasmanianDevil + the GLiNER ONNX bridge.
/// </summary>
/// <remarks>
/// The client never returns an unverified result: HTTP 429/5xx and transport errors are retried up to
/// <see cref="RemotePiiOptions.MaxRetries"/> times, and any remaining non-success status - or a success
/// response without the <c>entities</c> property - throws a <see cref="RemotePiiException"/>. "No PII"
/// is only ever reported for an explicit <c>{ "entities": [] }</c>, and an entity that lacks its
/// <c>type</c>, <c>start</c>, <c>end</c> or <c>score</c> makes the whole response malformed.
/// <para>
/// Ownership: a client created from options alone creates its own <see cref="HttpClient"/> and
/// disposes it; a client handed an <see cref="HttpClient"/> never disposes that instance.
/// <see cref="Dispose"/> may be called any number of times; using a disposed client throws
/// <see cref="ObjectDisposedException"/>.
/// </para>
/// </remarks>
public sealed class HttpPiiDetectionClient : IPiiDetectionClient, IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly HttpClient _httpClient;
    private readonly RemotePiiOptions _options;
    private readonly bool _ownsClient;
    private int _disposed;

    /// <summary>Creates a client with a new <see cref="HttpClient"/> that it owns and disposes.</summary>
    /// <param name="options">Transport configuration; <see cref="RemotePiiOptions.Endpoint"/> is required.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">An option is missing or invalid.</exception>
    public HttpPiiDetectionClient(RemotePiiOptions options) : this(options, httpClient: null)
    {
    }

    /// <summary>
    /// Creates a client over an existing <see cref="HttpClient"/> (e.g. from <c>IHttpClientFactory</c>).
    /// The <paramref name="httpClient"/> stays the caller's: this client never disposes it.
    /// </summary>
    /// <param name="httpClient">The HTTP client to send requests with.</param>
    /// <param name="options">Transport configuration; <see cref="RemotePiiOptions.Endpoint"/> is required.</param>
    /// <exception cref="ArgumentNullException">An argument is <c>null</c>.</exception>
    /// <exception cref="ArgumentException">An option is missing or invalid.</exception>
    public HttpPiiDetectionClient(HttpClient httpClient, RemotePiiOptions options)
        : this(options, httpClient ?? throw new ArgumentNullException(nameof(httpClient)))
    {
    }

    // options are validated before an owned HttpClient is created, so a rejected configuration
    // leaves nothing behind to dispose
    private HttpPiiDetectionClient(RemotePiiOptions options, HttpClient? httpClient)
    {
        RemotePiiOptions.ValidateForClient(options);

        _options = options;
        _httpClient = httpClient ?? new HttpClient();
        _ownsClient = httpClient is null;
    }

    /// <summary>How the wait before a retry is performed; replaceable so tests do not sleep.</summary>
    internal Func<TimeSpan, CancellationToken, Task> DelayAsync { get; set; } = static (delay, ct) => Task.Delay(delay, ct);

    /// <summary>Clock used to turn an HTTP-date <c>Retry-After</c> into a wait; replaceable for tests.</summary>
    internal TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <inheritdoc />
    /// <exception cref="RemotePiiException">
    /// The detector answered with a non-success status (after retries) or with a success response that
    /// does not follow the wire contract.
    /// </exception>
    /// <exception cref="HttpRequestException">The request could not be sent (after retries).</exception>
    /// <exception cref="ObjectDisposedException">The client has been disposed.</exception>
    public async ValueTask<IReadOnlyList<RemotePiiEntity>> DetectAsync(
        string text, string language, IReadOnlyList<string> entities, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(language);
        ArgumentNullException.ThrowIfNull(entities);

        var request = new RemotePiiDetectionRequest
        {
            Text = text,
            Language = language,
            Entities = entities,
            IncludeRedactedText = _options.RequestRedactedTextPassthrough ? true : null,
        };

        for (var attempt = 0; ; attempt++)
        {
            // never start (or repeat) a request once the caller or the recognizer timeout gave up
            ct.ThrowIfCancellationRequested();

            TimeSpan delay;
            try
            {
                // a request message cannot be re-sent, so each attempt builds its own
                using var httpRequest = new HttpRequestMessage(HttpMethod.Post, _options.Endpoint)
                {
                    Content = JsonContent.Create(request, options: JsonOptions),
                };

                if (!string.IsNullOrWhiteSpace(_options.AuthHeaderName))
                {
                    httpRequest.Headers.TryAddWithoutValidation(_options.AuthHeaderName, _options.AuthHeaderValue);
                }

                using var response = await _httpClient.SendAsync(httpRequest, ct).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    return await ReadEntitiesAsync(response, ct).ConfigureAwait(false);
                }

                // only 429 and 5xx are worth repeating; 400/401/403/404 are configuration or request
                // errors that the same request will hit again. The body is deliberately not read into
                // the message: a generic detector's error payload routinely echoes the submitted text
                var transient = RemoteRetryPolicy.IsTransientStatus(response.StatusCode);
                if (!transient || attempt >= _options.MaxRetries)
                {
                    throw new RemotePiiException(
                        string.Create(CultureInfo.InvariantCulture, $"The remote PII detector responded with HTTP {(int)response.StatusCode}."),
                        response.StatusCode,
                        transient);
                }

                delay = RemoteRetryPolicy.GetDelay(response, attempt, _options.MaxRetryDelay, TimeProvider);
            }
            catch (HttpRequestException ex) when (attempt < _options.MaxRetries && RemoteRetryPolicy.IsTransient(ex) && !ct.IsCancellationRequested)
            {
                delay = RemoteRetryPolicy.GetDelay(response: null, attempt, _options.MaxRetryDelay, TimeProvider);
            }

            await DelayAsync(delay, ct).ConfigureAwait(false);
        }
    }

    private static async ValueTask<IReadOnlyList<RemotePiiEntity>> ReadEntitiesAsync(HttpResponseMessage response, CancellationToken ct)
    {
        RemotePiiDetectionResponse? payload;
        try
        {
            payload = await response.Content.ReadFromJsonAsync<RemotePiiDetectionResponse>(JsonOptions, ct).ConfigureAwait(false);
        }
        catch (JsonException ex)
        {
            // deliberately not chained: a JsonException message can quote fragments of the body
            throw new RemotePiiException(
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"The remote PII detector responded with HTTP {(int)response.StatusCode} and a body that is not valid JSON for the detection contract (line {ex.LineNumber}, byte {ex.BytePositionInLine})."));
        }

        // an HTTP 200 carrying {}, null or an error object ({ "error": ... }, { "detail": ... }) is not
        // an answer; only an explicit "entities" array - empty included - is
        if (payload?.Entities is not { } entities)
        {
            throw new RemotePiiException(
                "The remote PII detector responded with a success status but without the required 'entities' property; refusing to treat the text as analyzed.");
        }

        var result = new List<RemotePiiEntity>(entities.Count);
        foreach (var entity in entities)
        {
            if (entity is null)
            {
                throw new RemotePiiException("The remote PII detector returned a null entry in 'entities'.");
            }

            result.Add(new RemotePiiEntity(entity.Type, entity.Start, entity.End, entity.Score));
        }

        return result;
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
