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
/// is only ever reported for an explicit <c>{ "entities": [] }</c>.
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

    /// <summary>Creates a client with a new, owned <see cref="HttpClient"/>.</summary>
    public HttpPiiDetectionClient(RemotePiiOptions options) : this(new HttpClient(), options, ownsClient: true)
    {
    }

    /// <summary>Creates a client over an existing <see cref="HttpClient"/> (e.g. from <c>IHttpClientFactory</c>).</summary>
    public HttpPiiDetectionClient(HttpClient httpClient, RemotePiiOptions options) : this(httpClient, options, ownsClient: false)
    {
    }

    private HttpPiiDetectionClient(HttpClient httpClient, RemotePiiOptions options, bool ownsClient)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(options.Endpoint))
        {
            throw new ArgumentException("RemotePiiOptions.Endpoint is required.", nameof(options));
        }

        if (options.MaxRetries < 0)
        {
            throw new ArgumentException("RemotePiiOptions.MaxRetries must not be negative.", nameof(options));
        }

        if (options.MaxRetryDelay < TimeSpan.Zero)
        {
            throw new ArgumentException("RemotePiiOptions.MaxRetryDelay must not be negative.", nameof(options));
        }

        _httpClient = httpClient;
        _options = options;
        _ownsClient = ownsClient;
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
    public async ValueTask<IReadOnlyList<RemotePiiEntity>> DetectAsync(
        string text, string language, IReadOnlyList<string> entities, CancellationToken ct = default)
    {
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

                if (_options.AuthHeaderName is not null)
                {
                    httpRequest.Headers.TryAddWithoutValidation(_options.AuthHeaderName, _options.AuthHeaderValue ?? string.Empty);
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

    /// <inheritdoc />
    public void Dispose()
    {
        if (_ownsClient)
        {
            _httpClient.Dispose();
        }
    }
}
