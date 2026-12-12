using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;

namespace TasmanianDevil.Azure.Tests;

/// <summary>Replays a fixed sequence of responses (the last one repeats) and records every request.</summary>
internal sealed class ScriptedHandler(params Func<HttpResponseMessage>[] responses) : HttpMessageHandler
{
    public List<string> RequestBodies { get; } = [];

    public int Calls => RequestBodies.Count;

    public static Func<HttpResponseMessage> Json(HttpStatusCode status, string body, Action<HttpResponseMessage>? configure = null) => () =>
    {
        var response = new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        configure?.Invoke(response);
        return response;
    };

    public static Func<HttpResponseMessage> Status(HttpStatusCode status, Action<HttpResponseMessage>? configure = null) =>
        Json(status, $$"""{ "error": { "code": "{{(int)status}}", "message": "simulated {{(int)status}}" } }""", configure);

    public static Func<HttpResponseMessage> Throw(Exception exception) => () => throw exception;

    /// <summary>A well-formed success response for a single document with id "1" and no entities.</summary>
    public static Func<HttpResponseMessage> EmptySuccess() =>
        Json(HttpStatusCode.OK, """{ "results": { "documents": [ { "id": "1", "entities": [] } ], "errors": [] } }""");

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        RequestBodies.Add(request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken));
        var index = Math.Min(RequestBodies.Count, responses.Length) - 1;
        return responses[index]();
    }
}

/// <summary>
/// A stand-in for the Azure AI Language PII endpoint that behaves like the documented service where it
/// matters for chunking: it enforces the per-document text-element limit and the per-request document
/// limit, answers each document by its id, and reports offsets relative to the document it was sent,
/// in UTF-16 code units. "Detection" is a literal search for the configured needles; like the real
/// model, it also reports the visible part of a needle that a document boundary cut in half.
/// </summary>
internal sealed class FakeLanguageService : HttpMessageHandler
{
    private const int MinimumFragment = 4;

    /// <summary>
    /// Counts text elements the way the live service was measured to (December 2026): a surrogate pair
    /// is one element and combining marks join their base, but there are no extended grapheme clusters -
    /// ZWJ sequences, flags, Hangul jamo and Thai SARA AM count per code point. This is not
    /// <see cref="StringInfo.LengthInTextElements"/>, which counts each of those as one.
    /// </summary>
    public static int CountTextElements(string text)
    {
        var count = 0;
        var first = true;
        foreach (var rune in text.EnumerateRunes())
        {
            var isMark = Rune.GetUnicodeCategory(rune)
                is UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark;
            if (first || !isMark)
            {
                count++;
            }

            first = false;
        }

        return count;
    }

    public int MaxTextElementsPerDocument { get; init; } = 5120;

    public int MaxDocumentsPerRequest { get; init; } = 5;

    /// <summary>Needle text -> Azure category.</summary>
    public Dictionary<string, string> Needles { get; } = new(StringComparer.Ordinal);

    /// <summary>When set, a document for which this returns true is answered with a document error.</summary>
    public Func<string, bool>? RejectDocument { get; init; }

    /// <summary>When set, documents for which this returns true are silently left out of the response.</summary>
    public Func<string, bool>? OmitDocument { get; init; }

    /// <summary>The documents of every request received, in order.</summary>
    public List<List<(string Id, string Text)>> Requests { get; } = [];

    public IEnumerable<(string Id, string Text)> AllDocuments => Requests.SelectMany(r => r);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        using var body = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(cancellationToken));
        var documents = body.RootElement.GetProperty("analysisInput").GetProperty("documents").EnumerateArray()
            .Select(d => (Id: d.GetProperty("id").GetString()!, Text: d.GetProperty("text").GetString()!))
            .ToList();
        Requests.Add(documents);

        if (body.RootElement.GetProperty("parameters").GetProperty("stringIndexType").GetString() != "Utf16CodeUnit")
        {
            throw new InvalidOperationException("the fake only speaks Utf16CodeUnit offsets");
        }

        if (documents.Count > MaxDocumentsPerRequest)
        {
            return Respond(HttpStatusCode.BadRequest, new
            {
                error = new
                {
                    code = "InvalidRequest",
                    message = "Invalid document in request.",
                    innererror = new { code = "InvalidDocumentBatch", message = "The number of documents in the request have exceeded the data limitations." },
                },
            });
        }

        var results = new List<object>();
        var errors = new List<object>();
        foreach (var (id, text) in documents)
        {
            if (OmitDocument?.Invoke(text) == true)
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(text))
            {
                errors.Add(DocumentError(id, "Document text is empty."));
            }
            else if (CountTextElements(text) > MaxTextElementsPerDocument)
            {
                errors.Add(DocumentError(id, "A document within the request was too large to be processed. Limit document size to: 5120 text elements."));
            }
            else if (RejectDocument?.Invoke(text) == true)
            {
                errors.Add(DocumentError(id, "simulated rejection"));
            }
            else
            {
                results.Add(new { id, redactedText = "<service redacted text>", entities = Detect(text), warnings = Array.Empty<object>() });
            }
        }

        return Respond(HttpStatusCode.OK, new
        {
            kind = "PiiEntityRecognitionResults",
            results = new { documents = results, errors, modelVersion = "2025-01-01" },
        });
    }

    private List<object> Detect(string text)
    {
        var entities = new List<(int Offset, object Entity)>();
        foreach (var (needle, category) in Needles)
        {
            for (var at = text.IndexOf(needle, StringComparison.Ordinal); at >= 0; at = text.IndexOf(needle, at + 1, StringComparison.Ordinal))
            {
                entities.Add((at, Entity(needle, category, at, 0.9)));
            }

            // the head of a needle cut off by the end of the document...
            for (var visible = needle.Length - 1; visible >= MinimumFragment; visible--)
            {
                if (text.EndsWith(needle[..visible], StringComparison.Ordinal))
                {
                    entities.Add((text.Length - visible, Entity(needle[..visible], category, text.Length - visible, 0.6)));
                    break;
                }
            }

            // ...and the tail of one cut off by its start
            for (var visible = needle.Length - 1; visible >= MinimumFragment; visible--)
            {
                if (text.StartsWith(needle[^visible..], StringComparison.Ordinal))
                {
                    entities.Add((0, Entity(needle[^visible..], category, 0, 0.6)));
                    break;
                }
            }
        }

        return [.. entities.OrderBy(e => e.Offset).Select(e => e.Entity)];
    }

    private static object Entity(string text, string category, int offset, double confidenceScore) =>
        new { text, category, offset, length = text.Length, confidenceScore };

    private static object DocumentError(string id, string innerMessage) => new
    {
        id,
        error = new
        {
            code = "InvalidArgument",
            message = "Invalid document in request.",
            innererror = new { code = "InvalidDocument", message = innerMessage },
        },
    };

    private static HttpResponseMessage Respond(HttpStatusCode status, object payload) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json") };
}

/// <summary>A clock frozen at a fixed instant, for HTTP-date <c>Retry-After</c> tests.</summary>
internal sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}
