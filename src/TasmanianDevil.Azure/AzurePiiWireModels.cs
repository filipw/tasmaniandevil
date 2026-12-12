using System.Text.Json.Serialization;

namespace TasmanianDevil.Azure;

/// <summary>
/// Wire request body for <c>POST {Endpoint}/language/:analyze-text?api-version=...</c>, the
/// <c>PiiEntityRecognition</c> task.
/// </summary>
internal sealed class AzureAnalyzeTextRequest
{
    [JsonPropertyName("kind")]
    public required string Kind { get; init; }

    [JsonPropertyName("parameters")]
    public required AzurePiiTaskParameters Parameters { get; init; }

    [JsonPropertyName("analysisInput")]
    public required AzureAnalysisInput AnalysisInput { get; init; }
}

internal sealed class AzurePiiTaskParameters
{
    [JsonPropertyName("modelVersion")]
    public string? ModelVersion { get; init; }

    [JsonPropertyName("domain")]
    public string? Domain { get; init; }

    [JsonPropertyName("piiCategories")]
    public IReadOnlyList<string>? PiiCategories { get; init; }

    /// <summary>
    /// Mandatory: the service default (<c>TextElements_v8</c>) misaligns offsets against .NET strings
    /// for surrogate-pair text (emoji etc.); this must always be sent as <c>Utf16CodeUnit</c>.
    /// </summary>
    [JsonPropertyName("stringIndexType")]
    public required string StringIndexType { get; init; }

    [JsonPropertyName("loggingOptOut")]
    public bool LoggingOptOut { get; init; }
}

internal sealed class AzureAnalysisInput
{
    [JsonPropertyName("documents")]
    public required IReadOnlyList<AzureDocumentInput> Documents { get; init; }
}

internal sealed class AzureDocumentInput
{
    [JsonPropertyName("id")]
    public required string Id { get; init; }

    [JsonPropertyName("language")]
    public required string Language { get; init; }

    [JsonPropertyName("text")]
    public required string Text { get; init; }
}

/// <summary>
/// Wire response body: <c>{ "kind", "results": { "documents", "errors", "modelVersion" } }</c>. A
/// request-level failure carries <c>{ "error": { ... } }</c> instead of <c>results</c>.
/// </summary>
internal sealed class AzureAnalyzeTextResponse
{
    [JsonPropertyName("kind")]
    public string? Kind { get; init; }

    [JsonPropertyName("results")]
    public AzurePiiResults? Results { get; init; }

    [JsonPropertyName("error")]
    public AzureErrorDetail? Error { get; init; }
}

internal sealed class AzurePiiResults
{
    [JsonPropertyName("documents")]
    public List<AzurePiiDocumentResult?>? Documents { get; init; }

    [JsonPropertyName("errors")]
    public List<AzureDocumentError?>? Errors { get; init; }

    [JsonPropertyName("modelVersion")]
    public string? ModelVersion { get; init; }
}

/// <summary>A per-document error entry: the service returns HTTP 200 but reports the failure here.</summary>
internal sealed class AzureDocumentError
{
    [JsonPropertyName("id")]
    public string? Id { get; init; }

    [JsonPropertyName("error")]
    public AzureErrorDetail? Error { get; init; }
}

/// <summary>
/// The service error object. The top-level <see cref="Code"/> is a broad class (typically just
/// <c>InvalidArgument</c>); the specific reason - <c>InvalidDocument</c>, <c>UnsupportedLanguageCode</c>,
/// ... - is in the (possibly nested) <see cref="InnerError"/>.
/// </summary>
/// <remarks>
/// The service's free-text <c>message</c> is deliberately not modelled: it is response body text, and
/// nothing guarantees it never quotes the submitted document, so it must not reach an exception.
/// </remarks>
internal sealed class AzureErrorDetail
{
    // an error code is an identifier; anything longer or of another shape is not treated as one
    private const int MaxCodeLength = 64;

    [JsonPropertyName("code")]
    public string? Code { get; init; }

    [JsonPropertyName("innererror")]
    public AzureErrorDetail? InnerError { get; init; }

    /// <summary>
    /// Returns the top-level code and the most specific one: that of the deepest <c>innererror</c>
    /// that has a usable code, which is the top-level code itself when nothing is nested.
    /// </summary>
    public (string? Outer, string? Innermost) Codes()
    {
        var outer = Sanitize(Code);
        var innermost = outer;

        // depth-bounded so a pathological response cannot keep this walking
        var current = InnerError;
        for (var depth = 0; current is not null && depth < 8; depth++, current = current.InnerError)
        {
            innermost = Sanitize(current.Code) ?? innermost;
        }

        return (outer ?? innermost, innermost);
    }

    /// <summary>
    /// Returns <paramref name="code"/> when it has the shape of an error code (a short run of ASCII
    /// letters, digits, <c>_</c>, <c>-</c> and <c>.</c>), otherwise <c>null</c>. Codes are the only
    /// part of a response body that is ever copied into an exception, so a value that could be a
    /// stretch of prose - and with it a piece of the analyzed document - is dropped.
    /// </summary>
    public static string? Sanitize(string? code)
    {
        if (string.IsNullOrEmpty(code) || code.Length > MaxCodeLength)
        {
            return null;
        }

        foreach (var c in code)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-' or '.'))
            {
                return null;
            }
        }

        return code;
    }
}

/// <summary>A per-document warning: the document was answered, with a caveat named by <see cref="Code"/>.</summary>
internal sealed class AzureDocumentWarning
{
    [JsonPropertyName("code")]
    public string? Code { get; init; }
}

internal sealed class AzurePiiDocumentResult
{
    [JsonPropertyName("id")]
    public string? Id { get; init; }

    [JsonPropertyName("redactedText")]
    public string? RedactedText { get; init; }

    [JsonPropertyName("entities")]
    public List<AzurePiiEntityDto?>? Entities { get; init; }

    [JsonPropertyName("warnings")]
    public List<AzureDocumentWarning?>? Warnings { get; init; }
}

/// <summary>
/// Wire representation of a single detected entity, before <see cref="AzurePiiOptions.CategoryMap"/> is
/// applied. Every member the recognizer relies on is <c>required</c>: an entity without, say, a
/// <c>confidenceScore</c> would otherwise be read as score 0 and silently discarded downstream, so its
/// absence fails deserialization instead.
/// </summary>
internal sealed class AzurePiiEntityDto
{
    [JsonPropertyName("text")]
    public required string Text { get; init; }

    [JsonPropertyName("category")]
    public required string Category { get; init; }

    [JsonPropertyName("subcategory")]
    public string? Subcategory { get; init; }

    [JsonPropertyName("offset")]
    public required int Offset { get; init; }

    [JsonPropertyName("length")]
    public required int Length { get; init; }

    [JsonPropertyName("confidenceScore")]
    public required double ConfidenceScore { get; init; }
}
