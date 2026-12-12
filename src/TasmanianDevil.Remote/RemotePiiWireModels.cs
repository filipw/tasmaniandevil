using System.Text.Json.Serialization;

namespace TasmanianDevil.Remote;

/// <summary>
/// Wire request body for the generic remote PII detection contract:
/// <c>POST {endpoint}</c> with <c>{ "text", "language", "entities" }</c>.
/// </summary>
internal sealed class RemotePiiDetectionRequest
{
    [JsonPropertyName("text")]
    public required string Text { get; init; }

    [JsonPropertyName("language")]
    public required string Language { get; init; }

    [JsonPropertyName("entities")]
    public required IReadOnlyList<string> Entities { get; init; }

    /// <summary>Only sent when <see cref="RemotePiiOptions.RequestRedactedTextPassthrough"/> is true.</summary>
    [JsonPropertyName("includeRedactedText")]
    public bool? IncludeRedactedText { get; init; }
}

/// <summary>
/// Wire response body: <c>{ "entities": [{ "type", "start", "end", "score" }] }</c>, plus an optional
/// <c>redactedText</c> field mirrored from <see cref="RemotePiiDetectionRequest.IncludeRedactedText"/>.
/// </summary>
internal sealed class RemotePiiDetectionResponse
{
    /// <summary>
    /// Required by the contract. Deliberately has no default: <c>null</c> here means the property was
    /// absent (or null) in the response, which must not be read as "no entities found".
    /// </summary>
    [JsonPropertyName("entities")]
    public List<RemotePiiEntityDto?>? Entities { get; init; }

    [JsonPropertyName("redactedText")]
    public string? RedactedText { get; init; }
}

/// <summary>
/// Wire representation of a single entity span, before <see cref="RemotePiiOptions.CategoryMap"/> is
/// applied. Every member is <c>required</c>, so an entity that lacks one fails deserialization: read
/// as a default, a missing <c>score</c> would be 0 and the engine would silently discard the entity,
/// and a missing <c>start</c> would be 0 and point the span at the wrong text.
/// </summary>
internal sealed class RemotePiiEntityDto
{
    [JsonPropertyName("type")]
    public required string Type { get; init; }

    [JsonPropertyName("start")]
    public required int Start { get; init; }

    [JsonPropertyName("end")]
    public required int End { get; init; }

    [JsonPropertyName("score")]
    public required double Score { get; init; }
}
