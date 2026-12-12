namespace TasmanianDevil.Remote;

/// <summary>
/// Abstraction for an out-of-process PII detector. Implementations call an external service (a
/// generic HTTP sidecar via <see cref="HttpPiiDetectionClient"/>, or a custom transport) and return
/// entity spans only - detection, not anonymization; the caller's <c>AnonymizerEngine</c> still owns
/// redaction.
/// </summary>
public interface IPiiDetectionClient
{
    /// <summary>
    /// Detects PII entities in <paramref name="text"/>.
    /// </summary>
    /// <remarks>
    /// Implementations must throw when they could not obtain an answer - returning an empty list means
    /// "analyzed, no PII found". <see cref="RemotePiiRecognizer"/> treats a
    /// <see cref="TimeoutException"/>, a transport-level or 429/5xx <see cref="HttpRequestException"/>
    /// and a <see cref="RemotePiiException"/> flagged <see cref="RemotePiiException.IsTransient"/> as
    /// transient (the only failures <see cref="RemotePiiOptions.FailOpen"/> may swallow); every other
    /// exception always propagates.
    /// </remarks>
    /// <param name="text">The text to analyze. Sent to the remote service as-is (raw, unredacted).</param>
    /// <param name="language">The analysis language (e.g. <c>en</c>).</param>
    /// <param name="entities">
    /// The entity types to look for, in the detector's own vocabulary: <see cref="RemotePiiRecognizer"/>
    /// translates the canonical types it was asked for back through
    /// <see cref="RemotePiiOptions.CategoryMap"/> before calling.
    /// </param>
    /// <param name="ct">Cancellation token.</param>
    ValueTask<IReadOnlyList<RemotePiiEntity>> DetectAsync(
        string text, string language, IReadOnlyList<string> entities, CancellationToken ct = default);
}
