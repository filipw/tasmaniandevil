namespace TasmanianDevil.Azure;

/// <summary>
/// A single entity span returned by Azure AI Language, in Azure's own category vocabulary (before
/// <see cref="AzurePiiOptions.CategoryMap"/> is applied). <see cref="Offset"/>/<see cref="Length"/> are
/// UTF-16 code units - plain .NET <see cref="string"/> indices - because the request always sets
/// <c>stringIndexType: Utf16CodeUnit</c>.
/// </summary>
/// <param name="Text">
/// The detected entity's text. Always exactly the analyzed text at <see cref="Offset"/> for
/// <see cref="Length"/> code units: an answer where the two disagree is rejected as malformed.
/// </param>
/// <param name="Category">Azure's entity category, e.g. <c>Person</c>, <c>Address</c>.</param>
/// <param name="Subcategory">Azure's optional entity subcategory, e.g. <c>StreetAddress</c>.</param>
/// <param name="Offset">
/// Start offset (inclusive) in the text passed to <see cref="AzurePiiClient.DetectAsync"/>, in UTF-16
/// code units - also when that text was sent to Azure as several documents.
/// </param>
/// <param name="Length">Span length, in UTF-16 code units.</param>
/// <param name="ConfidenceScore">Confidence score in the range [0, 1].</param>
public sealed record AzurePiiEntity(string Text, string Category, string? Subcategory, int Offset, int Length, double ConfidenceScore);

/// <summary>
/// A warning the service attached to its answer for a document: the document was analyzed, with a
/// caveat. Only warnings known not to invalidate the result are ever reported this way; any other
/// (<c>DocumentTruncated</c>, or a code this version does not know) fails the call with an
/// <see cref="AzurePiiException"/> instead, because part of the text may not have been analyzed.
/// </summary>
/// <param name="Code">
/// The service's warning code. Currently only <c>LongWordsInDocument</c>: the document contains words
/// longer than 64 characters, which the model truncates, so detections inside such words (a long URL,
/// token or hash) are less reliable.
/// </param>
/// <param name="Offset">
/// Start (inclusive, in UTF-16 code units) of the part of the analyzed text the warning is about: the
/// document sent to the service, which is the whole text unless it had to be split.
/// </param>
/// <param name="Length">Length of that part, in UTF-16 code units.</param>
public sealed record AzurePiiWarning(string Code, int Offset, int Length);

/// <summary>The result of a single <see cref="AzurePiiClient.DetectAsync"/> call.</summary>
/// <param name="Entities">The detected entity spans.</param>
/// <param name="RedactedText">
/// Azure's own redacted-text preview, only populated when <see cref="AzurePiiOptions.PassthroughRedactedText"/>
/// is enabled; otherwise <c>null</c> even though Azure computed it. For a text that had to be split into
/// several documents it is rebuilt locally from <paramref name="Entities"/> (each UTF-16 code unit of
/// an entity replaced by <c>*</c>, the service's default masking).
/// </param>
public sealed record AzurePiiDetectionResult(IReadOnlyList<AzurePiiEntity> Entities, string? RedactedText)
{
    /// <summary>
    /// Warnings the service attached to its answer, in text order; empty when there were none. See
    /// <see cref="AzurePiiWarning"/> for which warnings can appear here.
    /// </summary>
    public IReadOnlyList<AzurePiiWarning> Warnings { get; init; } = [];
}
