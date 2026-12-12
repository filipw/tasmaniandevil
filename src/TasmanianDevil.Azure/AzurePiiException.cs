using System.Net;

namespace TasmanianDevil.Azure;

/// <summary>
/// Thrown when Azure AI Language did not return a usable PII detection result: a non-success HTTP
/// status (after any retries), a per-document error (reported on an HTTP 200 in <c>results.errors</c>,
/// so it would otherwise be invisible), a per-document warning that means the document was not
/// analyzed in full, or a success response that does not have the expected shape (no result for a
/// submitted document, an error object in place of results, an entity that does not fit the text,
/// invalid JSON, ...).
/// </summary>
/// <remarks>
/// The message is built from the HTTP status and the service's error codes only. The service's own
/// free-text error message, like every other part of a response body, is never copied into it:
/// nothing guarantees such text does not quote the analyzed document. Neither the analyzed text nor
/// the credential ever appears.
/// </remarks>
public sealed class AzurePiiException : Exception
{
    private const string DefaultMessage = "Azure AI Language returned a document error.";

    /// <summary>
    /// The most specific Azure error code available: the innermost <c>innererror.code</c> when the
    /// service supplies one (e.g. <c>InvalidDocument</c>, <c>UnsupportedLanguageCode</c>), otherwise
    /// the top-level code (e.g. <c>InvalidArgument</c>, <c>401</c>). For a rejected warning it is the
    /// warning code (e.g. <c>DocumentTruncated</c>). <c>null</c> when the service gave no code, e.g.
    /// for a malformed response.
    /// </summary>
    public string? Code { get; }

    /// <summary>
    /// The top-level Azure error code - the broad class of the failure (e.g. <c>InvalidArgument</c>,
    /// <c>InvalidRequest</c>), of which <see cref="Code"/> is the specific reason. The same as
    /// <see cref="Code"/> when the service nested nothing under it; <c>null</c> when there is no code.
    /// </summary>
    public string? OuterCode { get; }

    /// <summary>
    /// The HTTP status code when the failure was a non-success response; <c>null</c> for failures
    /// reported on an HTTP 200 (per-document errors, malformed responses).
    /// </summary>
    public HttpStatusCode? StatusCode { get; }

    /// <summary>
    /// <c>true</c> when the failure is a transient service condition (HTTP 429 or 5xx, after retries
    /// were exhausted) - the only kind of <see cref="AzurePiiException"/> that
    /// <see cref="AzurePiiOptions.FailOpen"/> may swallow. <c>false</c> for authentication and other
    /// request errors, per-document errors and malformed responses, which always propagate.
    /// </summary>
    public bool IsTransient { get; }

    /// <summary>Initializes a new, non-transient instance of the <see cref="AzurePiiException"/> class.</summary>
    /// <param name="code">The Azure error code, if any.</param>
    /// <param name="message">The error message; a generic message is used when <c>null</c>.</param>
    public AzurePiiException(string? code, string? message)
        : this(code, message, statusCode: null, isTransient: false)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="AzurePiiException"/> class.</summary>
    /// <param name="code">The most specific Azure error code, if any.</param>
    /// <param name="message">
    /// The error message; a generic message is used when <c>null</c>. Must not contain the analyzed
    /// text, response body text or secrets.
    /// </param>
    /// <param name="statusCode">The HTTP status code, when the failure was a non-success response.</param>
    /// <param name="isTransient">Whether the failure is a transient service condition (429/5xx).</param>
    /// <param name="outerCode">The top-level Azure error code; defaults to <paramref name="code"/>.</param>
    public AzurePiiException(string? code, string? message, HttpStatusCode? statusCode, bool isTransient, string? outerCode = null)
        : base(message ?? DefaultMessage)
    {
        Code = code;
        OuterCode = outerCode ?? code;
        StatusCode = statusCode;
        IsTransient = isTransient;
    }
}
