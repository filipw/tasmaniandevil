using System.Net;

namespace TasmanianDevil.Remote;

/// <summary>
/// Thrown when a remote PII detector did not return a usable detection result: a non-success HTTP
/// status (after any retries), or a success response that does not follow the wire contract (no
/// <c>entities</c> property, a <c>null</c> body, invalid JSON, ...).
/// </summary>
/// <remarks>
/// <para>
/// The message never contains the analyzed text, the response body or the authentication header value.
/// </para>
/// <para>
/// A custom <see cref="IPiiDetectionClient"/> can throw this with <see cref="IsTransient"/> set to tell
/// <see cref="RemotePiiRecognizer"/> which of its failures <see cref="RemotePiiOptions.FailOpen"/> may
/// swallow.
/// </para>
/// </remarks>
public sealed class RemotePiiException : Exception
{
    /// <summary>
    /// The HTTP status code when the failure was a non-success response; <c>null</c> for a malformed
    /// success response or a non-HTTP transport.
    /// </summary>
    public HttpStatusCode? StatusCode { get; }

    /// <summary>
    /// <c>true</c> when the failure is a transient condition (HTTP 429 or 5xx, after retries were
    /// exhausted) - the only kind of <see cref="RemotePiiException"/> that
    /// <see cref="RemotePiiOptions.FailOpen"/> may swallow. <c>false</c> for authentication and other
    /// request errors and for malformed responses, which always propagate.
    /// </summary>
    public bool IsTransient { get; }

    /// <summary>Initializes a new, non-transient instance of the <see cref="RemotePiiException"/> class.</summary>
    /// <param name="message">The error message. Must not contain the analyzed text or secrets.</param>
    public RemotePiiException(string message)
        : this(message, statusCode: null, isTransient: false)
    {
    }

    /// <summary>Initializes a new instance of the <see cref="RemotePiiException"/> class.</summary>
    /// <param name="message">The error message. Must not contain the analyzed text or secrets.</param>
    /// <param name="statusCode">The HTTP status code, when the failure was a non-success response.</param>
    /// <param name="isTransient">Whether the failure is a transient condition that fail-open may swallow.</param>
    /// <param name="innerException">The underlying exception, if any.</param>
    public RemotePiiException(string message, HttpStatusCode? statusCode, bool isTransient, Exception? innerException = null)
        : base(message, innerException)
    {
        StatusCode = statusCode;
        IsTransient = isTransient;
    }
}
