using System.Net;

namespace TasmanianDevil.Remote;

/// <summary>Classifies failures as transient and computes the wait before a retry.</summary>
internal static class RemoteRetryPolicy
{
    /// <summary>First backoff step when the response carries no usable <c>Retry-After</c>; doubles per attempt.</summary>
    internal static readonly TimeSpan BaseDelay = TimeSpan.FromMilliseconds(500);

    /// <summary>HTTP 429 and 5xx are the only statuses worth retrying (and the only ones fail-open may swallow).</summary>
    public static bool IsTransientStatus(HttpStatusCode statusCode) =>
        statusCode == HttpStatusCode.TooManyRequests || (int)statusCode is >= 500 and <= 599;

    /// <summary>
    /// A transport-level failure (no status: DNS, connection, TLS, reset) is transient; one that carries
    /// a status - e.g. thrown by <c>EnsureSuccessStatusCode</c> in a custom client or handler - is
    /// judged by it.
    /// </summary>
    public static bool IsTransient(HttpRequestException exception) =>
        exception.StatusCode is not { } statusCode || IsTransientStatus(statusCode);

    /// <summary>
    /// Whether <paramref name="exception"/> is a transient condition - the only kind
    /// <see cref="RemotePiiOptions.FailOpen"/> is ever applied to.
    /// </summary>
    public static bool IsTransient(Exception exception) => exception switch
    {
        RemotePiiException remote => remote.IsTransient,
        HttpRequestException http => IsTransient(http),
        TimeoutException => true,
        _ => false,
    };

    /// <summary>
    /// The wait before retry number <paramref name="attempt"/> + 1: the response's <c>Retry-After</c>
    /// (delta-seconds or HTTP-date) when present, otherwise <see cref="BaseDelay"/> doubled per attempt;
    /// always within <c>[0, maxDelay]</c>.
    /// </summary>
    public static TimeSpan GetDelay(HttpResponseMessage? response, int attempt, TimeSpan maxDelay, TimeProvider timeProvider)
    {
        TimeSpan delay;
        var retryAfter = response?.Headers.RetryAfter;
        if (retryAfter?.Delta is { } delta)
        {
            delay = delta;
        }
        else if (retryAfter?.Date is { } date)
        {
            delay = date - timeProvider.GetUtcNow();
        }
        else
        {
            delay = TimeSpan.FromTicks(BaseDelay.Ticks << Math.Clamp(attempt, 0, 16));
        }

        if (delay < TimeSpan.Zero)
        {
            return TimeSpan.Zero;
        }

        return delay > maxDelay ? maxDelay : delay;
    }
}
