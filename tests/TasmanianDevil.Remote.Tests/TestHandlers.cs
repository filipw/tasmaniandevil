using System.Net;
using System.Text;

namespace TasmanianDevil.Remote.Tests;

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
        Json(status, """{ "error": "simulated failure" }""", configure);

    public static Func<HttpResponseMessage> Throw(Exception exception) => () => throw exception;

    /// <summary>A contract-conforming success response with no entities.</summary>
    public static Func<HttpResponseMessage> EmptySuccess() => Json(HttpStatusCode.OK, """{ "entities": [] }""");

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        RequestBodies.Add(request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken));
        var index = Math.Min(RequestBodies.Count, responses.Length) - 1;
        return responses[index]();
    }
}

/// <summary>A clock frozen at a fixed instant, for HTTP-date <c>Retry-After</c> tests.</summary>
internal sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}
