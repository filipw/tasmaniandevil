namespace TasmanianDevil.Analyzer;

/// <summary>
/// Thrown when a recognizer's pattern exceeds its match-time budget. Analysis fails as a whole rather
/// than returning partial results: a pattern that was cut short may have missed PII, and returning
/// the text as if it had been fully analyzed would silently under-redact it. The exception identifies
/// the recognizer and pattern only and never carries the analyzed text: the underlying
/// <see cref="System.Text.RegularExpressions.RegexMatchTimeoutException"/>, whose <c>Input</c>
/// property holds that text, is deliberately not attached as an inner exception.
/// </summary>
public sealed class RecognizerTimeoutException : TimeoutException
{
    /// <summary>Initializes a new instance of the <see cref="RecognizerTimeoutException"/> class.</summary>
    public RecognizerTimeoutException(string recognizerName, string patternName, TimeSpan timeout)
        : base(
            $"Recognizer '{recognizerName}' pattern '{patternName}' exceeded its match timeout of {timeout.TotalSeconds:0.###}s. " +
            "Analysis was aborted so the text is not treated as fully analyzed.")
    {
        RecognizerName = recognizerName;
        PatternName = patternName;
        Timeout = timeout;
    }

    /// <summary>The name of the recognizer whose pattern timed out.</summary>
    public string RecognizerName { get; }

    /// <summary>The name of the pattern that timed out.</summary>
    public string PatternName { get; }

    /// <summary>The match-time budget that was exceeded.</summary>
    public TimeSpan Timeout { get; }
}
