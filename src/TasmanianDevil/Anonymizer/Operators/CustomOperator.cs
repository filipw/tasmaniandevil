namespace TasmanianDevil.Anonymizer.Operators;

/// <summary>
/// Applies a user-supplied function to a PII span. The function is passed via the <c>lambda</c>
/// parameter as a <see cref="Func{String, String}"/> and must return the replacement text (an empty
/// string removes the value); returning <c>null</c> is an error.
/// <para>
/// The engine cannot know what the function does. It treats the span as replaced in full when it
/// resolves overlapping detections, and as not reversible unless the caller supplies a reverse
/// operator for it.
/// </para>
/// </summary>
public sealed class CustomOperator : IOperator
{
    /// <summary>Parameter key holding the transformation function.</summary>
    public const string Lambda = "lambda";

    /// <inheritdoc />
    public string Name => "custom";

    /// <inheritdoc />
    public OperatorType Type => OperatorType.Anonymize;

    /// <inheritdoc />
    /// <exception cref="InvalidOperationException">The function returned <c>null</c>.</exception>
    public string Operate(string text, IReadOnlyDictionary<string, object> parameters) =>
        GetLambda(parameters)(text)
        ?? throw new InvalidOperationException(
            $"The '{Lambda}' of the '{Name}' operator returned null. It must return the replacement text (use an empty string to remove the value).");

    /// <inheritdoc />
    public void Validate(IReadOnlyDictionary<string, object> parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        OperatorParams.RejectUnknownKeys(parameters, Name, Lambda);
        GetLambda(parameters);
    }

    private static Func<string, string> GetLambda(IReadOnlyDictionary<string, object> parameters) =>
        parameters.TryGetValue(Lambda, out var value) && value is Func<string, string> fn
            ? fn
            : throw new ArgumentException($"Invalid parameter: '{Lambda}' is required and must be a Func<string, string>.");
}
