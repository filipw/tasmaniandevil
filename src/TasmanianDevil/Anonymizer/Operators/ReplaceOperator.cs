namespace TasmanianDevil.Anonymizer.Operators;

/// <summary>
/// Replaces a PII span with a fixed value. Without <c>new_value</c> the replacement is
/// <c>&lt;ENTITY_TYPE&gt;</c>; an explicit empty <c>new_value</c> removes the text (like <c>redact</c>).
/// </summary>
public sealed class ReplaceOperator : IOperator
{
    /// <inheritdoc />
    public string Name => "replace";

    /// <inheritdoc />
    public OperatorType Type => OperatorType.Anonymize;

    /// <inheritdoc />
    public string Operate(string text, IReadOnlyDictionary<string, object> parameters)
    {
        // only a missing key means "use the tag": an empty value was asked for explicitly
        if (parameters.ContainsKey(OperatorParams.NewValue))
        {
            return GetNewValue(parameters);
        }

        return $"<{OperatorParams.Get<string>(parameters, OperatorParams.EntityType, string.Empty)}>";
    }

    /// <inheritdoc />
    public void Validate(IReadOnlyDictionary<string, object> parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        OperatorParams.RejectUnknownKeys(parameters, Name, OperatorParams.NewValue);

        if (parameters.ContainsKey(OperatorParams.NewValue))
        {
            GetNewValue(parameters);
        }
    }

    private static string GetNewValue(IReadOnlyDictionary<string, object> parameters) =>
        OperatorParams.Unwrap(parameters[OperatorParams.NewValue]) as string
        ?? throw new ArgumentException($"Invalid parameter: '{OperatorParams.NewValue}' must be a string.");
}
