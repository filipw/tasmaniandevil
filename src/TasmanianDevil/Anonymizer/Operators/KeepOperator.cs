namespace TasmanianDevil.Anonymizer.Operators;

/// <summary>
/// Leaves a PII span unchanged (useful for tracking without anonymizing).
/// <para>
/// <c>keep</c> never un-redacts: where a kept detection overlaps one whose operator changes the text,
/// the overlap goes to the other operator and only the rest is kept. As a reverse operator it means
/// "leave this span as it is".
/// </para>
/// </summary>
public sealed class KeepOperator : IOperator
{
    /// <inheritdoc />
    public string Name => "keep";

    /// <inheritdoc />
    public OperatorType Type => OperatorType.Anonymize;

    /// <inheritdoc />
    public string Operate(string text, IReadOnlyDictionary<string, object> parameters) => text;

    /// <inheritdoc />
    public void Validate(IReadOnlyDictionary<string, object> parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        OperatorParams.RejectUnknownKeys(parameters, Name);
    }
}
