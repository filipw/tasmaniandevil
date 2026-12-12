namespace TasmanianDevil.Anonymizer.Operators;

/// <summary>
/// Selects an operator by name and carries its parameters.
/// <para>
/// Operator configurations are passed to the engines as a map from entity type to
/// <see cref="OperatorConfig"/>. The entity type of a span is looked up in that map as the map itself
/// compares keys - exactly and case-sensitively for a plain <see cref="Dictionary{TKey, TValue}"/>,
/// case-insensitively if you built it with such a comparer - and falls back to the entry stored
/// under <see cref="DefaultKey"/>.
/// </para>
/// </summary>
public sealed class OperatorConfig
{
    /// <summary>
    /// The reserved map key of the fallback configuration, used for every entity type that has no
    /// entry of its own. It is not an entity type; a key that differs from it only by case (in a
    /// case-sensitive map) is rejected rather than silently treated as one.
    /// </summary>
    public const string DefaultKey = "DEFAULT";

    /// <summary>Initializes a new instance of the <see cref="OperatorConfig"/> class.</summary>
    /// <param name="operatorName">The operator's name (e.g. <c>replace</c>, <c>mask</c>).</param>
    /// <param name="parameters">The operator's parameters, keyed by the constants on <see cref="OperatorParams"/>.</param>
    public OperatorConfig(string operatorName, IReadOnlyDictionary<string, object>? parameters = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(operatorName);
        OperatorName = operatorName;
        Parameters = parameters ?? new Dictionary<string, object>();
    }

    /// <summary>The operator's name (e.g. <c>replace</c>, <c>mask</c>).</summary>
    public string OperatorName { get; }

    /// <summary>The operator's parameters.</summary>
    public IReadOnlyDictionary<string, object> Parameters { get; }
}
