using System.Collections.Concurrent;

namespace TasmanianDevil.Anonymizer.Operators;

/// <summary>
/// Resolves <see cref="IOperator"/> instances by name and type. Registration and lookup are
/// thread-safe: the engines that own a factory are shared across threads.
/// </summary>
public sealed class OperatorsFactory
{
    private readonly ConcurrentDictionary<string, IOperator> _anonymizers = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, IOperator> _deanonymizers = new(StringComparer.Ordinal);

    /// <summary>Initializes a new instance of the <see cref="OperatorsFactory"/> class with the built-in operators.</summary>
    public OperatorsFactory()
    {
        IOperator[] builtIn =
        [
            new ReplaceOperator(),
            new RedactOperator(),
            new KeepOperator(),
            new MaskOperator(),
            new HashOperator(),
            new EncryptOperator(),
            new CustomOperator(),
            new DecryptOperator(),
        ];

        foreach (var op in builtIn)
        {
            AddOperator(op);
        }

        // the custom operator applies an arbitrary lambda and keep leaves a span alone; both make
        // sense in either direction, so they are also offered as reverse operators.
        _deanonymizers["custom"] = _anonymizers["custom"];
        _deanonymizers["keep"] = _anonymizers["keep"];
    }

    /// <summary>
    /// Registers or replaces an operator, under its <see cref="IOperator.Name"/> and in the direction
    /// its <see cref="IOperator.Type"/> states.
    /// </summary>
    /// <exception cref="ArgumentException">The operator has no name or an undefined type.</exception>
    public void AddOperator(IOperator op)
    {
        ArgumentNullException.ThrowIfNull(op);
        if (string.IsNullOrWhiteSpace(op.Name))
        {
            throw new ArgumentException("An operator must have a name.", nameof(op));
        }

        var target = op.Type switch
        {
            OperatorType.Anonymize => _anonymizers,
            OperatorType.Deanonymize => _deanonymizers,
            _ => throw new ArgumentException($"Operator '{op.Name}' has an undefined type.", nameof(op)),
        };
        target[op.Name] = op;
    }

    /// <summary>Returns the operator with the given name for the given type.</summary>
    /// <exception cref="ArgumentException">No such operator is registered for that type.</exception>
    public IOperator Create(string operatorName, OperatorType type)
    {
        ArgumentNullException.ThrowIfNull(operatorName);

        var source = type == OperatorType.Anonymize ? _anonymizers : _deanonymizers;
        if (source.TryGetValue(operatorName, out var op))
        {
            return op;
        }

        throw new ArgumentException($"Invalid operator '{operatorName}' for type '{type}'.");
    }

    /// <summary>Returns the names of all anonymize operators.</summary>
    public IReadOnlyCollection<string> GetAnonymizers() => [.. _anonymizers.Keys];

    /// <summary>Returns the names of all deanonymize (reverse) operators.</summary>
    public IReadOnlyCollection<string> GetDeanonymizers() => [.. _deanonymizers.Keys];
}
