using System.Text.Json.Serialization;

namespace TasmanianDevil.Anonymizer;

/// <summary>
/// Describes one operated span in an engine's output: where it is, the entity type and the operator
/// used. Serializable: it round-trips through System.Text.Json, so the items of a reversible
/// de-identification can be stored and handed to <see cref="DeanonymizerEngine.Deanonymize"/> later.
/// </summary>
public sealed class OperatorResult
{
    /// <summary>Initializes a new instance of the <see cref="OperatorResult"/> class.</summary>
    /// <param name="start">Start offset of the span in the output text.</param>
    /// <param name="end">End offset (exclusive) of the span in the output text.</param>
    /// <param name="entityType">The entity type that was operated on.</param>
    /// <param name="text">The text that now stands in the span.</param>
    /// <param name="operator">The name of the operator that produced it.</param>
    // the parameter names match the property names: that is what lets a serializer bind them
    [JsonConstructor]
    public OperatorResult(int start, int end, string entityType, string text, string @operator)
    {
        ArgumentNullException.ThrowIfNull(entityType);
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(@operator, nameof(@operator));

        Start = start;
        End = end;
        EntityType = entityType;
        Text = text;
        Operator = @operator;
    }

    /// <summary>Start offset of the operated span in the output text.</summary>
    public int Start { get; set; }

    /// <summary>End offset of the operated span in the output text.</summary>
    public int End { get; set; }

    /// <summary>The entity type that was operated on.</summary>
    public string EntityType { get; }

    /// <summary>The text that replaced the original span.</summary>
    public string Text { get; }

    /// <summary>The operator that produced the replacement.</summary>
    public string Operator { get; }
}
