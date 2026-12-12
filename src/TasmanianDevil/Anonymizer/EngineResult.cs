using System.Text.Json.Serialization;

namespace TasmanianDevil.Anonymizer;

/// <summary>
/// The output of an anonymize/deanonymize run: the transformed text and the list of operations
/// applied. Serializable with System.Text.Json.
/// </summary>
public sealed class EngineResult
{
    private readonly List<OperatorResult> _items = [];
    private readonly List<OperatorResult> _unrestored = [];

    /// <summary>Initializes a new instance of the <see cref="EngineResult"/> class.</summary>
    public EngineResult(string text = "")
    {
        ArgumentNullException.ThrowIfNull(text);
        Text = text;
    }

    /// <summary>Initializes a new instance of the <see cref="EngineResult"/> class from stored values.</summary>
    [JsonConstructor]
    public EngineResult(string text, IReadOnlyList<OperatorResult> items, IReadOnlyList<OperatorResult>? unrestored = null)
        : this(text)
    {
        ArgumentNullException.ThrowIfNull(items);
        _items.AddRange(items);
        if (unrestored is not null)
        {
            _unrestored.AddRange(unrestored);
        }
    }

    /// <summary>The transformed text.</summary>
    public string Text { get; private set; }

    /// <summary>
    /// The operations applied, ordered from start to end, with offsets into <see cref="Text"/>. After
    /// <see cref="DeanonymizerEngine.Deanonymize"/> these are the spans that hold original text
    /// again: the ones a reverse operator restored, and the ones that were <c>keep</c>-ed all along.
    /// </summary>
    public IReadOnlyList<OperatorResult> Items => _items;

    /// <summary>
    /// After <see cref="DeanonymizerEngine.Deanonymize"/>: the spans that were <em>not</em> restored
    /// and still stand in <see cref="Text"/> as they did in the anonymized text, ordered from start to
    /// end with offsets into <see cref="Text"/> and with the operator that originally produced them.
    /// Empty when everything was restored, and always empty for an anonymize run.
    /// </summary>
    public IReadOnlyList<OperatorResult> Unrestored => _unrestored;

    /// <summary>Sets the transformed text.</summary>
    public void SetText(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        Text = text;
    }

    /// <summary>Adds an operation result.</summary>
    public void AddItem(OperatorResult item)
    {
        ArgumentNullException.ThrowIfNull(item);
        _items.Add(item);
    }

    internal void AddUnrestored(OperatorResult item) => _unrestored.Add(item);
}
