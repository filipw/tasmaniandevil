namespace TasmanianDevil.Onnx;

/// <summary>
/// Options for the offline ONNX named-entity recognizer (<see cref="GlinerNerRecognizer"/>) that adds
/// the span entity types regex cannot catch - <c>PERSON</c>, <c>LOCATION</c>, <c>ORGANIZATION</c>,
/// <c>DATE_TIME</c> - to the analyzer. The recognizer wraps a zero-shot span NER model
/// (mDeBERTa-v3 backbone, label-conditioned span scoring) and is multilingual.
/// <para>
/// The model must be downloaded separately: in the <see href="https://github.com/filipw/kyoto">Kyoto</see>
/// repository run <c>./bootstrap-models.sh gliner</c>. Three files are needed: the ONNX model, the
/// mDeBERTa-v3 SentencePiece tokenizer (<c>spm.model</c>), and a small <c>config.json</c> describing
/// the special-token ids and maximum span width.
/// </para>
/// </summary>
public sealed class GlinerNerOptions
{
    /// <summary>Smallest accepted <see cref="MaxTokenLength"/>.</summary>
    public const int MinTokenLength = 64;

    /// <summary>Smallest accepted <see cref="MaxChunkChars"/>.</summary>
    public const int MinChunkChars = 200;

    /// <summary>
    /// Default GLiNER label -> TasmanianDevil entity-type map. The model-side prompt labels mirror the
    /// upstream spaCy NER output names; the values are the entity types TasmanianDevil emits.
    /// </summary>
    public static IReadOnlyDictionary<string, string> DefaultEntityLabelMap { get; } =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["person"] = "PERSON",
            ["location"] = "LOCATION",
            ["organization"] = "ORGANIZATION",
            ["date"] = "DATE_TIME",
        };

    /// <summary>
    /// Path to the NER ONNX model file. The upstream GLiNER repo ships only PyTorch weights, so this is
    /// an ONNX export (fetched by <c>./bootstrap-models.sh gliner</c> in the Kyoto repository, fp16 by default).
    /// </summary>
    public required string ModelPath { get; init; }

    /// <summary>
    /// Path to the mDeBERTa-v3-base SentencePiece model file (<c>spm.model</c>, the 250k multilingual
    /// vocab - the same tokenizer the Opir content-safety model uses).
    /// </summary>
    public required string TokenizerPath { get; init; }

    /// <summary>
    /// Path to the model <c>config.json</c>: special-token ids (<c>&lt;&lt;ENT&gt;&gt;</c>,
    /// <c>&lt;&lt;SEP&gt;&gt;</c>, CLS/SEP/PAD) and the maximum span width the export was traced with.
    /// </summary>
    public required string ConfigPath { get; init; }

    /// <summary>
    /// Probability threshold (0.0-1.0) a span must reach to be emitted. A span is a candidate when
    /// <c>sigmoid(span-label logit) &gt;= NerThreshold</c>; see <see cref="FlatNer"/> for which of
    /// several overlapping candidates are returned. Default: <c>0.5</c>. This is the binding gate for
    /// NER spans and is independent of the analyzer's own <c>ScoreThreshold</c>, which still applies
    /// on top.
    /// </summary>
    public float NerThreshold { get; init; } = 0.5f;

    /// <summary>
    /// What happens when candidate spans overlap. <c>false</c> (the default): a span nested inside, or
    /// containing, a better-scoring one is returned as well, so everything the model is confident
    /// about is redacted - in <c>Maria Gonzalez-Novak (née Schmidt)</c> the wider span that includes
    /// the birth name is not lost to the narrower, better-scoring one. <c>true</c>: only the
    /// best-scoring span of any overlapping group is returned, which gives at most one result per
    /// stretch of text. Spans that cross without one containing the other are never both returned.
    /// </summary>
    public bool FlatNer { get; init; }

    /// <summary>
    /// Maximum input token length of one inference call, label prompt included. Default: 384; at least
    /// <see cref="MinTokenLength"/>. Together with <see cref="MaxChunkChars"/> it decides how much
    /// text one forward pass sees; whichever limit is reached first ends the window.
    /// </summary>
    public int MaxTokenLength { get; init; } = 384;

    /// <summary>
    /// Maximum span width in words (punctuation counts as a word); an entity longer than this is
    /// reported in pieces. The exported ONNX graph has its own limit (<c>max_width</c> in the model's
    /// <c>config.json</c>, 12 in the published export): a smaller value here returns only spans up to
    /// that width, a larger one has no effect. Default: 12.
    /// </summary>
    public int MaxSpanWidth { get; init; } = 12;

    /// <summary>
    /// Maximum number of characters (whitespace not counted) analyzed per inference call. Longer input
    /// is analyzed in windows that overlap by at least twice the span width in words, so an entity
    /// lying across the end of one window is seen whole by the next; each span is taken from the
    /// window that has the most context around it. Default: 1200; at least
    /// <see cref="MinChunkChars"/>.
    /// </summary>
    public int MaxChunkChars { get; init; } = 1200;

    /// <summary>
    /// Map of model-side prompt label (lowercase, e.g. <c>person</c>) to the TasmanianDevil entity type the
    /// span is reported as (e.g. <c>PERSON</c>). Defaults to <see cref="DefaultEntityLabelMap"/>. The
    /// set of prompt labels sent to the model is driven by which mapped entity types the engine requests.
    /// </summary>
    public IReadOnlyDictionary<string, string> EntityLabelMap { get; init; } = DefaultEntityLabelMap;
}
