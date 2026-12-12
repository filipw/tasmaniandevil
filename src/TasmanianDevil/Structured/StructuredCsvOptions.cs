using TasmanianDevil.Anonymizer.Operators;

namespace TasmanianDevil.Structured;

/// <summary>
/// Configures CSV/TSV redaction: which columns are processed and the per-entity anonymization
/// operators. Every cell of a processed column is analyzed on its own - there is no sampling or
/// per-column inference, so a value is never left in place merely because most of its column looked
/// benign.
/// </summary>
public sealed record StructuredCsvOptions
{
    /// <summary>
    /// Per-entity anonymization operators (with an optional <c>DEFAULT</c>). When null, every detected
    /// entity is replaced with its <c>&lt;ENTITY_TYPE&gt;</c> tag.
    /// </summary>
    public IReadOnlyDictionary<string, OperatorConfig>? Operators { get; init; }

    /// <summary>
    /// When set and not empty, only these columns are processed (an explicit allowlist) and every
    /// other named column is left untouched, whatever it contains. When null or empty, all columns
    /// are processed. Names are matched exactly against the header, including case and white space;
    /// a name that is not in the header is an error rather than a silently ignored entry, and a name
    /// the header has more than once selects every column that carries it. Cells beyond the header's
    /// width have no name and are always processed.
    /// </summary>
    public IReadOnlyList<string>? IncludeColumns { get; init; }

    /// <summary>
    /// Columns that are never processed (a denylist). Takes precedence over
    /// <see cref="IncludeColumns"/>. Names are matched the same way; a name that is not in the header
    /// is an error.
    /// </summary>
    public IReadOnlyList<string>? ExcludeColumns { get; init; }
}
