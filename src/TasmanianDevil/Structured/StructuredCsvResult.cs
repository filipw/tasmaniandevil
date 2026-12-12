namespace TasmanianDevil.Structured;

/// <summary>
/// The result of <see cref="StructuredEngine.AnonymizeCsv"/>: the (unchanged) header, the redacted
/// rows, and the most common entity type detected in each column where anything was redacted.
/// </summary>
public sealed class StructuredCsvResult
{
    /// <summary>Initializes a new instance of the <see cref="StructuredCsvResult"/> class.</summary>
    public StructuredCsvResult(
        IReadOnlyList<string> header,
        IReadOnlyList<IReadOnlyList<string>> rows,
        IReadOnlyDictionary<string, string> columnEntities)
    {
        Header = header;
        Rows = rows;
        ColumnEntities = columnEntities;
    }

    /// <summary>The header row: the instance that was passed in, unchanged.</summary>
    public IReadOnlyList<string> Header { get; }

    /// <summary>The redacted data rows, each with the same number of cells as the corresponding input row.</summary>
    public IReadOnlyList<IReadOnlyList<string>> Rows { get; }

    /// <summary>
    /// For each named column in which at least one cell was redacted, the entity type detected most
    /// often (ties go to the entity name that sorts first). Columns that share a header name are
    /// counted together under that name. Columns without any detection - and cells beyond the
    /// header's width - are not listed. Keys are compared ordinally.
    /// </summary>
    public IReadOnlyDictionary<string, string> ColumnEntities { get; }
}
