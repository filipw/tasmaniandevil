using System.Text.Json;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Analyzer.Context;
using TasmanianDevil.Anonymizer;
using TasmanianDevil.Anonymizer.Operators;

namespace TasmanianDevil.Structured;

/// <summary>
/// Redacts PII in structured data - JSON documents and tabular CSV/TSV rows - by reusing the same
/// <see cref="AnalyzerEngine"/> and <see cref="AnonymizerEngine"/> as free-text redaction. The shape of
/// the data is preserved, and so is every value in which nothing is detected; the two deliberate
/// exceptions, both for JSON, are a number that contains PII (it becomes a string) and a property
/// name that contains PII (it is replaced) - see <see cref="AnonymizeJson"/>. The name a value is
/// stored under (JSON property, CSV header) is passed to detection as context, so an identifier that
/// is only recognizable by its label - a bare number under <c>ssn</c> or <c>passport</c> - is
/// redacted just as it would be in the sentence "ssn 856-45-6789". Fully offline by default; supply a custom analyzer to enable country packs or
/// add-on recognizers, and use the <c>Async</c> methods when that analyzer contains async-only
/// recognizers (remote detectors).
/// </summary>
public sealed class StructuredEngine
{
    private static readonly JsonRedactionScope DefaultScope = new();

    private readonly AnalyzerEngine _analyzer;
    private readonly AnonymizerEngine _anonymizer;
    private readonly string _language;
    private readonly double _scoreThreshold;
    private readonly IReadOnlyList<string>? _entities;
    private readonly IReadOnlyList<string>? _allowList;
    private readonly AllowListMatch _allowListMatch;
    private readonly bool _mergeEntitiesWithSpaces;

    /// <summary>Initializes a new instance of the <see cref="StructuredEngine"/> class.</summary>
    /// <param name="analyzer">Detection engine. Defaults to the generic + always-on US recognizers for <paramref name="language"/>.</param>
    /// <param name="anonymizer">Anonymization engine. Defaults to a fresh <see cref="AnonymizerEngine"/>.</param>
    /// <param name="language">Analysis language. Defaults to <c>en</c>.</param>
    /// <param name="scoreThreshold">Minimum detection confidence to act on. Defaults to 0.4.</param>
    /// <param name="entities">Entity types to detect. When null or empty, every supported entity is detected.</param>
    /// <param name="allowList">Terms exempt from redaction.</param>
    /// <param name="allowListMatch">How <paramref name="allowList"/> entries are interpreted.</param>
    /// <param name="mergeEntitiesWithSpaces">When true (default), merge adjacent same-type spans separated only by spaces.</param>
    public StructuredEngine(
        AnalyzerEngine? analyzer = null,
        AnonymizerEngine? anonymizer = null,
        string language = "en",
        double scoreThreshold = 0.4,
        IReadOnlyList<string>? entities = null,
        IReadOnlyList<string>? allowList = null,
        AllowListMatch allowListMatch = AllowListMatch.Exact,
        bool mergeEntitiesWithSpaces = true)
    {
        _language = language;
        _scoreThreshold = scoreThreshold;
        _entities = entities;
        _allowList = allowList;
        _allowListMatch = allowListMatch;
        _mergeEntitiesWithSpaces = mergeEntitiesWithSpaces;
        _analyzer = analyzer ?? new AnalyzerEngine(
            PiiRecognizers.CreateDefaultRegistry(language),
            new LemmaContextAwareEnhancer());
        _anonymizer = anonymizer ?? new AnonymizerEngine();
    }

    /// <summary>
    /// Redacts PII in a JSON document and returns the redacted document. Three things are analyzed,
    /// each with the names of the property it is stored under and that property's parent as context:
    /// <list type="bullet">
    /// <item><description>
    /// String values. Only the detected span is replaced.
    /// </description></item>
    /// <item><description>
    /// Numbers, as the digits written in the document (never a reformatted value): a card or national
    /// ID stored as a number is still PII. A number in which something is detected can no longer be
    /// a number, so it <b>becomes a JSON string</b> holding the operator output -
    /// <c>{"card":4012888888881881}</c> becomes <c>{"card":"&lt;CREDIT_CARD&gt;"}</c>. A number with
    /// no detection keeps its type and its exact digits.
    /// </description></item>
    /// <item><description>
    /// Property names, unless <see cref="JsonRedactionScope.RedactPropertyNames"/> is false. A name
    /// in which something is detected is replaced; see that property for how equal names are kept apart.
    /// </description></item>
    /// </list>
    /// <para>
    /// Everything else is preserved: structure, member order, <c>true</c> / <c>false</c> /
    /// <c>null</c>, and - byte for byte, including the way they are escaped - every string, name and
    /// number in which nothing was detected. A redacted string or name is escaped the way its
    /// original was when that was the minimal JSON escaping (only <c>"</c>, <c>\</c> and control
    /// characters), which also keeps redaction tags such as <c>&lt;EMAIL_ADDRESS&gt;</c> readable. If
    /// the original was escaped more heavily (HTML-safe or ASCII-only output, e.g. <c>\u003C</c>),
    /// the redacted text is written with every HTML-sensitive and non-ASCII character escaped, so
    /// nothing the producer had escaped is written in clear. Insignificant white space is not
    /// preserved: the output is compact, or indented when <paramref name="writeIndented"/> is true.
    /// </para>
    /// </summary>
    /// <param name="json">The JSON document.</param>
    /// <param name="scope">Which paths are analyzed and whether property names are. When null, everything is.</param>
    /// <param name="operators">Per-entity anonymization operators (with an optional <c>DEFAULT</c>).</param>
    /// <param name="writeIndented">When true, the output is pretty-printed.</param>
    /// <exception cref="JsonException">
    /// <paramref name="json"/> is not a valid JSON document, is nested deeper than 64 levels, has an
    /// object that repeats a property name, or contains an unpaired UTF-16 surrogate (raw or as a
    /// <c>\u</c> escape). The message never contains a name or value from the document.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// A path in <paramref name="scope"/> names nothing in this document, but would if letter case
    /// were ignored (a mistyped path; see <see cref="JsonRedactionScope"/>).
    /// </exception>
    /// <exception cref="InvalidOperationException">The analyzer contains an async-only recognizer; use <see cref="AnonymizeJsonAsync"/>.</exception>
    public string AnonymizeJson(
        string json,
        JsonRedactionScope? scope = null,
        IReadOnlyDictionary<string, OperatorConfig>? operators = null,
        bool writeIndented = false)
    {
        var document = JsonRedactionDocument.Parse(json, scope ?? DefaultScope);
        var nameResults = new Dictionary<(string, string?, string?), IReadOnlyList<RecognizerResult>>();
        foreach (var candidate in document.Candidates)
        {
            // a property name recurs in every element of an array of records: analyze it once
            var key = (candidate.Text, candidate.Nearest, candidate.Outer);
            if (!candidate.IsName || !nameResults.TryGetValue(key, out var results))
            {
                results = Analyze(candidate.Text, KeyContext.From(candidate.Nearest, candidate.Outer));
                if (candidate.IsName)
                {
                    nameResults[key] = results;
                }
            }

            ApplyJson(document, candidate, results, operators);
        }

        return document.Write(writeIndented);
    }

    /// <summary>
    /// Asynchronous counterpart to <see cref="AnonymizeJson"/>, with identical results: awaits async
    /// recognizers (e.g. a remote detector) for every analyzed value and property name.
    /// </summary>
    /// <param name="json">The JSON document.</param>
    /// <param name="scope">Which paths are analyzed and whether property names are. When null, everything is.</param>
    /// <param name="operators">Per-entity anonymization operators (with an optional <c>DEFAULT</c>).</param>
    /// <param name="writeIndented">When true, the output is pretty-printed.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="JsonException">
    /// <paramref name="json"/> is not a valid JSON document, is nested deeper than 64 levels, has an
    /// object that repeats a property name, or contains an unpaired UTF-16 surrogate (raw or as a
    /// <c>\u</c> escape). The message never contains a name or value from the document.
    /// </exception>
    /// <exception cref="ArgumentException">
    /// A path in <paramref name="scope"/> names nothing in this document, but would if letter case
    /// were ignored (a mistyped path; see <see cref="JsonRedactionScope"/>).
    /// </exception>
    public async ValueTask<string> AnonymizeJsonAsync(
        string json,
        JsonRedactionScope? scope = null,
        IReadOnlyDictionary<string, OperatorConfig>? operators = null,
        bool writeIndented = false,
        CancellationToken ct = default)
    {
        var document = JsonRedactionDocument.Parse(json, scope ?? DefaultScope);
        var nameResults = new Dictionary<(string, string?, string?), IReadOnlyList<RecognizerResult>>();
        foreach (var candidate in document.Candidates)
        {
            // a property name recurs in every element of an array of records: analyze it once
            var key = (candidate.Text, candidate.Nearest, candidate.Outer);
            if (!candidate.IsName || !nameResults.TryGetValue(key, out var results))
            {
                results = await AnalyzeAsync(candidate.Text, KeyContext.From(candidate.Nearest, candidate.Outer), ct).ConfigureAwait(false);
                if (candidate.IsName)
                {
                    nameResults[key] = results;
                }
            }

            ApplyJson(document, candidate, results, operators);
        }

        return document.Write(writeIndented);
    }

    private void ApplyJson(
        JsonRedactionDocument document,
        JsonCandidate candidate,
        IReadOnlyList<RecognizerResult> results,
        IReadOnlyDictionary<string, OperatorConfig>? operators)
    {
        if (results.Count > 0)
        {
            document.Replace(candidate, _anonymizer.Anonymize(candidate.Text, results, operators, _mergeEntitiesWithSpaces).Text);
        }
    }

    /// <summary>
    /// Redacts PII in tabular data. Every non-empty cell of every processed column is analyzed once -
    /// with its column header as context - and anonymized where something is detected; cells with no
    /// detection are returned unchanged. All columns are processed unless
    /// <see cref="StructuredCsvOptions.IncludeColumns"/> / <see cref="StructuredCsvOptions.ExcludeColumns"/>
    /// say otherwise, and cells beyond the header's width are processed too. Header and row shape are
    /// preserved. Works for CSV or TSV - the caller supplies already-split cells.
    /// <para>
    /// <paramref name="rows"/> is enumerated once and each row is processed as it is read; nothing
    /// but the returned rows is held in memory.
    /// </para>
    /// </summary>
    /// <param name="header">The column names.</param>
    /// <param name="rows">The data rows. A row may be shorter or longer than <paramref name="header"/>.</param>
    /// <param name="options">Column selection and per-entity operator configuration.</param>
    /// <exception cref="ArgumentException">
    /// A header entry, a row or a cell is null (the message gives its index, never its content), or
    /// an include/exclude column name is not in the header.
    /// </exception>
    /// <exception cref="InvalidOperationException">The analyzer contains an async-only recognizer; use <see cref="AnonymizeCsvAsync"/>.</exception>
    public StructuredCsvResult AnonymizeCsv(
        IReadOnlyList<string> header,
        IEnumerable<IReadOnlyList<string>> rows,
        StructuredCsvOptions? options = null)
    {
        options ??= new StructuredCsvOptions();
        var table = CsvTable.Create(header, rows, options);
        foreach (var source in rows)
        {
            var row = table.AddRow(source, nameof(rows));
            for (var col = 0; col < row.Length; col++)
            {
                if (table.ShouldAnalyze(col, row[col]))
                {
                    ApplyCsv(table, row, col, Analyze(row[col], table.ContextOf(col)), options.Operators);
                }
            }
        }

        return table.ToResult();
    }

    /// <summary>
    /// Asynchronous counterpart to <see cref="AnonymizeCsv"/>, with identical results: awaits async
    /// recognizers (e.g. a remote detector) for every analyzed cell.
    /// </summary>
    /// <param name="header">The column names.</param>
    /// <param name="rows">The data rows. A row may be shorter or longer than <paramref name="header"/>.</param>
    /// <param name="options">Column selection and per-entity operator configuration.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="ArgumentException">
    /// A header entry, a row or a cell is null (the message gives its index, never its content), or
    /// an include/exclude column name is not in the header.
    /// </exception>
    public async ValueTask<StructuredCsvResult> AnonymizeCsvAsync(
        IReadOnlyList<string> header,
        IEnumerable<IReadOnlyList<string>> rows,
        StructuredCsvOptions? options = null,
        CancellationToken ct = default)
    {
        options ??= new StructuredCsvOptions();
        var table = CsvTable.Create(header, rows, options);
        foreach (var source in rows)
        {
            var row = table.AddRow(source, nameof(rows));
            for (var col = 0; col < row.Length; col++)
            {
                if (table.ShouldAnalyze(col, row[col]))
                {
                    var results = await AnalyzeAsync(row[col], table.ContextOf(col), ct).ConfigureAwait(false);
                    ApplyCsv(table, row, col, results, options.Operators);
                }
            }
        }

        return table.ToResult();
    }

    private void ApplyCsv(
        CsvTable table,
        string[] row,
        int column,
        IReadOnlyList<RecognizerResult> results,
        IReadOnlyDictionary<string, OperatorConfig>? operators)
    {
        if (results.Count == 0)
        {
            return;
        }

        table.Count(column, results);
        row[column] = _anonymizer.Anonymize(row[column], results, operators, _mergeEntitiesWithSpaces).Text;
    }

    // one analysis entry point per mode, so structured redaction can never drift from the configured
    // entity filter and allow-list the way free-text redaction honours them
    private IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string>? context) =>
        _analyzer.Analyze(text, _language, _entities, _scoreThreshold, _allowList, _allowListMatch, context);

    private ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(string text, IReadOnlyList<string>? context, CancellationToken ct) =>
        _analyzer.AnalyzeAsync(text, _language, _entities, _scoreThreshold, _allowList, _allowListMatch, context, ct);

    // the column plan (which columns are processed, with what context) and the output rows
    private sealed class CsvTable
    {
        private readonly IReadOnlyList<string> _header;
        private readonly bool[] _process;
        private readonly IReadOnlyList<string>?[] _context;
        private readonly Dictionary<string, int>?[] _entityCounts;
        private readonly List<IReadOnlyList<string>> _rows = [];

        private CsvTable(IReadOnlyList<string> header, HashSet<string>? include, HashSet<string>? exclude)
        {
            _header = header;
            _process = new bool[header.Count];
            _context = new IReadOnlyList<string>?[header.Count];
            _entityCounts = new Dictionary<string, int>?[header.Count];
            for (var col = 0; col < header.Count; col++)
            {
                var name = header[col];
                _process[col] = (include is null || include.Contains(name)) && (exclude is null || !exclude.Contains(name));
                _context[col] = KeyContext.From(name);
            }
        }

        public static CsvTable Create(IReadOnlyList<string> header, IEnumerable<IReadOnlyList<string>> rows, StructuredCsvOptions options)
        {
            ArgumentNullException.ThrowIfNull(header);
            ArgumentNullException.ThrowIfNull(rows);

            for (var col = 0; col < header.Count; col++)
            {
                if (header[col] is null)
                {
                    throw new ArgumentException($"Header entry {col} is null.", nameof(header));
                }
            }

            return new CsvTable(
                header,
                ColumnSet(options.IncludeColumns, header, nameof(StructuredCsvOptions.IncludeColumns), nameof(options)),
                ColumnSet(options.ExcludeColumns, header, nameof(StructuredCsvOptions.ExcludeColumns), nameof(options)));
        }

        // copies a source row into the output, where its cells are then redacted in place
        public string[] AddRow(IReadOnlyList<string> source, string parameterName)
        {
            if (source is null)
            {
                throw new ArgumentException($"Row {_rows.Count} is null.", parameterName);
            }

            var row = new string[source.Count];
            for (var col = 0; col < row.Length; col++)
            {
                row[col] = source[col]
                    ?? throw new ArgumentException($"Row {_rows.Count} has a null cell at index {col}.", parameterName);
            }

            _rows.Add(row);
            return row;
        }

        // a cell beyond the header has no name, so it cannot be opted out of
        public bool ShouldAnalyze(int column, string cell) =>
            (column >= _process.Length || _process[column]) && !string.IsNullOrWhiteSpace(cell);

        public IReadOnlyList<string>? ContextOf(int column) => column < _context.Length ? _context[column] : null;

        public void Count(int column, IReadOnlyList<RecognizerResult> results)
        {
            if (column >= _entityCounts.Length)
            {
                return;
            }

            var counts = _entityCounts[column] ??= new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (var result in results)
            {
                counts[result.EntityType] = counts.GetValueOrDefault(result.EntityType) + 1;
            }
        }

        public StructuredCsvResult ToResult()
        {
            // the most common entity type detected under each column name (ties broken by entity
            // name). Columns that share a name are counted together.
            var countsByName = new Dictionary<string, Dictionary<string, int>>(StringComparer.Ordinal);
            for (var col = 0; col < _entityCounts.Length; col++)
            {
                if (_entityCounts[col] is not { Count: > 0 } counts)
                {
                    continue;
                }

                if (!countsByName.TryGetValue(_header[col], out var total))
                {
                    countsByName[_header[col]] = total = new Dictionary<string, int>(StringComparer.Ordinal);
                }

                foreach (var (entity, count) in counts)
                {
                    total[entity] = total.GetValueOrDefault(entity) + count;
                }
            }

            var columnEntities = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var (name, counts) in countsByName)
            {
                columnEntities[name] = counts
                    .OrderByDescending(kvp => kvp.Value)
                    .ThenBy(kvp => kvp.Key, StringComparer.Ordinal)
                    .First().Key;
            }

            return new StructuredCsvResult(_header, _rows, columnEntities);
        }

        private static HashSet<string>? ColumnSet(
            IReadOnlyList<string>? names, IReadOnlyList<string> header, string optionName, string parameterName)
        {
            if (names is not { Count: > 0 })
            {
                return null;
            }

            for (var i = 0; i < names.Count; i++)
            {
                if (names[i] is null)
                {
                    throw new ArgumentException($"{optionName}[{i}] is null.", parameterName);
                }
            }

            var unknown = names.Where(n => !header.Contains(n, StringComparer.Ordinal)).ToList();
            if (unknown.Count > 0)
            {
                throw new ArgumentException(
                    $"{optionName} names columns that are not in the header (names are matched exactly, including case): " +
                    string.Join(", ", unknown.Select(n => $"'{n}'")) + ".",
                    parameterName);
            }

            return new HashSet<string>(names, StringComparer.Ordinal);
        }
    }
}
