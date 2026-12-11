using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Analyzer.Context;
using TasmanianDevil.Anonymizer;
using TasmanianDevil.Anonymizer.Operators;

namespace TasmanianDevil.Structured;

/// <summary>
/// Redacts PII in structured data - JSON documents and tabular CSV/TSV rows - by reusing the same
/// <see cref="AnalyzerEngine"/> and <see cref="AnonymizerEngine"/> as free-text redaction, preserving
/// the document shape and value types. The name a value is stored under (JSON property, CSV header)
/// is passed to detection as context, so an identifier that is only recognizable by its label - a
/// bare number under <c>ssn</c> or <c>passport</c> - is redacted just as it would be in the sentence
/// "ssn 856-45-6789". Fully offline by default; supply a custom analyzer to enable country packs or
/// add-on recognizers, and use the <c>Async</c> methods when that analyzer contains async-only
/// recognizers (remote detectors).
/// </summary>
public sealed class StructuredEngine
{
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
    /// Redacts PII in the string values of a JSON document, preserving its structure and non-string
    /// types. Each value is analyzed with the names of its property and that property's parent as
    /// context. Use <paramref name="scope"/> to restrict analysis to specific key paths.
    /// </summary>
    /// <param name="json">The JSON document.</param>
    /// <param name="scope">Optional path allow/deny list. When null, every string value is analyzed.</param>
    /// <param name="operators">Per-entity anonymization operators (with an optional <c>DEFAULT</c>).</param>
    /// <param name="writeIndented">When true, the output is pretty-printed.</param>
    /// <exception cref="JsonException"><paramref name="json"/> is not a valid JSON document.</exception>
    /// <exception cref="InvalidOperationException">The analyzer contains an async-only recognizer; use <see cref="AnonymizeJsonAsync"/>.</exception>
    public string AnonymizeJson(
        string json,
        JsonRedactionScope? scope = null,
        IReadOnlyDictionary<string, OperatorConfig>? operators = null,
        bool writeIndented = false)
    {
        var (root, leaves) = ParseJson(json, scope);
        foreach (var leaf in leaves)
        {
            var results = Analyze(leaf.Text, leaf.Context);
            root = ApplyJson(root, leaf, results, operators);
        }

        return SerializeJson(root, writeIndented);
    }

    /// <summary>
    /// Asynchronous counterpart to <see cref="AnonymizeJson"/>: awaits async recognizers (e.g. a remote
    /// detector) for every analyzed value.
    /// </summary>
    /// <param name="json">The JSON document.</param>
    /// <param name="scope">Optional path allow/deny list. When null, every string value is analyzed.</param>
    /// <param name="operators">Per-entity anonymization operators (with an optional <c>DEFAULT</c>).</param>
    /// <param name="writeIndented">When true, the output is pretty-printed.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="JsonException"><paramref name="json"/> is not a valid JSON document.</exception>
    public async ValueTask<string> AnonymizeJsonAsync(
        string json,
        JsonRedactionScope? scope = null,
        IReadOnlyDictionary<string, OperatorConfig>? operators = null,
        bool writeIndented = false,
        CancellationToken ct = default)
    {
        var (root, leaves) = ParseJson(json, scope);
        foreach (var leaf in leaves)
        {
            var results = await AnalyzeAsync(leaf.Text, leaf.Context, ct).ConfigureAwait(false);
            root = ApplyJson(root, leaf, results, operators);
        }

        return SerializeJson(root, writeIndented);
    }

    private static (JsonNode? Root, List<JsonLeaf> Leaves) ParseJson(string json, JsonRedactionScope? scope)
    {
        ArgumentNullException.ThrowIfNull(json);

        var root = JsonNode.Parse(json);
        var leaves = new List<JsonLeaf>();
        try
        {
            CollectLeaves(root, parent: null, key: null, index: -1, string.Empty, scope ?? new JsonRedactionScope(), null, null, leaves);
        }
        catch (ArgumentException)
        {
            // System.Text.Json reports a repeated property name lazily, with the name in the message;
            // surface it as the malformed-input error it is, without echoing document content
            throw new JsonException("The JSON document contains an object with duplicate property names.");
        }

        return (root, leaves);
    }

    // walks the document once, recording every string value that is in scope together with where it
    // lives, so the (sync or async) analysis loop afterwards is a flat list
    private static void CollectLeaves(
        JsonNode? node,
        JsonNode? parent,
        string? key,
        int index,
        string path,
        JsonRedactionScope scope,
        string? nearestName,
        string? outerName,
        List<JsonLeaf> leaves)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var (childKey, value) in obj)
                {
                    CollectLeaves(
                        value, obj, childKey, -1, JsonRedactionScope.AppendSegment(path, childKey), scope,
                        nearestName: childKey, outerName: nearestName, leaves);
                }

                break;

            case JsonArray arr:
                // array elements share the parent path and the name the array is stored under
                for (var i = 0; i < arr.Count; i++)
                {
                    CollectLeaves(arr[i], arr, null, i, path, scope, nearestName, outerName, leaves);
                }

                break;

            case JsonValue val when val.GetValueKind() == JsonValueKind.String:
                var text = val.GetValue<string>();
                if (!string.IsNullOrWhiteSpace(text) && scope.ShouldAnalyze(path))
                {
                    leaves.Add(new JsonLeaf(parent, key, index, text, KeyContext.From(nearestName, outerName)));
                }

                break;

            default:
                // null, numbers, booleans and any other leaf are left exactly as they are
                break;
        }
    }

    private JsonNode? ApplyJson(
        JsonNode? root,
        JsonLeaf leaf,
        IReadOnlyList<RecognizerResult> results,
        IReadOnlyDictionary<string, OperatorConfig>? operators)
    {
        if (results.Count == 0)
        {
            return root;
        }

        var redacted = _anonymizer.Anonymize(leaf.Text, results, operators, _mergeEntitiesWithSpaces).Text;
        switch (leaf.Parent)
        {
            case JsonObject obj:
                obj[leaf.Key!] = redacted;
                return root;

            case JsonArray arr:
                arr[leaf.Index] = redacted;
                return root;

            default:
                // the document is a single string
                return JsonValue.Create(redacted);
        }
    }

    private static string SerializeJson(JsonNode? root, bool writeIndented)
    {
        // relaxed escaping keeps redaction tags (<EMAIL_ADDRESS>) and non-ASCII text readable in the
        // output; the result is still valid JSON.
        var serializerOptions = new JsonSerializerOptions
        {
            WriteIndented = writeIndented,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        };

        return root is null ? "null" : root.ToJsonString(serializerOptions);
    }

    /// <summary>
    /// Redacts PII in tabular data. Every non-empty cell of every processed column is analyzed - with
    /// its column header as context - and anonymized where something is detected; cells with no
    /// detection are returned unchanged. All columns are processed unless
    /// <see cref="StructuredCsvOptions.IncludeColumns"/> / <see cref="StructuredCsvOptions.ExcludeColumns"/>
    /// say otherwise, and cells beyond the header's width are processed too. Header and row shape are
    /// preserved. Works for CSV or TSV - the caller supplies already-split cells.
    /// </summary>
    /// <param name="header">The column names.</param>
    /// <param name="rows">The data rows. A row may be shorter or longer than <paramref name="header"/>.</param>
    /// <param name="options">Column selection and per-entity operator configuration.</param>
    /// <exception cref="ArgumentException">A header entry or a row is null, or an include/exclude column name is not in the header.</exception>
    /// <exception cref="InvalidOperationException">The analyzer contains an async-only recognizer; use <see cref="AnonymizeCsvAsync"/>.</exception>
    public StructuredCsvResult AnonymizeCsv(
        IReadOnlyList<string> header,
        IEnumerable<IReadOnlyList<string>> rows,
        StructuredCsvOptions? options = null)
    {
        options ??= new StructuredCsvOptions();
        var table = PrepareCsv(header, rows, options);
        foreach (var cell in table.Cells)
        {
            var results = Analyze(cell.Text, table.Context[cell.Column]);
            ApplyCsv(table, cell, results, options.Operators);
        }

        return table.ToResult(header);
    }

    /// <summary>
    /// Asynchronous counterpart to <see cref="AnonymizeCsv"/>: awaits async recognizers (e.g. a remote
    /// detector) for every analyzed cell.
    /// </summary>
    /// <param name="header">The column names.</param>
    /// <param name="rows">The data rows. A row may be shorter or longer than <paramref name="header"/>.</param>
    /// <param name="options">Column selection and per-entity operator configuration.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="ArgumentException">A header entry or a row is null, or an include/exclude column name is not in the header.</exception>
    public async ValueTask<StructuredCsvResult> AnonymizeCsvAsync(
        IReadOnlyList<string> header,
        IEnumerable<IReadOnlyList<string>> rows,
        StructuredCsvOptions? options = null,
        CancellationToken ct = default)
    {
        options ??= new StructuredCsvOptions();
        var table = PrepareCsv(header, rows, options);
        foreach (var cell in table.Cells)
        {
            var results = await AnalyzeAsync(cell.Text, table.Context[cell.Column], ct).ConfigureAwait(false);
            ApplyCsv(table, cell, results, options.Operators);
        }

        return table.ToResult(header);
    }

    private static CsvTable PrepareCsv(
        IReadOnlyList<string> header,
        IEnumerable<IReadOnlyList<string>> rows,
        StructuredCsvOptions options)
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

        var materialized = new List<string[]>();
        foreach (var row in rows)
        {
            if (row is null)
            {
                throw new ArgumentException($"Row {materialized.Count} is null.", nameof(rows));
            }

            materialized.Add([.. row]);
        }

        var include = ColumnSet(options.IncludeColumns, header, nameof(StructuredCsvOptions.IncludeColumns));
        var exclude = ColumnSet(options.ExcludeColumns, header, nameof(StructuredCsvOptions.ExcludeColumns));

        // a row may run past the header; those cells have no name, so they cannot be opted out of
        var width = header.Count;
        foreach (var row in materialized)
        {
            width = Math.Max(width, row.Length);
        }

        var process = new bool[width];
        var context = new IReadOnlyList<string>?[width];
        for (var col = 0; col < width; col++)
        {
            if (col >= header.Count)
            {
                process[col] = true;
                continue;
            }

            var name = header[col];
            process[col] = (include is null || include.Contains(name)) && (exclude is null || !exclude.Contains(name));
            context[col] = KeyContext.From(name);
        }

        var cells = new List<CsvCell>();
        for (var r = 0; r < materialized.Count; r++)
        {
            var row = materialized[r];
            for (var col = 0; col < row.Length; col++)
            {
                if (process[col] && !string.IsNullOrWhiteSpace(row[col]))
                {
                    cells.Add(new CsvCell(r, col, row[col]));
                }
            }
        }

        return new CsvTable(materialized, cells, context, new Dictionary<string, int>?[width]);
    }

    private static HashSet<string>? ColumnSet(IReadOnlyList<string>? names, IReadOnlyList<string> header, string optionName)
    {
        if (names is not { Count: > 0 })
        {
            return null;
        }

        var unknown = names.Where(n => !header.Contains(n, StringComparer.Ordinal)).ToList();
        if (unknown.Count > 0)
        {
            throw new ArgumentException(
                $"{optionName} names columns that are not in the header (names are matched exactly, including case): " +
                string.Join(", ", unknown.Select(n => $"'{n}'")) + ".");
        }

        return new HashSet<string>(names, StringComparer.Ordinal);
    }

    private void ApplyCsv(
        CsvTable table,
        CsvCell cell,
        IReadOnlyList<RecognizerResult> results,
        IReadOnlyDictionary<string, OperatorConfig>? operators)
    {
        if (results.Count == 0)
        {
            return;
        }

        var counts = table.EntityCounts[cell.Column] ??= new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var result in results)
        {
            counts[result.EntityType] = counts.GetValueOrDefault(result.EntityType) + 1;
        }

        table.Rows[cell.Row][cell.Column] = _anonymizer.Anonymize(cell.Text, results, operators, _mergeEntitiesWithSpaces).Text;
    }

    // one analysis entry point per mode, so structured redaction can never drift from the configured
    // entity filter and allow-list the way free-text redaction honours them
    private IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string>? context) =>
        _analyzer.Analyze(text, _language, _entities, _scoreThreshold, _allowList, _allowListMatch, context);

    private ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(string text, IReadOnlyList<string>? context, CancellationToken ct) =>
        _analyzer.AnalyzeAsync(text, _language, _entities, _scoreThreshold, _allowList, _allowListMatch, context, ct);

    private readonly record struct JsonLeaf(JsonNode? Parent, string? Key, int Index, string Text, IReadOnlyList<string>? Context);

    private readonly record struct CsvCell(int Row, int Column, string Text);

    private sealed record CsvTable(
        List<string[]> Rows,
        List<CsvCell> Cells,
        IReadOnlyList<string>?[] Context,
        Dictionary<string, int>?[] EntityCounts)
    {
        public StructuredCsvResult ToResult(IReadOnlyList<string> header)
        {
            // the most common entity type detected under each column name (ties broken by entity
            // name). Columns that share a name are counted together.
            var countsByName = new Dictionary<string, Dictionary<string, int>>(StringComparer.Ordinal);
            for (var col = 0; col < header.Count && col < EntityCounts.Length; col++)
            {
                if (EntityCounts[col] is not { Count: > 0 } counts)
                {
                    continue;
                }

                if (!countsByName.TryGetValue(header[col], out var total))
                {
                    countsByName[header[col]] = total = new Dictionary<string, int>(StringComparer.Ordinal);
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

            return new StructuredCsvResult(header, Rows.Select(r => (IReadOnlyList<string>)r).ToList(), columnEntities);
        }
    }
}
