# TasmanianDevil

**Context-aware PII detection and de-identification for .NET.** A C# port and adaptation of
[Microsoft Presidio](https://github.com/microsoft/presidio) (MIT; not affiliated with or endorsed by
Microsoft): the recognizers (patterns, checksum validation, context word lists), the context-aware
scoring and the anonymizer with its operators are ported from Presidio's analyzer and anonymizer and
reworked as dependency-light, framework-agnostic C#. See [Attribution](#attribution).

```
dotnet add package TasmanianDevil
```

**Requirements.** All packages target `net10.0` only, so the consuming project needs .NET 10 or
later; there is no .NET Standard or .NET Framework build. Breaking changes between versions, with
migration notes, are listed in [CHANGELOG.md](https://github.com/filipw/tasmaniandevil/blob/main/CHANGELOG.md).

## Why TasmanianDevil

- **Validated, not just regex.** Recognizers carry real checksum validation (Luhn, IBAN mod-97,
  Verhoeff, ISO-7064, ICAO, bech32), so a 16-digit number is only a credit card if it actually checks out.
- **Context-aware scoring.** A value that proves itself (a Luhn-valid card number, a mod-97-valid
  IBAN, an email address) is reported at full confidence on its own. An ambiguous shape (a bare
  nine-digit run, a postcode-like token) scores below the threshold and is dropped unless a nearby
  word ("ssn", "postcode", "passport") lifts it. Context is matched word by word (stemmed, case and
  diacritics folded), so "us" is not found in "customer"; a context word of five letters or more is
  also found inside a compound ("nummer" in "Steuernummer"). Set
  `ContextMatchingMode = ContextMatchingMode.WholeWord` to switch the compound rule off.
- **Reversible by design.** Encrypt PII, hand the opaque text to a third party, and decrypt the exact
  original back - the operator pipeline records enough to round-trip byte-for-byte.
- **Beyond plain text.** Structured JSON (by dotted path) and CSV (cell by cell) redaction, plus
  batch APIs over keyed records - all preserving shape, and all using the field name (JSON key, CSV
  header, record key) as detection context.
- **Fails closed.** If detection cannot complete - a pattern exceeds its time budget, a remote detector
  is down, an async-only detector is called synchronously - you get an exception, never text that
  merely looks redacted.
- **Offline core + an optional ML reach.** The whole engine runs with zero models. When you *want*
  more, the `TasmanianDevil.Onnx` add-on plugs a real multilingual span-NER model into the **same**
  pipeline (see below) - getting that working is the hard part, and TasmanianDevil ships it.

## Detection coverage

**Generic (always on):** CREDIT_CARD (Luhn), EMAIL_ADDRESS, IBAN_CODE (mod-97), CRYPTO (base58 +
bech32/bech32m), IP_ADDRESS (v4/v6), URL, MAC_ADDRESS, PHONE_NUMBER (libphonenumber).

**US pack (always on):** US_SSN, US_ITIN, ABA_ROUTING_NUMBER, US_BANK_NUMBER, US_DRIVER_LICENSE,
US_PASSPORT, US_NPI (Luhn), US_MBI, MEDICAL_LICENSE (DEA checksum).

**Opt-in country packs** (enabling all at once inflates false positives, so you choose) - select them
with `PiiOptions.Countries`, using the `PiiCountries` constants:

| Pack | Code | Entities |
|---|---|---|
| United Kingdom | `uk` (alias `gb`) | UK_NINO, UK_NHS, UK_POSTCODE, UK_PASSPORT, UK_DRIVING_LICENCE, UK_VEHICLE_REGISTRATION |
| Germany | `de` | DE_ID_DOCUMENT, DE_TAX_ID, DE_PLZ, DE_SOCIAL_SECURITY, DE_VAT_ID, DE_FUEHRERSCHEIN, DE_KFZ, DE_TAX_NUMBER, DE_HANDELSREGISTER |
| India | `in` | IN_AADHAAR, IN_PAN, IN_GSTIN, IN_PASSPORT, IN_VOTER, IN_VEHICLE_REGISTRATION |
| Italy | `it` | IT_FISCAL_CODE, IT_VAT_CODE, IT_DRIVER_LICENSE, IT_IDENTITY_CARD, IT_PASSPORT |
| Spain | `es` | ES_NIF, ES_NIE, ES_PASSPORT |
| The Netherlands | `nl` | NL_BSN, NL_POSTCODE, NL_PASSPORT |

Every entity name is a constant on `PiiEntities`. The add-on packages below contribute PERSON,
LOCATION, ORGANIZATION, DATE_TIME and ADDRESS, which no offline pattern can detect.

## Quick start

```csharp
using TasmanianDevil;

var engine = new PiiEngine();
var result = engine.Deidentify("Email jane@contoso.com or call +1 425 555 0100.");
Console.WriteLine(result.AnonymizedText);
// Email <EMAIL_ADDRESS> or call <PHONE_NUMBER>.
```

### Operators

`replace` (default `<ENTITY_TYPE>`; an empty `new_value` removes the text), `redact`, `mask`, `hash`
(HMAC-SHA-256/512 under a secret key: without a `key` a random one is generated per engine, so equal
values hash equally within that engine; pass your own `key`, at least 16 random bytes, to get the
same digests across runs), `encrypt`/`decrypt` (reversible AES-GCM, bound to the entity type),
`keep`, and `custom` (your lambda). An unknown operator, a missing or unknown parameter or a value of
the wrong type throws `ArgumentException` when the engine is created:

```csharp
using TasmanianDevil;
using TasmanianDevil.Anonymizer.Operators;

var options = new PiiOptions
{
    Operators = new Dictionary<string, OperatorConfig>
    {
        // masking_char defaults to '*', from_end to false
        ["EMAIL_ADDRESS"] = new("mask", new Dictionary<string, object> { [OperatorParams.CharsToMask] = 6 }),
        ["CREDIT_CARD"]   = new("redact"),
        ["US_SSN"]        = new("hash"),
        // everything else: <ENTITY_TYPE>
    },
    Countries = [PiiCountries.De],
};
using var engine = new PiiEngine(options);
Console.WriteLine(engine.Anonymize("Mail jane@contoso.com, card 4111 1111 1111 1111.").Text);
// Mail ******ontoso.com, card .
```

Reversible de-identification needs every span encrypted, so use `encrypt` for everything you want back:

```csharp
using System.Security.Cryptography;
using TasmanianDevil;
using TasmanianDevil.Anonymizer.Operators;

var text = "Mail jane@contoso.com, card 4111 1111 1111 1111.";
// 16, 24 or 32 random bytes. Generate the key once and keep it in your secret store; a passphrase
// or other guessable text is not a key.
var key = RandomNumberGenerator.GetBytes(32);
using var engine = new PiiEngine(new PiiOptions
{
    Operators = new Dictionary<string, OperatorConfig>
    {
        ["DEFAULT"] = new("encrypt", new Dictionary<string, object> { [OperatorParams.Key] = key }),
    },
});

var deid = engine.Deidentify(text);          // deid.IsReversible == true (every span is encrypted)

var decrypt = new Dictionary<string, OperatorConfig>
{
    ["DEFAULT"] = new("decrypt", new Dictionary<string, object> { [OperatorParams.Key] = key }),
};
var back = engine.Reidentify(deid, decrypt); // back.Text == text
```

`Reidentify` restores what can be restored: spans produced by a non-reversible operator (`mask`,
`hash`, `replace`, ...), or whose entity type has no reverse operator, stay as they are and are listed
in `back.Unrestored`, while `back.Items` holds the spans that are original text again. A wrong key
throws. `deid.IsReversible` tells you up front whether everything can be restored.

Overlapping detections are resolved before any operator runs: same-type overlaps merge, a detection
inside a wider one is covered by the wider one, and where two different entities partially overlap
the higher-scoring one keeps its span and the other keeps the remainder. Operators therefore always
see disjoint text, and no detected character is left out. Redaction wins over disclosure: text
covered by a detection whose operator removes or replaces it is never shown because another
detection over the same text is configured as `keep` or `mask` (a card number inside a kept URL is
still redacted).

### Structured & batch

```csharp
using TasmanianDevil;
using TasmanianDevil.Structured;

using var engine = new PiiEngine();

var json = """{"user":{"email":"jane@contoso.com","note":"call +1 425 555 0100"}}""";
Console.WriteLine(engine.AnonymizeJson(json, new JsonRedactionScope { IncludePaths = ["user.email"] }));
// {"user":{"email":"<EMAIL_ADDRESS>","note":"call +1 425 555 0100"}}

string[] header = ["order_id", "customer ssn", "contact"];
IReadOnlyList<string>[] rows = [["856456789", "856456789", "write to jane@contoso.com"]];

var csv = engine.AnonymizeCsv(header, rows);   // every cell of every column, header as context
Console.WriteLine(string.Join(" | ", csv.Rows[0]));
// 856456789 | <US_SSN> | write to <EMAIL_ADDRESS>

csv = engine.AnonymizeCsv(header, rows, new StructuredCsvOptions { ExcludeColumns = ["contact"] });
Console.WriteLine(string.Join(" | ", csv.Rows[0]));
// 856456789 | <US_SSN> | write to jane@contoso.com

var batch = engine.AnonymizeBatch(new Dictionary<string, string> { ["billing_email"] = "jane@contoso.com" });
Console.WriteLine(batch["billing_email"].Text);
// <EMAIL_ADDRESS>
```

- The **name a value is stored under is its context**: `{"ssn": "856456789"}`, a CSV column headed
  `Customer SSN` and a record key `customer_ssn` all lift the bare number over the threshold, exactly
  as the word "ssn" in front of it would in a sentence. For JSON the parent key counts too
  (`{"passport": {"number": "..."}}`).
- **JSON: strings, numbers and property names are analyzed.** A number with a detection becomes a
  JSON string holding the operator's output (`{"card":4012888888881881}` -> `{"card":"<CREDIT_CARD>"}`);
  everything not redacted is copied byte for byte, escapes included. Property names are redacted too
  (`{"jane@contoso.com":{...}}`); set `JsonRedactionScope.RedactPropertyNames = false` to leave them.
  Paths are dotted property names from the root (`user.email`, or `$.user.email`; `$` is the whole
  document), case-sensitive, and array elements add no segment (`users.email` covers every element).
  A dot inside a name is written `\.`. Indexes, wildcards and empty paths are rejected when the
  scope is created, and an `IncludePaths` entry that matches a property only when letter case is
  ignored throws instead of leaving that property unanalyzed. Documents with duplicate property
  names or unpaired surrogates are rejected with `JsonException`.
- **Batch and CSV input is checked before anything is processed:** a null text, record value, row or
  cell throws `ArgumentException` naming its position (never its content). Keyed batch results use
  the comparer of the dictionary you passed in.
- **CSV has no sampling or column inference.** Every non-empty cell of every processed column is
  analyzed, and only the detected span inside a cell is replaced. `IncludeColumns` is an allowlist,
  `ExcludeColumns` a denylist; a name that is not in the header throws rather than being ignored.
  Cells beyond the header's width are always analyzed. `ColumnEntities` reports the most common entity
  per column that had detections.
- Each of these has an `Async` twin (`AnonymizeJsonAsync`, `AnonymizeCsvAsync`, `AnonymizeBatchAsync`)
  for engines that contain remote detectors.

### When detection cannot complete

TasmanianDevil does not return partially-analyzed text as if it were clean:

- A regex that exceeds its time budget throws `RecognizerTimeoutException` (naming the recognizer and
  pattern, never the text). The built-in patterns are linear-time; the budget (1 s per pattern,
  growing with inputs above 250,000 characters) is there for custom patterns.
- Calling a synchronous API on an engine that contains an async-only recognizer throws
  `InvalidOperationException` - the alternative would be to silently skip that detector.
- Digits from other scripts (`٨٥٦-٤٥-٦٧٨٩`, full-width `４１１１...`) are matched and validated like
  their ASCII equivalents.

The lower-level engines (`AnalyzerEngine`, `AnonymizerEngine`, `DeanonymizerEngine`, `StructuredEngine`,
`Batch*Engine`) are all public if you want to compose them directly. See `samples/PiiShowcase` for a
narrated end-to-end tour.

## Optional multilingual ONNX NER

`TasmanianDevil.Onnx` adds **PERSON / LOCATION / ORGANIZATION / DATE_TIME** span detection - the entity
classes regex fundamentally cannot reach - via a zero-shot GLiNER model (mDeBERTa-v3 backbone),
multilingual out of the box. It registers as an ordinary recognizer, so its spans flow through the
exact same overlap-resolution and anonymization as the regex/checksum entities.

```
dotnet add package TasmanianDevil.Onnx
```

It runs the model through [Kyoto](https://github.com/filipw/kyoto). The ONNX export is published at
[`filip-w/gliner-multi-pii-onnx`](https://huggingface.co/filip-w/gliner-multi-pii-onnx) (fp16 default,
~580 MB):

```csharp
using TasmanianDevil;
using TasmanianDevil.Onnx;

// the three files of the export, see below
var modelPath = Environment.GetEnvironmentVariable("KYOTO_GLINER_ONNX_MODEL_PATH")!;
var tokenizerPath = Environment.GetEnvironmentVariable("KYOTO_GLINER_TOKENIZER_PATH")!;
var configPath = Environment.GetEnvironmentVariable("KYOTO_GLINER_CONFIG_PATH")!;

// PERSON/LOCATION/... join the same analyzer pass; the engine disposes the recognizer with itself
using var engine = new PiiEngine(extraRecognizers:
[
    new GlinerNerRecognizer(new GlinerNerOptions
    {
        ModelPath = modelPath, TokenizerPath = tokenizerPath, ConfigPath = configPath,
    }),
]);

Console.WriteLine(engine.Anonymize("Jane Doe moved to Berlin; write to jane@contoso.com.").Text);
// <PERSON> moved to <LOCATION>; write to <EMAIL_ADDRESS>.
```

To fetch the three model files, run `./bootstrap-models.sh gliner` in the Kyoto repository; it writes
their paths to `models/env.sh` as `KYOTO_GLINER_ONNX_MODEL_PATH`, `KYOTO_GLINER_TOKENIZER_PATH` and
`KYOTO_GLINER_CONFIG_PATH`.

What to expect from it:

- **Any analysis language.** The recognizer is registered for `EntityRecognizer.AnyLanguage`, so it runs
  whether the engine analyzes `en`, `de` or anything else. (`PiiEngine` throws if you hand it an extra
  recognizer registered for a language it does not analyze, rather than silently never running it.)
- **Long text is analyzed in overlapping windows** (`MaxChunkChars`, `MaxTokenLength`), and each span
  is taken from the window that has the most context around it, so a name that happens to lie where
  the text is split is still returned whole and once. Soft hyphens and other invisible format
  characters - common in text extracted from HTML, PDF and Word - are looked through.
- **Nested spans are redacted too.** Where the model is confident about a span and about a wider one
  containing it (`Maria Gonzalez-Novak` and `Maria Gonzalez-Novak (née Schmidt)`), both are returned,
  so the wider one is not lost. Set `FlatNer = true` for at most one result per stretch of text.
- **Scripts without spaces between words are out of scope.** Chinese, Japanese and Thai text is not
  segmented into words, so entities are found poorly or as whole clauses. Latin, Cyrillic, Greek,
  Arabic, Hebrew and Indic scripts (Devanagari, Bengali, Tamil, ...) work.
- **An entity longer than twelve words** (a very long full name) is reported in pieces, with the words
  between them left in place.
- **It is slow and CPU-bound:** roughly two thousand characters per second on a laptop, so plan for
  minutes on megabyte-sized input. Cancellation is observed between windows. Each call uses all
  cores by default; `Kyoto.OnnxRuntimeSettings.IntraOpNumThreads` limits that if you analyze in
  parallel.

## Optional out-of-process detection (Remote / Azure)

Two add-ons let PII detection move **out of process** instead, while anonymization stays local - both
are detectors, not redactors: they return entity spans that flow through the same
`AnalyzerEngine`/`AnonymizerEngine` as every other recognizer.

`TasmanianDevil.Remote` speaks a generic HTTP contract - point it at any compatible service.
`TasmanianDevil.Azure` talks directly to the Azure AI Language REST API (no `Azure.AI.TextAnalytics`
SDK dependency), natively detecting `PERSON`, `ADDRESS`, `PHONE_NUMBER`, `EMAIL_ADDRESS`,
`ORGANIZATION`, `DATE_TIME`, `CREDIT_CARD`, `US_SSN`, `IP_ADDRESS`, `IBAN_CODE`, `URL` (see
`AzurePiiCategoryMap`) - configure `SupportedEntities`/`PiiCategories` for whichever subset you need.
`PERSON`/`ADDRESS` are the main reason to reach for it: free-form names and street addresses have no
checksum or fixed structure for the offline engine to validate.

> **Privacy note.** Both send the raw, unredacted analyzed text off-box. This is the inherent tradeoff
> of remote detection - only use it when you've accepted that, and prefer a network boundary you
> control over a public hop where possible.

```
dotnet add package TasmanianDevil.Remote   # generic HTTP contract - point at any compatible service
dotnet add package TasmanianDevil.Azure    # Azure AI Language - native Person + full street Address
```

The engine is **async-first**: `EntityRecognizer` has an `AnalyzeAsync` alongside sync `Analyze`
(defaulting to a zero-cost wrapper), `AnalyzerEngine` exposes `AnalyzeAsync`, and `PiiEngine` exposes
`AnalyzeAsync`, `AnonymizeAsync` and `DeidentifyAsync`. A remote recognizer is "just an async
`EntityRecognizer`" - it overrides `AnalyzeAsync` and reports `RequiresAsync = true`. Because skipping
it would leave its entities unredacted, the synchronous APIs (`Analyze`, `Anonymize`, `AnonymizeJson`,
...) **throw** when the engine contains one; use the `Async` counterparts, which exist for every
operation including JSON, CSV and batch.

```csharp
using TasmanianDevil;
using TasmanianDevil.Remote;

var remoteOptions = new RemotePiiOptions
{
    Endpoint = "https://pii-detector.internal.example/detect",   // your detector
    SupportedEntities = [PiiEntities.Person],
};

// this constructor creates the recognizer's own HTTP client; the engine disposes the recognizer
// (and with it that client) when it is disposed itself
using var engine = new PiiEngine(extraRecognizers: [new RemotePiiRecognizer(remoteOptions)]);

var result = await engine.AnonymizeAsync("Hi, this is John Smith.");
Console.WriteLine(result.Text);
// Hi, this is <PERSON>.
```

Or, for the Azure detector (native `Person`/`Address`, no `Azure.AI.TextAnalytics` SDK dependency):

```csharp
using TasmanianDevil;
using TasmanianDevil.Azure;

var azureOptions = new AzurePiiOptions
{
    Endpoint = Environment.GetEnvironmentVariable("AZURE_LANGUAGE_ENDPOINT")!,   // https://<resource>.cognitiveservices.azure.com
    SubscriptionKey = Environment.GetEnvironmentVariable("AZURE_LANGUAGE_KEY"),
    SupportedEntities = [PiiEntities.Person, PiiEntities.Address],
};

using var engine = new PiiEngine(extraRecognizers: [new AzurePiiRecognizer(azureOptions)]);

var result = await engine.AnonymizeAsync("John Smith lives at 1 Main Street, Springfield.");
Console.WriteLine(result.Text);
// <PERSON> lives at <ADDRESS>, <ADDRESS>.   (the service returns the street and the city separately)
```

**Ownership.** A recognizer disposes only what it created. `new RemotePiiRecognizer(options)` and
`new AzurePiiRecognizer(options)` create and own their HTTP client; the overloads that take a client
(`new AzurePiiRecognizer(client, options)`, or your own `IPiiDetectionClient` / `HttpClient`) never
dispose it, so one client can serve several recognizers. `PiiEngine` disposes the extra recognizers
it was given; pass `disposeRecognizers: false` to share a recognizer between engines and dispose it
yourself. A disposed engine or recognizer throws `ObjectDisposedException`.

To add a detector to an analyzer you compose yourself, register it in the registry instead:
`registry.AddRecognizer(recognizer)` on a `PiiRecognizers.CreateRegistry(...)` result, then
`new AnalyzerEngine(registry)`.

Both **fail closed by default**: if the remote side cannot be reached, answers with an error, or
returns a response that does not account for all of the text, `AnalyzeAsync` throws (`AzurePiiException`
/ `RemotePiiException` for an error answer, `HttpRequestException` when the service cannot be reached,
`TimeoutException` when `Timeout` elapses) rather than return text that only the local recognizers
looked at. Transient failures (429, 5xx, network errors) are retried first (`MaxRetries` = 2, honouring
`Retry-After`, each wait capped by `MaxRetryDelay`). Set `FailOpen = true` only if you accept that an
outage of the remote detector means its entities are not redacted - and even then only transient
failures are swallowed; a 401/403/404, a rejected document or a malformed response always throws.

Text longer than Azure's per-document limit (5,120 text elements) is split into overlapping chunks
(`MaxDocumentTextElements`, `ChunkOverlapTextElements` = 512), sent five documents per request, and the
entities are mapped back to offsets in the original text. Chunks are sized in Unicode code points, not
with `StringInfo`: the service counts an emoji sequence or a flag as several text elements. `Timeout` bounds the whole call, so raise it
for very long inputs.

Everything the remote side returns is validated (entity type must be among what was requested, score
clamped to `[0,1]`, offsets must fit the analyzed text) before it is trusted. See each package's XML
docs for the full option surface (timeout, auth, category-map override, confidence threshold). The guardrail-level integration
(`.RedactPiiWithRemote()`/`.RedactPiiWithAzure()`) lives in [AgentGuard](https://github.com/filipw/AgentGuard)'s
`AgentGuard.RemotePii`/`AgentGuard.Azure` packages - see its `docs/remote-pii.md` for the full wire
contract, a sidecar recipe, and managed-identity setup.

## Attribution

TasmanianDevil is a derivative work of [Microsoft Presidio](https://github.com/microsoft/presidio)
(Copyright (c) Microsoft Corporation, MIT License). The generic and country recognizers (regex
patterns, checksum and validation logic, context word lists), the lemma-based context-aware score
enhancement and the anonymizer engine with its operators are a C# port and adaptation of
`presidio-analyzer` and `presidio-anonymizer`. TasmanianDevil is not affiliated with or endorsed by
Microsoft.

The full statement, the Presidio license text and the other third-party notices (CommonRegex MIT,
libphonenumber Apache-2.0, Kyoto / ONNX Runtime / GLiNER for the ONNX add-on, and the public-domain
Porter stemmer and checksum algorithms) are in
[THIRD_PARTY_NOTICES.txt](https://github.com/filipw/tasmaniandevil/blob/main/THIRD_PARTY_NOTICES.txt),
which is also shipped in the root of every NuGet package.

## License

MIT
