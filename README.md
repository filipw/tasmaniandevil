# TasmanianDevil

**Context-aware PII detection and de-identification for .NET.** A from-scratch engine whose
architecture is inspired by [Microsoft Presidio](https://github.com/microsoft/presidio) (MIT),
rebuilt as idiomatic, dependency-light C#. Framework-agnostic and fast.

```
dotnet add package TasmanianDevil
```

## Why TasmanianDevil

- **Validated, not just regex.** Recognizers carry real checksum validation (Luhn, IBAN mod-97,
  Verhoeff, ISO-7064, ICAO, bech32), so a 16-digit number is only a credit card if it actually checks out.
- **Context-aware scoring.** A bare token scores low and is dropped; nearby words ("card", "IBAN",
  "postcode") lift it over threshold via a dependency-free Porter-stemmer lemma matcher.
- **Reversible by design.** Encrypt PII, hand the opaque text to a third party, and decrypt the exact
  original back - the operator pipeline records enough to round-trip byte-for-byte.
- **Beyond plain text.** Structured JSON (by dotted path) and CSV (cell by cell) redaction, plus
  batch APIs over keyed records - all preserving shape and non-string values, and all using the field
  name (JSON key, CSV header, record key) as detection context.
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

**Opt-in country packs** (enabling all at once inflates false positives, so you choose): `uk`, `de`,
`in`, `it`, `es`, `nl` - each with validated national IDs, tax numbers, passports, driving licences, vehicle
registrations, etc.

## Quick start

```csharp
using TasmanianDevil;

var engine = new PiiEngine();
var result = engine.Deidentify("Email jane@contoso.com or call +1 425 555 0100.");
Console.WriteLine(result.AnonymizedText);
// Email <EMAIL_ADDRESS> or call <PHONE_NUMBER>.
```

### Operators

`replace` (default `<ENTITY_TYPE>`), `redact`, `mask`, `hash` (salted SHA-256/512 - the salt is
generated once per operator instance, so identical values hash identically; pass an explicit `salt`
to make digests reproducible across runs),
`encrypt`/`decrypt` (reversible AES-GCM), `keep`, and `custom` (your lambda):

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
var key = "0123456789abcdef0123456789abcdef";   // 16, 24 or 32 bytes - load it from your secret store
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

`Reidentify` throws if any span was produced by a non-reversible operator (`mask`, `hash`, ...), so a
mixed configuration like the first example cannot be reversed.

Overlapping detections are resolved before any operator runs: same-type overlaps merge, a detection
inside a wider one is covered by the wider one, and where two different entities partially overlap
the higher-scoring one keeps its span and the other keeps the remainder. Operators therefore always
see disjoint text, and no detected character is left out.

### Structured & batch

```csharp
engine.AnonymizeJson(json, new JsonRedactionScope { IncludePaths = ["user.email"] });
engine.AnonymizeCsv(header, rows);           // every cell of every column
engine.AnonymizeCsv(header, rows, new StructuredCsvOptions { ExcludeColumns = ["order_id"] });
engine.AnonymizeBatch(new Dictionary<string,string> { ["billing_email"] = "..." });
```

- The **name a value is stored under is its context**: `{"ssn": "856456789"}`, a CSV column headed
  `Customer SSN` and a record key `customer_ssn` all lift the bare number over the threshold, exactly
  as the word "ssn" in front of it would in a sentence. For JSON the parent key counts too
  (`{"passport": {"number": "..."}}`).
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
using TasmanianDevil.Onnx;

var ner = new GlinerNerRecognizer(new GlinerNerOptions
{
    ModelPath = modelPath, TokenizerPath = spmPath, ConfigPath = configPath,
});
registry.AddRecognizer(ner);   // now PERSON/LOCATION/... join the same analyzer pass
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
(defaulting to a zero-cost wrapper), and `AnalyzerEngine`/`PiiEngine` both expose `AnalyzeAsync`/
`AnonymizeAsync`/`DeidentifyAsync` counterparts. A remote recognizer is "just an async
`EntityRecognizer`" - it overrides `AnalyzeAsync` and reports `RequiresAsync = true`. Because skipping
it would leave its entities unredacted, the synchronous APIs (`Analyze`, `Anonymize`, `AnonymizeJson`,
...) **throw** when the engine contains one; use the `Async` counterparts, which exist for every
operation including JSON, CSV and batch.

```csharp
using TasmanianDevil.Remote;

var registry = PiiRecognizers.CreateRegistry("en");
registry.AddRecognizer(new RemotePiiRecognizer(
    new HttpPiiDetectionClient(new RemotePiiOptions { Endpoint = endpoint, SupportedEntities = [PiiEntities.Person] }),
    new RemotePiiOptions { Endpoint = endpoint, SupportedEntities = [PiiEntities.Person] }));

var engine = new PiiEngine(analyzer: new AnalyzerEngine(registry));
var result = await engine.AnonymizeAsync("Hi, this is John Smith.");
```

Or, for the Azure detector (native `Person`/`Address`, no `Azure.AI.TextAnalytics` SDK dependency):

```csharp
using TasmanianDevil.Azure;

var client = new AzurePiiClient(new AzurePiiOptions
{
    Endpoint = azureEndpoint,
    SubscriptionKey = azureKey,
    SupportedEntities = [PiiEntities.Person, PiiEntities.Address],
});
registry.AddRecognizer(new AzurePiiRecognizer(client, new AzurePiiOptions { /* same options */ }));
```

Both **fail closed by default**: if the remote side cannot be reached, answers with an error, or
returns a response that does not account for all of the text, `AnalyzeAsync` throws (`AzurePiiException`
/ `RemotePiiException` / `TimeoutException`) rather than return text that only the local recognizers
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

See `THIRD_PARTY_NOTICES.txt` (Microsoft Presidio MIT, CommonRegex MIT, libphonenumber Apache-2.0,
public-domain Porter stemmer / Verhoeff / ISO-7064 / ICAO / Luhn algorithms).

## License

MIT
