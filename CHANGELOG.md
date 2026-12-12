# Changelog

All notable changes to TasmanianDevil are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

The four packages (`TasmanianDevil`, `TasmanianDevil.Onnx`, `TasmanianDevil.Remote`,
`TasmanianDevil.Azure`) are released together under one version number. The project is 0.x: a new
minor version (0.3 to 0.4) may break the API or change what is detected. Every such change is listed
under **Breaking** with a migration note, and a release that has one never ships as a patch version.

## [Unreleased]

This will be released as 0.4.0. It is the result of a full code review; most changes close a way
in which personal data could be left in clear without any error.

### Breaking

- **Synchronous APIs throw when the engine contains an async-only recognizer.** `Analyze`,
  `Anonymize`, `Deidentify`, `AnonymizeJson`, `AnonymizeCsv` and `AnonymizeBatch` throw
  `InvalidOperationException` when a selected recognizer reports `RequiresAsync` (the Remote and
  Azure detectors). They used to run without that recognizer and return text it had never seen.
  *Migration:* call the `Async` form. One now exists for every operation, see **Added**.
- **A regex timeout throws `RecognizerTimeoutException`** (it names the recognizer and the pattern,
  never the text) instead of silently dropping that pattern's matches.
  `PatternRecognizer.OnRegexTimeout` is removed. *Migration:* remove the callback and catch the
  exception where you call the engine. The built-in patterns run in linear time; the budget (1 s per
  pattern, growing with inputs above 250,000 characters) matters for custom patterns.
- **`FailOpen` defaults to `false`** in `RemotePiiOptions` and `AzurePiiOptions`: an unreachable or
  failing remote detector now throws (`RemotePiiException`, `AzurePiiException`,
  `HttpRequestException`, `TimeoutException`) after retrying transient failures. *Migration:* handle
  the exception, or set `FailOpen = true` if you accept that an outage means the remote entities are
  not redacted. Even then only transient failures (429, 5xx, network, timeout) are swallowed; a
  401/403/404, a rejected document or a malformed response always throws.
- **Conflict resolution is no longer configurable.** `ConflictResolutionStrategy` and
  `PiiOptions.ConflictResolution` are removed, and `AnonymizerEngine.Anonymize`, the
  `StructuredEngine` constructor and `BatchAnonymizerEngine.Anonymize` lost their
  conflict-resolution parameter. The anonymizer always resolves detections into disjoint spans:
  same-type overlaps merge, a detection inside a wider one is covered by it, and where two different
  entities partially overlap the higher-scoring one keeps its span and the other keeps the
  remainder. *Migration:* delete the argument or property. Output differs from 0.3.0 only where
  detections overlapped, which is where 0.3.0 could duplicate or leave text (and broke
  encrypt/decrypt round trips).
- **CSV redaction no longer samples or infers columns.** `StructuredCsvOptions.SampleSize` and
  `StructuredCsvOptions.MinPiiCellRatio` are removed. Every non-empty cell of every processed column
  is analyzed, and only the detected span inside a cell is replaced, not the whole cell.
  `IncludeColumns` is an allowlist and `ExcludeColumns` a denylist; a name that is not in the header
  throws `ArgumentException` instead of being ignored. Cells beyond the header's width are always
  analyzed. *Migration:* remove the two properties; if you relied on a whole column being blanked,
  list what must not be analyzed in `ExcludeColumns` and post-process the columns you want removed.
- **`EngineResult.NormalizeItemIndexes` is removed.** It was an internal step of the engines that
  happened to be public; the items of a result are already absolute offsets into the returned text.
  *Migration:* delete the call.
- **Some German, Indian and UK identifiers that used to match on shape alone now need context.**
  A nearby word, a JSON key, a CSV header or a batch record key counts as context.
  - `DE_ID_DOCUMENT`: a 9-character serial needs context; the 10-character form is checked with the
    ICAO check digit and dropped on mismatch.
  - `DE_FUEHRERSCHEIN`: the real 11-character format, below the threshold without context.
  - `DE_TAX_NUMBER`: every form needs context, and the 13-digit federal form is limited to real
    state prefixes (epoch timestamps are no longer redacted).
  - `IN_PAN`: the unbounded low-confidence pattern is gone.
  - `UK_VEHICLE_REGISTRATION`: a plausible plate is no longer promoted to full confidence.

  *Migration:* if these values reach you without any label, keep the label with the value (analyze
  the sentence, or use the JSON / CSV / batch APIs so that the field name is used), rather than
  lowering `ScoreThreshold`, which brings the false positives back.
- **`TasmanianDevil.Onnx` requires Kyoto 0.2.0** (was 0.1.0), and `GlinerNerRecognizer` is
  registered for every analysis language (`EntityRecognizer.AnyLanguage`) by default instead of
  `en` only. Nested spans are returned by default, see `FlatNer` under **Added**; set
  `FlatNer = true` for the previous one-result-per-stretch behaviour.
- **Context words are matched as words.** The text and every recognizer's context entries are split
  into words (case and diacritics folded, stemmed) and an entry must occur as consecutive words in
  front of the value. `us` is no longer found in `customer`, `pan` in `company`, `pass` in
  `password`. `ContextMatchingMode.Substring` is replaced by `ContextMatchingMode.Compound`
  (default): an entry of five letters or more is also found inside a longer word (`nummer` in
  `Steuernummer`). Entries with punctuation (`st.-nr`, `passport#`) and multi-word entries now
  work, a label with inner capitals matches both ways (`IdNr`, `customerSsn`), and a value never
  counts as its own context. `WindowContextEnhancer` is removed, and `ITokenNormalizer` changed
  (`Tokenize` returns words only, `Fold` added, `IsPunctuation` removed). *Migration:* replace
  `Substring` with `Compound`; in custom recognizers list the real words you relied on a short
  entry to catch (`licence` next to `lic`).
- **Invalid requests throw instead of finding nothing.** `ArgumentException` (or a subclass) for:
  an unknown country code (`PiiRecognizers.SupportedCountries` lists the valid ones), a language no
  recognizer serves (`en-US` is served by `en` recognizers), a requested entity that nothing
  detects, a score threshold or pattern score outside 0 to 1, an invalid pattern regex (checked
  when the `Pattern` is created), an empty allow-list or deny-list entry, null text, an unknown
  phone region. *Migration:* fix the option; these used to return "no PII".
- **Weak checksums no longer prove a bare number.** A passing one-digit checksum used to lift any
  number to score 1.0. Now a checksum failure still discards the candidate, but a pass leaves the
  value needing context for: `ABA_ROUTING_NUMBER`, `US_NPI`, `MEDICAL_LICENSE` (DEA), `UK_NHS`,
  `IN_AADHAAR`, `IT_VAT_CODE` (bare 11 digits), `DE_TAX_ID`, and (as before) `NL_BSN`. `IN_VOTER`
  and the nine-digit `UK_PASSPORT` also need context. *Migration:* as for the identifiers above,
  keep the label with the value.
- **A plain run of digits is a phone number only with context.** `2125550182` is reported when a
  word, JSON key, CSV header or record key says it is a phone number (`phone`, `tel`, `mobile`,
  `call`, ...). Numbers written as phone numbers (`+1 212 555 0182`, `212-555-0182`, `(212) 555-0182`,
  national formats with a leading `0`) are reported as before. In 0.3.0, 87% of random ten-digit
  integers (timestamps, order numbers) were redacted as phone numbers.
- **`hash` is a keyed HMAC.** HMAC-SHA-256/512 under a secret `key` (at least 16 bytes); without a
  key a random one is generated per engine. The `salt` parameter and `OperatorParams.Salt` are
  removed, and every digest differs from earlier versions. *Migration:* rename `salt` to `key` and
  use random bytes from a secret store.
- **`encrypt` binds a value to its entity type.** New token format (version byte `0x02`); tokens
  written by 0.3.0 still decrypt, but tokens written now cannot be read by 0.3.0, and a token moved
  to another entity type fails to decrypt. `AesCipher.Encrypt/Decrypt` take the entity type as an
  optional `context` argument. Text with an unpaired surrogate is rejected instead of being changed.
- **`Reidentify` / `Deanonymize` restore what they can instead of throwing.** Spans that cannot be
  reversed stay as they are and are listed in the new `EngineResult.Unrestored`; `Items` holds the
  restored spans. There is no implicit `decrypt`: an entity type without a reverse operator is left
  alone. `IsReversible` is true for `encrypt` and `keep` only (`custom` is not reversible). A wrong
  key still throws.
- **Redaction wins over `keep` and `mask` where detections overlap.** Text covered by a detection
  whose operator removes or replaces it is never shown because another detection over it is kept
  or masked (`URL = keep` no longer exposes a card number inside the URL). A kept or masked value
  can therefore come back as several items.
- **Operator configuration is validated when the engine is created** (and on every direct
  `AnonymizerEngine` call): an unknown operator, a missing or unknown parameter or a value of the
  wrong type throws `ArgumentException`. A `DEFAULT` key written in another letter case throws
  rather than being ignored; `redact` and `keep` take no parameters. A zero-length detection, or
  one that cuts a surrogate pair, throws instead of being skipped.
- **JSON: numbers and property names are analyzed.** A number with a detection becomes a JSON
  string holding the operator's output; property names are redacted unless
  `JsonRedactionScope.RedactPropertyNames = false` (colliding redacted names get `_2`, `_3`, ...).
  Paths are validated when the scope is created: indexes, wildcards, empty paths and null entries
  throw; `$` (not `""`) addresses the root; a dot inside a name is written `\.`. An `IncludePaths`
  entry that matches a property only when letter case is ignored throws. Documents with duplicate
  property names or unpaired surrogates are rejected with `JsonException`. Untouched tokens are
  copied byte for byte, so their escaping no longer changes.
- **Batch and CSV reject null input up front.** A null text, record value, row or cell throws
  `ArgumentException` naming its position before anything is processed (a null text used to be
  treated as empty, a null cell passed through). Messages no longer contain record keys.
- **Add-on recognizers dispose only what they created.** `new RemotePiiRecognizer(client, options)`
  and `new AzurePiiRecognizer(client, options)` no longer dispose the client. *Migration:* use the
  new `new RemotePiiRecognizer(options)` / `new AzurePiiRecognizer(options)`, which own their
  client, or dispose the client yourself. `PiiEngine` still disposes the recognizers it was given
  unless created with `disposeRecognizers: false`. A disposed engine or recognizer throws
  `ObjectDisposedException`.
- **Add-on options are validated in the constructor:** timeouts, `ConfidenceThreshold`, a half-set
  Remote auth header, an empty Azure key or API version; the Azure `Endpoint` must be `https://`
  (or `http://` on loopback). Remote: the request now carries the detector's own type names when
  `CategoryMap` is set, and a supported entity the map makes unreachable throws.
- **Malformed remote answers always throw, also under `FailOpen`:** a missing offset, length or
  score, a NaN score, a span that cuts a surrogate pair, an Azure entity whose `text` does not match
  the text at its offset, and any Azure warning other than `LongWordsInDocument` (which is surfaced
  through `AzurePiiOptions.OnWarning` and `AzurePiiDetectionResult.Warnings`). `AzurePiiException`
  messages contain the HTTP status and error codes only, never the service's free text;
  `OuterCode` is new. ONNX: a span the text cannot hold, or a NaN score, throws
  `InvalidOperationException` instead of being dropped.
- `OperatorResult`'s constructor parameter `operatorName` is now `operator` (so results round-trip
  through System.Text.Json); `RecognizerResult.HasConflict` is removed; `US_SSN` no longer reports
  area numbers 900 to 999 (those are `US_ITIN`), 000 or 666; `GlinerNerRecognizer` reports the
  model file's name in `RecognitionMetadata["model"]`.

### Added

- `PiiEngine.AnonymizeJsonAsync`, `AnonymizeCsvAsync` and `AnonymizeBatchAsync`, with matching async
  methods on `StructuredEngine` and `BatchAnalyzerEngine`, so remote detectors work on structured
  and batch data.
- `GlinerNerOptions.FlatNer` (default `false`): when the model is confident about a span and about
  a wider one containing it, both are returned, so the wider one is not left visible
  (`Her name is Maria Gonzalez-Novak (née Schmidt).` becomes `Her name is <PERSON>.`).
- The name a value is stored under is used as detection context: the JSON key and its parent key,
  the CSV header and the batch record key (`customer_ssn`, `customerSsn`).
- Azure: text over the service's per-document limit is split into overlapping chunks
  (`MaxDocumentTextElements`, `ChunkOverlapTextElements`, `MaxDocumentsPerRequest`) and offsets are
  mapped back. Azure and Remote: transient failures are retried (`MaxRetries`, `MaxRetryDelay`,
  honouring `Retry-After`).
- `RecognizerTimeoutException`, `RemotePiiException`, `EntityRecognizer.AnyLanguage`.
- `PiiRecognizers.SupportedCountries`; `PiiEngine(..., disposeRecognizers: false)`;
  `EngineResult.Unrestored`; `OperatorConfig.DefaultKey`; `JsonRedactionScope.RedactPropertyNames`;
  `PhoneRecognizer.DefaultRegions` / `SupportedRegions`; `AzurePiiWarning`,
  `AzurePiiOptions.OnWarning`, `AzurePiiException.OuterCode`; owning constructors for
  `RemotePiiRecognizer` and `AzurePiiRecognizer`.
- `PiiOptions.Replacement = ""` (and `replace` with an empty `new_value`) removes the detected text.
- National phone formats of the selected country packs are recognized (`Countries = ["es"]` finds
  `612 345 678`).
- `OperatorResult`, `EngineResult` and `PiiDeidentificationResult` round-trip through
  System.Text.Json.

### Changed

- Digits from other scripts (Arabic-Indic, full-width, ...) are matched and validated like ASCII
  digits.
- `mask` only requires `chars_to_mask`; `masking_char` defaults to `*` and `from_end` to `false`.
- IBAN, payment card and URL detection were reworked (per-country IBAN lengths, current card
  ranges and separators, whole URLs including query strings, more top-level domains); spans for
  these entities can be longer or shorter than in 0.3.0.
- Detection, de-duplication and anonymization no longer take quadratic time in the number of
  detections.
- Packaging: every package ships `THIRD_PARTY_NOTICES.txt`; the README and package description
  state that the engine is a port and adaptation of Microsoft Presidio; package release notes link
  to this file.
- Identifiers typeset with no-break or thin spaces, en dashes, non-breaking hyphens or fullwidth
  characters are matched like their ASCII forms (`856–45–6789`, a card number with no-break spaces).
- More written forms are recognized: Dutch BSN with a leading zero, eight digits or separators;
  spaced or hyphenated Indian plates, German tax IDs and pension numbers, Spanish DNI/NIE and UK
  NINO; `IT`-prefixed Partita IVA; upper-case and testnet bech32 and taproot addresses; IPv4
  octets with leading zeros; spaced Medicare IDs; nine-digit UK passport numbers (with context).
- Fewer false positives: bare hosts whose top-level domain is also a file extension or member name
  (`README.md`, `user.id`, `self.name`) are not URLs without `www.`, a path or context; German
  plates and VAT IDs, Indian plates and Dutch postcodes written with separators must be in
  capitals; GSTIN is checked with its real check character and state codes; MAC addresses inside
  IPv6 addresses or made only of decimal digits (`12:34:56:78:90:12`) are not reported without
  context; generic context words (`number`, `document`, `invoice`, `ort`, `carta`, ...) were removed
  from the recognizers' lists.
- Deny lists prefer the longest entry (`John Smith` over `John`) whatever the order.
- Allow lists in regex mode are compiled once per list, each entry on its own.
- Keyed batch results use the comparer of the dictionary passed in.
- `nuget.config` uses nuget.org only; CI and release workflows pin actions to commit SHAs, publish
  from a job that runs no repository code, and refuse a tag that does not match `VersionPrefix`.

## [0.3.0] - 2026-09-12

This release shipped without release notes. The two breaking changes below were not announced at
the time.

### Breaking

- **The `encrypt` operator's output format changed from AES-CBC to authenticated AES-GCM.** A value
  is now `base64url(version ‖ nonce ‖ tag ‖ ciphertext)` (one version byte, a 12-byte nonce, a
  16-byte tag) instead of `base64url(iv ‖ ciphertext)`. Text encrypted by 0.2.1 or earlier cannot be
  decrypted by the `decrypt` operator of 0.3.0 and later: `Reidentify` / `DeanonymizerEngine` throw
  `InvalidOperationException` ("Decryption failed ..."), and `AesCipher.Decrypt` throws
  `CryptographicException`.

  *Migration:* stored ciphertexts have to be converted once. For each stored value, read it with
  `AesCipher.DecryptLegacyCbc(key, value)` and write back `AesCipher.Encrypt(key, plaintext)`:

  ```csharp
  using System.Text;
  using TasmanianDevil.Anonymizer.Operators;

  var keyBytes = Encoding.UTF8.GetBytes(key);              // a string key is used as its UTF-8 bytes
  var plaintext = AesCipher.DecryptLegacyCbc(keyBytes, storedValue);
  var migrated = AesCipher.Encrypt(keyBytes, plaintext);
  ```

  `DecryptLegacyCbc` exists only for this: the old format is not authenticated, so a tampered value
  decrypts to altered text without an error. Where you still have the original text, re-running
  `Deidentify` is simpler. As before, the same value encrypts to a different ciphertext each time
  (use `hash` to link records).
- **`DE_ID_CARD` and `DE_PASSPORT` were merged into `DE_ID_DOCUMENT`.** The two numbers share one
  format and the same serial used to be reported twice. `PiiEntities.DeIdCard` and
  `PiiEntities.DePassport` are replaced by `PiiEntities.DeIdDocument`, and `DeIdCardRecognizer` /
  `DePassportRecognizer` by `DeIdDocumentRecognizer`.

  *Migration:* replace both names with `DE_ID_DOCUMENT` wherever entity names are written down:
  the keys of `PiiOptions.Operators`, `PiiOptions.Entities`, and anything downstream that matches on
  the entity type of a result or on the `<DE_ID_CARD>` / `<DE_PASSPORT>` placeholders in redacted
  text. Code that uses the constants fails to compile, which finds those places; a string literal
  does not, and an operator configured under an old name is silently no longer applied (the default
  operator is used instead).
- `PiiOptions.RedactOutput` is removed. It was left over from the AgentGuard rule this engine was
  split out of and had no effect here. *Migration:* delete the assignment.

### Added

- The Netherlands country pack (`PiiCountries.Nl`): `NL_BSN`, `NL_POSTCODE`, `NL_PASSPORT`.
- `PiiOptions.MergeEntitiesWithSpaces` (default `true`) to keep two adjacent same-type values from
  being collapsed into one placeholder.
- `PiiEngine` implements `IDisposable` and disposes the recognizers passed as `extraRecognizers`.
- `PiiCountries.Us` (the US pack is always on; listing it is a no-op).

### Changed

- `hash` without an explicit `salt` uses one random salt per operator instance instead of one per
  value, so equal values hash equally within an engine. Pass `salt` for digests that must match
  across runs.
- A JSON path in `IncludePaths` / `ExcludePaths` covers everything beneath it (`user` covers
  `user.email`, not `username`); a property name containing a dot is written `user\.email`.
- JSON and CSV redaction honour `PiiOptions.Entities` and `AllowList`; `AnonymizeCsv` keeps the
  engine's operators when `StructuredCsvOptions` is passed without its own.
- `mask` rejects a `chars_to_mask` of zero or less and never splits a surrogate pair.

### Fixed

- Regular-expression matching is culture-invariant (detections no longer depend on the current
  culture) and a pattern timeout no longer escapes as an unhandled exception.
- Broken patterns in `US_DRIVER_LICENSE`, `UK_NINO` and `UK_VEHICLE_REGISTRATION`.
- An allow-listed value also exempts entities found inside it (the domain inside an allowed email
  address).

## 0.2.1 and earlier

No changelog was kept for [0.2.1] (2026-07-08), [0.2.0] (2026-07-07) and [0.1.0] (2026-06-25); see
the commit history. 0.2.0 added the `TasmanianDevil.Remote` and `TasmanianDevil.Azure` packages.

[Unreleased]: https://github.com/filipw/tasmaniandevil/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/filipw/tasmaniandevil/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/filipw/tasmaniandevil/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/filipw/tasmaniandevil/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/filipw/tasmaniandevil/releases/tag/v0.1.0
