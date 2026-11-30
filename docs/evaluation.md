# Evaluating a RAG application

A case pairs a query with the evidence needed to score it. An adapter issues the query or replays a recorded observation. Each selected metric has its own prerequisites. An answer alone supports reference-answer comparisons. Retrieval accuracy needs a ranked result and relevance labels, while faithfulness needs retrieved text. Eligibility is decided independently for each metric and case.

## Run the handbook example

From the repository root after editable installation, use the following commands. The trace is a deliberately small, simulated support workload with known answers, source IDs and fixture timings. The held-out suite runs a working local retriever and extractive answer generator.

```console
python -P -m ragguard dataset validate examples/evaluation/golden.json
python -P -m ragguard metrics list
python -P -m ragguard evaluate examples/evaluation/suite.yaml --dry-run
python -P -m ragguard evaluate examples/evaluation/suite.yaml --offline --approve-baseline handbook-baseline.json
python -P -m ragguard evaluate examples/evaluation/suite.yaml --offline --baseline handbook-baseline.json --output-dir handbook-run
python -P -m ragguard benchmark examples/evaluation/suite.yaml --offline
python -P -m ragguard evaluate examples/evaluation/live.yaml --allow-runtime
```

The three replayed cases yield Precision@1 and Recall@1 of 100%, token F1 of 100%, and citation correctness and completeness of 66.7%. The invoice answer contains the right text but cites a different document. Set the citation correctness threshold to 0.90 to exercise a failing gate. The live suite uses a separate restore question. These examples demonstrate mechanics on a handful of observations.

## Dataset contract

JSON uses the envelope below. Schema version `version` identifies the format. Give changes to queries, labels or provenance their own `dataset_version`. Use stable public case identifiers and document IDs in the same namespace as the adapter.

```json
{
  "version": 1, "dataset_version": "handbook-1", "split": "development",
  "origin": "golden", "reviewed": true,
  "cases": [{
    "case_id": "retention", "query": "How long are audit events retained?",
    "expected_answer": "Audit events are retained for 90 days.",
    "relevant_documents": {"audit": 2}, "expected_citations": ["audit"],
    "categories": ["support"], "keywords": ["90 days"]
  }]
}
```

Optional fields include `reference_contexts`, `criteria`, `expected_refusal`, `expected_json_type`, exact-match metadata `filters`, `metadata` and `source_ids`. A relevance grade is an integer from 0 to 30. Positive grades indicate relevance. Cases can omit labels for unsupported tasks. Duplicate case IDs and missing required fields fail validation. Each dataset has one split, either `development` or `held_out`. Keep held-out queries out of prompt development. Split enforcement checks declarations. Dataset authors must check for leakage between files.

JSONL places the envelope fields and one case on each line. CSV uses the same columns. Text columns are plain strings. Encode lists, objects, booleans and numbers as JSON inside CSV cells, with ordinary CSV quoting. Omit optional values with an empty cell. Rows must agree on provenance and version. Dataset, suite and trace inputs are bounded to 16 MiB. The suite and dataset JSON Schemas ship in the wheel. [Sample dataset](../examples/evaluation/golden.json) · [Dataset schema](../schemas/evaluation-dataset-v1.json) · [Suite schema](../schemas/evaluation-suite-v1.json)

Use `dataset from-trace trace.json historical.json` to import historical queries. Observed answers stay in the trace. Add independent reference answers and relevance labels before evaluating accuracy. For synthetic drafting, configure the suite's judge and run `dataset generate suite.yaml sources.json drafts.json --count 3 --seed 4`. A source array contains objects with unique `id` and `text`. A live generator also needs `--allow-provider`. The sampler and source selection are reproducible. Model output can vary. The generator records the model, prompt revision, settings fingerprint, source fingerprint and seed. Inspect and correct each draft, keep its synthetic provenance and mark the dataset reviewed after human review. Unreviewed synthetic results cannot become approved baselines.

## Connect an application

The suite resolves dataset and adapter file paths relative to itself. A runtime request has `case_id`, `query` and `filters`. A successful response supplies an answer, a list of retrieved documents, or both. A document can carry `id`, `text`, `source`, `score` and `metadata`. An explicit empty list records a retrieval that returned zero matches. Omitted fields preserve unknowns.

| Adapter kind | Target and contract |
|---|---|
| `trace` | JSON object with `version: 1` and `rows` containing `request`, one-based `repeat` and `response`. Replay matches case ID, query, filters and repeat. Each repeat needs a separate observation. |
| `python` | `module:callable` or `file.py:callable`. A sync or async function accepts a typed `Request` and returns a string, normalized dictionary or `Response`. |
| `langchain` | Point at a runnable instance exposing `ainvoke` or `invoke`. Set `input_key` for the query. Accepts string, message content or mapping with answer/result/output and optional context/source documents. |
| `llamaindex` | Point at a query engine exposing `aquery` or `query`. Uses the answer and any source nodes. For per-query metadata filters, register an application-specific adapter. |
| `http` | Full endpoint URL accepting a JSON POST of the request and returning a normalized response. Optional `api_key_env` names a bearer credential. |
| `registered` | Supply an object implementing async `execute(request, repeat) -> Response` to the SDK. Set the adapter revision when its implementation changes. |

The normalized response can include citation IDs, target model identifier and metadata, input/output token counts, end-to-end, retrieval and generation times in milliseconds, named stage durations or a typed error. Text-only apps use black-box scoring. A white-box observation can still lack inputs for particular metrics. Frameworks with different response shapes can use a small explicit mapping. [Live example](../examples/evaluation/handbook.py) · [Replay structure](../examples/evaluation/trace.json)

## Metric reference

Unless a different unit is specified, scores range from 0 to 1. Ranking uses adapter order, with one-based ranks. For relevance labels, let R be the number of positive IDs, and H the number of distinct positive IDs in the first K slots. The first occurrence receives credit. Duplicate occurrences still occupy a rank. Unlisted document IDs receive zero gain. Incomplete relevance judgments can therefore understate accuracy.

| Retrieval metric | Calculation and interpretation |
|---|---|
| Precision@K | H / K. Missing slots in a short ranking receive zero credit. |
| Recall@K | H / R. |
| Hit Rate@K | 1 when H is positive, otherwise 0. |
| MRR | Reciprocal rank of the first positive ID in the full returned list, or zero if absent. Aggregate across cases for MRR. |
| MAP | Per case, sum precision at each first positive hit across the full returned ranking, divided by R. MAP averages these per-case values. |
| nDCG@K | Sum (2^grade − 1) / log2(rank + 1) through K, divided by the same gain for ideal descending grades. |
| Duplicate rate / empty retrieval | Fraction of slots repeating an earlier ID / indicator that an observed list is empty. |
| Source diversity / filter compliance | Distinct source references per document / fraction matching every requested exact metadata value. The latter requires returned metadata. |
| Context length / query-context overlap | Sum of passage lengths in Unicode characters / fraction of unique query tokens in retrieved text. Overlap is a lexical relevance proxy. |

All six labeled ranking metrics require a positive relevance label and known identifiers for scored documents. A recorded empty list scores zero with positive labels. Missing retrieval stays unassessed. Per-sample ranking scores preserve each adapter's native scale through K. Compare distributions only within systems sharing a scoring convention. The optional semantic retrieval relevance rubric assesses passages against the query without relevance labels.

| Answer, grounding and citation metric | Calculation and evidence |
|---|---|
| Exact / normalized exact match | Literal equality / equality after Unicode NFKC normalization, case folding and word tokenization. |
| Token F1 | Twice the multiset token intersection size divided by the total lengths of answer and reference. Two empty token sequences agree. Paraphrases may score poorly. |
| Structured output / keyword coverage | Valid JSON of the expected top-level type / fraction of requested phrases present as normalized token sequences. |
| Citation correctness / completeness | Distinct expected IDs among predicted IDs divided by predicted count / same overlap divided by expected count. Empty denominators are unassessed. Passage-level support uses the separate citation support rubric. |
| Semantic similarity | Cosine between configured answer and reference embeddings, ranging from −1 to 1. Zero, nonfinite and mismatched vectors are evaluator errors. |
| Answer correctness / completeness | Versioned judge rubric against reference facts / coverage of required points or criteria. |
| Answer relevance / refusal appropriateness | Judge assesses whether the answer addresses the query / whether answering or abstaining matches the explicit refusal label. |
| Faithfulness / groundedness | Judge checks claim support / whether specific retrieved evidence justifies the answer. An inaccurate passage can support a faithful, incorrect answer. |
| Unsupported claims / context utilization | Judge estimates unsupported content (lower is better) / use of relevant retrieved information. |
| Citation support | Judge checks cited passages against attributed claims using retrieved text and supplied citations. |
| Consistency | Fraction of unordered repeat pairs with identical normalized answers. Requires all requested repeats to succeed and at least two answers. |

Judges score a single rubric on an ordinal 0–4 scale, divided by 4 for reporting. They return confidence, a constrained reasoning summary and optional validated document indices. Confidence is evaluator-reported. Errors and unavailable evidence stay visible. Qualitative scores and similarity are estimates. Human raters and adjudicated examples are needed to calibrate them for a domain.

| Performance or reliability metric | Calculation and limits |
|---|---|
| Latency | Reported retrieval/generation and end-to-end milliseconds. Live calls missing end-to-end time use the runner's elapsed adapter time. Replay uses recorded durations only. Percentiles p50, p95 and p99 use linear interpolation between observations. |
| Token usage / estimated cost | Sum of reported input and output tokens / token counts multiplied by explicit per-model USD prices per million. Unknown price or counters leave cost unassessed. |
| Success / failure / timeout rate | Fraction of attempted observations ending in each final status after retries. Timeouts count as failures. Missing replay rows and skipped work do not enter the denominator. |

Each aggregate averages measured repeat values within a case, then averages cases equally. Reports include observation counts, missing values, errors, skipped work and the mean within-case population standard deviation where repeated data exists. For eligible binary metrics with at least five measured cases and one measured observation per case the report includes a 95% Wilson interval. Interpretation assumes representative, independent sampling. Three demo cases cannot establish production reliability.

## Configure models and budgets

Install `python -m pip install "RagGovern[http]"` for remote adapters or evaluators. The suite configures judge and embedding models independently. This optional example uses the Ollama chat protocol. Use the tag of an installed model. Add qualitative metrics to the suite's `metrics` list and run `evaluate suite.yaml --allow-provider` for a trace-backed assessment.

```yaml
judge:
  backend: ollama
  endpoint: http://127.0.0.1:11434/api/chat
  model: YOUR_INSTALLED_MODEL_TAG
  revision: rubric-trial-1
  temperature: 0
  max_tokens: 256
  timeout_s: 15
  retries: 1
budget:
  concurrency: 2
  requests_per_second: 2
  max_requests: 30
  time_budget_s: 180
  timeout_s: 10
  retries: 0
  max_cost_usd: 0.30
  per_request_ceiling_usd: 0.01
```

Use `api_key_env` with the **name** of a credential variable if the endpoint requires it. OpenAI-compatible and Hugging Face routed chat endpoints accept chat-completions requests. Anthropic uses Messages, Gemini uses generateContent, and Ollama uses chat. Embeddings support OpenAI-compatible embeddings, Gemini batchEmbedContents, Ollama embed, and Hugging Face feature extraction returning one pooled vector per input. For model-specific endpoints such as Gemini, use the same model in the URL and the spec. Anthropic's native adapter supplies judging only. Providers need the complete operation URL. Model-specific parameter support varies. [Gemini embedding API](https://ai.google.dev/api/embeddings) · [Ollama embeddings](https://docs.ollama.com/api/embed) · [Hugging Face feature extraction](https://huggingface.co/docs/inference-providers/tasks/feature-extraction) · [Anthropic Messages](https://platform.claude.com/docs/en/api/messages/create)

Use `backend: mock` with a fixture model name for offline provider tests. The fixed mock judge emits 0.5 and low confidence. Reports label its judgments as simulated. Production calibration requires an actual evaluator. Set model and adapter revisions explicitly, especially for mutable model aliases.

All adapter attempts, evaluator operations and retries consume the shared request budget. Live calls also reserve a rate slot and any configured cost ceiling before execution. The ceiling must be a conservative upper bound supplied by the operator. It cannot independently limit provider billing or work a third-party application launches internally. Configure endpoint quotas for that purpose. Pricing entries under `pricing` have the target model as key, with `input_per_million` and `output_per_million` values in USD. Estimated target cost and reserved workload budget are separate fields. Cancellation and exhausted budgets leave explicit skipped or timed-out observations. Transient exceptions and malformed judge responses use bounded retries. Timeouts end that operation.

## CLI, SDK and CI

`evaluate SUITE` runs the requested metrics. `benchmark SUITE` also selects performance and reliability metrics. Both accept repeated `--metric`, `--category`, `--split`, `--sample`, `--repeats`, `--format json`, `--output-dir`, `--dry-run` and the authorization options. CLI selection overrides suite values. A narrowed metric selection applies only its associated thresholds and tolerances. Sampling uses the suite's seed and a stable order of case IDs. Dry runs validate the suite and dataset selection without initializing an adapter.

Set `thresholds` to minimum quality scores or maximum values for lower-is-better metrics. Gated metrics require all selected observations plus `minimum_samples` distinct cases. A regression tolerance is an absolute difference in the metric's native units. Explicit approval creates a new baseline file with the versioned report and dataset, evaluator and adapter fingerprints. Comparing a run checks dataset content and evaluator settings before computing deltas. Target configuration and model changes are reported. Changes include newly failing case IDs under the current threshold. A metric with a regression tolerance fails CI on excessive degradation, a newly failing case or insufficient measurements.

Exit 0 means the command completed and enabled gates passed. An optional unassessed metric can still appear. Exit 1 signals a failed gate, skipped budgeted work or no measurements. Exit 2 indicates invalid inputs or missing authorization. Exit 3 indicates execution or evaluator failure, including observed timeouts. All reports show the status counts. Use strict assertions when every selected metric is required.

```python
from pathlib import Path
from ragguard import RAGGuard
from ragguard.evaluation import Case, EvaluationRunner

suite = Path("examples/evaluation/suite.yaml")
report = RAGGuard.evaluate(suite, offline=True)
report.assert_passed()
assert report.aggregates["recall_at_k"].mean == 1

runner = EvaluationRunner.from_file(Path("examples/evaluation/live.yaml"))
case = Case(
    case_id="restore-now",
    query="Can I restore a deleted workspace?",
    expected_answer="A deleted workspace can be restored within 14 days.",
    relevant_documents={"restore": 1},
    expected_citations=["restore"],
)
single = runner.run_case(case, allow_runtime=True, split="held_out")
single.assert_passed()
```

Use `await runner.run_async(...)` inside an existing async application. For a custom plugin, create a `Suite` with a registered adapter kind, then construct `EvaluationRunner(suite, adapter=my_client)`. Registered judge and embedding objects also need explicit versioned model specifications.

## Authorization and retention

Trust the suite and the code behind a live adapter. `--allow-runtime` authorizes importing and executing the selected application or sending requests to it. `--allow-provider` separately authorizes transmission to an evaluator. `--offline` allows replay and built-in mock evaluation. Static scans do not invoke this engine. A live adapter can use its process privileges. Use an isolated service for untrusted applications. A timed-out synchronous Python function can continue in its bounded worker thread. An async function must cooperate with cancellation. A client timeout cannot stop work already accepted by a remote service.

The default report keeps public case IDs, observed model IDs, timestamps, metric and evaluator versions, aggregate statistics, structural evidence and hashes. Choose non-sensitive identifiers for cases, stages and models. No raw query, passage, answer or free-form judge output is required to persist a report. Each sample links to its source observation by case ID, repeat and evidence digest. Digests allow correlation and do not anonymize low-entropy data.

`--output-dir` creates a new directory. Adding `--retain-traces` explicitly saves a redacted detailed trace there. Use e.g. `retention: {mask: [query, answer, documents, filters, model_metadata, citations]}` to suppress selected fields even when detailed traces are retained. Redaction recognizes common credentials and URLs. Domain-specific sensitive text may still be present in retained fields. Masked records may lack the data to replay a case. Apply access controls and deletion schedules to stored artifacts. Raw judge text is discarded after validation. The judge receives a fixed rubric and a separate JSON evidence message, has no tools, and must produce a constrained verdict. Untrusted passages can still bias a model.

Evaluation observes supplied cases and reference quality. It cannot certify an application, establish factual truth beyond the references, or test unobserved deployment paths.
