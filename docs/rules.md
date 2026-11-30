# Static rule catalog

The catalog ships twelve checks. A rule's confidence describes its static signal. Each finding also carries a classification, source evidence, impact, remediation and fingerprint.

Policy limits use tokens for RG003, the splitter's native size unit for RG004, and number of results for RG005. Tune them to the project's retrieval and cost requirements.

## RG001 · Missing timeout

Reliability · medium severity · medium confidence

Check the visible request deadline. Inspect timeout on generation and embedding declarations.

A stalled backend can hold request capacity. Set a finite timeout or document the upstream deadline.

## RG002 · Missing retry policy

Reliability · low severity · medium confidence

Check the visible retry budget. Inspect max_retries on generation and embedding declarations.

Transient errors may interrupt requests. Configure bounded retries or document deliberate fail-fast behavior.

## RG003 · Large context budget

Cost · medium severity · medium confidence

Compare explicit context budgets to a token limit. Flag context_size above the policy limit.

Large contexts may increase latency and cost. Measure token usage and set an appropriate context budget.

The default upper limit is 16,000.

## RG004 · Suspicious chunk geometry

Retrieval · medium severity · high confidence

Check chunk size and overlap. Check size against the policy and overlap against size.

Poor chunk boundaries may impair retrieval or duplicate context. Choose a positive size and an overlap smaller than it. Tune for the splitter's units.

The default upper limit is 4,096.

## RG005 · Retrieval bound

Retrieval · medium severity · medium confidence

Check explicit retrieval bounds. Check top_k against a policy range and request review for absent bounds.

Large result sets can saturate context and increase latency. Set top_k or verify and document backend limits.

The default upper limit is 100.

## RG006 · Hardcoded model identifier

Configuration · low severity · high confidence

Locate source-level model selection. Recognize model keywords resolving to source string literals.

Model changes may require a code release. Move identifiers to versioned deployment settings where appropriate.

## RG007 · Unsafe or unresolved YAML loader

Security · high severity · high confidence

Check YAML deserialization calls. Resolve PyYAML imports and inspect the Loader argument.

Unsafe construction can instantiate objects from untrusted input. Use yaml.safe_load or SafeLoader for untrusted YAML.

[Provider documentation](https://pyyaml.org/wiki/PyYAMLDocumentation)

## RG008 · Missing local error handler

Reliability · low severity · medium confidence

Review error boundaries. Check retrieval and generation calls for an enclosing try body with handlers.

Backend failures may propagate to users. Handle expected exceptions at a suitable application boundary.

## RG009 · Potentially sensitive logging

Privacy · high severity · medium confidence

Check logging arguments for retrieved content, prompt data, sensitive identifiers and recognized credentials.

Logs may retain user documents or secrets. Log identifiers and aggregate counts. Redact private content before logging.

## RG010 · Source attribution needs review

Assurance · low severity · low confidence

Look for source attribution alongside generation. Check for recognized citation calls in the same lexical scope.

Users may be unable to trace an answer to its sources. Carry document identifiers into answer citations and validate them.

## RG011 · Implicit component configuration

Configuration · low severity · medium confidence

Review implicit model and retrieval settings. Check for explicit model selection or retrieval count/threshold keywords.

Changing dependency defaults may alter behavior. Pin settings explicitly or record the defaults relied upon.

## RG012 · Retrieval-to-generation wiring

Grounding · low severity · medium confidence

When retrieval is present, check each recognized generation operation for a content path from retrieval. An unresolved generation input produces a manual-review finding. Setup calls and owner-declared wiring alone leave the check unassessed. A pass establishes static argument flow. Answer faithfulness requires separate evaluation.
