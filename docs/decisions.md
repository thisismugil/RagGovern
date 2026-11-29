# Implementation decisions

## ADR 001 · Keep the assessment local and provider independent

Stage 1 needs to inspect projects whose dependencies may be missing. The scanner consumes Python source and data formats through standard-library parsers and safe YAML. Provider SDKs remain optional. Integrations contribute sanitized snapshots through explicit Python protocols. This permits static use on an offline checkout and places runtime collection behind a separate interface.

## ADR 002 · Preserve uncertainty in the public data model

Inventory evidence, architecture edges and assessment conclusions have different meanings. Each component records detection status and confidence. Each rule reports an execution status, assessed count and unresolved count. A missing setting can generate a review request. An absent observation alone cannot establish a pass. Thresholds control process exit independently from coverage.

## ADR 003 · Prefer stable, reviewable report identities

Relative paths, lexical scopes, canonical symbols and site ordinals determine fingerprints. Excluding line numbers lets comparisons survive comments and blank lines. Reordering identical sites or moving a file can change identity. Deterministic traversal and declaration ordering permit exact JSON comparisons on identical input.

## ADR 004 · Ship a small installable core

The distribution name is `RagGovern`. The Python import and console command are `ragguard`. Hatchling builds the src-layout package. The wheel includes type information and the policy schema. The source distribution also carries examples, fixtures, benchmarks and documentation. Stage 1 uses the MIT license.
