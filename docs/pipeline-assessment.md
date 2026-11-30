# Assessing a RAG system

RagGovern uses retrieval supplying evidence to generation as its architectural reference. Indexing, embedding, chunking and reranking are separate capabilities. A system can retrieve directly from a search service, document API or lexical index. The original RAG work describes conditioning generation on retrieved passages. Microsoft's architecture guidance also describes hybrid search, managed knowledge sources and agentic retrieval. [Lewis et al.](https://arxiv.org/abs/2005.11401) · [Microsoft RAG overview](https://learn.microsoft.com/en-us/azure/search/retrieval-augmented-generation-overview)

## Python source

Run `ragguard inspect /path/to/project` to locate the observed stages. Run `ragguard scan /path/to/project` to apply the policy. Paths provide source locations. Imports, API signatures, call arguments and returned values supply architectural evidence. Ordinary inclusion, exclusion and resource limits still apply.

A vector query with `query_embeddings` and `n_results` and a generator with `model` and `messages` can be recognized even when the functions have unfamiliar names. The scanner follows local assignments, awaits, supported string formatting, document projections, and content in message lists. It also resolves a direct import of a project function that returns a recognized retriever result in straight-line Python. Relative imports resolve from the importing file and absolute imports from the selected project root. An edge's optional `via` records the importing call site. Complex helper chains, dynamic routing, service calls and arbitrary transforms can leave a path unresolved.

For private APIs, add the actual callable names to your `ragguard.yaml`:

```yaml
version: 1
role_bindings:
  company.search.pick: retriever
  company.chat.respond: generation
```

For example, matching `respond(pick(question))` after importing both functions produces an inferred retrieval operation, a generation operation and a content edge. An unused binding contributes no component. Binding roles is an operator assertion about what those functions do.

## Portable declaration

A team operating a Go application, hosted model, or distributed pipeline can export the following JSON or maintain it by hand. Choose any JSON filename within the project. Each edge states that the target consumes the source's content. Include only applicable stages and supported settings.

```json
{
  "version": 1,
  "stages": [
    {"id": "catalog", "role": "retriever", "settings": {"top_k": 8}},
    {"id": "compose", "role": "context"},
    {"id": "answer", "role": "generation", "settings": {"model": "internal-chat", "timeout": 15, "max_retries": 2}}
  ],
  "content_flows": [
    {"source": "catalog", "target": "compose"},
    {"source": "compose", "target": "answer"}
  ]
}
```

```console
ragguard inspect . --architecture topology.json
ragguard scan . --architecture topology.json --format json
```

The same option is available in the SDK through `Settings(architecture_file=Path("topology.json"))`. Each declared component cites its file and stage ID. IDs must be unique and each edge must refer to an existing stage. Declared components participate in applicable settings checks. For example, raising `top_k` above the RG005 policy bound yields a finding on the declaration. [Portable declaration schema](../schemas/pipeline-v1.json)

## Interpreting wiring

| Status | Evidence |
|---|---|
| `traced` | At least one Python generation operation receives data derived from a retrieval operation through recognized content inputs. |
| `declared` | The supplied declaration describes a retrieval-to-generation content path. |
| `partial` | Relevant components are visible and a full content path is unresolved. |
| `not_observed` | The available evidence yielded no recognized retrieval, generation or supporting core component. |

The report lists linked generator IDs separately for traced and declared paths, and provides one example path. RG012 evaluates individual generation sites when retrieval exists. One connected path can coexist with other sites requiring review. Corpus relevance, authorization enforcement, latency and answer correctness require runtime or external evidence.
