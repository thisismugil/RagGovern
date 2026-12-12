# Extension contracts · API 1

An installed package can expose a zero-argument factory in the `ragguard.plugins` entry-point group. It returns `ragguard.assessment.Plugin(api=1, requires=">=0.6,<1", ...)`. The entry point name must be unique. The loader checks the factory result, API major, package specifier, required methods and conflicts. Discovery is off by default. Import and factory execution occur before result validation, so only install and explicitly name reviewed, pinned distributions. Plugins have the process's full permissions. There is no sandbox.

The [sample package](../examples/plugin/pyproject.toml) includes a [metric implementation](../examples/plugin/handbook_extension/__init__.py) that requires four distinct successful cases. From the root of a checkout with RagGovern installed, run `python -m pip install ./examples/plugin`. Save the following beside the repository root files.

```yaml
version: 1
engines: [evaluation]
suite: examples/python.yaml
plugins: [handbook]
```

Run `python -P -m ragguard assess examples/custom --workflow extension.yaml --allow-plugins --allow-runtime --format json`. Look for `evaluation.handbook_population` in checks. Change the metric threshold in a reviewed plugin revision to exercise its failure path.

| Plugin field | Contract |
| --- | --- |
| scanner, rules | `ragguard.adapters.Scanner.discover` or a tuple of `Rule` objects with unique IDs, info and evaluate |
| adapter | `ragguard.evaluation.RuntimeClient.execute(request, repeat)` asynchronously returns Response. Select registered adapter kind and allow runtime |
| metrics | Mapping of names to `Metric.measure(EvaluationReport)` returning `Measurement(status, message, evidence)`. These are aggregate extension checks, separate from built-in sample scores |
| judge, embedding | Asynchronous `JudgeProvider.complete` and `EmbeddingProvider.embed` with a versioned suite specification and provider permission |
| security | Tuple of `SecurityTest.inspect(SecurityReport)` implementations returning typed passive records. Use unique prefixed rule IDs and preserve source identity |
| controls | Tuple of `ragguard.governance.Control` definitions. Custom YAML catalogs avoid code execution entirely |
| exporters | Mapping of format names to `Exporter.render(Assessment)` returning text, selected with `report run.json --plugin NAME --format FORMAT --allow-plugins` |

Public imports from `ragguard`, `ragguard.assessment`, `ragguard.evaluation` and `ragguard.governance` are the supported SDK. Keep API 1 plugins within tested package ranges. During 0.x development minor releases can introduce incompatible changes. Pin versions and read the changelog. Existing Stage 1 exporters still accept AssessmentRun. The unified exporter receives a different, versioned object. Do not mutate reports, emit raw user data or perform undisclosed I/O. Test compatibility and data handling in CI.
