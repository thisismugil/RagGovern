# Contributing

Use Python 3.12 in a fresh environment. Install with `python -m pip install -e ".[dev,http]"`. For the locked quality environment use `python -m pip install --require-hashes -r ci/quality.lock` followed by `python -m pip install --no-deps -e .`.

Run `python -m ruff check .`, `python -m ruff format --check .`, `python -m mypy src`, `python -m coverage run -m pytest` and `python -m coverage report`. CI requires 88% package statement coverage and 85% jointly across the assessment package, assurance runner and active service checks. Test code, examples and developer scripts are outside the package denominator. No production modules are omitted. Test fixtures must use synthetic records and mocked transports. Never commit customer data, keys or private reports.

Preserve public commands and versioned formats. Include a failing test for fixes and record user-visible changes in the changelog. Discuss disclosure privately with the repository owner before posting sensitive vulnerability details. See [release checks](docs/release.md).
