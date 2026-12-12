# Release runbook

The distribution is RagGovern. Python and CLI names remain ragguard. Check [PyPI metadata](https://pypi.org/project/RagGovern/) and [TestPyPI](https://test.pypi.org/project/RagGovern/) before any upload. Existing projects require maintainer access. A missing version does not confer ownership. Never overwrite or reuse a released version.

Use semantic versions. During 0.x, document breaking changes in a minor release. Patches are compatible fixes. Review the metadata, versioned schemas, example outputs, security boundary, supported Python matrix and changelog. Confirm authorization for the release, repository and exact files. This guide does not grant it.

## Local verification

Use a clean Python 3.12 virtual environment. The hashed lock pins quality and release tools. Regenerate with the uv command recorded at the top of the lock and review dependency changes. Use the matrix in [quality CI](../.github/workflows/ci.yml) for Python 3.11–3.14 on Ubuntu, Windows and macOS.

```console
python -m pip install --require-hashes -r ci/quality.lock
python -m pip install -e . --no-deps
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m coverage run -m pytest
python -m coverage report
python -m bandit -r src -ll
python ci/secrets.py
python -m pip_audit -r ci/quality.lock --require-hashes --disable-pip
python -m build --no-isolation
python -m twine check --strict dist/raggovern-0.6.0-py3-none-any.whl dist/raggovern-0.6.0.tar.gz
```

Use a fresh directory for each build. Inspect both archives. Install the wheel and sdist separately in clean environments and run `python -P -m ragguard --version`, `controls list` and the example workflow. Verify the exit code and the explicit blockers. Generate a CycloneDX inventory with `python -m cyclonedx_py environment PATH_TO_CLEAN_PYTHON --output-reproducible -o sbom.json`. Keep hashes and the SBOM separate from upload files. An advisory scan is a point-in-time check. Review optional providers separately for each deployment.

## Publishing only after explicit owner approval

1. Obtain release approval and verify repository control and the package owner on each registry. Configure separate GitHub environments named testpypi and pypi. Require reviewers, disallow self-review where available and restrict deployment to protected version tags.
2. Use the registry project settings to configure a [trusted publisher](https://docs.pypi.org/trusted-publishers/using-a-publisher/) for the exact GitHub owner, repository, workflow filename `release.yml` and corresponding environment. For an unregistered TestPyPI project use a pending publisher only if authorized. Never paste a token into chat or a tracked file.
3. Merge the reviewed revision, ensure [.github/workflows/release.yml](../.github/workflows/release.yml) is on the default branch and create the protected tag `v0.6.0` at that revision only when authorized. The workflow is manual. A push alone does not publish.
4. For an approved TestPyPI upload, run `gh workflow run release.yml --ref v0.6.0 -f repository=testpypi -f confirm=v0.6.0`. Review quality, artifact checksums, SBOM and protected job before approving. Verify in a fresh environment with runtime dependencies installed from your normal trusted registry, then `python -m pip install --no-deps --index-url https://test.pypi.org/simple/ RagGovern==0.6.0`. Exercise the CLI and check package contents.
5. Obtain **separate approval for production**. Only then run `gh workflow run release.yml --ref v0.6.0 -f repository=pypi -f confirm=v0.6.0`. Compare the release-evidence hashes with the tested build before approving. Stop on unexplained differences. The publish job has OIDC permission and downloads only the two distributions. It never checks out or executes project code.
6. Verify the published files against the build checksums and run `python -m pip install --upgrade RagGovern==0.6.0` in a clean environment. Record results. For a faulty release, obtain authorization to yank it, communicate the impact and ship a new patch version.

If the workflow lacks approval, registry ownership, a passing matrix or a working trust relationship, stop before publication. Public release and registry account creation are separate owner decisions.
