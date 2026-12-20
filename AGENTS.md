# Repository guide

- Start from the intended commit in a clean checkout and use an isolated branch. Preserve unrelated changes. Keep fixes focused; do not combine changes to application code, release policy and dependencies unless the task requires them.
- Use synthetic fixtures and mocked Proxmox endpoints by default. Never add real credentials, customer data or private security reports to the repository, logs or CI artifacts. Use GitHub private vulnerability reporting when enabled, or a maintainer-approved private channel for nonpublic reports.
- Keep default tooling, permission boundaries and public interfaces compatible. When changing behavior, add a focused test, then run the broader checks that apply. Do not disable checks to make a build pass.

## Validate

Use Python 3.11 or 3.12 in a fresh virtual environment. The [CI workflow](.github/workflows/ci.yml) is the source of truth; read it again when job definitions change.

```sh
python -m pip install --require-hashes -r requirements/runtime.lock
python -m pip install -r requirements/dev.in
python -m pip install pip-audit twine
python -m pip install --no-deps .
python -m pip check
python -c "from proxmox_mcp.server import ProxmoxMCPServer"
python -m pytest -q --cov=proxmox_mcp --cov-branch --cov-report=term-missing --cov-report=json:coverage.json --cov-fail-under=0
python scripts/check_coverage.py coverage.json
ruff check .
mypy src --ignore-missing-imports
python -m build
twine check dist/*
python scripts/check_release.py --dist dist
pip-audit -r requirements/runtime.lock --format cyclonedx-json --output sbom.json
jq empty manifest.json
```

CI additionally checks the Linux Python 3.11/3.12 matrix, PostgreSQL-backed tests, the Docker container, and Windows contracts. Report checks skipped or not run and why; a local pass is not a substitute for missing CI evidence.

## Release

Release only from authorized, reviewed changes on `main`. Check the exact candidate SHA, required CI and security checks, build and manifest consistency, and whether the version or tag already exists. Stop if required evidence is missing, skipped, failed or pending. Use the existing release workflows; do not bypass rules, overwrite a tag or place publishing credentials in a test environment. Verify the exact version on GitHub Releases, PyPI, GHCR and the MCP Registry before reporting publication complete.
