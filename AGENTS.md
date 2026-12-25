# AGENTS.md

## What this is

SFI Audit Toolkit: audits any repo against Microsoft's six Secure Future Initiative pillars. Pure Python (3.10+), fully local, no network or API keys. Three surfaces over one knowledge base:

- `data/*.json` — versioned knowledge base (pillars, objectives, criteria, Zero Trust + NIST CSF 2.0 mappings), built by `scripts/build_kb.py`
- `mcp_server/` — MCP server over stdio (12 tools, 3 resources) installed as the `sfi-audit` package
- `harness/run_audit.py` — CLI that writes `reports/<repo>-sfi-scorecard.{json,md}`

`skill.md` teaches agents how to run an audit; `docs/ARCHITECTURE.md` has the details.

## Commands

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e "mcp_server[test]"       # deps: mcp[cli]>=1.28.1,<2 + pytest

python -m pytest mcp_server/tests -q     # test suite
python harness/run_audit.py /path/to/project --out reports   # audit a repo
python harness/run_audit.py --self --out reports             # audit this repo (dogfood)
python scripts/build_kb.py               # rebuild data/*.json from staging/
```

## CI / Deploy

`.github/workflows/ci.yml` (Python 3.12): pytest, then `python scripts/build_kb.py` + `git diff --exit-code -- data` (knowledge base must be byte-reproducible), then the self-audit which must report zero hard findings. `scorecard.yml` runs OpenSSF Scorecard. No deploy target.

## Pitfalls

- **The scanner is strictly read-only**: never write to the audited target, never transmit repo contents, and redact secret-looking values from evidence before returning them.
- `data/` is generated — edit `staging/` inputs and rebuild with `scripts/build_kb.py`; never hand-edit `data/*.json`.
- Third-party GitHub Actions are pinned to full commit SHAs; the self-audit enforces this on the repo itself, so keep it that way.
- Stay on the `mcp` 1.x line: mcp 2.x removed `mcp.server.fastmcp` (imported by `server.py`). Don't bump past `<2`.
- The dogfood self-audit runs in CI — changes that introduce hard findings fail the build by design.
