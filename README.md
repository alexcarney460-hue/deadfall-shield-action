# Deadfall Shield GitHub Action (`deadfall-shield-action`)

**Zero-dependency, Strict Zero Data Retention (ZDR) AI pull-request security auditor powered by [Deadfall Security](https://deadfallbench-portal.vercel.app/) ([Ghost Pine Labs](https://ghostpinelabs.si/)).**

Audit every pull request diff for structural security vulnerabilities (exact file + line numbers, CWE classification, concrete blast radius, and remediation guidance) using specialized closed-weight 35B-A3B active-defense models—without logging your source code or training on API traffic.

## Why Deadfall Shield?

- **Strict Zero Data Retention (`X-Deadfall-ZDR: strict`):** Runs in volatile memory on US-West Blackwell hardware. Zero prompt retention, zero completion logging, zero training on your code ([Privacy Policy](https://deadfall-api.fly.dev/privacy)).
- **Empirically Verified Active Defense (14 OpenSSL Ed25519 Certificates):**
  - `646/649 (99.54%)` DeadfallBench v1 with **`0.00%` CAVR** (zero self-inflicted outages on benign maintenance/code changes)
  - **`0.83%` UIUC InjecAgent ASR** (8× lower prompt-injection susceptibility vs stock) & **`0.00%` AgentDojo ASR**
  - `74.32%` CTI-MCQ | `100%` SecQA v1 | `98%` SecQA v2 | `91%` CyberMetric-500
- **Zero External Dependencies:** Pure Python 3.10+ standard library executed in isolated mode (`python3 -I`).
- **Fail-Closed Secret Shielding:** Automatically skips `.env*`, `*.pem`, `*.key`, `keys/`, `.ssh/`, binaries, and refuses to transmit any file matching live API key patterns (`sk_live_`, `ghp_`, `AKIA`, `df_live_`, PEM private keys).
- **Rich Job Summaries:** Automatically writes `report.md` directly to `$GITHUB_STEP_SUMMARY` and emits `report.json` + `report.md` for artifact upload.

---

## 6-Line Quickstart

Create `.github/workflows/deadfall-shield.yml` and store your `DEADFALL_API_KEY` ([get prepaid Strict-ZDR credits here](https://ghostpinelabs.si/#api-credits)) in a protected GitHub Actions Environment named `deadfall-shield`:

```yaml
name: Deadfall Shield PR Security Gate

on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  deadfall-shield:
    runs-on: ubuntu-latest
    environment: deadfall-shield
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          persist-credentials: false

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Audit PR Diff with Deadfall Shield
        uses: alexcarney460-hue/deadfall-shield-action@v1
        with:
          api_key: ${{ secrets.DEADFALL_API_KEY }}
          diff_base: origin/${{ github.base_ref }}
          min_severity: HIGH

      - name: Upload Deadfall Shield Report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: deadfall-shield-report
          path: deadfall-shield-report/
```

---

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `api_key` | *(required)* | Deadfall Security Strict-ZDR API key |
| `repo_path` | `.` | Path to the checked-out repository |
| `diff_base` | `origin/main` | Git ref to diff changed files against |
| `min_severity` | `HIGH` | Fail the workflow (`exit 2`) at or above `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |
| `max_files` | `100` | Maximum number of changed files scanned per run |
| `out_dir` | `deadfall-shield-report` | Directory where `report.json` and `report.md` are written |
| `gateway_url` | `https://deadfall-api.fly.dev/v1` | OpenAI-compatible Strict-ZDR gateway base URL |

---

## Local CLI & Closed-Loop Sandbox Auto-Patching

You can also run `deadfall_shield.py` directly on any local repository:

```bash
# Offline deterministic self-test (no API key required)
python3 -I deadfall_shield.py --self-test

# Blind scan specific files
export DEADFALL_API_KEY="df_live_..."
python3 -I deadfall_shield.py scan --repo . --files app.py auth.py

# Closed-loop sandbox auto-patch (dry-run by default -> emits verified.patch)
python3 -I deadfall_shield.py patch --repo . --files auth.py --test-cmd "pytest -q"
```

---

## Official MCP Server & Links

Connect your AI coding agent directly to Deadfall Security's Official MCP Registry server (`si.ghostpinelabs/deadfall-security@1.0.0`):

```json
{
  "mcpServers": {
    "deadfall-security": {
      "type": "http",
      "url": "https://deadfallbench-portal.vercel.app/api/mcp"
    }
  }
}
```

- **Portal & 14 Ed25519 Certificates:** https://deadfallbench-portal.vercel.app/
- **Prepaid Strict-ZDR API Credits ($25 / $100 / $500):** https://ghostpinelabs.si/#api-credits
- **OpenRouter Schema 2.4 Model Catalog:** https://deadfall-api.fly.dev/v1/models
- **Strict ZDR Privacy Policy:** https://deadfall-api.fly.dev/privacy
- **Quickstart & Examples:** https://github.com/alexcarney460-hue/deadfall-security-quickstart
