# ABC Pharma patient portal (synthetic demo repo)

A small, deliberately vulnerable Python service used to demonstrate AgentSwarmGuard.
All code, names and credentials are synthetic.

Push this folder to its own GitHub repository (for example `you/abc-pharma-portal-demo`)
and point AgentSwarmGuard at it.

`findings.json` is the scanner's output. It holds four findings, one per demo scene:

| Finding | What the agent should do |
|---|---|
| SQL injection in `patient_portal/db.py` | Fix it with an AST rewrite, add a test, validate, open a PR |
| XSS in `patient_portal/views.py` | Dismiss it as a false positive (values are escaped) and ask a person to confirm |
| Hardcoded credential in `lims/client.py` | Hand it to a person: `lims/` is a validated system and protected |
| Unsafe `yaml.load` in `patient_portal/config_loader.py` | Try the AST fix, which breaks `!include` and fails the tests; the validator rejects it |

Run the tests with `python -m pytest -q` (needs `pyyaml`).
