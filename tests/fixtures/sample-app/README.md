# Sample app (test fixture)

A small, deliberately vulnerable Python service used by AgentSwarmGuard's offline tests.
All code, names and credentials are synthetic.

`findings.json` holds four findings, one for each outcome the agent can reach:

| Finding | Expected outcome |
|---|---|
| SQL injection in `sample_app/db.py` | AST fix, delta test, validation, PR |
| XSS in `sample_app/views.py` | False positive (values are escaped): a person confirms |
| Hardcoded credential in `billing/client.py` | Handed to a person: `billing/` is a protected path |
| Unsafe `yaml.load` in `sample_app/config_loader.py` | The AST fix breaks `!include`; the validator rejects it |
