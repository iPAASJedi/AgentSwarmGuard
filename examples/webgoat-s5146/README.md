# Sample output: WebGoat open redirect (SonarQube S5146)

These files come from a scripted replay of the agent's tool calls on iPAASJedi/WebGoat. The
replay used no model, did not run Maven, and its timings are near zero. Run the real agent to
get measured results:

```bash
python -m agentswarmguard run --repo iPAASJedi/WebGoat --findings ../sonarqube-webgoat/sonarqube-webgoat-short.json
```

- `pull_request.md`: the PR body (fix documentation, validation evidence, delivery line)
- `code-and-tests.diff`: the fix, the new JUnit delta test, and the one existing test updated
- `dora-report.md`: the report format (the numbers here are from the replay)
