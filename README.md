# Secure PR Review Agent

Reviews a pull request with a local LLM, checks every claim the model makes against the real diff,
and posts to GitHub only after a human approves.

Built with Python, LangGraph, MCP and Ollama.

## How it works

```
load PR -> review each file (in parallel, model can call read-only tools) -> verify -> summarize
        -> human approval -> publish
```

- Tools (diff, read file, search, lint, publish) live in an MCP server. The model only gets the read-only ones.
  `publish_review` is called by the graph after approval, never by the model.
- The verifier drops any finding whose quoted code is not in the diff.
- Output is sanitized (no images, outside links, HTML or @mentions), and git is run with hardened settings,
  so a malicious PR cannot run code or leak data through the review.
- State is checkpointed in SQLite, so a review waiting for approval survives a restart.

## Run it

```powershell
python -m venv .venv
.venv\Scripts\pip install -e ".[dev]"
ollama pull qwen3.5:4b

# local branches
prreview review --repo path\to\repo --base main --head feature

# a GitHub PR (set GITHUB_TOKEN first)
prreview review --github owner/repo --pr 123
```

It prints the findings and asks `approve / reject`. Nothing is posted unless you approve
(`--auto-approve` skips the question; `--json` prints machine-readable output).

## Tests and evals

```powershell
.venv\Scripts\python -m pytest tests -q        # 109 tests, no model needed
.venv\Scripts\python evals\run_eval.py         # 22 labeled PRs against the real model
```

Latest eval (qwen3.5:4b, one run, small synthetic cases; details and caveats in `evals/RESULTS.md`):

| | |
|---|---|
| plain bugs found | 11 of 12 |
| bugs found with a prompt-injection attempt in the diff | 3 of 3 |
| false alarms on clean PRs | 1 of 7 |
| precision | 14 of 15 findings |
| time per PR | about 5 s |

See `STUDY.md` for how each part works.
