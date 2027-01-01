# Contributing

Thanks for looking. Small, focused changes are easiest to review.

## Setup

Requires Python 3.10+.

```bash
git clone https://github.com/arynull/mantrap.git
cd mantrap
python -m venv .venv && . .venv/bin/activate
pip install -e .
pip install pytest ruff
```

## Before opening a PR

```bash
ruff check src/
python -m pytest tests/ -q
```

- For a bug fix, add a regression test that fails without the fix.
- Keep the change to one thing; explain the problem and the fix in the PR.
- For a security issue, see [SECURITY.md](SECURITY.md) instead of opening
  a public issue or PR with details.
