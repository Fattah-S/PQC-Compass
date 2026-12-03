# Contributing

Thanks for helping improve PQC-Compass.

## Ground rules

- **Rules are the ground truth.** Classification and scoring live in `pqc_compass/core` and must stay deterministic
  and explainable. Every new rule needs a source (NIST, IETF RFC, vendor documentation) cited in
  `docs/methodology.md` and a test.
- **No real inventories in issues or pull requests.** Crypto inventories describe an organisation's attack surface.
  Use the fictional `examples/nile_bank.yaml` or a minimal made-up snippet.
- **Keep outputs stable.** CSV/BI columns are only added, never renamed (see `docs/bi/schema.md`); the CBOM must stay
  valid CycloneDX 1.7.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check .
pytest -q
pqc-compass assess examples/nile_bank.yaml -o output
pqc-compass serve            # web app on http://127.0.0.1:8080
```

## Pull requests

1. One topic per pull request, with tests.
2. Update `docs/methodology.md` when a rule or score changes, `README.md` when usage changes, and `CHANGELOG.md`.
3. If the sample outputs change, regenerate them:
   `pqc-compass assess examples/nile_bank.yaml -o docs/sample-output/2026-12 --history docs/sample-output/history.json`
   then the same for `examples/nile_bank_2027-06.yaml` into `docs/sample-output/2027-06`.
4. Keep `templates/manual_input.yaml` and `pqc_compass/data/manual_input.yaml` identical, and the examples in
   `examples/` identical to `pqc_compass/data/examples/` (tests check this).
