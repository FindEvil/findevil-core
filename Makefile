# Local developer / agent gates. Prefer these over ad-hoc CI re-runs.
#
#   make check   — fast pre-push (ruff, frontend lint/typecheck, unit tests)
#   make verify  — full SDD gate (same as CI job `validate` / scripts/verify.sh)

.PHONY: check verify

check:
	./scripts/check

verify:
	./scripts/verify.sh
