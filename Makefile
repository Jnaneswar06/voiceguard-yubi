.PHONY: run test bench validate

PYTHON ?= python
PYTHONPATH_ENV = PYTHONPATH=src

run:
	$(PYTHONPATH_ENV) $(PYTHON) -m voiceguard audit --input data/sample_transcripts.json --policies data/policies.json --output reports/sample_audit_report.json --pretty

validate:
	$(PYTHONPATH_ENV) $(PYTHON) -m voiceguard validate --input data/sample_transcripts.json

test:
	$(PYTHON) -m pytest

bench:
	$(PYTHONPATH_ENV) $(PYTHON) -m voiceguard benchmark --count 10000 --seed 42 --output reports/benchmark_report.json --pretty
