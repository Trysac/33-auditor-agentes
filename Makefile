ifeq ($(OS),Windows_NT)
PY ?= python
else
PY ?= python3
endif
.PHONY: setup fmt lint test corpus security panel ci report

setup:
	$(PY) scripts/ci.py setup
fmt:
	$(PY) scripts/ci.py fmt
lint:
	$(PY) scripts/ci.py lint
test:
	$(PY) scripts/ci.py test
corpus:
	$(PY) scripts/ci.py corpus
security:
	$(PY) scripts/ci.py security
panel:
	$(PY) scripts/ci.py panel
ci:
	$(PY) scripts/ci.py ci
report:
	$(PY) scripts/devlog-report.py
