FROM python:3.13@sha256:ecbe213fb818d557fd19db4078244339e2e2e52874f9c81052d3094ea114d797
RUN date -u +%FT%TZ > /resolution-date.txt && python --version > /python-version.txt && python -m pip --version > /pip-version.txt
RUN python -m pip install --index-url https://pypi.org/simple --dry-run --report /resolution.json sslyze==6.1.0
