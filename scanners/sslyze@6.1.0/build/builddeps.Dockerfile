FROM pqclab/sslyze-resolve:6.1.0
RUN python -m pip install --index-url https://pypi.org/simple --dry-run --report /build-resolution.json 'setuptools>=40.8.0'
