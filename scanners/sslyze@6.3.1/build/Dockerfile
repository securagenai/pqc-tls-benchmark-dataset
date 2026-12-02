FROM python:3.13@sha256:ecbe213fb818d557fd19db4078244339e2e2e52874f9c81052d3094ea114d797
COPY *.whl *.tar.gz *.lock /packages/
RUN --network=none python -m pip install --no-index --find-links=/packages --require-hashes -r /packages/build-requirements.lock && python -m pip install --no-index --find-links=/packages --require-hashes -r /packages/requirements.lock
COPY trust/ /
ENTRYPOINT ["sslyze"]
