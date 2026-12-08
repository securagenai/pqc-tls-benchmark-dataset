ARG DEBIAN_BASE
FROM ${DEBIAN_BASE}
RUN --mount=type=bind,source=packages,target=/packages \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends /packages/*.deb \
    && tshark --version | head -1 > /tshark-version.txt
COPY tshark_adapter.py /tools/tshark_adapter.py
