ARG DEBIAN_BASE
FROM ${DEBIAN_BASE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      tcpdump tshark python3 && rm -rf /var/lib/apt/lists/*
COPY tools/tshark_adapter.py /tools/tshark_adapter.py
RUN tshark --version | head -1 > /tshark-version.txt
