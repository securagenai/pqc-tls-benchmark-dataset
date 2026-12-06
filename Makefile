COMPOSE = docker compose --env-file lab/versions.env -f lab/docker-compose.yml
RUN_ID ?= $(shell date -u +%Y%m%dT%H%M%SZ)

.PHONY: test certs build up down matrix verify all
test:            ## unit tests (no Docker needed)
	python3 -m unittest discover -s tests -v
certs:
	bash scripts/gen_certs.sh
build: certs
	$(COMPOSE) --profile tools build img-ossl-fixed img-ossl-cve go-client capture
up:
	$(COMPOSE) up -d ep-kx01 ep-kx02 ep-pv01 ep-rt01 ep-rt03-fixed ep-rt03-cve
	sleep 3; $(COMPOSE) ps
down:
	$(COMPOSE) down
matrix:
	python3 tools/run_matrix.py --run-id $(RUN_ID) --reps 3
verify:
	python3 tools/verify.py runs/$(RUN_ID)/handshakes.jsonl --out runs/$(RUN_ID)/labels.jsonl
all: test build up matrix verify

# Start the additional endpoints and collect and verify their handshake matrix.
up-batch2:
	$(COMPOSE) up -d --no-build ep-kx03 ep-kx03a ep-kx04 ep-kx05 ep-kx02t13 ep-rt02
matrix-batch2:
	python3 tools/run_matrix.py --run-id $(RUN_ID) --reps 3 --batch2
verify-batch2:
	python3 tools/verify.py runs/$(RUN_ID)/handshakes.jsonl --manifest runs/$(RUN_ID)/manifest.json --profiles runs/$(RUN_ID)/profiles.json --out runs/$(RUN_ID)/labels.jsonl

# Offline-first evidence workflow; SOURCE may be a local archive directory or URL.
.PHONY: fetch-evidence replay
fetch-evidence:
	python3 tools/evidence.py --source "$(SOURCE)" $(if $(ARCHIVE),--archive "$(ARCHIVE)",)
replay:
	python3 tools/replay.py $(if $(OUT),--out-dir "$(OUT)",)

.PHONY: release-check
release-check:
	python3 tools/release_check.py

.PHONY: check-deps
check-deps:
	python3 tools/check_deps.py

.PHONY: replay-newer
replay-newer:
	python3 -m tools.replay_newer $(if $(SOURCE),--source "$(SOURCE)",) $(if $(OUT),--out "$(OUT)",)

.PHONY: replay-release
replay-release:
	python3 -B -m tools.replay_release --source "$(or $(SOURCE),runs)" --out "$(or $(OUT),runs/replay-release)"
