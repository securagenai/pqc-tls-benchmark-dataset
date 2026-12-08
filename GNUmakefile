include Makefile

.PHONY: lab-build-fixed lab-build-observers lab-build-loopback lab-up lab-down
lab-build-fixed:
	python3 -B lab/reusable/build_fixed.py $(if $(LAB_SOURCES),--source "$(LAB_SOURCES)",)

lab-build-observers:
	python3 -B lab/reusable/build_observers.py

lab-build-loopback:
	docker build --no-cache --pull=false --network=none --tag pqcbench-lab/loopback:1 lab/reusable/loopback

lab-up: $(if $(LAB_IMAGE),,lab-build-fixed) $(if $(filter 1,$(LAB_LOCALHOST)),lab-build-loopback,)
	python3 -B lab/reusable/lab.py up $(if $(filter 1,$(LAB_DEMO)),--demo,) $(if $(filter 1,$(LAB_LOCALHOST)),--localhost,)

lab-down:
	python3 -B lab/reusable/lab.py down

.PHONY: lab-image
lab-image:
	python3 -B lab/reusable/build_fixed.py --package $(if $(LAB_SOURCES),--source "$(LAB_SOURCES)",)

.PHONY: selfcheck
selfcheck:
	python3 -B $(if $(filter v2,$(TRUTH)),tools/selfcheck_v2.py,tools/selfcheck.py) --input "$${INPUT:?set INPUT to an answers file}" --format "$${FORMAT:-json}" --truth "$${TRUTH:-v1}" --out "$${OUT:-runs/selfcheck}"

.PHONY: replay-v2
replay-v2:
	python3 -B -m tools.replay_v2 --source "$(or $(SOURCE),runs)" --out "$(or $(OUT),runs/replay-v2)"

.PHONY: check-v2
check-v2:
	python3 -B -m unittest discover -s tests -p test_v2_release.py

release-check: check-v2
