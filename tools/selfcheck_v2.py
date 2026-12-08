"""Offline v2 comparison using confirmed endpoint truth."""
import argparse
import csv
import hashlib
import json
import re
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import selfcheck as v1
from tools.validate_semantics import validate
from tools.v2_cbom import read_inventories
from tools.v2_semantics import ACCURACY, COVERAGE, DIAGNOSTIC

SCHEMA = json.loads((ROOT / "schemas/semantic-v2/truth_questions.schema.json").read_text())
GROUND_SCHEMA = json.loads((ROOT / "schemas/semantic-v2/ground_truth.schema.json").read_text())
GROUND_SCHEMA["properties"]["endpoints"]["additionalProperties"] = SCHEMA
QUESTIONS = (*ACCURACY, *COVERAGE, DIAGNOSTIC)
TRUTH = ROOT / "eval/v2/ground_truth.json"


def supplied_cells(rows, endpoints):
    if not isinstance(rows, list):
        raise ValueError("answers must be an array")
    cells = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) - {"endpoint", "question", "answer", "kind"}:
            raise ValueError("Invalid answer row")
        ep, q, val, kind = (row.get("endpoint"), row.get("question"), row.get("answer"), row.get("kind", "explicit"))
        if not all(isinstance(s, str) for s in (ep, q, val, kind)) or ep not in endpoints or q not in QUESTIONS:
            raise ValueError("Invalid endpoint or question")
        domain = SCHEMA["properties"][q]["enum"]
        if val not in (*domain, "unknown") or kind not in v1.KINDS:
            raise ValueError(f"Invalid value or answer kind for {q}")
        if kind in {"absent", "unsupported", "execution_failure"} and val != "unknown":
            raise ValueError(f"{kind} requires unknown")
        if kind == "inventory_omission" and (q not in ACCURACY or val not in {"unknown", "no"}):
            raise ValueError("Invalid inventory omission")
        if kind == "unlinked" and q not in ("browser_like_outcome", "classical_forced_by_hrr"):
            raise ValueError("Unlinked requires a same-connection question")
        if (ep, q) in cells:
            raise ValueError(f"Duplicate answer for {ep} {q}")
        cells[ep, q] = (val, kind)
    return cells


def report(path, fmt, truth_path):
    truth_bytes = truth_path.read_bytes()
    doc = json.loads(truth_bytes)
    validate(doc, GROUND_SCHEMA)
    truth, hosts = doc["endpoints"], doc["hosts"]
    if (not truth or any(not isinstance(ep, str) or not ep or not re.fullmatch(r"[a-z0-9-]+\.lab\.test", h)
            for h, ep in hosts.items()) or set(hosts.values()) != set(truth) or len(hosts) != len(truth)):
        raise ValueError("Missing or ambiguous endpoint identity in v2 truth")
    files = sorted(path.glob("*.json")) if fmt == "cbom" and path.is_dir() else [path]
    if not files:
        raise ValueError("No CBOM inputs")
    inputs = {f.name: f.read_bytes() for f in files}
    info, tool = {}, None
    if fmt == "cbom":
        rows, info = read_inventories([json.loads(blob) for blob in inputs.values()], hosts)
    elif fmt == "json":
        tool, rows = v1.answers_json(json.loads(inputs[path.name]))
    else:
        rows = v1.answers_csv(inputs[path.name])
    supplied = supplied_cells(rows, truth)
    ran = {ep for ep, q in supplied}
    cells = []
    counts = {p: dict(correct=0, wrong=0, abstained=0, descriptive_only=0) for p in v1.POLICIES}
    diagnostic = {p: dict(correct=0, wrong=0, abstained=0) for p in v1.POLICIES}
    for ep in sorted(truth):
        for q in QUESTIONS:
            value, kind = supplied.get((ep, q), ("unknown", "missing"))
            if ep not in ran:
                kind = "not run"
            elif fmt == "cbom" and q not in ACCURACY:
                kind = "not expressible"
            row = dict(endpoint=ep, question=q, truth=truth[ep][q], kind=kind)
            for policy in v1.POLICIES:
                val, status = v1.comparison(q, value, kind, truth[ep][q], policy)
                row[policy] = dict(answer=val, status=status)
                if ep in ran and (q in ACCURACY or q == DIAGNOSTIC):
                    totals = counts[policy] if q in ACCURACY else diagnostic[policy]
                    totals[status] = totals.get(status, 0) + 1
            cells.append(row)
    coverage = dict(endpoints_run=len(ran), endpoints_total=len(truth), accuracy_cells=len(ran)*len(ACCURACY),
                    accuracy_cells_total=len(truth)*len(ACCURACY), not_run=sorted(set(truth)-ran),
                    accuracy_rows_supplied=sum(q in ACCURACY for ep, q in supplied))
    version = next(s.split('"')[1] for s in (ROOT / 'CITATION.cff').read_text().splitlines() if s.startswith('version: "'))
    return dict(notice=v1.NOTICE, ground_truth_version="v2", dataset_version=version, concept_doi=v1.DOI,
                ground_truth_sha256=hashlib.sha256(truth_bytes).hexdigest(),
                input_sha256={k: hashlib.sha256(b).hexdigest() for k, b in inputs.items()}, tool=tool,
                coverage=coverage, counts=counts, diagnostic_counts=diagnostic, cells=cells, **info)


def markdown(result):
    base = v1.markdown(result).replace("Ground truth v1 · Dataset", "Ground truth v2 · Dataset", 1)
    summary = ["", "### Failure-class diagnostic", "", "| Policy | Correct | Wrong | Abstained | Not expressible |",
               "|---|---:|---:|---:|---:|"]
    for policy, counts in result["diagnostic_counts"].items():
        summary.append("| " + " | ".join([policy, *(str(counts.get(k, 0)) for k in
            ["correct", "wrong", "abstained", "not expressible"])]) + " |")
    return base + "\n".join(summary) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--format", choices=("json", "csv", "cbom"), default="json")
    parser.add_argument("--truth", choices=("v2",), required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        if not TRUTH.is_file():
            raise ValueError("Verified v2 ground truth is unavailable in this checkout")
        result = report(args.input, args.format, TRUTH)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
            raise ValueError("Choose a new or empty output directory")
        with tempfile.TemporaryDirectory(dir=args.out.parent) as tmp:
            stage = Path(tmp) / "report"
            stage.mkdir()
            (stage / "report.json").write_text(json.dumps(result, indent=2) + "\n")
            (stage / "summary.md").write_text(markdown(result))
            stage.replace(args.out)
    except (ValueError, KeyError, OSError, csv.Error) as exc:
        parser.exit(2, f"selfcheck: {exc}\n")
    print(args.out / "summary.md")


if __name__ == "__main__":
    main()
