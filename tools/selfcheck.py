"""Offline v1 comparison of answers supplied by a tool user."""
import argparse
import csv
import hashlib
import html
import io
import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.evaluate_s2_versions import report_status
from tools.score_scanners_s2 import assess
from tools.score_newer_scanners import ACCURACY
from tools.selfcheck_cbom import read_cboms

NOTICE = ("Self-check against the lab ground truth. Results apply to the tool version and invocation used. "
          "This is not a certification and not part of the dataset's scored results.")
DOI = "10.5281/zenodo.24372079"
TRUTH = ROOT / "eval/ground_truth_s2.json"
POLICIES = ("strict", "lenient")
BEHAVIOUR = ("browser_like_outcome", "classical_forced_by_hrr", "retry_behaviour")
QUESTIONS = (*ACCURACY, *BEHAVIOUR)
KINDS = {"explicit", "absent", "unsupported", "execution_failure", "inventory_omission",
         "descriptive_only", "derived", "unlinked"}
VOCAB = json.loads((ROOT / "schemas/semantic-v1/truth_questions.schema.json").read_text())["properties"]


def check_rows(rows, truth):
    if not isinstance(rows, list):
        raise ValueError("answers must be an array")
    cells = {}
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict) or set(row) - {"endpoint", "question", "answer", "kind"}:
            raise ValueError(f"Unknown field or invalid answer row {i}")
        ep, q, val = (row.get(k) for k in ("endpoint", "question", "answer"))
        kind = row.get("kind", "explicit")
        if not all(isinstance(s, str) for s in (ep, q, val, kind)):
            raise ValueError(f"Expected string endpoint, question, answer and kind in row {i}")
        if ep not in truth or q not in QUESTIONS or val not in VOCAB[q]["enum"] or kind not in KINDS:
            raise ValueError(f"Invalid endpoint, question, answer or kind in row {i}")
        if kind in {"absent", "unsupported", "execution_failure"} and val != "unknown":
            raise ValueError(f"{kind} requires unknown in row {i}")
        if kind == "inventory_omission" and (q not in ACCURACY or val not in {"unknown", "no"}):
            raise ValueError(f"Invalid inventory omission in row {i}")
        if kind == "unlinked" and q not in ("browser_like_outcome", "classical_forced_by_hrr"):
            raise ValueError(f"Unlinked requires a same-connection question in row {i}")
        if (ep, q) in cells:
            raise ValueError(f"Duplicate answer for {ep} {q}")
        cells[ep, q] = (val, kind)
    return cells


def comparison(q, value, kind, truth, policy):
    if kind == "inventory_omission":
        value = "no" if policy == "strict" else "unknown"
    if kind in {"not expressible", "descriptive_only", "not run", "unlinked"}:
        return value, kind
    if kind == "missing":
        return value, "abstained"
    answer = {"value": value, "kind": kind, "status": "abstained" if value == "unknown" else "claimed",
              "evidence": ["supplied answer"] if value != "unknown" else []}
    # A self-check has no connection evidence for native P1 negotiation claims.
    result = assess(q, answer, truth, "", policy, "", {"connections": []})
    return value, report_status(result)


def compare(cells, truth, *, cbom=False):
    ran = {ep for ep, q in cells}
    counts = {p: dict(correct=0, wrong=0, abstained=0, descriptive_only=0) for p in POLICIES}
    rows = []
    for ep, values in sorted(truth.items()):
        for q in QUESTIONS:
            if ep not in ran:
                value, kind = "unknown", "not run"
            elif cbom and q in BEHAVIOUR:
                value, kind = "unknown", "not expressible"
            else:
                value, kind = cells.get((ep, q), ("unknown", "missing"))
            row = dict(endpoint=ep, question=q, truth=values[q], kind=kind)
            for p in POLICIES:
                val, status = comparison(q, value, kind, values[q], p)
                row[p] = dict(answer=val, status=status)
                if q in ACCURACY and ep in ran:
                    counts[p][status] = counts[p].get(status, 0) + 1
            rows.append(row)
    return dict(coverage=dict(endpoints_run=len(ran), endpoints_total=len(truth),
                              accuracy_cells=len(ran)*len(ACCURACY), accuracy_cells_total=len(truth)*len(ACCURACY),
                              accuracy_rows_supplied=sum(q in ACCURACY for ep, q in cells),
                              not_run=sorted(set(truth)-ran)), counts=counts, cells=rows)


def answers_json(data):
    if not isinstance(data, dict) or set(data) != {"tool", "answers"}:
        raise ValueError("JSON requires tool and answers")
    tool = data["tool"]
    if (not isinstance(tool, dict) or set(tool) != {"name", "version", "invocation"}
            or not all(isinstance(s, str) and s.strip() for s in tool.values())):
        raise ValueError("Supply the tool name, version and invocation")
    return tool, data["answers"]


def answers_csv(data):
    table = csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), strict=True)
    if table.fieldnames not in (["endpoint", "question", "answer"], ["endpoint", "question", "answer", "kind"]):
        raise ValueError("Expected endpoint,question,answer[,kind] CSV columns")
    rows = []
    for row in table:
        if row.get("kind") == "":
            del row["kind"]
        rows.append(row)
    return rows


def make_report(path, fmt):
    truth = json.loads(TRUTH.read_bytes())["endpoints"]
    if path.is_dir() and fmt == "cbom":
        files = sorted(path.glob("*.json"))
        if not files:
            raise ValueError("CBOM directory contains no JSON files")
    else:
        files = [path]
    inputs = {f.name: f.read_bytes() for f in files}
    hashes = {k: hashlib.sha256(v).hexdigest() for k, v in inputs.items()}
    diagnostics = {}
    tool = None
    if fmt == "cbom":
        rows, diagnostics = read_cboms([json.loads(blob) for blob in inputs.values()], ROOT)
    elif fmt == "csv":
        rows = answers_csv(inputs[path.name])
    else:
        tool, rows = answers_json(json.loads(inputs[path.name]))
    version_line = next(s for s in (ROOT / "CITATION.cff").read_text().splitlines() if s.startswith("version:"))
    return dict(notice=NOTICE, ground_truth_version="v1", ground_truth_sha256=hashlib.sha256(TRUTH.read_bytes()).hexdigest(),
                dataset_version=version_line.split(":", 1)[1].strip().strip('"'), concept_doi=DOI,
                tool=tool, input_sha256=hashes, **compare(check_rows(rows, truth), truth, cbom=fmt=="cbom"),
                **diagnostics)


def markdown(r):
    c = r["coverage"]
    lines = [NOTICE, "", f"Ground truth v1 · Dataset {r['dataset_version']} · DOI {DOI}", "",
             f"{c['endpoints_run']} of {c['endpoints_total']} endpoints, "
             f"{c['accuracy_cells']} of {c['accuracy_cells_total']} accuracy cells.", ""]
    lines += [f"Supplied accuracy rows: {c['accuracy_rows_supplied']}.", ""]
    if c["not_run"]:
        lines += ["Not run: " + ", ".join(c["not_run"]), ""]
    for name, digest in r["input_sha256"].items():
        lines.append(f"Input {html.escape(json.dumps(name))} · SHA-256 `{digest}`")
    lines += ["", "| Policy | Correct | Wrong | Abstained | Other statuses |", "|---|---:|---:|---:|---|"]
    for p, counts in r["counts"].items():
        others = ", ".join(f"{n} {s}" for s,n in counts.items() if s not in ("correct","wrong","abstained") and n)
        lines.append(f"| {p} | {counts['correct']} | {counts['wrong']} | {counts['abstained']} | {others or '—'} |")
    if r.get("unrecognised_groups"):
        lines += ["", "Unrecognised group names: " + ", ".join(html.escape(json.dumps(s)) for s in r["unrecognised_groups"])]
    lines += ["", "| Endpoint | Question | Truth | Strict answer / status | Lenient answer / status |",
              "|---|---|---|---|---|"]
    for row in r["cells"]:
        grades = [row[p]["answer"] + " / " + row[p]["status"] for p in POLICIES]
        lines.append("| " + " | ".join([row["endpoint"], row["question"], row["truth"], *grades]) + " |")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--format", choices=("json", "csv", "cbom"), default="json")
    ap.add_argument("--truth", choices=("v1",), default="v1")
    ap.add_argument("--out", type=Path, default=Path("runs/selfcheck"))
    args = ap.parse_args(argv)
    try:
        report = make_report(args.input, args.format)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        if args.out.exists() and (not args.out.is_dir() or any(args.out.iterdir())):
            raise ValueError("Choose a new or empty output directory")
        with tempfile.TemporaryDirectory(dir=args.out.parent) as tmp:
            stage = Path(tmp) / "report"
            stage.mkdir()
            (stage / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            (stage / "summary.md").write_text(markdown(report), encoding="utf-8")
            stage.replace(args.out)
    except (ValueError, OSError, csv.Error) as exc:
        ap.exit(2, f"selfcheck: {exc}\n")
    print(args.out / "summary.md")


if __name__ == "__main__":
    main()
