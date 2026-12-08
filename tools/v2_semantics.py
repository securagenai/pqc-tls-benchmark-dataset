"""Derive handshake-based v2 answers from agreeing, previously verified executions."""
from tools.derive_endpoint_labels import CONFIRMED, derive_s2

GROUP_PROFILES = {
    "x25519mlkem768_supported": ("P2", 4588),
    "secp256r1mlkem768_supported": ("P6", 4587),
    "secp384r1mlkem1024_supported": ("P7", 4589),
    "mlkem768_supported": ("P4", 513),
    "mlkem1024_supported": ("P8", 514),
}
HYBRIDS = ("x25519mlkem768_supported", "secp256r1mlkem768_supported", "secp384r1mlkem1024_supported")
PURE = ("mlkem768_supported", "mlkem1024_supported")
PROFILES = tuple(f"P{i}" for i in range(9))
ACCURACY = (*GROUP_PROFILES, "any_hybrid_supported", "any_pq_pure_supported",
            "tls12_handshake_succeeds", "tls13_handshake_succeeds")
COVERAGE = ("browser_like_outcome", "classical_forced_by_hrr", "retry_behaviour")
DIAGNOSTIC = "pq_handshake_failure_class"


def verified_cells(rows):
    cells = {}
    for row in rows:
        key = (row["endpoint_id"], row["profile"])
        if key in cells or row["profile"] not in PROFILES:
            raise ValueError(f"Duplicate or unexpected profile: {key}")
        if row["status"] not in CONFIRMED:
            raise ValueError(f"Unconfirmed profile: {key}")
        obs = row["observed"]
        if not isinstance(obs, list) or len(obs) != 4:
            raise ValueError(f"Incomplete observation: {key}")
        if obs != ["failed", None, None, None]:
            version = "TLSv1.2" if row["profile"] == "P5" else "TLSv1.3"
            if obs[0] != "ok" or obs[1] != version or type(obs[2]) != int or type(obs[3]) != bool:
                raise ValueError(f"Invalid confirmed observation: {key}")
        cells[key] = (row["status"], tuple(obs))
    return cells


def handshake_questions(first, second):
    """Both inputs must already pass their execution's capture and provenance checks."""
    cells = verified_cells(first)
    if not cells or cells != verified_cells(second):
        raise ValueError("The two executions have different verified cells or observations")
    historical = derive_s2(first)
    result = {}
    for ep in sorted(historical):
        if any((ep, profile) not in cells for profile in PROFILES):
            raise ValueError(f"Missing profile for {ep}")
        observations = {p: cells[ep, p][1] for p in PROFILES}
        answers = {}
        for q, (profile, code) in GROUP_PROFILES.items():
            outcome, _, group, _ = observations[profile]
            if outcome == "ok" and group != code:
                raise ValueError(f"Successful sole-group profile is inconsistent: {ep} {profile}")
            answers[q] = "yes" if outcome == "ok" else "no"
        answers["any_hybrid_supported"] = "yes" if any(answers[q] == "yes" for q in HYBRIDS) else "no"
        answers["any_pq_pure_supported"] = "yes" if any(answers[q] == "yes" for q in PURE) else "no"
        answers["tls12_handshake_succeeds"] = "yes" if observations["P5"][0] == "ok" else "no"
        tls13 = any(o[0] == "ok" and o[1] == "TLSv1.3" for o in observations.values())
        answers["tls13_handshake_succeeds"] = "yes" if tls13 else "no"
        answers.update({q: historical[ep][q] for q in COVERAGE})
        if answers["x25519mlkem768_supported"] == "no":
            answers["retry_behaviour"] = "not_applicable"
        result[ep] = answers
    return result
