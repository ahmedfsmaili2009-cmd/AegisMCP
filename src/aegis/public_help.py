"""Separate Public Help catalog built strictly from closed topic IDs (English only).

No free-text workspace fields, attachments, tool outputs, or private context can ever
be interpolated into remote requests. Offline deterministic explanations always work
with zero network or LLM installed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .privacy import DataOrigin, sanitize_error_message


@dataclass(frozen=True)
class PublicTopic:
    topic_id: str
    title_en: str
    question_en: str
    offline_answer_en: str
    synthetic_example_en: str


PUBLIC_CATALOG: dict[str, PublicTopic] = {
    "roc_auc": PublicTopic(
        topic_id="roc_auc",
        title_en="What does ROC AUC measure?",
        question_en="Explain what ROC AUC measures in binary triage ranking and its main limitations when classes are imbalanced.",
        offline_answer_en=(
            "ROC AUC is the probability that a randomly chosen positive flow receives a higher score than "
            "a randomly chosen benign flow. It summarizes ranking quality across all thresholds, NOT accuracy "
            "at a fixed review queue size K. Two models can share a high AUC (~0.99) while differing in how "
            "many positives land inside the top-K human review seats."
        ),
        synthetic_example_en=(
            "Synthetic example (100 flows, 5 positives): positive ranks [1, 2, 3, 4, 11] give Precision@10 = 0.40 "
            "and ROC AUC = 0.9874; positive ranks [7, 8, 9, 10, 100] also give Precision@10 = 0.40 "
            "but ROC AUC = 0.7495."
        ),
    ),
    "capacity_vs_ranking": PublicTopic(
        topic_id="capacity_vs_ranking",
        title_en="Capacity miss vs. Ranking miss",
        question_en="Explain the miss decomposition into capacity misses max(P-K, 0) and ranking misses min(P, K) - H in bounded human triage.",
        offline_answer_en=(
            "When a capture contains P positives and an analyst can only inspect K flows, at least max(P - K, 0) "
            "positives are mathematically impossible to review regardless of model quality (Capacity miss). "
            "The remaining missed positives, min(P, K) - H, are Ranking misses caused by benign flows outranking positives."
        ),
        synthetic_example_en="Synthetic example: P=26 positives, K=20 seats, H=18 hits -> 6 capacity misses + 2 ranking misses = 8 total FN.",
    ),
    "negative_importance": PublicTopic(
        topic_id="negative_importance",
        title_en="Why can permutation importance be negative?",
        question_en="Explain why permutation feature importance on a held-out test set can be slightly negative.",
        offline_answer_en=(
            "Permutation importance measures the change in test AUC when one column is randomly shuffled. "
            "A small negative value means shuffling that feature slightly increased test AUC by chance or because "
            "the feature added noise/overfit under distribution shift between training and test captures. "
            "It is a global dataset metric, never an explanation of an individual alert."
        ),
        synthetic_example_en="Synthetic example: baseline AUC 0.9956; shuffling a noisy byte column yields 0.9957 -> importance = -0.0001.",
    ),
    "masking_robustness": PublicTopic(
        topic_id="masking_robustness",
        title_en="Why mask byte-count fields at test time?",
        question_en="Explain why masking orig_bytes and resp_bytes at test time tests robustness to incomplete telemetry.",
        offline_answer_en=(
            "Network telemetry frequently arrives with missing byte counts (shown as '-' in Zeek logs). "
            "Masking orig_bytes and resp_bytes at test time without retraining checks whether a model relies "
            "heavily on volume fields or stays stable using protocol, state, and packet counts."
        ),
        synthetic_example_en="Synthetic example: setting orig_bytes and resp_bytes to missing triggers training-median imputation and measures delta H.",
    ),
    "blind_review_bias": PublicTopic(
        topic_id="blind_review_bias",
        title_en="Why enforce blind review before revealing labels?",
        question_en="Explain why recording human triage decisions before revealing ground-truth labels prevents hindsight bias.",
        offline_answer_en=(
            "Seeing ground-truth labels while inspecting flows creates hindsight bias and overstates analyst agreement. "
            "AegisMCP withholds labels in the UI until every queued item has an explicit Review or Dismiss decision."
        ),
        synthetic_example_en="Synthetic example: decide all 20 queued rows first, then compare Reviewed-positives vs. Dismissed-positives.",
    ),
    "unlabelled_triage": PublicTopic(
        topic_id="unlabelled_triage",
        title_en="Why are accuracy metrics unavailable for unlabelled CSVs?",
        question_en="Explain why an unlabelled network CSV can be ranked for human review but cannot report precision, recall, or AUC.",
        offline_answer_en=(
            "Precision, Recall, F1, and ROC AUC require verified ground-truth labels (Benign vs. Malicious). "
            "For unlabelled inputs, AegisMCP outputs only relative priority ranks (LR/RF/MLP) for human triage "
            "and refuses to invent performance estimates."
        ),
        synthetic_example_en="Synthetic example: 8 feature columns -> top-50 priority list U00001..U00050 with LR, RF, MLP ranks only.",
    ),
    "mcp_readonly_tools": PublicTopic(
        topic_id="mcp_readonly_tools",
        title_en="How do the five built-in read-only MCP tools work?",
        question_en="Explain the security boundaries of read-only in-memory MCP investigation tools over SQLite.",
        offline_answer_en=(
            "AegisMCP runs five fixed read-only tools (compare_models, missing_fields, review_plan, evidence_row, "
            "explain_model) over an in-memory transport connected to a PRAGMA query_only=ON SQLite snapshot. "
            "No network socket is opened, scope arguments are validated, and every call is logged in a separate audit ledger."
        ),
        synthetic_example_en="Synthetic example: evidence_row('C44-0001') returns sanitized fields without truth unless explicitly authorized.",
    ),
}


def list_topics(lang: str = "en") -> list[dict[str, str]]:
    del lang
    return [
        {
            "topic_id": t.topic_id,
            "title": t.title_en,
            "question": t.question_en,
        }
        for t in PUBLIC_CATALOG.values()
    ]


def get_offline_answer(topic_id: str, lang: str = "en") -> dict[str, Any]:
    del lang
    if topic_id not in PUBLIC_CATALOG:
        raise ValueError(f"Unknown public topic ID: {topic_id!r}")
    t = PUBLIC_CATALOG[topic_id]
    return {
        "topic_id": t.topic_id,
        "origin": DataOrigin.PUBLIC_SYNTHETIC.value,
        "title": t.title_en,
        "question": t.question_en,
        "answer": t.offline_answer_en,
        "synthetic_example": t.synthetic_example_en,
        "source": "offline_deterministic",
    }


def build_public_prompt(topic_id: str, lang: str = "en") -> dict[str, Any]:
    """Build a closed-catalog static prompt containing no workspace or private data."""
    del lang
    if topic_id not in PUBLIC_CATALOG:
        raise ValueError(f"Topic ID must be from the closed public catalog: {topic_id!r}")
    t = PUBLIC_CATALOG[topic_id]
    return {
        "topic_id": t.topic_id,
        "origin": DataOrigin.PUBLIC_SYNTHETIC.value,
        "prompt": t.question_en,
        "notice": (
            "Remote AI services can see connection metadata and this selected public question. "
            "No workspace files, logs, counts, or private context are included."
        ),
    }


def explain_row_locally(
    row: dict[str, Any],
    *,
    lang: str = "en",
    workflow: str = "reference",
    evidence_ref: str = "",
    masking_delta: int | None = None,
) -> dict[str, Any]:
    """Deterministic local explanation for a typed metrics row (zero LLM, zero network)."""
    del lang
    cid = row.get("capture")
    wf_label = (
        "Custom Test Split" if workflow == "custom_labelled"
        else ("Synthetic Demo" if workflow == "demo" else f"Capture {cid}")
    )
    model = str(row.get("model") or "")
    variant = str(row.get("variant") or "original")
    h = int(row.get("H") or 0)
    p = int(row.get("P") or 0)
    k = int(row.get("K") or 0)
    budget = int(row.get("budget") or k)
    n = int(row.get("N") or 0)
    prec = row.get("precision")
    rec = row.get("recall")
    cap_miss = int(row.get("capacity") if row.get("capacity") is not None else max(p - k, 0))
    rank_miss = int(row.get("ranking") if row.get("ranking") is not None else max(min(p, k) - h, 0))
    fn = int(row.get("fn") if row.get("fn") is not None else cap_miss + rank_miss)
    tie_low = row.get("tie_low")
    tie_high = row.get("tie_high")
    if masking_delta is None and row.get("delta_hits") is not None:
        masking_delta = int(row["delta_hits"])

    prec_s = "n/a" if prec is None else f"{float(prec) * 100:.1f}%"
    rec_s = "n/a" if rec is None else f"{float(rec) * 100:.1f}%"
    max_catch = min(p, k)

    lines = [
        f"Deterministic local explanation (no network, no LLM) - Workflow: {workflow} | {wf_label} | {model} | {variant} | requested budget {budget} (effective K={k} of N={n}).",
        f"- Hits H/P: {h} of {p} positives landed inside the queue (mathematical ceiling min(P, K) = {max_catch}).",
        f"- Precision: {prec_s} ({h}/{k} reviewed rows were positive).",
        f"- Recall: {rec_s} ({h}/{p} total positives were caught).",
        f"- Miss decomposition (FN={fn}): Capacity miss max(P-K, 0) = {cap_miss} (unavoidable even with perfect ranking); Ranking miss min(P, K)-H = {rank_miss} (benign rows outranked positives).",
    ]
    if tie_low is not None and tie_high is not None:
        lines.append(f"- Cutoff tie range: [{tie_low} - {tie_high}] possible hits if equal scores at seat K are reordered.")
    if masking_delta is not None:
        lines.append(f"- Byte-masking delta (dH): {masking_delta:+d} hits vs. original unmasked data.")
    if evidence_ref:
        lines.append(f"- Local evidence reference: {sanitize_error_message(evidence_ref, max_len=120)}")

    return {
        "source": "local_deterministic",
        "origin": DataOrigin.PRIVATE.value,
        "text": "\n".join(lines),
        "evidence_ref": evidence_ref,
        "H": h,
        "P": p,
        "K": k,
        "capacity_miss": cap_miss,
        "ranking_miss": rank_miss,
        "masking_delta": masking_delta,
    }


def explain_unlabelled_locally(
    *,
    flow_id: str,
    ranks: dict[str, int],
    total_rows: int,
    lang: str = "en",
) -> dict[str, Any]:
    """Rank-only local explanation for unlabelled flows (never invents accuracy or labels)."""
    del lang
    lr_r = int(ranks.get("LR", 0))
    rf_r = int(ranks.get("RF", 0))
    mlp_r = int(ranks.get("MLP", 0))
    spread = max(lr_r, rf_r, mlp_r) - min(lr_r, rf_r, mlp_r)
    text = (
        f"Rank-only local explanation - Flow {flow_id} (of {total_rows} unlabelled flows):\n"
        f"- LR rank: #{lr_r} | RF rank: #{rf_r} | MLP rank: #{mlp_r} (spread: {spread}).\n"
        "- No verified ground-truth labels exist; accuracy, precision, recall, and AUC are unavailable.\n"
        "- Larger rank spread warrants manual inspection of raw flow context before deciding priority."
    )
    return {
        "source": "local_deterministic_rank_only",
        "origin": DataOrigin.PRIVATE.value,
        "text": text,
        "spread": spread,
    }
