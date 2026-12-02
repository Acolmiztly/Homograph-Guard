"""Independent thread worker to collect parallel check scores for a single run entry."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import math
from pathlib import Path
from queue import Empty, Queue
import threading
from typing import Any

from init_archive import (
    add_findings,
    apply_run_score,
    get_run,
    replace_run_findings,
)

_SENTINEL: object = object()


"""
Returns the current UTC timestamp formatted as an ISO-8601 string.
Output:
- str: Current UTC timestamp in ISO-8601 format.
"""
def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


"""
Clamps a finite numeric value into the closed interval [0.0, 1.0].
Input:
- value (float): Numeric value to clamp.
Output:
- float: Clamped finite value within [0.0, 1.0], or 0.0 if non-finite.
"""
def _clamp01(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    return max(0.0, min(1.0, float(value)))


"""
Normalizes and orders medium and high risk classification thresholds within [0.0, 1.0].
Input:
- high_threshold (float): Upper threshold separating medium and high risk classes.
- medium_threshold (float): Lower threshold separating low and medium risk classes.
Output:
- tuple[float, float]: Ordered (medium, high) threshold pair clamped to [0.0, 1.0].
"""
def _normalize_thresholds(
    high_threshold: float,
    medium_threshold: float,
) -> tuple[float, float]:
    hi = _clamp01(high_threshold) if math.isfinite(high_threshold) else 0.75
    med = _clamp01(medium_threshold) if math.isfinite(medium_threshold) else 0.40
    if med > hi:
        med, hi = hi, med
    return med, hi


"""
Maps a numeric risk score and critical flag to a 'runs.risk_class' classification label.
Input:
- risk (float): Computed aggregate risk score in [0.0, 1.0].
- has_critical (bool): Whether at least one control triggered a critical condition.
- high_threshold (float): Threshold for 'high' risk classification (default: 0.75).
- medium_threshold (float): Threshold for 'medium' risk classification (default: 0.40).
Output:
- str: Risk classification label ('high', 'medium', or 'low').
"""
def _classify_risk(
    risk: float,
    *,
    has_critical: bool,
    high_threshold: float = 0.75,
    medium_threshold: float = 0.40,
) -> str:
    med, hi = _normalize_thresholds(high_threshold, medium_threshold)
    if has_critical or risk >= hi:
        return "high"
    if risk >= med:
        return "medium"
    return "low"


@dataclass
class CheckResult:
    """Normalized output produced by a single check module for an entry."""

    control: str
    score: float | None
    weight: float
    weight_base: float | None = None
    critical: bool = False
    crit_threshold: float = 1.0
    status: str = "ok"
    details: dict[str, Any] = field(default_factory=dict)
    evaluated_at: str = field(default_factory=_utc_now_iso)

    """
    Constructs a normalized CheckResult instance from a raw dictionary payload.
    Input:
    - payload (dict[str, Any]): Dictionary containing check output fields.
    Output:
    - CheckResult: Normalized CheckResult instance.
    """
    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> CheckResult:
        raw_score = payload.get("score")
        score_val = float(raw_score) if raw_score is not None else None

        raw_weight = payload.get("weight")
        raw_weight_base = payload.get("weight_base")
        if raw_weight is not None:
            weight_val = float(raw_weight)
        elif raw_weight_base is not None:
            weight_val = float(raw_weight_base)
        else:
            weight_val = 1.0

        weight_base_val = (
            float(raw_weight_base) if raw_weight_base is not None else weight_val
        )
        raw_crit_thresh = payload.get("crit_threshold", 1.0)
        crit_thresh = (
            float(raw_crit_thresh)
            if raw_crit_thresh is not None and math.isfinite(float(raw_crit_thresh))
            else 1.0
        )

        is_crit = bool(payload.get("critical", False))
        if (
            not is_crit
            and score_val is not None
            and math.isfinite(score_val)
            and score_val >= crit_thresh
        ):
            is_crit = True

        status_val = (
            str(payload.get("status") or ("ok" if score_val is not None else "skipped"))
            .strip()
            .lower()
        )
        details_raw = payload.get("details")
        details_val = dict(details_raw) if isinstance(details_raw, dict) else {}

        return cls(
            control=str(payload["control"]).strip(),
            score=_clamp01(score_val) if score_val is not None else None,
            weight=max(0.0, weight_val) if math.isfinite(weight_val) else 0.0,
            weight_base=(
                max(0.0, weight_base_val)
                if math.isfinite(weight_base_val)
                else 0.0
            ),
            critical=is_crit,
            crit_threshold=_clamp01(crit_thresh),
            status=status_val,
            details=details_val,
            evaluated_at=str(payload.get("evaluated_at") or _utc_now_iso()),
        )

    """
    Serializes the CheckResult into the dictionary format expected by init_archive.
    Output:
    - dict[str, Any]: Dictionary formatted for persistence in the 'findings' table.
    """
    def to_finding_dict(self) -> dict[str, Any]:
        return {
            "control": self.control,
            "status": self.status,
            "score": self.score,
            "weight": self.weight,
            "weight_base": self.weight_base,
            "critical": int(self.critical),
            "crit_threshold": self.crit_threshold,
            "details": self.details,
            "evaluated_at": self.evaluated_at,
        }


"""
Computes the overall risk score, risk classification label, and per-control breakdown for a single run entry.
Input:
- results (list[CheckResult]): List of normalized check results collected for the run entry.
- base_similarity (float): Base string similarity score of the candidate domain (default: 0.0).
- similarity_weight (float): Weight applied when blending base similarity into the risk score (default: 0.0).
- critical_boost (float): Additive risk boost per critical control up to +0.25 (default: 0.15).
- high_threshold (float): Score threshold for 'high' risk classification (default: 0.75).
- medium_threshold (float): Score threshold for 'medium' risk classification (default: 0.40).
Output:
- tuple[float, str, dict[str, Any]]: Tuple containing (final_risk, risk_class, breakdown).
"""
def compute_entry_score(
    results: list[CheckResult],
    *,
    base_similarity: float = 0.0,
    similarity_weight: float = 0.0,
    critical_boost: float = 0.15,
    high_threshold: float = 0.75,
    medium_threshold: float = 0.40,
) -> tuple[float, str, dict[str, Any]]:
    med_thresh, hi_thresh = _normalize_thresholds(high_threshold, medium_threshold)
    weighted_sum = 0.0
    total_active_weight = 0.0
    total_base_weight = 0.0
    critical_controls: list[str] = []
    per_control: dict[str, dict[str, Any]] = {}

    for item in results:
        ctrl = item.control
        raw_base = item.weight_base if item.weight_base is not None else item.weight
        base_w = max(0.0, float(raw_base)) if math.isfinite(float(raw_base)) else 0.0
        total_base_weight += base_w

        usable = (
            item.status in {"ok", "degraded", "partial"}
            and item.score is not None
            and math.isfinite(item.score)
            and item.weight > 0.0
            and math.isfinite(item.weight)
        )

        contribution = 0.0
        if usable and item.score is not None:
            clamped_score = _clamp01(item.score)
            contribution = round(clamped_score * item.weight, 6)
            weighted_sum += contribution
            total_active_weight += item.weight

        if item.critical:
            critical_controls.append(ctrl)

        per_control[ctrl] = {
            "status": item.status,
            "score": item.score,
            "weight": item.weight if usable else 0.0,
            "weight_base": base_w,
            "contribution": contribution,
            "critical": item.critical,
            "crit_threshold": item.crit_threshold,
        }

    if total_active_weight > 0.0:
        checks_risk = weighted_sum / total_active_weight
    else:
        checks_risk = 0.0

    sim_clamped = _clamp01(base_similarity)
    sim_w = max(0.0, float(similarity_weight)) if math.isfinite(float(similarity_weight)) else 0.0
    if sim_w > 0.0:
        combined_numerator = (checks_risk * max(total_active_weight, 1.0)) + (
            sim_clamped * sim_w
        )
        combined_denominator = max(total_active_weight, 1.0) + sim_w
        raw_risk = combined_numerator / combined_denominator
    else:
        raw_risk = checks_risk

    safe_boost = max(0.0, float(critical_boost)) if math.isfinite(float(critical_boost)) else 0.15
    boost = min(0.25, len(critical_controls) * safe_boost)
    final_risk = round(_clamp01(raw_risk + boost), 4)
    has_critical = len(critical_controls) > 0

    risk_class = _classify_risk(
        final_risk,
        has_critical=has_critical,
        high_threshold=hi_thresh,
        medium_threshold=med_thresh,
    )

    breakdown: dict[str, Any] = {
        "controls_received": len(results),
        "active_controls": sum(1 for c in per_control.values() if c["weight"] > 0.0),
        "weighted_sum": round(weighted_sum, 6),
        "active_weight": round(total_active_weight, 6),
        "base_weight": round(total_base_weight, 6),
        "checks_risk": round(_clamp01(checks_risk), 4),
        "base_similarity": sim_clamped,
        "similarity_weight": sim_w,
        "critical_controls": critical_controls,
        "critical_boost": round(boost, 4),
        "thresholds": {
            "high": hi_thresh,
            "medium": med_thresh,
        },
        "per_control": per_control,
    }

    return final_risk, risk_class, breakdown


class EntryScoreCalculatorThread(threading.Thread):
    """Dedicated worker thread collecting check outputs and scoring one run entry."""

    """
    Initializes the score collector thread for a single run entry.
    Input:
    - db_path (str | Path): Path to the SQLite archive file.
    - run_id (int): Primary key ID of the target run entry to score.
    - expected_controls (int | None): Optional total number of check controls expected before finalizing (default: None).
    - similarity_weight (float): Weight applied when blending base string similarity into risk (default: 0.0).
    - critical_boost (float): Additive risk boost per critical control (default: 0.15).
    - high_threshold (float): Score threshold for 'high' risk classification (default: 0.75).
    - medium_threshold (float): Score threshold for 'medium' risk classification (default: 0.40).
    - replace_existing (bool): Whether to replace prior findings for the run before inserting new ones (default: True).
    - poll_timeout (float): Queue polling timeout in seconds while waiting for check results (default: 0.25).
    - name (str | None): Optional custom thread name (default: None).
    """
    def __init__(
        self,
        db_path: str | Path,
        run_id: int,
        *,
        expected_controls: int | None = None,
        similarity_weight: float = 0.0,
        critical_boost: float = 0.15,
        high_threshold: float = 0.75,
        medium_threshold: float = 0.40,
        replace_existing: bool = True,
        poll_timeout: float = 0.25,
        name: str | None = None,
    ) -> None:
        thread_name = name or f"ScoreCalc-Run-{run_id}"
        super().__init__(name=thread_name, daemon=True)
        self.db_path = Path(db_path)
        self.run_id = int(run_id)
        self.expected_controls = expected_controls
        self.similarity_weight = similarity_weight
        self.critical_boost = critical_boost
        self.high_threshold = high_threshold
        self.medium_threshold = medium_threshold
        self.replace_existing = replace_existing
        self.poll_timeout = poll_timeout

        self._queue: Queue[CheckResult | object] = Queue()
        self._stop_event = threading.Event()
        self._completed_event = threading.Event()
        self._state_lock = threading.Lock()
        self._results_by_control: dict[str, CheckResult] = {}
        self._final_score: tuple[float, str, dict[str, Any]] | None = None
        self._error: BaseException | None = None

    """
    Enqueues a normalized check result from any parallel worker thread.
    Input:
    - result (CheckResult | dict[str, Any]): Check result object or raw dictionary emitted by a worker.
    """
    def submit_result(self, result: CheckResult | dict[str, Any]) -> None:
        normalized = (
            result if isinstance(result, CheckResult) else CheckResult.from_dict(result)
        )
        self._queue.put(normalized)

    """
    Signals that no additional check results will arrive for this run entry.
    """
    def finish(self) -> None:
        self._stop_event.set()
        self._queue.put(_SENTINEL)

    """
    Blocks until the entry score has been computed and persisted or until the timeout expires.
    Input:
    - timeout (float | None): Maximum time in seconds to wait for scoring completion (default: None).
    Output:
    - bool: True if scoring completed before timeout, False otherwise.
    """
    def wait_until_scored(self, timeout: float | None = None) -> bool:
        return self._completed_event.wait(timeout=timeout)

    """
    Returns the finalized (risk, risk_class, breakdown) tuple once scoring completes.
    Output:
    - tuple[float, str, dict[str, Any]] | None: Final score tuple if available, otherwise None.
    """
    @property
    def final_score(self) -> tuple[float, str, dict[str, Any]] | None:
        with self._state_lock:
            return self._final_score

    """
    Returns any exception raised during persistence or score calculation.
    Output:
    - BaseException | None: Captured exception instance if an error occurred, otherwise None.
    """
    @property
    def error(self) -> BaseException | None:
        with self._state_lock:
            return self._error

    """
    Returns the count of distinct control results currently stored in state.
    Output:
    - int: Number of distinct control results collected so far.
    """
    def _results_count(self) -> int:
        with self._state_lock:
            return len(self._results_by_control)

    """
    Drains any remaining CheckResult items already queued without blocking.
    """
    def _drain_remaining_results(self) -> None:
        while True:
            try:
                item = self._queue.get_nowait()
            except Empty:
                break
            if isinstance(item, CheckResult):
                with self._state_lock:
                    self._results_by_control[item.control] = item

    """
    Persists collected findings and updates the computed aggregate risk score for self.run_id in SQLite.
    """
    def _persist_and_score(self) -> None:
        run_row = get_run(self.db_path, self.run_id)
        base_sim = (
            float(run_row["similarity"])
            if run_row and run_row.get("similarity") is not None
            else 0.0
        )

        with self._state_lock:
            ordered_results = list(self._results_by_control.values())

        finding_dicts = [r.to_finding_dict() for r in ordered_results]

        if self.replace_existing:
            replace_run_findings(self.db_path, self.run_id, finding_dicts)
        else:
            add_findings(self.db_path, self.run_id, finding_dicts)

        risk, risk_class, breakdown = compute_entry_score(
            ordered_results,
            base_similarity=base_sim,
            similarity_weight=self.similarity_weight,
            critical_boost=self.critical_boost,
            high_threshold=self.high_threshold,
            medium_threshold=self.medium_threshold,
        )

        apply_run_score(
            self.db_path,
            self.run_id,
            risk=risk,
            risk_class=risk_class,
            score_breakdown=breakdown,
        )

        with self._state_lock:
            self._final_score = (risk, risk_class, breakdown)

    """
    Collects queued check results until the expected count or stop signal is reached, then persists the final score.
    """
    def run(self) -> None:
        try:
            while True:
                if (
                    self.expected_controls is not None
                    and self._results_count() >= self.expected_controls
                ):
                    break

                try:
                    item = self._queue.get(timeout=self.poll_timeout)
                except Empty:
                    if self._stop_event.is_set() and self._queue.empty():
                        break
                    continue

                if item is _SENTINEL:
                    break

                if isinstance(item, CheckResult):
                    with self._state_lock:
                        self._results_by_control[item.control] = item

            self._drain_remaining_results()
            self._persist_and_score()
        except BaseException as exc:  # noqa: BLE001
            with self._state_lock:
                self._error = exc
        finally:
            self._completed_event.set()