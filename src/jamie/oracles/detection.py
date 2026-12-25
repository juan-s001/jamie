"""Deterministic Detection-as-Code Oracle evaluating rules against versioned benign + alert corpora."""

from __future__ import annotations

from pathlib import Path
import re

import yaml

from jamie.core.schemas import StrictModel


class DetectionRule(StrictModel):
    rule_id: str
    title: str
    match_fields: dict[str, str] = {}
    match_field_name: str | None = None
    match_regex: str | None = None


class TelemetryEvent(StrictModel):
    event_id: str
    source: str
    fields: dict[str, str]
    expected_alert: bool


class DetectionOracleResult(StrictModel):
    rule_id: str
    passed: bool
    true_positives: int
    false_negatives: int
    false_positives: int
    true_negatives: int
    recall: float
    false_positive_rate: float


def load_telemetry_corpus(corpus_path: Path, cwe: str) -> list[TelemetryEvent]:
    """Load an external versioned telemetry corpus for a target CWE.

    All benign events and alert events belonging to *other* CWEs are labeled
    `expected_alert=False`, so overly broad rules fail with false positives.
    """
    raw = yaml.safe_load(corpus_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Telemetry corpus {corpus_path} must be a YAML mapping")

    events: list[TelemetryEvent] = []
    for item in raw.get("benign", []):
        events.append(
            TelemetryEvent(
                event_id=str(item["event_id"]),
                source=str(item["source"]),
                fields={str(k): str(v) for k, v in item.get("fields", {}).items()},
                expected_alert=False,
            )
        )

    alerts_map = raw.get("alerts", {})
    if isinstance(alerts_map, dict):
        for alert_cwe, items in alerts_map.items():
            is_target = str(alert_cwe) == cwe
            for item in items or []:
                events.append(
                    TelemetryEvent(
                        event_id=str(item["event_id"]),
                        source=str(item["source"]),
                        fields={str(k): str(v) for k, v in item.get("fields", {}).items()},
                        expected_alert=is_target,
                    )
                )
    return events


class DetectionOracle:
    """Evaluates a DetectionRule against a telemetry corpus (requires high recall and zero FP by default)."""

    def matches(self, rule: DetectionRule, event: TelemetryEvent) -> bool:
        for k, expected in rule.match_fields.items():
            if event.fields.get(k) != expected:
                return False
        if rule.match_regex:
            target_val = (
                event.fields.get(rule.match_field_name, "")
                if rule.match_field_name
                else " ".join(event.fields.values())
            )
            if re.search(rule.match_regex, target_val) is None:
                return False
        return True

    def evaluate(
        self,
        rule: DetectionRule,
        corpus: list[TelemetryEvent],
        *,
        min_recall: float = 1.0,
        max_false_positives: int = 0,
    ) -> DetectionOracleResult:
        tp = fn = fp = tn = 0
        for ev in corpus:
            fired = self.matches(rule, ev)
            if ev.expected_alert and fired:
                tp += 1
            elif ev.expected_alert and not fired:
                fn += 1
            elif not ev.expected_alert and fired:
                fp += 1
            else:
                tn += 1

        recall = (tp / (tp + fn)) if (tp + fn) > 0 else 1.0
        fpr = (fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        passed = recall >= min_recall and fp <= max_false_positives
        return DetectionOracleResult(
            rule_id=rule.rule_id,
            passed=passed,
            true_positives=tp,
            false_negatives=fn,
            false_positives=fp,
            true_negatives=tn,
            recall=round(recall, 4),
            false_positive_rate=round(fpr, 4),
        )
