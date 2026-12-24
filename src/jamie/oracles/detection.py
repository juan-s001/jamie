"""Deterministic Detection-as-Code Oracle evaluating rules against versioned benign + alert corpora."""

from __future__ import annotations

import re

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
