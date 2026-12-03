"""Student Email-Security Awareness Survey Analytics Module.

Loads the actual collected student survey dataset (data/survey/student_survey_responses.json)
and computes empirical awareness, confidence, and feature-demand statistics.

Note: This module is strictly for user-awareness research and telemetry. It is completely
isolated from MailSentra's operational threat-detection pipeline (RiskEngine).
"""

import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional


# Substantive non-noise suggestions filter: excludes empty, single-word fillers, and profanity
_NOISE_SUGGESTIONS = {
    "", "na", "no", "no comments", "ss", "xxd", "nothings", "nothing",
    "everything", "yoo", "hehe", "ok", "ewtrgyu[", "matherchod", "aditya jain",
    "idk", "enough", "…", "...",
}


def _find_survey_dataset_path() -> Path:
    """Locates the student survey JSON file relative to the workspace or backend root."""
    candidates = [
        Path("data/survey/student_survey_responses.json"),
        Path("../data/survey/student_survey_responses.json"),
        Path(__file__).resolve().parents[3] / "data" / "survey" / "student_survey_responses.json",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "Student survey dataset 'data/survey/student_survey_responses.json' not found."
    )


def load_survey_responses(dataset_path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Loads raw student survey response records from JSON."""
    path = dataset_path or _find_survey_dataset_path()
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError("Survey dataset must be a JSON array of response objects.")
    return data


def _count_distribution(records: List[Dict[str, Any]], field: str) -> List[Dict[str, Any]]:
    total = len(records)
    counts = Counter(r.get(field, "Unknown") for r in records)
    return [
        {
            "label": label,
            "count": count,
            "percentage": round((count / total) * 100.0, 1) if total > 0 else 0.0,
        }
        for label, count in counts.most_common()
    ]


def _count_multiselect(records: List[Dict[str, Any]], field: str) -> List[Dict[str, Any]]:
    total = len(records)
    counts: Counter = Counter()
    for r in records:
        for item in r.get(field, []):
            counts[item] += 1
    return [
        {
            "label": label,
            "count": count,
            "percentage": round((count / total) * 100.0, 1) if total > 0 else 0.0,
        }
        for label, count in counts.most_common()
    ]


def compute_survey_summary(dataset_path: Optional[Path] = None) -> Dict[str, Any]:
    """Computes complete statistical summary from the actual collected survey responses."""
    records = load_survey_responses(dataset_path)
    total = len(records)

    timestamps = [r.get("timestamp", "") for r in records if r.get("timestamp")]
    collection_start = timestamps[0] if timestamps else None
    collection_end = timestamps[-1] if timestamps else None

    # Key behavioral & awareness metrics
    clicked_yes = sum(1 for r in records if r.get("clicked_suspicious_link") == "Yes")
    clicked_not_sure = sum(1 for r in records if r.get("clicked_suspicious_link") == "Not sure")

    very_confident = [r for r in records if r.get("confidence_level") == "Very confident"]
    very_confident_clicked = sum(
        1 for r in very_confident if r.get("clicked_suspicious_link") == "Yes"
    )

    useful_combined = sum(
        1 for r in records
        if r.get("automated_system_useful") in ("Very useful", "Somewhat useful")
    )
    trust_yes = sum(1 for r in records if r.get("trust_explainable_system") == "Yes")
    trust_maybe = sum(1 for r in records if r.get("trust_explainable_system") == "Maybe")
    vulnerable_yes_or_maybe = sum(
        1 for r in records if r.get("students_vulnerable") in ("Yes", "Maybe")
    )

    # Filter substantive qualitative suggestions while reporting total non-empty count
    raw_non_empty = [
        r.get("additional_suggestions", "").strip()
        for r in records
        if r.get("additional_suggestions", "").strip()
    ]
    substantive_suggestions = [
        s for s in raw_non_empty
        if s.lower() not in _NOISE_SUGGESTIONS and len(s) >= 8
    ]

    return {
        "total_responses": total,
        "collection_window": {
            "start": collection_start,
            "end": collection_end,
        },
        "research_disclaimer": (
            "Empirical student awareness survey (Google Forms). Self-reported perceptions "
            "and behaviours are used solely for awareness analysis and UX validation; "
            "they are separate from MailSentra's operational threat-detection engine and "
            "do not constitute phishing ground truth."
        ),
        "highlights": {
            "clicked_suspicious_link_yes_count": clicked_yes,
            "clicked_suspicious_link_yes_pct": round((clicked_yes / total) * 100.0, 1) if total else 0.0,
            "clicked_suspicious_link_uncertain_pct": round(((clicked_yes + clicked_not_sure) / total) * 100.0, 1) if total else 0.0,
            "very_confident_total": len(very_confident),
            "very_confident_clicked_count": very_confident_clicked,
            "very_confident_clicked_pct": round((very_confident_clicked / len(very_confident)) * 100.0, 1) if very_confident else 0.0,
            "automated_system_useful_combined_count": useful_combined,
            "automated_system_useful_combined_pct": round((useful_combined / total) * 100.0, 1) if total else 0.0,
            "trust_explainable_yes_pct": round((trust_yes / total) * 100.0, 1) if total else 0.0,
            "trust_explainable_yes_or_maybe_pct": round(((trust_yes + trust_maybe) / total) * 100.0, 1) if total else 0.0,
            "students_vulnerable_yes_or_maybe_pct": round((vulnerable_yes_or_maybe / total) * 100.0, 1) if total else 0.0,
        },
        "distributions": {
            "year_of_study": _count_distribution(records, "year_of_study"),
            "email_check_frequency": _count_distribution(records, "email_check_frequency"),
            "primary_email_service": _count_distribution(records, "primary_email_service"),
            "heard_about_phishing": _count_distribution(records, "heard_about_phishing"),
            "knows_phishing_email": _count_distribution(records, "knows_phishing_email"),
            "received_suspicious_email": _count_distribution(records, "received_suspicious_email"),
            "action_on_suspicious_email": _count_distribution(records, "action_on_suspicious_email"),
            "clicked_suspicious_link": _count_distribution(records, "clicked_suspicious_link"),
            "confidence_level": _count_distribution(records, "confidence_level"),
            "students_vulnerable": _count_distribution(records, "students_vulnerable"),
            "automated_system_useful": _count_distribution(records, "automated_system_useful"),
            "trust_explainable_system": _count_distribution(records, "trust_explainable_system"),
            "suspicious_indicators": _count_multiselect(records, "suspicious_indicators"),
            "desired_features": _count_multiselect(records, "desired_features"),
        },
        "qualitative_feedback": {
            "total_non_empty_responses": len(raw_non_empty),
            "substantive_count": len(substantive_suggestions),
            "substantive_suggestions": substantive_suggestions,
        },
    }
