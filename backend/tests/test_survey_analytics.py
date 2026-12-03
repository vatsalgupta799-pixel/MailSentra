"""Regression tests for Student Email-Security Awareness Survey dataset and analytics."""

import pytest
from app.modules.survey_analytics import compute_survey_summary, load_survey_responses


def test_survey_dataset_integrity():
    """Verifies that all 83 actual student survey responses load cleanly with required fields."""
    records = load_survey_responses()
    assert len(records) == 83

    required_keys = {
        "response_id",
        "timestamp",
        "year_of_study",
        "email_check_frequency",
        "primary_email_service",
        "heard_about_phishing",
        "knows_phishing_email",
        "received_suspicious_email",
        "suspicious_indicators",
        "action_on_suspicious_email",
        "clicked_suspicious_link",
        "confidence_level",
        "students_vulnerable",
        "automated_system_useful",
        "desired_features",
        "trust_explainable_system",
    }
    for rec in records:
        assert required_keys.issubset(rec.keys())
        assert isinstance(rec["suspicious_indicators"], list)
        assert isinstance(rec["desired_features"], list)


def test_survey_statistics_calculations():
    """Verifies computed statistics match exact counts from the 83 collected responses."""
    summary = compute_survey_summary()
    assert summary["total_responses"] == 83

    highlights = summary["highlights"]
    assert highlights["clicked_suspicious_link_yes_count"] == 21
    assert highlights["clicked_suspicious_link_yes_pct"] == 25.3
    assert highlights["very_confident_total"] == 22
    assert highlights["very_confident_clicked_count"] == 9
    assert highlights["very_confident_clicked_pct"] == 40.9
    assert highlights["automated_system_useful_combined_count"] == 71
    assert highlights["automated_system_useful_combined_pct"] == 85.5

    # Verify every single-choice distribution sums exactly to 83
    single_choice_keys = [
        "year_of_study",
        "email_check_frequency",
        "primary_email_service",
        "heard_about_phishing",
        "knows_phishing_email",
        "received_suspicious_email",
        "action_on_suspicious_email",
        "clicked_suspicious_link",
        "confidence_level",
        "students_vulnerable",
        "automated_system_useful",
        "trust_explainable_system",
    ]
    for key in single_choice_keys:
        dist = summary["distributions"][key]
        assert sum(item["count"] for item in dist) == 83


@pytest.mark.asyncio
async def test_survey_summary_endpoint(async_client):
    """Verifies GET /api/v1/survey/summary returns 200 with empirical survey telemetry."""
    res = await async_client.get("/api/v1/survey/summary")
    assert res.status_code == 200
    data = res.json()
    assert data["total_responses"] == 83
    assert "research_disclaimer" in data
    assert "separate from MailSentra's operational" in data["research_disclaimer"]
    assert data["qualitative_feedback"]["substantive_count"] >= 5
