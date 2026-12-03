"""Read-only API endpoint for student email-security awareness survey analytics."""

from fastapi import APIRouter, HTTPException, status
from app.modules.survey_analytics import compute_survey_summary

router = APIRouter()


@router.get("/summary", summary="Get Student Email-Security Awareness Survey Summary")
async def get_survey_summary():
    """Returns aggregated, anonymized statistics from the collected student survey dataset.

    This endpoint serves empirical awareness research data only and is independent
    of the operational email-threat detection engine.
    """
    try:
        return compute_survey_summary()
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
