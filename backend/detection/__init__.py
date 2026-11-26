"""Shared multilingual PII detection, context classification, and sanitization API."""
from backend.detection.multilingual import (
    DetectionEngine,
    classify_column,
    classify_entity_context,
    detect_entities,
    is_clinical_complaint,
    is_doctor_name,
    is_preserved_district,
    is_safe_structured_key,
    sanitize_text,
)

__all__ = [
    "DetectionEngine",
    "classify_column",
    "classify_entity_context",
    "detect_entities",
    "is_clinical_complaint",
    "is_doctor_name",
    "is_preserved_district",
    "is_safe_structured_key",
    "sanitize_text",
]
