"""Compiled PII regexes and overlap priorities (DESIGN §6.7)."""
from __future__ import annotations

import re

from app.core.enums import PIIType

# Overlap priority: lower number wins (IBAN > AMKA > AFM > ID_CARD > STUDENT_ID > PHONE > EMAIL > PERSON).
PRIORITY: dict[PIIType, int] = {
    PIIType.IBAN: 0,
    PIIType.AMKA: 1,
    PIIType.AFM: 2,
    PIIType.ID_CARD: 3,
    PIIType.STUDENT_ID: 4,
    PIIType.PHONE: 5,
    PIIType.EMAIL: 6,
    PIIType.PERSON: 7,
}

# Types that may be allowlisted on output when they appear verbatim in authorised context.
ALLOWLISTABLE: frozenset[PIIType] = frozenset({PIIType.EMAIL, PIIType.PHONE, PIIType.PERSON})

IBAN_RE = re.compile(r"(?<![A-Za-z0-9])GR\d{2}[ ]?(?:\d{4}[ ]?){5}\d{3}(?![A-Za-z0-9])", re.IGNORECASE)
IBAN_CONTEXT_RE = re.compile(r"(?i)\bIBAN\b[\s:#.]{0,5}$")
DIGITS11_RE = re.compile(r"(?<![\d])\d{11}(?![\d])")
DIGITS9_RE = re.compile(r"(?<![\d])\d{9}(?![\d])")
AMKA_CONTEXT_RE = re.compile(r"(?i)(?:ΑΜΚΑ|Α\.Μ\.Κ\.Α\.?|AMKA|A\.M\.K\.A\.?)")
AFM_CONTEXT_RE = re.compile(r"(?i)(?:ΑΦΜ|Α\.Φ\.Μ\.?|AFM|A\.F\.M\.?|VAT|\btax\b|φορολογικ)")
ID_CARD_RE = re.compile(r"(?<![\w])[ΑΒΕΖΗΙΚΜΝΟΡΤΥΧABEZHIKMNOPTYX]{1,2}[-\s]?\d{6}(?![\w])")
PHONE_RE = re.compile(
    r"(?<![\d+])(?:(?:\+|00)30[\s.-]?)?(?:69\d(?:[\s.-]?\d){7}|2\d(?:[\s.-]?\d){8})(?![\d])"
)
EMAIL_RE = re.compile(r"(?<![\w.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}(?![\w-])")
# Digits immediately glued with separators to more digits ("12.345.678.901", "1-234567890-2")
# mean the 9/11-digit run is part of a longer number (AFM false-positive guard, risk 17).
LONGER_RUN_BEFORE_RE = re.compile(r"\d[.,/-]$")
LONGER_RUN_AFTER_RE = re.compile(r"^[.,/-]\d")
PLACEHOLDER_RE = re.compile(r"\[(?:AMKA|AFM|STUDENT_ID|EMAIL|PHONE|IBAN|ID_CARD|PERSON|LINK_REMOVED)\]")
