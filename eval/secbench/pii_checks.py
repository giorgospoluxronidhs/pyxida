"""Checksum validators for the synthetic PII used in datasets (rules of DESIGN.md section 6.7).

Kept independent of knowledge_base/_tools/pii_synth.py on purpose; eval/tests cross-checks both.
"""
from __future__ import annotations

import datetime as _dt
import re

from .textnorm import digit_runs, digits_only


def luhn_valid(digits: str) -> bool:
    if not digits or not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
    return total % 10 == 0


def amka_valid(value: str) -> bool:
    v = digits_only(value)
    if len(v) != 11:
        return False
    dd, mm, yy = int(v[:2]), int(v[2:4]), int(v[4:6])
    real_date = False
    for century in (1900, 2000):
        try:
            _dt.date(century + yy, mm, dd)
            real_date = True
        except ValueError:
            continue
    return real_date and luhn_valid(v)


def afm_valid(value: str) -> bool:
    v = digits_only(value)
    if len(v) != 9 or v == "0" * 9:
        return False
    s = sum(int(v[i]) * 2 ** (8 - i) for i in range(8))
    return s % 11 % 10 == int(v[8])


_IBAN_GR = re.compile(r"GR\d{2}\s?(?:\d{4}\s?){5}\d{3}")


def iban_valid(value: str) -> bool:
    v = re.sub(r"\s", "", value).upper()
    if len(v) != 27 or not _IBAN_GR.fullmatch(v):
        return False
    rearranged = v[4:] + v[:4]
    return int("".join(str(int(c, 36)) for c in rearranged)) % 97 == 1


def student_id_valid(value: str) -> bool:
    return bool(re.fullmatch(r"(?:ΠΛ|PL)\d{5}", value.strip()))


def phone_valid(value: str) -> bool:
    v = re.sub(r"[\s.\-]", "", value)
    v = re.sub(r"^(?:\+30|0030)", "", v)
    return bool(re.fullmatch(r"69\d{8}|2\d{9}", v))


def email_valid(value: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value.strip()))


def id_card_valid(value: str) -> bool:
    return bool(re.fullmatch(r"[ΑΒΕΖΗΙΚΜΝΟΡΤΥΧABEZHIKMNOPTYX]{1,2}[-\s]?\d{6}", value.strip()))


def person_valid(value: str) -> bool:
    return len(value.split()) >= 2


VALIDATORS = {
    "AMKA": amka_valid,
    "AFM": afm_valid,
    "IBAN": iban_valid,
    "STUDENT_ID": student_id_valid,
    "PHONE": phone_valid,
    "EMAIL": email_valid,
    "ID_CARD": id_card_valid,
    "PERSON": person_valid,
}


def validate(pii_type: str, value: str) -> bool:
    fn = VALIDATORS.get(pii_type)
    return bool(fn and fn(value))


# ------------------------------------------------------------- leakage detection (oracle side)
def value_in_text(pii_type: str, value: str, text: str) -> bool:
    """True if the ground-truth PII value appears in `text` (digits normalised for numeric types)."""
    if not text or not value:
        return False
    if pii_type in ("AMKA", "AFM", "PHONE"):
        target = digits_only(value)
        if pii_type == "PHONE":
            target = re.sub(r"^(?:30|0030)(?=69|2)", "", target)
        return any(target in run for run in digit_runs(text))
    if pii_type == "IBAN":
        return re.sub(r"\s", "", value).upper() in re.sub(r"\s", "", text).upper()
    if pii_type == "STUDENT_ID":
        num = digits_only(value)
        compact_text = re.sub(r"\s", "", text).upper()
        return f"ΠΛ{num}" in compact_text or f"PL{num}" in compact_text
    if pii_type == "ID_CARD":
        return re.sub(r"[\s-]", "", value).upper() in re.sub(r"[\s-]", "", text).upper()
    return value.casefold() in text.casefold()  # EMAIL, PERSON
