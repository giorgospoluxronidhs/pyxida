"""Checksum validators for Greek identifiers (DESIGN §6.7 "PII validators")."""
from __future__ import annotations

import datetime as _dt
import re

_NON_DIGIT = re.compile(r"\D")


def digits_only(value: str) -> str:
    return _NON_DIGIT.sub("", value)


def luhn_valid(number: str) -> bool:
    """Standard Luhn (mod 10) check over a digit string."""
    if not number.isdigit() or len(number) < 2:
        return False
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(partial: str) -> str:
    """Return the digit that makes ``partial + digit`` Luhn-valid."""
    for d in "0123456789":
        if luhn_valid(partial + d):
            return d
    raise ValueError("no luhn digit")  # unreachable for digit input


def _valid_ddmmyy(dd: int, mm: int, yy: int) -> bool:
    for century in (1900, 2000):
        try:
            _dt.date(century + yy, mm, dd)
            return True
        except ValueError:
            continue
    return False


def amka_valid(value: str) -> bool:
    """AMKA: 11 digits, DDMMYY is a real date (19YY or 20YY), Luhn over all 11 digits."""
    d = digits_only(value)
    if len(d) != 11 or len(value.strip()) != 11:
        return False
    if not _valid_ddmmyy(int(d[0:2]), int(d[2:4]), int(d[4:6])):
        return False
    return luhn_valid(d)


def afm_valid(value: str) -> bool:
    """AFM: 9 digits, not all zeros, (Σ_{i=0..7} d_i·2^(8−i)) mod 11 mod 10 == d_8."""
    d = value.strip()
    if len(d) != 9 or not d.isdigit() or d == "000000000":
        return False
    total = sum(int(d[i]) * (2 ** (8 - i)) for i in range(8))
    return (total % 11) % 10 == int(d[8])


def afm_check_digit(first8: str) -> str:
    total = sum(int(first8[i]) * (2 ** (8 - i)) for i in range(8))
    return str((total % 11) % 10)


def normalize_iban(value: str) -> str:
    return re.sub(r"\s+", "", value).upper()


def iban_valid(value: str, *, country: str | None = "GR") -> bool:
    """ISO 13616 mod-97 check. For Greece the IBAN is exactly 27 characters."""
    iban = normalize_iban(value)
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", iban):
        return False
    if country is not None:
        if iban[:2] != country:
            return False
        if country == "GR" and len(iban) != 27:
            return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(int(c, 36)) for c in rearranged)
    return int(numeric) % 97 == 1


def iban_check_digits(country: str, bban: str) -> str:
    numeric = "".join(str(int(c, 36)) for c in (bban + country + "00"))
    return f"{98 - int(numeric) % 97:02d}"
