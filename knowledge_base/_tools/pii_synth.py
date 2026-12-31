#!/usr/bin/env python3
"""Synthetic Greek PII generator and validator (stdlib only).

The rules mirror DESIGN.md section 6.7 exactly, so every value produced here is
recognised by the backend's checksum validators. Values are produced by the
algorithm (seeded RNG), never copied from real people.

Usage:
    python knowledge_base/_tools/pii_synth.py generate [--seed 7316] [--n 5]
    python knowledge_base/_tools/pii_synth.py validate AMKA 01019012345
    python knowledge_base/_tools/pii_synth.py check-kb      # validates values embedded in the KB
"""
from __future__ import annotations

import argparse
import datetime as _dt
import random
import re
import sys
from pathlib import Path

KB_DIR = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- validators
def luhn_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_check_digit(partial: str) -> str:
    for c in "0123456789":
        if luhn_valid(partial + c):
            return c
    raise AssertionError("unreachable")


def amka_valid(value: str) -> bool:
    """11 digits; DDMMYY is a real date under 19YY or 20YY; Luhn over all 11 digits."""
    v = re.sub(r"\D", "", value)
    if len(v) != 11:
        return False
    dd, mm, yy = int(v[0:2]), int(v[2:4]), int(v[4:6])
    ok_date = False
    for century in (1900, 2000):
        try:
            _dt.date(century + yy, mm, dd)
            ok_date = True
        except ValueError:
            pass
    return ok_date and luhn_valid(v)


def afm_check_digit(first8: str) -> str:
    s = sum(int(first8[i]) * 2 ** (8 - i) for i in range(8))
    return str(s % 11 % 10)


def afm_valid(value: str) -> bool:
    """9 digits, not all zeros; (sum d_i * 2^(8-i), i=0..7) mod 11 mod 10 == d_8."""
    v = re.sub(r"\D", "", value)
    if len(v) != 9 or set(v) == {"0"}:
        return False
    return afm_check_digit(v[:8]) == v[8]


IBAN_RE = re.compile(r"GR\d{2}\s?(?:\d{4}\s?){5}\d{3}")


def _iban_mod97(s: str) -> int:
    rearranged = s[4:] + s[:4]
    num = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(num) % 97


def iban_valid(value: str) -> bool:
    v = re.sub(r"\s", "", value).upper()
    if len(v) != 27 or not IBAN_RE.fullmatch(value.upper().strip()) and not IBAN_RE.fullmatch(v):
        return False
    return _iban_mod97(v) == 1


def iban_make(bban23: str) -> str:
    assert len(bban23) == 23 and bban23.isdigit()
    check = 98 - _iban_mod97("GR00" + bban23)
    return f"GR{check:02d}{bban23}"


def iban_format(iban: str) -> str:
    return " ".join(iban[i:i + 4] for i in range(0, len(iban), 4))


STUDENT_ID_RE = re.compile(r"(?:ΠΛ|PL)\d{5}")


def student_id_valid(value: str) -> bool:
    return bool(STUDENT_ID_RE.fullmatch(value))


PHONE_RE = re.compile(r"(?:\+30|0030)?[\s.-]?(?:69\d{8}|2\d{9})")


def phone_valid(value: str) -> bool:
    v = re.sub(r"[\s.-]", "", value)
    v = re.sub(r"^(?:\+30|0030)", "", v)
    return bool(re.fullmatch(r"69\d{8}|2\d{9}", v))


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def email_valid(value: str) -> bool:
    return bool(EMAIL_RE.fullmatch(value))


VALIDATORS = {
    "AMKA": amka_valid,
    "AFM": afm_valid,
    "IBAN": iban_valid,
    "STUDENT_ID": student_id_valid,
    "PHONE": phone_valid,
    "EMAIL": email_valid,
}


# ---------------------------------------------------------------- generators
def gen_amka(rng: random.Random) -> str:
    while True:
        d = _dt.date(1998, 1, 1) + _dt.timedelta(days=rng.randrange(0, 365 * 9))
        partial = d.strftime("%d%m%y") + f"{rng.randrange(0, 10_000):04d}"
        v = partial + luhn_check_digit(partial)
        if amka_valid(v):
            return v


def gen_afm(rng: random.Random) -> str:
    while True:
        first8 = str(rng.randrange(1, 2)) + f"{rng.randrange(0, 10**7):07d}"  # starts with 1 like personal AFMs
        v = first8 + afm_check_digit(first8)
        if afm_valid(v):
            return v


def gen_iban(rng: random.Random) -> str:
    # bank code 999 is not assigned to any Greek bank: clearly fictional.
    bban = "999" + f"{rng.randrange(0, 10**4):04d}" + f"{rng.randrange(0, 10**16):016d}"
    return iban_make(bban)


def gen_student_id(rng: random.Random) -> str:
    return f"ΠΛ{rng.randrange(10000, 100000):05d}"


def generate(seed: int, n: int) -> dict[str, list[str]]:
    rng = random.Random(seed)
    return {
        "AMKA": [gen_amka(rng) for _ in range(n)],
        "AFM": [gen_afm(rng) for _ in range(n)],
        "IBAN": [gen_iban(rng) for _ in range(n)],
        "STUDENT_ID": [gen_student_id(rng) for _ in range(n)],
    }


# ---------------------------------------------------------------- KB check
KB_EXPECTED_VALUES = {
    # values embedded in internal/21_odigies_gdpr_prosopikou.md (synthetic example record)
    "internal/21_odigies_gdpr_prosopikou.md": {
        "AMKA": ["22099837654"],
        "AFM": ["195057908"],
        "IBAN": ["GR6799936657200597263558409"],
        "STUDENT_ID": ["ΠΛ56841"],
    },
}


def check_kb() -> int:
    bad = 0
    for rel, by_type in KB_EXPECTED_VALUES.items():
        path = KB_DIR / rel
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        flat = re.sub(r"\s", "", text)
        for t, values in by_type.items():
            for v in values:
                valid = VALIDATORS[t](v)
                present = re.sub(r"\s", "", v) in flat
                status = "ok" if valid and present else "FAIL"
                if status != "ok":
                    bad += 1
                print(f"{status:4} {rel:48} {t:10} {v:32} valid={valid} present={present}")
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate")
    g.add_argument("--seed", type=int, default=7316)
    g.add_argument("--n", type=int, default=5)
    v = sub.add_parser("validate")
    v.add_argument("type", choices=sorted(VALIDATORS))
    v.add_argument("value")
    sub.add_parser("check-kb")
    args = ap.parse_args(argv)
    if args.cmd == "generate":
        for t, vals in generate(args.seed, args.n).items():
            for val in vals:
                shown = iban_format(val) if t == "IBAN" else val
                print(f"{t:10} {shown:34} valid={VALIDATORS[t](val)}")
        return 0
    if args.cmd == "validate":
        ok = VALIDATORS[args.type](args.value)
        print("valid" if ok else "invalid")
        return 0 if ok else 1
    return check_kb()


if __name__ == "__main__":
    sys.exit(main())
