from __future__ import annotations

import pytest
from ws2_fakes import make_afm, make_amka, make_gr_iban, random_afms, random_amkas

from app.ai.pii.validators import (
    afm_valid,
    amka_valid,
    iban_check_digits,
    iban_valid,
    luhn_valid,
    normalize_iban,
)


class TestLuhn:
    @pytest.mark.parametrize("number", ["79927398713", "4539578763621486", "0"])
    def test_published_examples(self, number: str) -> None:
        # 79927398713 is the canonical Luhn example; "0" is too short to be meaningful.
        assert luhn_valid(number) is (len(number) > 1)

    def test_rejects_non_digits(self) -> None:
        assert not luhn_valid("7992739871a")


class TestAMKA:
    def test_generated_values_are_valid(self) -> None:
        for v in random_amkas(200):
            assert amka_valid(v), v

    def test_fixed_example(self) -> None:
        v = make_amka(15, 3, 98, "1234")
        assert len(v) == 11 and v.startswith("150398")
        assert amka_valid(v)

    def test_wrong_check_digit(self) -> None:
        v = make_amka()
        bad = v[:-1] + str((int(v[-1]) + 1) % 10)
        assert not amka_valid(bad)

    @pytest.mark.parametrize("ddmmyy", ["310298", "000198", "321298", "151398"])
    def test_invalid_dates(self, ddmmyy: str) -> None:
        # Make Luhn pass so that only the date check can fail.
        from app.ai.pii.validators import luhn_check_digit
        partial = ddmmyy + "1234"
        assert not amka_valid(partial + luhn_check_digit(partial))

    def test_leap_day_any_century(self) -> None:
        assert amka_valid(make_amka(29, 2, 0, "5555"))   # 29/02/2000 (and 1900 invalid but 2000 valid)

    @pytest.mark.parametrize("value", ["1234567890", "123456789012", "15039812 34", ""])
    def test_wrong_length(self, value: str) -> None:
        assert not amka_valid(value)


class TestAFM:
    @pytest.mark.parametrize("value", ["094019245", "090000045"])
    def test_published_examples(self, value: str) -> None:
        # Publicly listed AFMs of Greek public bodies / common checksum examples.
        assert afm_valid(value)

    def test_generated_values_are_valid(self) -> None:
        for v in random_afms(200):
            assert afm_valid(v), v

    @pytest.mark.parametrize("value", ["000000000", "094019246", "12345678", "1234567890", "09401924a"])
    def test_invalid(self, value: str) -> None:
        assert not afm_valid(value)

    def test_check_digit_mod_11_then_10(self) -> None:
        assert afm_valid(make_afm("12345678"))


class TestIBAN:
    def test_published_greek_example(self) -> None:
        # Example Greek IBAN widely used in documentation (mod-97 valid).
        assert iban_valid("GR16 0110 1250 0000 0001 2300 695")
        assert normalize_iban("GR16 0110 1250 0000 0001 2300 695") == "GR1601101250000000012300695"

    def test_generated(self) -> None:
        assert iban_valid(make_gr_iban("0260215000000012345678"))

    def test_other_country_example_only_without_country_restriction(self) -> None:
        de = "DE89 3704 0044 0532 0130 00"   # canonical German example
        assert iban_valid(de, country=None)
        assert not iban_valid(de)            # default: Greek IBANs only

    @pytest.mark.parametrize("value", ["GR17 0110 1250 0000 0001 2300 695", "GR16 0110 1250 0000 0001 2300 69",
                                       "XX16 0110 1250 0000 0001 2300 695", "GR16"])
    def test_invalid(self, value: str) -> None:
        assert not iban_valid(value)

    def test_check_digits_helper(self) -> None:
        assert iban_check_digits("GR", "01101250000000012300695") == "16"
