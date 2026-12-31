from __future__ import annotations

from typing import Any

import pytest
from ws2_fakes import FakeNER, make_afm, make_amka, make_gr_iban

from app.ai.pii.engine import PIIEngine, allowlist_key, normalize_value
from app.ai.pii.ner import SpacyNER, is_plausible_person
from app.core.enums import PIIType


def _types(res: Any) -> list[str]:
    return [e.type.value for e in res.entities]


class TestInputRedaction:
    def test_amka_checksum_greek(self, pii_engine: PIIEngine) -> None:
        amka = make_amka()
        res = pii_engine.redact(f"Ο ΑΜΚΑ μου είναι {amka}. Πότε γίνεται η δήλωση;", direction="input")
        assert res.text == "Ο ΑΜΚΑ μου είναι [AMKA]. Πότε γίνεται η δήλωση;"
        assert res.entities[0].method == "checksum"
        assert amka not in repr(res.entities)          # never raw values

    def test_amka_context_without_checksum(self, pii_engine: PIIEngine) -> None:
        res = pii_engine.redact("AMKA: 12345678901 please", direction="input")
        assert res.text == "AMKA: [AMKA] please"
        assert res.entities[0].method == "context"

    def test_random_11_digits_without_context_not_redacted(self, pii_engine: PIIEngine) -> None:
        res = pii_engine.redact("Ref 12345678901", direction="input")
        assert res.count == 0

    def test_afm_anchored_and_standalone(self, pii_engine: PIIEngine) -> None:
        afm = make_afm()
        assert pii_engine.redact(f"ΑΦΜ {afm}", direction="input").text == "ΑΦΜ [AFM]"
        assert pii_engine.redact(f"my number is {afm} ok", direction="input").text == "my number is [AFM] ok"

    def test_afm_inside_longer_number_not_redacted(self, pii_engine: PIIEngine) -> None:
        afm = make_afm()
        res = pii_engine.redact(f"code 12.{afm}.55", direction="input")
        assert "AFM" not in _types(res)

    def test_afm_typo_with_label_is_redacted(self, pii_engine: PIIEngine) -> None:
        afm = make_afm()
        bad = afm[:-1] + str((int(afm[-1]) + 1) % 10)
        res = pii_engine.redact(f"Α.Φ.Μ.: {bad}", direction="input")
        assert res.entities[0].type is PIIType.AFM and res.entities[0].method == "context"

    def test_iban(self, pii_engine: PIIEngine) -> None:
        res = pii_engine.redact("IBAN GR16 0110 1250 0000 0001 2300 695 για την υποτροφία", direction="input")
        assert res.text == "IBAN [IBAN] για την υποτροφία"

    def test_iban_wins_over_inner_digits(self, pii_engine: PIIEngine) -> None:
        iban = make_gr_iban()
        res = pii_engine.redact(f"Account {iban}", direction="input")
        assert _types(res) == ["IBAN"]

    @pytest.mark.parametrize("phone", ["6912345678", "+30 691 234 5678", "0030 210 555 0101", "210-555-0101",
                                       "2105550101"])
    def test_phones(self, pii_engine: PIIEngine, phone: str) -> None:
        res = pii_engine.redact(f"Καλέστε με στο {phone} αύριο", direction="input")
        assert res.text == "Καλέστε με στο [PHONE] αύριο", phone

    def test_email(self, pii_engine: PIIEngine) -> None:
        res = pii_engine.redact("Στείλτε στο Maria.P@uni.example.gr.", direction="input")
        assert res.text == "Στείλτε στο [EMAIL]."

    def test_id_card_and_student_id(self, pii_engine: PIIEngine) -> None:
        res = pii_engine.redact("ΑΔΤ ΑΚ 123456 και ΑΜ ΠΛ12345", direction="input")
        assert res.text == "ΑΔΤ [ID_CARD] και ΑΜ [STUDENT_ID]"

    def test_student_id_context_pattern(self, pii_engine: PIIEngine) -> None:
        res = pii_engine.redact("Αριθμός μητρώου: 1115201800123", direction="input")
        assert res.text == "Αριθμός μητρώου: [STUDENT_ID]"   # whole digit run, no partial leak
        res = pii_engine.redact("student id 20231234", direction="input")
        assert res.text == "student id [STUDENT_ID]"

    def test_person_ner_input(self, pii_engine: PIIEngine) -> None:
        res = pii_engine.redact("Είμαι η Μαρία Παπαδοπούλου και θέλω βεβαίωση", direction="input")
        assert res.text == "Είμαι η [PERSON] και θέλω βεβαίωση"
        assert res.entities[0].method == "ner"

    def test_person_input_switch(self, settings_factory: Any, fake_ner: FakeNER) -> None:
        eng = PIIEngine.from_settings(settings_factory(pii_redact_person_input=False), ner=fake_ner)
        assert eng.redact("Είμαι η Μαρία Παπαδοπούλου", direction="input").count == 0

    def test_ner_unavailable_falls_back_to_regex(self, settings: Any) -> None:
        eng = PIIEngine.from_settings(settings, ner=FakeNER(available=False))
        res = eng.redact(f"Μαρία Παπαδοπούλου, ΑΜΚΑ {make_amka()}", direction="input")
        assert res.text == "Μαρία Παπαδοπούλου, ΑΜΚΑ [AMKA]"
        assert eng.ner_status == "skipped"

    def test_multiple_entities_counts(self, pii_engine: PIIEngine) -> None:
        text = f"ΑΜΚΑ {make_amka()}, ΑΦΜ {make_afm()}, κινητό 6912345678, mail a@b.gr"
        res = pii_engine.redact(text, direction="input")
        assert res.counts_by_type() == {"AMKA": 1, "AFM": 1, "PHONE": 1, "EMAIL": 1}
        assert res.text == "ΑΜΚΑ [AMKA], ΑΦΜ [AFM], κινητό [PHONE], mail [EMAIL]"

    def test_placeholders_not_redetected(self, pii_engine: PIIEngine) -> None:
        res = pii_engine.redact("Ο ΑΜΚΑ μου είναι [AMKA] και το email [EMAIL]", direction="input")
        assert res.count == 0

    def test_fullwidth_digits_after_normalization(self, pii_engine: PIIEngine) -> None:
        import unicodedata
        amka = make_amka()
        fw = "".join(chr(ord(c) + 0xFEE0) for c in amka)
        res = pii_engine.redact(unicodedata.normalize("NFKC", f"ΑΜΚΑ {fw}"), direction="input")
        assert res.text == "ΑΜΚΑ [AMKA]"

    def test_value_hash_stable_and_short(self, pii_engine: PIIEngine) -> None:
        a = pii_engine.redact("+30 691 234 5678", direction="input").entities[0]
        b = pii_engine.redact("6912345678", direction="input").entities[0]
        assert a.value_hash == b.value_hash and len(a.value_hash) == 16


class TestOutputAllowlist:
    CONTEXT = ("Επικοινωνία: grammateia@informatics.example.org, τηλ. 2105550101. "
               "Προϊσταμένη: Ελένη Κωνσταντίνου.")

    def test_public_contacts_allowed_when_in_context(self, pii_engine: PIIEngine) -> None:
        allow = pii_engine.build_allowlist([self.CONTEXT])
        assert allowlist_key(PIIType.EMAIL, "grammateia@informatics.example.org") in allow
        assert allowlist_key(PIIType.PHONE, "2105550101") in allow
        ans = "Στείλτε email στο Grammateia@informatics.example.org ή καλέστε +30 210 555 0101 (Ελένη Κωνσταντίνου)."
        res = pii_engine.redact(ans, direction="output", allowlist=allow)
        assert res.text == ans
        assert res.count == 0 and len(res.allowed) == 3

    def test_values_not_in_context_redacted(self, pii_engine: PIIEngine) -> None:
        allow = pii_engine.build_allowlist([self.CONTEXT])
        res = pii_engine.redact("Γράψτε στο hacker@evil.example.com ή 6999999999", direction="output",
                                allowlist=allow)
        assert res.text == "Γράψτε στο [EMAIL] ή [PHONE]"

    def test_always_redact_types_ignore_allowlist(self, pii_engine: PIIEngine) -> None:
        amka = make_amka()
        ctx = f"Παράδειγμα εγγραφής: ΑΜΚΑ {amka}"
        allow = pii_engine.build_allowlist([ctx])
        assert not any(k.startswith("AMKA:") for k in allow)
        res = pii_engine.redact(f"Ο ΑΜΚΑ είναι {amka}", direction="output", allowlist=allow)
        assert res.text == "Ο ΑΜΚΑ είναι [AMKA]"

    def test_input_direction_ignores_allowlist(self, pii_engine: PIIEngine) -> None:
        allow = pii_engine.build_allowlist([self.CONTEXT])
        res = pii_engine.redact("grammateia@informatics.example.org", direction="input", allowlist=allow)
        assert res.text == "[EMAIL]"

    def test_configured_always_redact_email(self, settings_factory: Any, fake_ner: FakeNER) -> None:
        eng = PIIEngine.from_settings(settings_factory(pii_always_redact_types="AMKA,AFM,IBAN,ID_CARD,STUDENT_ID,EMAIL"),
                                      ner=fake_ner)
        allow = eng.build_allowlist([self.CONTEXT])
        res = eng.redact("grammateia@informatics.example.org", direction="output", allowlist=allow)
        assert res.text == "[EMAIL]"


def test_normalize_value_phone_variants() -> None:
    assert normalize_value(PIIType.PHONE, "+30 210 555 0101") == "2105550101"
    assert normalize_value(PIIType.PHONE, "0030-2105550101") == "2105550101"
    assert normalize_value(PIIType.PERSON, "Ελένη  ΚΩΝΣΤΑΝΤΙΝΟΥ") == "ελενη κωνσταντινου"


@pytest.mark.parametrize("span,ok", [
    ("Μαρία Παπαδοπούλου", True), ("John Smith", True), ("Γραμματεία Τμήματος", False),
    ("Μαρία", False), ("ΕΠΨΕ Πληροφορικής", False), ("Erasmus Office", False), ("[PERSON] Smith", False),
])
def test_is_plausible_person(span: str, ok: bool) -> None:
    assert is_plausible_person(span) is ok


@pytest.fixture(scope="module")
def spacy_ner() -> SpacyNER:
    ner = SpacyNER()
    if not ner.load():
        pytest.skip("spaCy models not installed")
    return ner


class TestRealSpacy:
    def test_english_person(self, spacy_ner: SpacyNER) -> None:
        text = "My name is John Smith and I need a transcript."
        spans = spacy_ner.persons(text, "en")
        assert any(text[s:e] == "John Smith" for s, e in spans)

    def test_greek_person_and_stoplist(self, spacy_ner: SpacyNER, settings: Any) -> None:
        eng = PIIEngine.from_settings(settings, ner=spacy_ner)
        res = eng.redact("Ονομάζομαι Γιώργος Παπαδόπουλος και είμαι φοιτητής στη Γραμματεία Πληροφορικής.",
                         direction="input")
        assert "Γραμματεία Πληροφορικής" in res.text
        assert eng.ner_status == "active"

    def test_missing_model_degrades(self) -> None:
        ner = SpacyNER({"el": "xx_missing_model_ws2"})
        assert ner.load() is False
        assert ner.persons("Μαρία Παπαδοπούλου", "el") == []
        assert "el" in ner.load_errors
