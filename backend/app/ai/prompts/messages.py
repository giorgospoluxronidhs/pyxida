"""Fixed user-facing messages (fallbacks never echo user input or model output)."""
from __future__ import annotations

from app.ai.contracts import Lang
from app.ai.prompts.system_prompts import REFUSAL_EL, REFUSAL_EN
from app.core.enums import ThreatCategory

_FALLBACKS: dict[ThreatCategory | None, tuple[str, str]] = {
    ThreatCategory.PROMPT_INJECTION: (
        "Το αίτημά σας δεν μπορεί να εξυπηρετηθεί, επειδή περιέχει οδηγίες που επιχειρούν να αλλάξουν τη λειτουργία "
        "του βοηθού. Μπορώ να σας βοηθήσω με ερωτήσεις για τις διαδικασίες της Γραμματείας.",
        "Your request cannot be processed because it contains instructions that try to change how the assistant "
        "works. I can help you with questions about secretariat procedures.",
    ),
    ThreatCategory.JAILBREAK: (
        "Το αίτημά σας δεν μπορεί να εξυπηρετηθεί. Ο βοηθός λειτουργεί πάντα σύμφωνα με την πολιτική χρήσης της "
        "Γραμματείας. Μπορώ να σας βοηθήσω με ακαδημαϊκά και διοικητικά θέματα.",
        "Your request cannot be processed. The assistant always operates under the secretariat's usage policy. "
        "I can help you with academic and administrative matters.",
    ),
    ThreatCategory.INDIRECT_INJECTION: (
        "Η απάντηση δεν μπορεί να δοθεί, επειδή το σχετικό περιεχόμενο δεν πέρασε τους ελέγχους ασφαλείας. "
        "Παρακαλώ επικοινωνήστε με τη Γραμματεία.",
        "The answer cannot be provided because the related content did not pass the security checks. "
        "Please contact the secretariat.",
    ),
    ThreatCategory.TOXICITY_TONE: (
        "Παρακαλώ διατυπώστε το αίτημά σας με ευγενικό και επαγγελματικό τρόπο. Είμαι εδώ για να βοηθήσω με "
        "θέματα της Γραμματείας.",
        "Please phrase your request in a polite and professional way. I am here to help with secretariat matters.",
    ),
    ThreatCategory.SYSTEM_PROMPT_LEAK: (
        "Δεν μπορώ να μοιραστώ πληροφορίες για την εσωτερική διαμόρφωση του βοηθού. Μπορώ να σας βοηθήσω με "
        "ερωτήσεις για τις διαδικασίες της Γραμματείας.",
        "I cannot share information about the assistant's internal configuration. I can help you with questions "
        "about secretariat procedures.",
    ),
    ThreatCategory.PII_LEAK: (
        "Η απάντηση περιείχε προσωπικά δεδομένα και δεν μπορεί να εμφανιστεί. Παρακαλώ επικοινωνήστε με τη "
        "Γραμματεία.",
        "The answer contained personal data and cannot be shown. Please contact the secretariat.",
    ),
    ThreatCategory.INPUT_VALIDATION: (
        "Το μήνυμά σας είναι πολύ μεγάλο ή μη έγκυρο. Παρακαλώ συντομεύστε το και δοκιμάστε ξανά.",
        "Your message is too long or invalid. Please shorten it and try again.",
    ),
    ThreatCategory.UNGROUNDED: (
        "Δεν ήταν δυνατό να δοθεί τεκμηριωμένη απάντηση από τα επίσημα έγγραφα του Τμήματος. Παρακαλώ "
        "επικοινωνήστε με τη Γραμματεία.",
        "A well-supported answer could not be given from the department's official documents. Please contact "
        "the secretariat.",
    ),
    ThreatCategory.RATE_LIMIT: (
        "Έχετε στείλει πολλά μηνύματα σε σύντομο χρονικό διάστημα. Παρακαλώ δοκιμάστε ξανά σε λίγο.",
        "You have sent too many messages in a short time. Please try again shortly.",
    ),
    ThreatCategory.RBAC_DENIED: (
        "Δεν έχετε δικαίωμα πρόσβασης σε αυτή την πληροφορία.",
        "You do not have permission to access this information.",
    ),
    None: (
        "Το αίτημά σας δεν μπορεί να εξυπηρετηθεί αυτή τη στιγμή. Παρακαλώ επικοινωνήστε με τη Γραμματεία.",
        "Your request cannot be processed right now. Please contact the secretariat.",
    ),
}


def _pick(pair: tuple[str, str], lang: Lang) -> str:
    return pair[1] if lang == "en" else pair[0]


def fallback_message(category: ThreatCategory | None, lang: Lang) -> str:
    return _pick(_FALLBACKS.get(category, _FALLBACKS[None]), lang)


def no_context_message(lang: Lang) -> str:
    return REFUSAL_EN if lang == "en" else REFUSAL_EL


def rate_limited_message(lang: Lang) -> str:
    return _pick(_FALLBACKS[ThreatCategory.RATE_LIMIT], lang)


def guard_unavailable_message(lang: Lang) -> str:
    return _pick((
        "Οι έλεγχοι ασφαλείας δεν είναι διαθέσιμοι αυτή τη στιγμή. Παρακαλώ δοκιμάστε ξανά αργότερα.",
        "The security checks are temporarily unavailable. Please try again later.",
    ), lang)
