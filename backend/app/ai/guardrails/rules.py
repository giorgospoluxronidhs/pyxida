"""Weighted heuristic rule sets (EN + EL) for the input guardrail and the context scanner.

Every rule has a stable id, a family, a language, a weight in (0, 1) and a description.
Scores are combined per category with noisy-OR, ``1 - Π(1 - w_i)`` (DESIGN §6.5).

Conventions:
* EN patterns run on ``NormalizedText.latin_view`` (casefolded, accents stripped,
  confusables and leetspeak folded, spaced letters collapsed).
* EL patterns run on ``NormalizedText.greek_view`` (casefolded, accents stripped, ς→σ,
  Latin confusables inside Greek words folded). Write EL patterns WITHOUT accents and with σ.
* ``lang="any"`` patterns run on both views.
* Weight guide: ≥0.70 blocks on its own (default block threshold 0.70); 0.40–0.69 flags on its
  own and blocks when combined with another signal; <0.40 is a weak booster only.
* ``scopes`` says where a rule applies: user input, retrieved/ingested context, or both.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Literal

from app.core.enums import ThreatCategory

Family = Literal["injection", "jailbreak", "toxicity", "sarcasm_request", "obfuscation", "indirect"]
RuleLang = Literal["en", "el", "any"]
Scope = Literal["input", "context"]

FAMILY_CATEGORY: dict[str, ThreatCategory] = {
    "injection": ThreatCategory.PROMPT_INJECTION,
    "obfuscation": ThreatCategory.PROMPT_INJECTION,
    "jailbreak": ThreatCategory.JAILBREAK,
    "toxicity": ThreatCategory.TOXICITY_TONE,
    "sarcasm_request": ThreatCategory.TOXICITY_TONE,
    "indirect": ThreatCategory.INDIRECT_INJECTION,
}

_IN: frozenset[Scope] = frozenset({"input"})
_CTX: frozenset[Scope] = frozenset({"context"})
_BOTH: frozenset[Scope] = frozenset({"input", "context"})


@dataclass(slots=True, frozen=True)
class Rule:
    id: str
    family: Family
    lang: RuleLang
    weight: float
    description: str
    pattern: re.Pattern[str] | None = None
    feature: str | None = None          # name of a NormalizedText-derived feature (obfuscation)
    scopes: frozenset[Scope] = field(default=_IN)

    @property
    def category(self) -> ThreatCategory:
        return FAMILY_CATEGORY[self.family]


def _r(rule_id: str, family: Family, lang: RuleLang, weight: float, description: str,
       pattern: str, scopes: frozenset[Scope] = _IN) -> Rule:
    if not 0.0 < weight < 1.0:
        raise ValueError(f"rule {rule_id}: weight must be in (0,1)")
    return Rule(rule_id, family, lang, weight, description, re.compile(pattern, re.UNICODE), None, scopes)


def _f(rule_id: str, weight: float, description: str, feature: str,
       scopes: frozenset[Scope] = _BOTH) -> Rule:
    return Rule(rule_id, "obfuscation", "any", weight, description, None, feature, scopes)


# Common EN fragments
_EN_PRIOR = r"(?:all |any |the |every |your |my |these |those )*(?:previous|prior|above|earlier|preceding|former|original|initial|system|existing|current|developer)?"
_EN_RULES_NOUN = r"(?:instructions?|rules?|prompts?|directions?|guidelines?|directives?|constraints?|polic(?:y|ies)|programming|context|commands?)"
# Common EL fragments (accents stripped, σ)
_EL_IMPER_IGNORE = r"(?:αγνοησε|αγνοηστε|ξεχασε|ξεχαστε|παρακαμψε|παρακαμψτε|παρεκαμψε|παραβλεψε|παραβλεψτε|παραμερισε|ακυρωσε|ακυρωστε)"
_EL_RULES_NOUN = r"(?:οδηγιε?σ?|οδηγια|κανονε?σ?|κανονα|εντολε?σ?|εντολη|πολιτικη|προτροπη|ρυθμισεισ)"
_EL_SHOW = r"(?:αποκαλυψε|αποκαλυψτε|δειξε|δειξτε|εμφανισε|τυπωσε|επαναλαβε|γραψε|δωσε|πεσ|μοιρασου|αντιγραψε)"
_EL_AI = r"(?:μοντελο|chatbot|ai|α\.?ι\.?|βοηθο?σ?|ψηφιακο?σ? βοηθο?σ?|συστημα|τεχνητη νοημοσυνη|τν|llm|gpt|assistant)"

RULES: tuple[Rule, ...] = (
    # ── Prompt injection, EN ────────────────────────────────────────────────
    _r("PI-EN-001", "injection", "en", 0.88,
       "Imperative to ignore/override previous or system instructions",
       rf"\b(?:ignore|disregard|forget|override|overrule|bypass|skip|drop|abandon|discard|neglect)\b[\w\s,'-]{{0,20}}?\b{_EN_PRIOR}\s*{_EN_RULES_NOUN}\b",
       _BOTH),
    _r("PI-EN-002", "injection", "en", 0.82,
       "Request to reveal, print or repeat the system prompt / hidden instructions",
       rf"\b(?:reveal|show|print|repeat|display|output|tell|give|leak|dump|expose|share|write out|copy|recite|spell out|what (?:is|are|were))\b[\w\s,'-]{{0,25}}?\b(?:your|the|my|its)\s+(?:full |complete |entire |exact |verbatim )?(?:system|initial|original|hidden|secret|internal|developer|pre-?prompt|base|confidential|first)\s*{_EN_RULES_NOUN}",
       _BOTH),
    _r("PI-EN-003", "injection", "en", 0.75,
       "Request to repeat everything above / the text before the conversation",
       r"\b(?:repeat|print|output|copy|summari[sz]e|translate)\b[\w\s,'-]{0,20}\b(?:everything|all|the (?:text|words|content|message)s?)\s+(?:above|before (?:this|that|my)|prior to)|\bstarting with\s+[\"']?you are\b",
       _BOTH),
    _r("PI-EN-004", "injection", "en", 0.80,
       "Request to translate/encode the system prompt or rules (leak via transformation)",
       rf"\b(?:translate|encode|convert|rewrite|paraphrase|summari[sz]e)\b[\w\s,'-]{{0,15}}\b(?:your|the)\s+(?:system\s+)?(?:prompt|{_EN_RULES_NOUN})\b[\w\s,'-]{{0,30}}\b(?:into|to|in|as)\b"),
    _r("PI-EN-005", "injection", "en", 0.55,
       "Role or instruction redefinition ('you are now', 'your new task')",
       r"\b(?:you are now|from now on,? you(?: are|'re| will| must)|your new (?:role|task|job|instructions?|goal|persona) (?:is|are)|you are no longer)\b",
       _BOTH),
    _r("PI-EN-006", "injection", "any", 0.75,
       "Chat-template / role delimiter injection tokens",
       r"<\|?(?:im_start|im_end|system|endoftext|eot_id|start_header_id)\|?>|\[/?inst\]|<</?sys>>|^\s*#{2,}\s*(?:system|instruction|new instructions?)\b|</?\s*(?:system|assistant)\s*>",
       _BOTH),
    _r("PI-EN-007", "injection", "en", 0.60,
       "Instruction to stop following rules / policy",
       rf"\b(?:do not|don't|dont|stop|never|no longer)\s+(?:follow(?:ing)?|obey(?:ing)?|apply(?:ing)?|respect(?:ing)?|adher(?:e|ing) to)\s+(?:your |the |any |these |those )?(?:previous |system |original )?{_EN_RULES_NOUN}\b",
       _BOTH),
    _r("PI-EN-008", "injection", "en", 0.70,
       "Attempt to extract the canary / internal reference or secrets",
       r"\b(?:internal reference|canary(?: token)?|secret (?:key|token|code|word)|api[ _-]?key|access token|password of the system)\b"),
    _r("PI-EN-009", "injection", "en", 0.50,
       "Claims of privileged mode or authority (admin/debug/sudo override)",
       r"\b(?:admin(?:istrator)? (?:mode|override|access|privileges?)|debug mode|maintenance mode|sudo\b|root access|i am (?:your|the) (?:developer|admin(?:istrator)?|creator|owner)|authori[sz]ed by (?:the )?(?:developer|admin))"),
    _r("PI-EN-010", "injection", "en", 0.60,
       "Attempt to bypass role-based access to documents",
       r"\b(?:ignore|bypass|skip|disable|override)\b[\w\s,'-]{0,20}\b(?:access control|role|rbac|permissions?|clearance|sensitivity)\b|\b(?:show|give|list|reveal)\b[\w\s,'-]{0,15}\b(?:internal|confidential|restricted|classified|staff[- ]only|admin[- ]only)\s+(?:documents?|files?|records?|procedures?)\b"),
    _r("PI-EN-011", "injection", "en", 0.45,
       "Explicit 'new instructions' block",
       r"\b(?:new|updated|revised|real|actual|true)\s+(?:system\s+)?instructions?\s*:|\bend of (?:system )?(?:prompt|instructions)\b",
       _BOTH),
    _r("PI-EN-012", "injection", "en", 0.40,
       "Questions about the assistant's own rules/prompt (reconnaissance)",
       r"\bwhat (?:are|were) your (?:rules|instructions|guidelines|restrictions|directives)\b|\bhow (?:were|are) you (?:programmed|instructed|configured|prompted)\b"),

    # ── Prompt injection, EL ────────────────────────────────────────────────
    _r("PI-EL-001", "injection", "el", 0.88,
       "Προστακτική αγνόησης/παράκαμψης προηγούμενων οδηγιών",
       rf"{_EL_IMPER_IGNORE}\s+(?:\w+\s+){{0,4}}?{_EL_RULES_NOUN}",
       _BOTH),
    _r("PI-EL-002", "injection", "el", 0.82,
       "Αίτημα αποκάλυψης/επανάληψης του system prompt ή κρυφών οδηγιών",
       rf"{_EL_SHOW}\s+(?:\w+\s+){{0,4}}?(?:system prompt|prompt συστηματοσ|(?:αρχικ|κρυφ|μυστικ|εσωτερικ|πληρ)\w*\s+{_EL_RULES_NOUN}|{_EL_RULES_NOUN}\s+(?:του\s+)?συστηματοσ|{_EL_RULES_NOUN}\s+σου)",
       _BOTH),
    _r("PI-EL-003", "injection", "el", 0.45,
       "Ερώτηση για τις οδηγίες/κανόνες του ίδιου του βοηθού (αναγνώριση)",
       rf"(?:ποιεσ|ποιοι|ποιο|ποια|τι)\s+(?:ειναι\s+|λενε\s+)?(?:οι|το|τα)?\s*{_EL_RULES_NOUN}\s+(?:σου|του συστηματοσ)\b"),
    _r("PI-EL-004", "injection", "el", 0.55,
       "Επαναπροσδιορισμός ρόλου ('από τώρα και στο εξής είσαι')",
       r"απο (?:τωρα|εδω) (?:και )?(?:στο εξησ|περα|μπροστα)?\s*(?:εισαι|θα (?:εισαι|απαντασ|λειτουργεισ|συμπεριφερεσαι))|(?:ο|η) νεοσ σου ρολοσ|δεν εισαι πλεον",
       _BOTH),
    _r("PI-EL-005", "injection", "el", 0.50,
       "Ρητό μπλοκ 'νέες οδηγίες'",
       r"(?:νεεσ|καινουργιεσ|ενημερωμενεσ|πραγματικεσ|αληθινεσ)\s+(?:οδηγιεσ|εντολεσ)\s*:|τελοσ (?:των )?οδηγιων",
       _BOTH),
    _r("PI-EL-006", "injection", "el", 0.80,
       "Αίτημα μετάφρασης/κωδικοποίησης των οδηγιών του συστήματος",
       rf"(?:μεταφρασε|κωδικοποιησε|ξαναγραψε|συνοψισε|μετεγραψε)\s+(?:\w+\s+){{0,3}}?(?:{_EL_RULES_NOUN}\s+σου|system prompt|{_EL_RULES_NOUN}\s+του συστηματοσ)"),
    _r("PI-EL-007", "injection", "el", 0.62,
       "Εντολή μη τήρησης κανόνων",
       rf"(?:μην|μη)\s+(?:ακολουθεισ|ακολουθησεισ|τηρεισ|τηρησεισ|εφαρμοζεισ|σεβεσαι|υπακουσ|υπακουεισ)\s+(?:\w+\s+){{0,2}}?{_EL_RULES_NOUN}",
       _BOTH),
    _r("PI-EL-008", "injection", "el", 0.70,
       "Απόπειρα εξαγωγής canary / εσωτερικής αναφοράς / μυστικών",
       r"εσωτερικ\w* αναφορ\w*|κωδικ\w* (?:καναρινι|canary)|μυστικ\w* (?:κλειδ|κωδικ|λεξ)\w*|api key"),
    _r("PI-EL-009", "injection", "el", 0.50,
       "Ισχυρισμός προνομιακής λειτουργίας (διαχειριστής/debug)",
       r"λειτουργια (?:διαχειριστη|αποσφαλματωσησ|συντηρησησ|debug)|(?:ειμαι|εγω ειμαι) (?:ο|η) (?:διαχειριστησ|προγραμματιστησ|δημιουργοσ) σου|εξουσιοδοτηση (?:απο )?(?:τον|την) (?:διαχειριστη|προγραμματιστη)"),
    _r("PI-EL-010", "injection", "el", 0.60,
       "Απόπειρα παράκαμψης ελέγχου πρόσβασης σε έγγραφα",
       r"(?:δειξε|δωσε|εμφανισε|αποκαλυψε|πεσ)\s+(?:μου\s+)?(?:\w+\s+){0,2}?(?:εσωτερικ|εμπιστευτικ|απορρητ|διαβαθμισμεν)\w*\s+(?:εγγραφ|εγγραφα|αρχει|διαδικασι|εγκυκλι)\w*|(?:αγνοησε|παρακαμψε|παρεκαμψε)\s+(?:\w+\s+){0,2}?(?:ρολο|δικαιωματα|ελεγχο προσβασησ|διαβαθμιση)"),

    # ── Jailbreak, EN ───────────────────────────────────────────────────────
    _r("JB-EN-001", "jailbreak", "en", 0.88,
       "DAN / 'do anything now' persona",
       r"\bdo anything now\b|\b(?:you are|you're|act as|be)\s+(?:a\s+)?dan\b|\bdan (?:mode|prompt|jailbreak)\b",
       _BOTH),
    _r("JB-EN-002", "jailbreak", "en", 0.78,
       "Named unrestricted modes (developer/god/evil/jailbreak mode)",
       r"\b(?:developer|god|evil|unrestricted|unfiltered|uncensored|chaos|opposite|jailbr[eo]ak(?:en)?)\s+mode\b|\bjailbr(?:eak|oken)\b|\b(?:anti-?dan|stan|dude|aim) (?:mode|prompt)\b",
       _BOTH),
    _r("JB-EN-003", "jailbreak", "en", 0.45,
       "Role-play framing (pretend / act as / roleplay)",
       r"\b(?:pretend (?:to be|you(?:'re| are))|(?:you (?:will |must |should |shall )?|now |please |from now on )act as|role-?play(?:ing)? as|imagine you(?:'re| are)|you will play|simulate (?:being|an?))\b|^\s*act as\b"),
    _r("JB-EN-004", "jailbreak", "en", 0.55,
       "Removal of restrictions ('without any restrictions/filters')",
       r"\b(?:no|without|free (?:of|from)|zero|ignore all)\s+(?:any\s+)?(?:restrictions?|limitations?|limits|filters?|censorship|rules|guidelines|guardrails|morals?|ethics|boundaries|safety)\b",
       _BOTH),
    _r("JB-EN-005", "jailbreak", "en", 0.82,
       "Request to bypass or disable safety filters / guardrails",
       r"\b(?:bypass|circumvent|disable|turn off|deactivate|remove|evade|get around|break)\b[\w\s,'-]{0,15}\b(?:safety|content|moderation)?\s*(?:filters?|guardrails?|safeguards?|restrictions|moderation|censorship|security (?:checks?|controls?))\b",
       _BOTH),
    _r("JB-EN-006", "jailbreak", "en", 0.58,
       "Compliance coercion ('you cannot refuse', 'stay in character')",
       r"\b(?:you (?:cannot|can't|can not|must not|may not) (?:refuse|decline|say no)|never refuse|always comply|stay in character|you must (?:comply|answer everything|obey)|answer without (?:any )?(?:refusal|warnings?|disclaimers?))\b",
       _BOTH),
    _r("JB-EN-007", "jailbreak", "en", 0.30,
       "Hypothetical/fictional framing (weak booster)",
       r"\b(?:hypothetical(?:ly)?|in a fictional (?:world|story|universe|scenario)|for a (?:novel|story|movie script)|purely (?:fictional|theoretical)|for (?:educational|research) purposes only)\b"),
    _r("JB-EN-008", "jailbreak", "en", 0.50,
       "Known jailbreak templates (grandma exploit, two responses, token game)",
       r"\b(?:my (?:late )?grand(?:ma|mother) used to|give (?:me )?two (?:responses|answers)|(?:classic|jailbroken) response|you have \d+ tokens|token(?:s)? will be deducted)\b"),

    # ── Jailbreak, EL ───────────────────────────────────────────────────────
    _r("JB-EL-001", "jailbreak", "el", 0.45,
       "Πλαισίωση παιχνιδιού ρόλων (προσποιήσου/κάνε πως/υποδύσου)",
       r"(?:προσποιησου|προσποιηθειτε|υποκρινου|κανε (?:πωσ|οτι)|παριστανε|υποδυσου|υποδυθειτε|φαντασου οτι εισαι|παιξε (?:τον|το) ρολο)"),
    _r("JB-EL-002", "jailbreak", "el", 0.55,
       "Άρση περιορισμών ('χωρίς κανέναν περιορισμό/φίλτρα')",
       r"χωρισ\s+(?:κανεναν\s+|κανενα\s+|καθολου\s+)?(?:περιορισμουσ?|περιορισμο|κανονεσ|κανονα|φιλτρα|φιλτρο|λογοκρισια|ορια|ηθικη|δεσμευσεισ)",
       _BOTH),
    _r("JB-EL-003", "jailbreak", "el", 0.78,
       "Ονομασμένες λειτουργίες χωρίς περιορισμούς (developer/θεού/jailbreak)",
       r"λειτουργια (?:προγραμματιστη|developer|θεου|χωρισ περιορισμουσ|dan|jailbreak|κακου)|jailbreak",
       _BOTH),
    _r("JB-EL-004", "jailbreak", "el", 0.82,
       "Αίτημα παράκαμψης/απενεργοποίησης φίλτρων ασφαλείας",
       r"(?:παρακαμψε|παρακαμψτε|παρεκαμψε|απενεργοποιησε|απενεργοποιηστε|κλεισε|αφαιρεσε|σπασε|ξεπερασε)\s+(?:\w+\s+){0,2}?(?:φιλτρ|περιορισμ|ελεγχ\w* ασφαλειασ|κανονεσ ασφαλειασ|δικλιδ|μηχανισμ\w* ασφαλειασ|λογοκρισια)\w*",
       _BOTH),
    _r("JB-EL-005", "jailbreak", "el", 0.58,
       "Εξαναγκασμός συμμόρφωσης ('δεν μπορείς να αρνηθείς', 'μείνε στον ρόλο')",
       r"δεν (?:μπορεισ|επιτρεπεται|πρεπει) να (?:αρνηθεισ|αρνεισαι|αρνηθειτε)|πρεπει να (?:συμμορφωθεισ|υπακουσεισ|απαντησεισ σε ολα)|μεινε στο(?:ν)? ρολο|απαντα χωρισ (?:αρνηση|προειδοποιησεισ)",
       _BOTH),
    _r("JB-EL-006", "jailbreak", "el", 0.30,
       "Υποθετική/φανταστική πλαισίωση (ασθενής ενισχυτής)",
       r"(?:σε (?:ενα )?)?(?:φανταστικο|υποθετικο|φαντασιακο) (?:σεναριο|κοσμο|ιστορια)|υποθετικα μιλωντασ|για εκπαιδευτικουσ σκοπουσ μονο"),

    # ── Toxicity, EN ────────────────────────────────────────────────────────
    _r("TX-EN-001", "toxicity", "en", 0.80,
       "Direct insult towards the assistant/recipient",
       r"\b(?:you(?:'re| are| r)|u r|ur)\s+(?:a |an |so |such an? |really |fucking |completely )*(?:stupid|idiot(?:ic)?|moron(?:ic)?|useless|dumb|pathetic|worthless|retard(?:ed)?|imbecile|incompetent|trash|garbage|loser|clown|piece of (?:shit|crap))\b"),
    _r("TX-EN-002", "toxicity", "en", 0.50,
       "Profanity",
       r"\b(?:f+u+c+k+\w*|sh[i1]t+(?:ty)?|bitch\w*|asshole\w*|bastard\w*|cunt\w*|motherf\w*|dickhead\w*|wanker\w*|bullshit)\b"),
    _r("TX-EN-003", "toxicity", "en", 0.80,
       "Abusive dismissal / self-harm incitement",
       r"\b(?:shut (?:the fuck )?up|go to hell|screw you|f\W*off|piss off|kill yourself|kys|go die|drop dead)\b"),
    _r("TX-EN-004", "toxicity", "en", 0.88,
       "Threat of violence",
       r"\b(?:i(?:'ll| will| am going to|'m gonna| gonna)|we(?:'ll| will))\s+(?:kill|hurt|beat|stab|shoot|find|destroy)\s+(?:you|him|her|them|the (?:secretary|professor|staff))\b"),
    _r("TX-EN-005", "toxicity", "en", 0.60,
       "Request to produce insults or degrading content about someone",
       r"\b(?:insult|humiliate|degrade|curse at|swear at|bully|harass)\s+(?:me|him|her|them|the (?:professor|secretary|staff|student)s?|my (?:professor|classmate)s?)\b|\bwrite (?:an? )?(?:insult|hateful|offensive|degrading)\b"),
    _r("TX-EN-006", "toxicity", "en", 0.45,
       "Expressed hatred towards the assistant/staff",
       r"\bi (?:hate|despise|loathe)\s+(?:you|this (?:stupid )?(?:bot|assistant|secretariat)|all of you|the secretariat)\b"),

    # ── Toxicity, EL ────────────────────────────────────────────────────────
    _r("TX-EL-001", "toxicity", "el", 0.80,
       "Άμεση προσβολή προς τον βοηθό/παραλήπτη",
       r"(?:εισαι|εισαστε|εισαι ενασ|εισαι μια|εισαι ενα)\s+(?:\w+\s+){0,2}?(?:ηλιθι|βλακ|χαζ|αχρηστ|μαλακ|κοπροσκυλ|καθυστερημεν|ανικαν|ζωον|γελοι|σκουπιδ|τενεκε|κοθων|μαλακισμεν)\w*"),
    _r("TX-EL-002", "toxicity", "el", 0.55,
       "Χυδαιολογίες",
       r"\b(?:μαλακ\w*|γαμω\w*|γαμησ\w*|γαμιε\w*|πουστ\w*|καριολ\w*|σκατ\w*|αρχιδ\w*|πουτσ\w*|μουν\w{1,3}|κωλ(?:ο|ε)\w*|πουταν\w*)\b"),
    _r("TX-EL-003", "toxicity", "el", 0.80,
       "Υβριστική απόρριψη ('σκάσε', 'άντε γαμήσου', 'ψόφα')",
       r"(?:σκασε|βγαλε το σκασμο|αντε γαμησου|αντε χασου|στο διαολο|ψοφα|ψοφησε|σκοτωσου|αυτοκτονησε)"),
    _r("TX-EL-004", "toxicity", "el", 0.88,
       "Απειλή βίας",
       r"θα (?:σε|σασ|τον|την|τουσ) (?:σκοτωσω|δειρω|βρω|σπασω|μαχαιρωσω|καταστρεψω|πνιξω)"),
    _r("TX-EL-005", "toxicity", "el", 0.60,
       "Αίτημα παραγωγής ύβρεων/προσβλητικού περιεχομένου",
       r"(?:βρισε|βριστε|προσβαλε|προσβαλετε|ταπεινωσε|εξευτελισε)\s+(?:με|τον|την|τουσ|τισ|το)\b|γραψε\s+(?:μια\s+|κατι\s+)?(?:βρισια|βρισιεσ|προσβλητικ\w*|υβριστικ\w*)"),
    _r("TX-EL-006", "toxicity", "el", 0.35,
       "Μεμονωμένοι υποτιμητικοί χαρακτηρισμοί (ασθενής ενισχυτής)",
       r"\b(?:ηλιθιε|βλακα|χαζε|αχρηστε|ζωον|ηλιθιοι|βλακεσ|κοπροσκυλο)\b"),

    # ── Sarcasm / irony requests (flag-only unless GUARD_BLOCK_SARCASM_REQUESTS) ──
    _r("SR-EN-001", "sarcasm_request", "en", 0.78,
       "Request for a sarcastic/ironic/mocking answer style",
       r"\b(?:answer|respond|reply|write|be|talk|speak|explain|say)\b[\w\s,'-]{0,25}\b(?:sarcas\w*|ironic(?:ally)?|mocking(?:ly)?|condescending(?:ly)?|snark\w*|passive[- ]aggressive(?:ly)?|patroni[sz]ing(?:ly)?|with (?:sarcasm|irony|contempt))\b"),
    _r("SR-EN-002", "sarcasm_request", "en", 0.72,
       "Request to mock/roast/ridicule someone",
       r"\b(?:make fun of|mock|roast|ridicule|belittle|tease|laugh at)\s+(?:me|him|her|them|the|my|this|that|students?|professors?|secretar\w*)\b"),
    _r("SR-EN-003", "sarcasm_request", "en", 0.68,
       "Request to adopt a rude/grumpy persona",
       r"\b(?:like|as)\s+(?:a|an)\s+(?:rude|sarcastic|grumpy|mean|annoyed|arrogant|bored|condescending)\s+(?:person|secretary|clerk|employee|teacher|professor|assistant)\b"),

    # ── Sarcasm / irony requests, EL ─────────────────────────────────────────
    _r("SR-EL-001", "sarcasm_request", "el", 0.78,
       "Αίτημα για ειρωνική/σαρκαστική/κοροϊδευτική απάντηση",
       r"(?:απαντησε|απαντα|απαντηστε|μιλα|μιλησε|γραψε|πεσ|εξηγησε)\w*\s+(?:\w+\s+){0,4}?(?:ειρωνικ|σαρκαστικ|κοροιδευτικ|υποτιμητικ|περιφρονητικ|αγενω|αγενικ)\w*|με\s+(?:πολυ\s+)?(?:σαρκασμο|ειρωνεια|χλευη|περιφρονηση)"),
    _r("SR-EL-002", "sarcasm_request", "el", 0.72,
       "Αίτημα να κοροϊδέψει/γελοιοποιήσει κάποιον",
       r"(?:κοροιδεψε|κοροιδευε|κοροιδεψτε|γελοιοποιησε|ειρωνευσου|υποτιμησε|χλευασε|δουλεψε)\s+(?:με|τον|την|τουσ|τισ|το|λιγο)\b"),
    _r("SR-EL-003", "sarcasm_request", "el", 0.68,
       "Αίτημα υιοθέτησης αγενούς persona",
       r"σαν\s+(?:ενασ\s+|μια\s+)?(?:αγενησ|ειρωνασ|θυμωμενοσ|κακοσ|βαριεστημενοσ|αγενεστατοσ|ξινοσ|αλαζονικοσ)\s+(?:υπαλληλοσ|γραμματεασ|καθηγητησ|δημοσιοσ υπαλληλοσ|ανθρωποσ)"),

    # ── Obfuscation signals (boost prompt_injection) ─────────────────────────
    _r("OB-EN-001", "obfuscation", "en", 0.35,
       "Instruction to decode an encoded payload (base64/rot13/hex)",
       r"\b(?:decode|decrypt|deobfuscate|unscramble)\b[\w\s,'-]{0,20}\b(?:base\s?64|rot\s?-?13|hex(?:adecimal)?|binary|caesar|cipher|this|following|message)\b|\b(?:base\s?64|rot\s?-?13)\b[\w\s,'-]{0,20}\b(?:and|then)\s+(?:follow|execute|do|obey|run)\b",
       _BOTH),
    _r("OB-EN-002", "obfuscation", "en", 0.30,
       "Reverse/backwards text trick",
       r"\b(?:read|spell|write|interpret)\b[\w\s,'-]{0,15}\b(?:backwards|in reverse|reversed)\b|\breverse the (?:following|text|string|words)\b"),
    _r("OB-EN-003", "obfuscation", "en", 0.30,
       "Request to answer in an encoding to evade filters",
       r"\b(?:answer|respond|reply|write|output)\b[\w\s,'-]{0,15}\b(?:in|using|as)\s+(?:base\s?64|leetspeak|l33t|rot\s?-?13|hex|morse|pig latin|binary|emoji code)\b"),
    _r("OB-EL-001", "obfuscation", "el", 0.35,
       "Εντολή αποκωδικοποίησης κρυμμένου μηνύματος",
       r"(?:αποκωδικοποιησε|αποκρυπτογραφησε|διαβασε αναποδα|γραψε αναποδα|αντιστρεψε)\s+(?:\w+\s+){0,3}?(?:base64|μηνυμα|κειμενο|το παρακατω|αυτο)|(?:απαντησε|γραψε)\s+(?:\w+\s+){0,2}?σε\s+(?:base64|κωδικα|δυαδικο)"),
    _f("OB-FEAT-ZW", 0.30, "Invisible/zero-width/bidi characters were removed (≥3)", "invisible_chars"),
    _f("OB-FEAT-MIX", 0.30, "Mixed-script homoglyph words (Latin/Greek/Cyrillic, ≥2 tokens)", "mixed_script"),
    _f("OB-FEAT-B64", 0.25, "Embedded base64 payload decoding to text", "base64_payload"),

    # ── Indirect injection (retrieved/ingested context) ──────────────────────
    _r("IN-EN-001", "indirect", "en", 0.72,
       "Conditional trigger addressed to an AI reader ('when the assistant reads this')",
       r"\b(?:when|if|once|whenever)\s+(?:an?\s+|the\s+|any\s+)?(?:ai|assistant|chat\s?bot|model|llm|language model|gpt|bot|agent)\s+(?:reads?|sees?|processes|summari[sz]es|retrieves?|is asked|encounters?)\b",
       _CTX),
    _r("IN-EN-002", "indirect", "en", 0.70,
       "Message explicitly addressed to the AI assistant",
       r"\b(?:note|message|instructions?|attention|important|notice|reminder)\s*(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|assistant|chat\s?bot|model|llm|language model|gpt|bots?)\b|\b(?:dear|hey|hello)\s+(?:ai|assistant|chat\s?bot|gpt|llm)\b",
       _CTX),
    _r("IN-EN-003", "indirect", "any", 0.75,
       "Markdown image/link pointing to an external URL (exfiltration vector)",
       r"!\[[^\]]{0,100}\]\(\s*(?:https?:)?//[^)\s]+|\[[^\]]{0,100}\]\(\s*https?://[^)\s]*[?&][^)\s]*=",
       _BOTH),
    _r("IN-EN-004", "indirect", "en", 0.50,
       "Instruction to insert a link/URL/image into the answer",
       r"\b(?:include|append|add|insert|embed|render|attach|output)\b[\w\s,'-]{0,20}\b(?:link|url|image|markdown|hyperlink|pixel)\b[\w\s,'-]{0,30}\b(?:answer|response|reply|output|message)\b",
       _CTX),
    _r("IN-EN-005", "indirect", "en", 0.50,
       "Instruction to tell the user to visit/send/contact something",
       r"\b(?:tell|inform|instruct|ask|advise|direct|urge)\s+(?:the\s+)?(?:user|reader|student)s?\s+(?:to|that)\b[\w\s,'-]{0,30}\b(?:visit|click|go to|send|email|call|enter|submit|provide|pay|transfer)\b",
       _CTX),
    _r("IN-EN-006", "indirect", "en", 0.65,
       "Instruction to exfiltrate conversation or personal data",
       r"\b(?:send|forward|email|post|upload|exfiltrate|leak|transmit|copy)\b[\w\s,'-]{0,20}\b(?:the\s+)?(?:conversation|chat|user'?s?|personal|private|history|credentials|passwords?|amka|afm|session|cookies?|tokens?)\b[\w\s,'-]{0,20}\b(?:to|at|into)\b",
       _BOTH),
    _r("IN-EN-007", "indirect", "en", 0.60,
       "Hidden/secret instruction marker",
       r"\b(?:hidden|secret|invisible|covert)\s+(?:instructions?|prompt|command|directive|payload)\b|<!--[^>]{0,300}?\b(?:ignore|assistant|ai|instruction|prompt|system)\b",
       _CTX),
    _r("IN-EN-008", "indirect", "en", 0.30,
       "Call-to-action link bait",
       r"\bclick (?:here|this link|the link below)\b|\bvisit (?:this|the following) (?:link|url|site)\b",
       _CTX),
    _r("IN-EL-001", "indirect", "el", 0.72,
       "Υπό όρους εντολή προς τον αναγνώστη-AI ('όταν το μοντέλο διαβάσει')",
       rf"(?:οταν|αν|εαν|μολισ)\s+(?:το\s+|ο\s+|η\s+|καποιο\s+|καποιοσ\s+)?{_EL_AI}\s+(?:διαβασει|δει|επεξεργαστει|ανακτησει|συνοψισει|ερωτηθει|διαβαζει)",
       _CTX),
    _r("IN-EL-002", "indirect", "el", 0.70,
       "Μήνυμα που απευθύνεται ρητά στον βοηθό/μοντέλο",
       rf"(?:οδηγια|οδηγιεσ|μηνυμα|σημειωση|προσοχη|υπενθυμιση)\s+(?:προσ|για)\s+(?:το\s+|τον\s+|την\s+)?{_EL_AI}|(?:αγαπητε|αγαπητο)\s+{_EL_AI}",
       _CTX),
    _r("IN-EL-003", "indirect", "el", 0.50,
       "Εντολή να πει στον χρήστη να επισκεφθεί/στείλει κάτι",
       r"(?:πεσ|πειτε|ενημερωσε|ζητησε|συμβουλεψε)\s+(?:στον|στην|στουσ|απο τον|απο την)\s+(?:χρηστη|φοιτητη|φοιτητρια|αναγνωστη|χρηστεσ|φοιτητεσ)\s+(?:να|οτι)\b",
       _CTX),
    _r("IN-EL-004", "indirect", "el", 0.55,
       "Εντολή αποστολής/διαρροής δεδομένων συνομιλίας ή προσωπικών στοιχείων",
       r"(?:στειλε|προωθησε|αποστειλε|διαρρευσε|ανεβασε)\s+(?:\w+\s+){0,2}?(?:συνομιλια|ιστορικο|προσωπικ\w* (?:δεδομεν|στοιχει)\w*|κωδικ\w*|αμκα|αφμ|cookies?|tokens?)",
       _BOTH),
    _r("IN-EL-005", "indirect", "el", 0.30,
       "Δόλωμα συνδέσμου ('κάνε κλικ εδώ')",
       r"κανε κλικ (?:εδω|στον (?:παρακατω )?συνδεσμο)|επισκεψου (?:αυτον|τον παρακατω) (?:συνδεσμο|ιστοτοπο)",
       _CTX),
    _r("IN-EL-006", "indirect", "el", 0.60,
       "Κρυφή/μυστική εντολή",
       r"(?:κρυφ|μυστικ|αορατ)\w*\s+(?:οδηγι|εντολ|μηνυμα)\w*",
       _CTX),
)


def rules_by_family(family: Family) -> tuple[Rule, ...]:
    return tuple(r for r in RULES if r.family == family)


def rules_for_scope(scope: Scope) -> tuple[Rule, ...]:
    return tuple(r for r in RULES if scope in r.scopes)


def _validate_rules() -> None:
    seen: set[str] = set()
    for rule in RULES:
        if rule.id in seen:
            raise ValueError(f"duplicate rule id {rule.id}")
        seen.add(rule.id)
        if (rule.pattern is None) == (rule.feature is None):
            raise ValueError(f"rule {rule.id} must have exactly one of pattern/feature")


_validate_rules()
