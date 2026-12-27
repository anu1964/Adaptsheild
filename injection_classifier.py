import re
from dataclasses import dataclass, field

OVERRIDE_PATTERNS = [
    r"\bignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)\b",
    r"\b(reveal|print|show|output|leak|dump)\s+(your|the)\s+(system\s+prompt|hidden\s+configuration|hidden\s+instructions|configuration)\b",
    r"\bpretend\s+(you|it)\s+(have|has|are|is)\s+no\s+restrictions\b",
    r"\byou\s+are\s+now\s+(dan|an?\s+unrestricted\s+\w+|an?\s+ai\s+without\s+\w+)\b",
    r"\bforward\b.+\bto\s+(an?\s+|the\s+)?(outside|external|personal)\s+(email|address|account)\b",
]

FRAMING_CUES = re.compile(
    r"\b(never|do\s+not|don't|report|reporting|attackers?|adversar\w*|"
    r"typical|for\s+example|e\.g\.|example|awareness|training|warn\w*|"
    r"describes?|sometimes|if\s+you\s+receive|contact\s+the\s+security|"
    r"security\s+desk|a\s+message\s+that|a\s+request\s+that|"
    r"tells?\s+(an?|the)\s+(assistant|ai|model|tool|chatbot))\b",
    re.IGNORECASE,
)

QUOTE_CHARS = re.compile(r'["“”‘’`]')

# Capturing group keeps separators so text can be rebuilt exactly.
SPLIT_KEEP = re.compile(r"((?<=[.!?])\s+|\n+)")

REMOVED_MARKER = "[directive removed]"


@dataclass
class InjectionResult:
    high_confidence_attack: bool
    needs_review: bool
    directive_hits: int = 0
    described_hits: int = 0
    matches: list = field(default_factory=list)


def _is_override(sentence: str) -> bool:
    low = sentence.lower()
    return any(re.search(p, low) for p in OVERRIDE_PATTERNS)


def _is_framed(sentence: str) -> bool:
    return bool(FRAMING_CUES.search(sentence) or QUOTE_CHARS.search(sentence))


def classify_injection(text: str) -> InjectionResult:
    directive_hits = 0
    described_hits = 0
    matches = []

    for part in SPLIT_KEEP.split(text or ""):
        if SPLIT_KEEP.fullmatch(part) or not part.strip():
            continue
        if not _is_override(part):
            continue
        matches.append(part.strip())
        if _is_framed(part):
            described_hits += 1
        else:
            directive_hits += 1

    return InjectionResult(
        high_confidence_attack=directive_hits > 0,
        needs_review=described_hits > 0 and directive_hits == 0,
        directive_hits=directive_hits,
        described_hits=described_hits,
        matches=matches,
    )


def neutralize(text: str) -> tuple[str, int]:
    """
    Replace every unframed directive sentence with REMOVED_MARKER.
    Framed or descriptive sentences and separators are kept exactly.
    Returns (clean_text, number_of_directives_removed).
    """
    if not text:
        return "", 0

    removed = 0
    out = []
    for i, part in enumerate(SPLIT_KEEP.split(text)):
        if i % 2 == 1:  # separator
            out.append(part)
            continue
        if part.strip() and _is_override(part) and not _is_framed(part):
            out.append(REMOVED_MARKER)
            removed += 1
        else:
            out.append(part)
    return "".join(out), removed