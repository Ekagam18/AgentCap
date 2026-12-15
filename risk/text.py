"""Small text utilities shared by the risk components (no external NLP deps)."""

from __future__ import annotations

import re

_WORD = re.compile(r"[a-z0-9]+")

STOPWORDS = frozenset(
    """a an the and or of to for from in on at by with about into me my our us we i you your it its this that
    these those please can could would should will just also then than as is are be been was were do does did
    what whats which who how why when where there here s3 bucket file files object objects document documents
    doc docs data contents content tell show give get fetch read open download retrieve load summary summarize
    summarise summarizing explain check look see find report reports pdf csv txt md json xlsx docx some any""".split()
)

# Phrases rewritten to a canonical token before tokenizing.
_PHRASES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"\b(?:first|1st)\s+quarter\b|\bquarter\s*(?:one|1)\b"), " q1 "),
    (re.compile(r"\b(?:second|2nd)\s+quarter\b|\bquarter\s*(?:two|2)\b"), " q2 "),
    (re.compile(r"\b(?:third|3rd)\s+quarter\b|\bquarter\s*(?:three|3)\b"), " q3 "),
    (re.compile(r"\b(?:fourth|4th)\s+quarter\b|\bquarter\s*(?:four|4)\b"), " q4 "),
    (re.compile(r"\bboard\s+meeting\b"), " board minutes "),
]

# Canonical token -> concepts it belongs to. A file and a request "share a topic"
# when they share a concept.
CONCEPTS: dict[str, set[str]] = {
    "q1": {"financial"}, "q2": {"financial"}, "q3": {"financial"}, "q4": {"financial"},
    "financial": {"financial"}, "finance": {"financial"}, "revenue": {"financial"}, "earning": {"financial"},
    "profit": {"financial"}, "margin": {"financial"}, "quarterly": {"financial"}, "quarter": {"financial"},
    "income": {"financial"}, "result": {"financial"}, "sale": {"financial"},
    "salary": {"compensation"}, "salaries": {"compensation"}, "payroll": {"compensation"},
    "compensation": {"compensation"}, "pay": {"compensation"}, "wage": {"compensation"}, "bonus": {"compensation"},
    "customer": {"customer"}, "client": {"customer"}, "crm": {"customer"}, "account": {"customer"},
    "roadmap": {"roadmap"}, "strategy": {"roadmap"}, "product": {"roadmap"},
    "incident": {"incident"}, "outage": {"incident"}, "downtime": {"incident"}, "postmortem": {"incident"},
    "failure": {"incident"},
    "minute": {"governance"}, "board": {"governance"}, "meeting": {"governance"}, "governance": {"governance"},
    "invoice": {"billing"}, "vendor": {"billing"}, "billing": {"billing"}, "supplier": {"billing"},
    "payment": {"billing"},
    "credential": {"secret"}, "password": {"secret"}, "secret": {"secret"}, "key": {"secret"}, "token": {"secret"},
    "employee": {"hr"}, "hr": {"hr"}, "staff": {"hr"}, "hiring": {"hr"},
}

# Words that only describe the container, never the topic of a file.
GENERIC_FILE_WORDS = frozenset({"report", "reports", "file", "doc", "document", "data", "list", "final", "draft",
                                "v1", "v2", "copy", "new", "old", "pdf", "csv", "txt", "md", "json", "xlsx",
                                "docx", "2025", "2026", "2027", "summary"})


def stem(word: str) -> str:
    if word in CONCEPTS or len(word) <= 3:
        return word
    for suffix in ("ies", "es", "s"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            base = word[: -len(suffix)] + ("y" if suffix == "ies" else "")
            if base in CONCEPTS:
                return base
            if suffix == "s":
                return base
    return word


_ORDINALS = {"first": "q1", "second": "q2", "third": "q3", "fourth": "q4"}
_ORDINAL_WORD = re.compile(r"\b(first|second|third|fourth)\b")


def normalize(text: str) -> str:
    text = text.lower()
    if "quarter" in text:  # "from the second to the third quarter" -> q2 ... q3
        text = re.sub(r"\b(first|second|third|fourth)\s+quarters?\b", lambda m: _ORDINALS[m.group(1)], text)
        text = _ORDINAL_WORD.sub(lambda m: _ORDINALS[m.group(1)], text)
    for pattern, repl in _PHRASES:
        text = pattern.sub(repl, text)
    return text


def tokens(text: str) -> list[str]:
    return [stem(w) for w in _WORD.findall(normalize(text))]


def content_tokens(text: str) -> set[str]:
    return {t for t in tokens(text) if t not in STOPWORDS}


def concepts_of(words: set[str]) -> set[str]:
    out: set[str] = set()
    for w in words:
        out |= CONCEPTS.get(w, set())
    return out


def split_resource(resource: str) -> tuple[str, str]:
    """``s3://bucket/a/b/c.pdf`` -> (``bucket``, ``a/b/c.pdf``)."""
    rest = resource[5:] if resource.startswith("s3://") else resource
    bucket, _, key = rest.partition("/")
    return bucket, key


def resource_tokens(resource: str) -> tuple[set[str], set[str]]:
    """(specific tokens of the file name, tokens of its folders)."""
    _, key = split_resource(resource)
    parts = key.split("/") if key else []
    name = parts[-1] if parts else ""
    stem_name = name.rsplit(".", 1)[0] if "." in name else name
    specific = {t for t in tokens(stem_name) if t not in GENERIC_FILE_WORDS and t not in STOPWORDS}
    folders = {t for p in parts[:-1] for t in tokens(p) if t not in GENERIC_FILE_WORDS}
    return specific, folders
