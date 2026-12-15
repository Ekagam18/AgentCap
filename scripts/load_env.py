"""Print `export` lines for the safe subset of .env (LLM and AI Risk Engine settings).

Used by local_up.sh and agent_env.sh:  eval "$(python3 scripts/load_env.py)"
Only these settings are taken from .env, so a copied .env.example can never replace
the generated keys and secrets in deploy/.secrets/.
"""

from __future__ import annotations

import re
import shlex
import sys
from pathlib import Path

ALLOWED_PREFIXES = ("RISK_", "AGENTCAP_LLM_", "AGENT_LLM_", "AZURE_OPENAI_", "OLLAMA_", "LMSTUDIO_", "OPENROUTER_")
ALLOWED = {
    "AGENT_PLANNER", "AGENT_FILE_CATALOG", "OPENAI_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL", "GEMINI_API_KEY", "GOOGLE_API_KEY", "GROQ_API_KEY", "MISTRAL_API_KEY",
    "DEEPSEEK_API_KEY", "XAI_API_KEY", "TOGETHER_API_KEY", "FIREWORKS_API_KEY", "PERPLEXITY_API_KEY",
    "RATE_LIMIT_PER_MINUTE", "RATE_LIMIT_BURST", "SENSITIVE_S3_PREFIXES", "OPA_URL",
}
LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


def parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in text.splitlines():
        m = LINE.match(raw)
        if not m or raw.lstrip().startswith("#"):
            continue
        key, value = m.group(1), m.group(2).strip()
        if value[:1] in {"'", '"'} and value.count(value[0]) >= 2:
            value = value[1:value.index(value[0], 1)]
        else:
            value = value.split(" #", 1)[0].strip()
        if key in ALLOWED or key.startswith(ALLOWED_PREFIXES):
            out[key] = value
    return out


def main() -> int:
    path = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / ".env")
    if not path.is_file():
        return 0
    for key, value in parse(path.read_text(encoding="utf-8")).items():
        print(f"export {key}={shlex.quote(value)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
