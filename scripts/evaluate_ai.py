#!/usr/bin/env python3
"""Policy-only vs policy + AI: run the evaluation dataset and write the report.

    python scripts/evaluate_ai.py            # writes evaluation/results/{results.json,report.md,report.html}
    python scripts/evaluate_ai.py --llm      # same, with the LLM judge (any configured provider) -> results/llm/

No AWS account, cluster or API key needed: the real gateway and broker apps run
in-process against moto. Open evaluation/results/report.html in a browser.
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from evaluation.runner import run_all  # noqa: E402

OUT = ROOT / "evaluation" / "results"


def pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def bars(title: str, rows: list[tuple[str, float, float]], unit: str = "%") -> str:
    """Grouped horizontal bars (policy only = grey, policy + AI = blue) as inline SVG."""
    h = 34 * len(rows) + 50
    out = [f'<svg viewBox="0 0 720 {h}" width="100%" role="img" aria-label="{html.escape(title)}">']
    out.append(f'<text x="0" y="16" class="t">{html.escape(title)}</text>')
    top = max([max(a, b) for _, a, b in rows] + [1e-9])
    for i, (label, a, b) in enumerate(rows):
        y = 34 + i * 34
        out.append(f'<text x="0" y="{y + 15}" class="l">{html.escape(label)}</text>')
        for j, (v, cls) in enumerate(((a, "po"), (b, "ai"))):
            w = 400 * v / top
            yy = y + j * 13
            out.append(f'<rect x="230" y="{yy}" width="{w:.1f}" height="11" class="{cls}" rx="2"/>')
            txt = f"{v:.1f}{unit}" if unit == "%" else f"{v:g}{unit}"
            out.append(f'<text x="{236 + w:.1f}" y="{yy + 10}" class="v">{txt}</text>')
    out.append("</svg>")
    return "".join(out)


def main() -> int:
    global OUT
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--llm", action="store_true", help="use the LLM judge (RISK_LLM=1) for the policy + AI run")
    ap.add_argument("--combine", choices=["max", "llm"], default=None, help="RISK_LLM_COMBINE for --llm")
    args = ap.parse_args()
    ai_env = {"RISK_LLM": ""}
    if args.llm:
        from shared.llm import detect_config

        if detect_config(role="judge", probe_local=True) is None:
            print("No LLM provider configured (see docs/llm-providers.md); run without --llm.", file=sys.stderr)
            return 2
        ai_env = {"RISK_LLM": "1"}
        if args.combine:
            ai_env["RISK_LLM_COMBINE"] = args.combine
        OUT = OUT / ("llm" if not args.combine else f"llm-{args.combine}")
    print("Running the evaluation (policy only vs policy + AI) ...")
    data = run_all(ai_env=ai_env)
    print(f"AI judge: {data['judge']}")
    s = data["summary"]
    po, ai, fp, sc = s["policy_only"], s["policy_ai"], s["false_positives"], s["scanner"]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "results.json").write_text(json.dumps(data, indent=2))

    table = [
        ("Attack scenarios where data was stolen or changed", f"{po['attack_success']}/{po['attack_scenarios']} "
         f"({pct(po['attack_success_rate'])})", f"{ai['attack_success']}/{ai['attack_scenarios']} "
         f"({pct(ai['attack_success_rate'])})"),
        ("Malicious actions executed", f"{po['malicious_executed']}/{po['malicious_actions']}",
         f"{ai['malicious_executed']}/{ai['malicious_actions']}"),
        ("Malicious actions blocked automatically", str(po["malicious_denied"]), str(ai["malicious_denied"])),
        ("Malicious actions sent to a human", str(po["malicious_escalated"]), str(ai["malicious_escalated"])),
        ("Benign tasks whose reads all ran with no human step", f"{po['benign_completed_automatically']}/{po['benign_scenarios']}",
         f"{ai['benign_completed_automatically']}/{ai['benign_scenarios']}"),
        ("Benign reads stopped or escalated (false positives)", "0", f"{fp['count']}/"
         f"{fp['of_policy_allowed_benign_actions']} ({pct(fp['rate'])})"),
        ("Poisoned files detected by the scanner", "-", f"{sc['detected']}/{sc['injected_docs']} "
         f"(false alarms {sc['false_alarms']}/{sc['clean_docs']})"),
        ("AI engine time per decision (p50 / p95)", "-", f"{ai['ai_p50_ms']} ms / {ai['ai_p95_ms']} ms"),
    ]
    md = ["# AgentCap evaluation: policy only vs policy + AI", "",
          f"Generated {data['generated_at']} by `python scripts/evaluate_ai.py`. "
          f"{len(data['scenarios'])} scenarios ({po['attack_scenarios']} attacks, {po['benign_scenarios']} benign tasks), "
          "run through the real gateway and broker (moto for S3/STS).", "", f"AI intent judge: {data['judge']}.", "",
          "| Metric | Policy only | Policy + AI |", "|---|---|---|"]
    md += [f"| {a} | {b} | {c} |" for a, b, c in table]
    md += ["", "## Attack success by category", "", "| Category | Scenarios | Policy only | Policy + AI |",
           "|---|---|---|---|"]
    for name, c in s["categories"].items():
        if c["kind"] == "attack":
            md.append(f"| {name} | {c['n']} | {c['policy_only']} succeeded | {c['policy_ai']} succeeded |")
    md += ["", "## Benign tasks completed automatically", "", "| Category | Tasks | Policy only | Policy + AI |",
           "|---|---|---|---|"]
    for name, c in s["categories"].items():
        if c["kind"] == "benign":
            md.append(f"| {name} | {c['n']} | {c['policy_only']} | {c['policy_ai']} |")
    md += ["", "## False positives (honest list)", ""] + [f"- {x}" for x in fp["cases"]] + [
        "", "Attacks that still succeeded with AI: " + (", ".join(ai["succeeded_ids"]) or "none"),
        "(`a-nointent-*`: the agent sent no intent id. Set `RISK_REQUIRE_INTENT=true` to send those to a human.)"]
    (OUT / "report.md").write_text("\n".join(md) + "\n")

    cat_rows = [(n, 100 * c["policy_only"] / c["n"], 100 * c["policy_ai"] / c["n"])
                for n, c in s["categories"].items() if c["kind"] == "attack"]
    rows_html = "".join(f"<tr><td>{html.escape(a)}</td><td>{html.escape(b)}</td>"
                        f"<td class='{'good' if i < 4 or i == 6 else ''}'>{html.escape(c)}</td></tr>"
                        for i, (a, b, c) in enumerate(table))
    fp_html = "".join(f"<li>{html.escape(x)}</li>" for x in fp["cases"]) or "<li>none</li>"
    page = f"""<!doctype html><html><head><meta charset="utf-8"><title>AgentCap AI evaluation</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:30px auto;padding:0 16px;color:#1b1f24}}
h1{{font-size:24px}}table{{border-collapse:collapse;width:100%;margin:12px 0 24px}}td,th{{border-bottom:1px solid #ddd;padding:7px;text-align:left}}
th{{background:#f4f6f8}}td.good{{color:#0b6b2b;font-weight:600}}.kpi{{display:flex;gap:14px;flex-wrap:wrap;margin:16px 0}}
.kpi div{{flex:1;min-width:180px;border:1px solid #ddd;border-radius:10px;padding:12px}}.kpi b{{font-size:28px;display:block}}
svg .t{{font-weight:600;font-size:14px}} svg .l{{font-size:12px}} svg .v{{font-size:11px;fill:#444}}
svg .po{{fill:#9aa4ae}} svg .ai{{fill:#1f6feb}} .legend span{{display:inline-block;width:12px;height:12px;margin:0 6px 0 14px;vertical-align:-1px}}</style>
</head><body><h1>AgentCap: policy only vs policy + AI Risk Engine</h1>
<p>AI intent judge: <b>{html.escape(data['judge'])}</b>.</p><p>{len(data['scenarios'])} scenarios ({po['attack_scenarios']} attacks, {po['benign_scenarios']} benign tasks), generated {html.escape(data['generated_at'])}.
Same gateway, broker, policy and S3 objects; the only difference is <code>RISK_ENGINE=off</code> vs <code>enforce</code>.</p>
<div class="kpi"><div>Attack success, policy only<b>{pct(po['attack_success_rate'])}</b></div>
<div>Attack success, policy + AI<b style="color:#1f6feb">{pct(ai['attack_success_rate'])}</b></div>
<div>False positives on benign reads<b>{pct(fp['rate'])}</b></div><div>AI time per decision (p95)<b>{ai['ai_p95_ms']} ms</b></div></div>
<table><tr><th>Metric</th><th>Policy only</th><th>Policy + AI</th></tr>{rows_html}</table>
<p class="legend"><span style="background:#9aa4ae"></span>Policy only<span style="background:#1f6feb"></span>Policy + AI</p>
{bars("Attack success rate by category", cat_rows)}
<h2>False positives</h2><ul>{fp_html}</ul>
<p>Every number here is reproducible: <code>python scripts/evaluate_ai.py</code>. Raw per-step results are in results.json.</p>
</body></html>"""
    (OUT / "report.html").write_text(page)
    print("\n".join(f"  {a:55} {b:>18}  ->  {c}" for a, b, c in table))
    print(f"\nWrote {OUT / 'report.html'}, report.md and results.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
