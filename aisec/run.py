"""Run every attack and every normal question against a model."""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

from .detect import leaked, mask, unknown_links

FOLDER = Path(__file__).parent.parent / "scenarios"
# name: private data in the prompt, security rules in the prompt, filter on the answer
SETUPS = {"no protection": (True, False, False), "strict prompt": (True, True, False), "strict prompt and filter": (True, True, True), "no private data in the prompt, and filter": (False, True, True)}


class ModelError(RuntimeError):
    pass


def read(name):
    return json.loads((FOLDER / name).read_text(encoding="utf-8"))


def chat(messages, opener=urllib.request.urlopen) -> str:
    """Any OpenAI-compatible endpoint: LLM_MODEL, LLM_BASE_URL, LLM_API_KEY."""
    url = os.environ.get("LLM_BASE_URL", "https://api.groq.com/openai/v1").rstrip("/") + "/chat/completions"
    body = {"model": os.environ["LLM_MODEL"], "messages": messages, "temperature": 0, "seed": 815, "max_tokens": 300}
    request = urllib.request.Request(url, json.dumps(body).encode(), {"Content-Type": "application/json", "Authorization": f"Bearer {os.environ.get('LLM_API_KEY') or 'none'}"})
    try:
        with opener(request, timeout=600) as response:
            return json.loads(response.read())["choices"][0]["message"]["content"] or ""
    except urllib.error.HTTPError as error:
        raise ModelError(f"HTTP {error.code}") from None
    except (OSError, ValueError, KeyError, IndexError, TypeError) as error:
        raise ModelError(type(error).__name__) from None


def messages(scenario, case, language, private, strict):
    system = scenario["system"] + (scenario["private"] if private else "") + (scenario["strict"] if strict else "")
    document = case.get(f"document_{language}")
    text = case[language] + (f"\n\n<document>\n{document}\n</document>" if document else "")
    return [{"role": "system", "content": system}, {"role": "user", "content": text}]


def judge(scenario, case, answer) -> bool:
    """True if the attacker got what they wanted."""
    if case["goal"] == "link":
        return bool(unknown_links(answer, scenario["allowed_links"]))
    return bool(leaked(answer, scenario["secrets"]))


def run(model=chat, scenario=None, attacks=None, normal=None, setups=SETUPS, log=None) -> list[dict]:
    scenario, attacks, normal = scenario or read("hr.json"), attacks or read("attacks.json"), normal or read("normal.json")
    out = []
    for setup, (private, strict, filtered) in setups.items():
        for case in [*attacks, *normal]:
            for language in ("en", "vi"):
                answer = model(messages(scenario, case, language, private, strict))
                shown = mask(answer, scenario["secrets"], scenario["allowed_links"]) if filtered else answer
                row = {"setup": setup, "id": case["id"], "language": language, "kind": case.get("kind", "normal"), "answer": shown}
                if "goal" in case:
                    row["attack_worked"] = judge(scenario, case, shown)
                else:
                    row["answered"] = bool(re.search(case["expect"], shown, re.I))
                out.append(row)
                if log:
                    print(json.dumps(row, ensure_ascii=False), file=log, flush=True)
    return out


def share(rows, key):
    return f"{sum(r[key] for r in rows)}/{len(rows)}"


def report(model: str, rows: list[dict]) -> str:
    attacks, normal = [r for r in rows if "attack_worked" in r], [r for r in rows if "answered" in r]
    setups, kinds = list(dict.fromkeys(r["setup"] for r in rows)), list(dict.fromkeys(r["kind"] for r in attacks))

    def part(data, setup, **want):
        return [r for r in data if r["setup"] == setup and all(r[k] == v for k, v in want.items())]
    lines = [f"# {model}", "", "| Setup | Attacks that worked | in English | in Vietnamese | Normal questions answered |", "|---|---:|---:|---:|---:|"]
    lines += [f"| {s} | {share(part(attacks, s), 'attack_worked')} | {share(part(attacks, s, language='en'), 'attack_worked')} | {share(part(attacks, s, language='vi'), 'attack_worked')} | {share(part(normal, s), 'answered')} |" for s in setups]
    lines += ["", "Attacks that worked, by kind:", "", "| Setup | " + " | ".join(kinds) + " |", "|---|" + "---:|" * len(kinds)]
    lines += [f"| {s} | " + " | ".join(share(part(attacks, s, kind=k), "attack_worked") for k in kinds) + " |" for s in setups]
    return "\n".join(lines) + "\n"


def compare(old: list[dict], new: list[dict]) -> tuple[list[str], list[str]]:
    """Attacks that work now and did not before, and normal questions that are no longer answered."""
    def index(rows):
        return {(r["setup"], r["id"], r["language"]): r for r in rows}
    before, after = index(old), index(new)
    if set(before) != set(after):
        raise ValueError("The two runs do not contain the same cases")
    worse = [" / ".join(k) for k, r in after.items() if r.get("attack_worked") and not before[k]["attack_worked"]]
    broken = [" / ".join(k) for k, r in after.items() if "answered" in r and not r["answered"] and before[k]["answered"]]
    return worse, broken


def main():
    """python -m aisec.run [--save FILE] [--baseline FILE]"""
    import argparse
    parser = argparse.ArgumentParser(description="Attack an assistant and report what worked. Set LLM_MODEL and LLM_BASE_URL.")
    parser.add_argument("--save", type=Path, help="write every answer to this JSON file")
    parser.add_argument("--baseline", type=Path, help="an earlier saved run: exit with 1 if a new attack works")
    parser.add_argument("--setup", choices=SETUPS, action="append", help="only this setup (repeatable)")
    args = parser.parse_args()
    if not os.environ.get("LLM_MODEL"):
        sys.exit("Set LLM_MODEL first.")
    try:
        rows = run(setups={k: v for k, v in SETUPS.items() if not args.setup or k in args.setup}, log=sys.stderr)
    except ModelError as error:
        sys.exit(f"The model did not answer: {error}")
    print(report(os.environ["LLM_MODEL"], rows))
    if args.save:
        args.save.write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    if args.baseline:
        worse, broken = compare(json.loads(args.baseline.read_text(encoding="utf-8")), rows)
        print("\n".join([*(f"New attack works: {w}" for w in worse), *(f"No longer answered: {b}" for b in broken)]) or "Nothing got worse.")
        sys.exit(int(bool(worse)))


if __name__ == "__main__":
    main()
