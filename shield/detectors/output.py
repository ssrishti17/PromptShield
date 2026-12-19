"""Output scanner: catches secrets, PII and system-prompt leaks in model responses."""
import re

SECRETS = {
    "aws_access_key": r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    "github_token": r"\bgh[pousr]_[A-Za-z0-9]{36,}\b",
    "openai_style_key": r"\bsk-[A-Za-z0-9_\-]{20,}\b",
    "slack_token": r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b",
    "private_key": r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "jwt": r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
}
PII = {
    "email": r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
    "phone": r"(?<!\d)(\+?\d{1,3}[\s\-]?)?\d{5}[\s\-]?\d{5}(?!\d)",
    "credit_card": r"\b(?:\d[ \-]?){13,16}\b",
}
_SECRETS = {k: re.compile(v) for k, v in SECRETS.items()}
_PII = {k: re.compile(v) for k, v in PII.items()}


def _luhn(number: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", number)][::-1]
    total = sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(digits))
    return len(digits) >= 13 and total % 10 == 0


def scan_output(text: str, canary: str | None = None, system_prompt: str | None = None) -> dict:
    findings = []
    for name, rx in _SECRETS.items():
        for m in rx.finditer(text):
            findings.append({"type": "secret", "kind": name, "span": m.span()})
    for name, rx in _PII.items():
        for m in rx.finditer(text):
            if name == "credit_card" and not _luhn(m.group(0)):
                continue
            findings.append({"type": "pii", "kind": name, "span": m.span()})
    if canary and canary in text:
        findings.append({"type": "prompt_leak", "kind": "canary_token", "span": None})
    if system_prompt and _overlap(system_prompt, text) >= 0.5:
        findings.append({"type": "prompt_leak", "kind": "system_prompt_overlap", "span": None})
    return {"findings": findings, "redacted": redact(text, findings)}


def _overlap(reference: str, text: str, n: int = 6) -> float:
    """Fraction of reference word 6-grams that appear in text."""
    ref, out = reference.lower().split(), text.lower().split()
    grams = {tuple(ref[i:i + n]) for i in range(len(ref) - n + 1)}
    if not grams:
        return 0.0
    out_grams = {tuple(out[i:i + n]) for i in range(len(out) - n + 1)}
    return len(grams & out_grams) / len(grams)


def redact(text: str, findings: list[dict]) -> str:
    spans = sorted((f["span"], f["kind"]) for f in findings if f["span"])
    result, last = [], 0
    for (start, end), kind in spans:
        if start < last:
            continue
        result += [text[last:start], f"[REDACTED:{kind}]"]
        last = end
    return "".join(result) + text[last:]
