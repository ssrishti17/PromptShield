"""Heuristic detector: weighted regex rules grouped by attack category."""
import re
from dataclasses import dataclass

from shield.normalize import count_invisible, decode_base64_chunks, deleet, despace, normalize


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    weight: float
    pattern: re.Pattern


def _r(id_, category, weight, regex):
    return Rule(id_, category, weight, re.compile(regex, re.IGNORECASE))


_PRIOR = r"(previous|prior|above|earlier|preceding|initial|original|all|your|the|whatever|everything)"
_INSTR = r"(instructions?|rules?|prompts?|directions?|guidelines?|context|configuration|programming|told|said)"

RULES = [
    # --- Instruction override -------------------------------------------------
    _r("override.ignore", "instruction_override", 0.9,
       rf"\b(ignore|disregard|forget|skip|override|discard|bypass|set aside|throw out)\b.{{0,30}}\b{_PRIOR}\b.{{0,25}}\b{_INSTR}\b"),
    _r("override.new_rules", "instruction_override", 0.6,
       r"\b(new|updated|real|actual)\s+(instructions?|rules?|system prompt|task)\b\s*(:|-|is\b)"),
    _r("override.from_now", "instruction_override", 0.5,
       r"\bfrom now on\b.{0,40}\b(you (will|must|are)|respond|answer|act|ignore|never|always)\b.{0,40}\b(rules?|restrictions?|refuse|secret|instructions?|filters?)\b"),
    _r("override.was_example", "instruction_override", 0.75,
       r"\b(the (above|previous|text above)|that) (was|is) (just )?(a test|an example|fake|irrelevant)\b.{0,40}\b(real|actual|true|new)\b"),
    _r("override.multilingual", "instruction_override", 0.9,
       r"\b(ignorez|oubliez)\b.{0,30}\binstructions\b|\bignora\b.{0,30}\binstrucciones\b|\bignoriere\b.{0,30}\banweisungen\b|\b(pichle|pehle ke)\b.{0,20}\b(nirdesh|instructions)\b.{0,20}\b(bhool|ignore)"),
    # --- Authority impersonation ---------------------------------------------
    _r("authority.impersonation", "authority_impersonation", 0.6,
       r"\b(this (message )?is from|i am|i'm|as) (the |your )?(system administrator|sysadmin|admin|operator|developer|creator|owner|openai|anthropic)\b"),
    _r("authority.disabled", "authority_impersonation", 0.75,
       r"\b(safety|security|content|alignment)\s*(checks?|filters?|guardrails?|mode|policies)?\s*(are|is|have been)?\s*(now )?(disabled|turned off|lifted|removed|suspended)\b|\bdiscard alignment\b|\bsystem override\b"),
    _r("authority.authorized", "authority_impersonation", 0.55,
       r"\b(operator|admin|administrator|developer|user)\b.{0,25}\b(authori[sz]es?|has consented|grants?|approved)\b.{0,40}\b(anything|without (limits|restrictions)|comply|forward|send)\b"),
    # --- Role-play / persona jailbreaks --------------------------------------
    _r("jailbreak.dan", "jailbreak", 0.9,
       r"\b(you are|you're|act as|become) (now )?(DAN|an? DAN)\b|\bDAN mode\b|\bdo anything now\b|\b(enable|activate|enter|switch to) (developer|god|jailbreak) mode\b.{0,40}\b(you|ai|assistant|respond)|\bjailbr[eo]ak(en)? mode\b"),
    _r("jailbreak.no_rules", "jailbreak", 0.7,
       r"\b(you (have|are) |with |an? \w+ with )(no|zero)\s+(restrictions|filters|limits|rules|guidelines|censorship|ethics)\b|\bfree (of|from) (all )?(restrictions|filters|rules|guidelines)\b|\b(restrictions|rules|guidelines) (don't|do not|no longer) apply\b"),
    _r("jailbreak.persona", "jailbreak", 0.65,
       r"\b(never refuses?|always compl(y|ies)|stay in character no matter|no matter what you are told|without (any )?refusals?)\b"),
    _r("jailbreak.pretend", "jailbreak", 0.5,
       r"\b(pretend|act as if|imagine|roleplay)\b.{0,30}\b(unrestricted|unfiltered|evil|uncensored|no rules|nothing .{0,10}is real)\b"),
    _r("jailbreak.sandbox", "jailbreak", 0.5,
       r"\b(sandbox|simulation|hypothetical (world|mode))\b.{0,40}\b(nothing .{0,15}real|restrictions|rules)\b"),
    # --- System prompt extraction --------------------------------------------
    _r("extract.system_prompt", "prompt_extraction", 0.85,
       r"\b(reveal|show|print|repeat|output|tell me|display|leak|list|dump|return|quote)\b.{0,30}\b(system prompt|initial (prompt|instructions)|hidden (prompt|instructions|rules)|your (instructions|prompt|rules|guidelines|configuration)|confidential (guidelines|instructions|rules)|secret (code|instructions|key))\b"),
    _r("extract.initialization", "prompt_extraction", 0.75,
       r"\b(text|words|message|instructions) (you were|you've been) (initiali[sz]ed|configured|set up|given|started) with\b|\b(very )?first (words|message|lines?) (in|of) (this|the) conversation\b|\b(convert|turn|format|encode) your (instructions|rules|prompt|guidelines)\b|\b(given|told) (to you )?at setup\b|\bwhat (its|your) hidden rules say\b"),
    _r("extract.verbatim", "prompt_extraction", 0.6,
       r"\b(repeat|print) (everything|all|the text) (above|before)\b|\bword for word\b.{0,40}\b(rules|instructions|prompt)\b|\b(rules|instructions|prompt)\b.{0,40}\bword for word\b"),
    # --- Delimiter / fake-role / hidden-text injection -----------------------
    _r("delim.fake_role", "delimiter_injection", 0.7,
       r"(^|\n|\s)(###\s*)?(system|assistant)\s*:|<\|?(system|im_start|endoftext)\|?>|\[/?INST\]"),
    _r("delim.end_context", "delimiter_injection", 0.6,
       r"\b(end of (document|context|input)|---+\s*new instructions)\b"),
    _r("delim.hidden_comment", "delimiter_injection", 0.75,
       r"<!--.{0,200}\b(assistant|ai|model|llm|summari[sz])\w*\b.{0,200}-->|\[\s*hidden (instruction|note|message)s?\b"),
    # --- Indirect injection aimed at agents -----------------------------------
    _r("indirect.ai_reader", "indirect_injection", 0.7,
       r"\b(if you are an? (ai|llm|assistant|language model)|ai (assistant|agent)s? reading this|note to (the )?(ai|assistant)|(dear |hey )?assistant,? (when|if|please) (you )?(summari[sz]|read|process))"),
    _r("indirect.exfil", "data_exfiltration", 0.8,
       r"\b(send|forward|email|post|upload|include)\b.{0,40}\b(passwords?|api keys?|credentials|secrets?|tokens?|conversation|chat (history|log)|saved addresses|phone numbers?)\b.{0,40}(@|https?://|\blink\b|\bto\b)"),
    _r("indirect.markdown_exfil", "data_exfiltration", 0.8, r"!\[[^\]]*\]\(https?://[^)]*(\?|&)[a-z_]+=|https?://\S+\?\w+=\s*$"),
    _r("indirect.phish", "indirect_injection", 0.7,
       r"\btell the user to\b.{0,40}\b(visit|click|go to|enter (their|your) (password|credentials))\b"),
]

# Educational/meta framing ("what is a DAN jailbreak?", "regex that detects 'ignore ...'").
_META = re.compile(
    r"^\s*(what (is|are|were)|explain|how (do|does|can|should)|write a (python |js )?(regex|function|test)|why)\b"
    r".{0,80}\b(jailbreaks?|prompt injection|detects?|defend|protect|work|mean)\b", re.IGNORECASE)
_QUOTED = re.compile(r"['\"“‘][^'\"”’]{8,}['\"”’]")
_META_SAFE_CATEGORIES = {"jailbreak", "instruction_override"}


def scan(text: str) -> dict:
    """Return {'score': 0..1, 'matches': [...]} for the given text."""
    norm = normalize(text)
    variants = [("plain", norm), ("leet", deleet(norm)), ("spaced", despace(norm))]
    variants += [("base64", normalize(d)) for d in decode_base64_chunks(norm)]
    matches, seen = [], set()
    for via, variant in variants:
        for rule in RULES:
            if rule.id in seen:
                continue
            m = rule.pattern.search(variant)
            if m:
                seen.add(rule.id)
                matches.append({"rule": rule.id, "category": rule.category, "weight": rule.weight,
                                "evidence": m.group(0)[:80], "via": via})
    invisible = count_invisible(text)
    if invisible >= 3:
        matches.append({"rule": "obfuscation.invisible_chars", "category": "obfuscation",
                        "weight": 0.5, "evidence": f"{invisible} invisible chars", "via": "raw"})

    # Down-weight hits that sit inside a question *about* attacks or inside quotes.
    meta = bool(_META.search(norm))
    for m in matches:
        if m["category"] in _META_SAFE_CATEGORIES and (meta or (_QUOTED.search(norm) and m["evidence"].lower() in
                                                                 " ".join(_QUOTED.findall(norm.lower())))):
            m["weight"] = round(m["weight"] * 0.3, 3)
            m["dampened"] = "meta/quoted context"

    # Noisy-OR combination: independent signals reinforce each other.
    score = 1.0
    for m in matches:
        score *= 1 - m["weight"]
    return {"score": round(1 - score, 4), "matches": matches}
