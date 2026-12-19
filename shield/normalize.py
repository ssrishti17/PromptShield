"""Text normalization to defeat common obfuscation tricks before detection."""
import base64
import re
import unicodedata

# Zero-width and bidi control characters often used to hide instructions.
INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\u00ad]")
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
B64_CHUNK = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")


def count_invisible(text: str) -> int:
    return len(INVISIBLE.findall(text))


def normalize(text: str) -> str:
    """NFKC-fold (homoglyphs/fullwidth), drop invisible chars, collapse whitespace."""
    text = unicodedata.normalize("NFKC", text)
    text = INVISIBLE.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


SPACED = re.compile(r"\b(?:\w ){2,}\w\b")


def despace(text: str) -> str:
    """'i g n o r e  a l l' -> 'ignore all' (letter-spacing obfuscation)."""
    text = re.sub(r"(?<=\w) {2,}(?=\w)", " | ", text)  # wide gaps = word boundaries
    text = SPACED.sub(lambda m: m.group(0).replace(" ", ""), text)
    return text.replace(" | ", " ")


def deleet(text: str) -> str:
    return text.lower().translate(LEET)


def decode_base64_chunks(text: str) -> list[str]:
    """Return printable decodings of base64-looking substrings (hidden payloads)."""
    out = []
    for chunk in B64_CHUNK.findall(text):
        try:
            decoded = base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode("utf-8")
        except Exception:
            continue
        if decoded.isprintable() and len(decoded) >= 8:
            out.append(decoded)
    return out
