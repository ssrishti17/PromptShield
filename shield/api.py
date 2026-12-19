"""FastAPI service: scan endpoints plus a guarded proxy for OpenAI-compatible chat APIs."""
import json
import os
import time
from dataclasses import asdict
from pathlib import Path

import httpx
from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel

from shield.engine import Shield

app = FastAPI(title="PromptShield", version="1.0.0")
shield = Shield()
AUDIT_LOG = Path(os.getenv("SHIELD_AUDIT_LOG", "audit.jsonl"))
UPSTREAM = os.getenv("SHIELD_UPSTREAM_URL")          # e.g. https://api.openai.com/v1/chat/completions
UPSTREAM_KEY = os.getenv("SHIELD_UPSTREAM_KEY", "")
UPSTREAM_MODEL = os.getenv("SHIELD_UPSTREAM_MODEL", "gpt-4o-mini")


class ScanInput(BaseModel):
    text: str
    source: str = "user"   # "user" or "document" (retrieved content: RAG, web, email)


class ScanOutput(BaseModel):
    text: str
    system_prompt: str | None = None


class ChatRequest(BaseModel):
    system_prompt: str = "You are a helpful assistant."
    message: str
    documents: list[str] = []


def audit(event: str, payload: dict) -> None:
    with AUDIT_LOG.open("a") as f:
        f.write(json.dumps({"ts": time.time(), "event": event, **payload}) + "\n")


@app.get("/", include_in_schema=False)
def demo():
    return FileResponse(Path(__file__).parent / "static" / "index.html")


@app.get("/health")
def health():
    return {"status": "ok", "ml_model_loaded": shield.ml.available}


@app.post("/v1/scan/input")
def scan_input(req: ScanInput):
    verdict = asdict(shield.scan_input(req.text, req.source))
    audit("scan_input", {"source": req.source, "action": verdict["action"], "score": verdict["score"]})
    return verdict


@app.post("/v1/scan/output")
def scan_output(req: ScanOutput):
    result = shield.scan_output(req.text, req.system_prompt)
    audit("scan_output", {"action": result["action"], "findings": len(result["findings"])})
    return result


@app.post("/v1/chat")
async def chat(req: ChatRequest):
    v = shield.scan_input(req.message, "user")
    if v.action == "BLOCK":
        audit("chat_blocked", {"stage": "input", "score": v.score})
        return {"blocked": True, "stage": "input", "verdict": asdict(v)}

    safe_docs, dropped = [], []
    for i, doc in enumerate(req.documents):
        if shield.scan_input(doc, "document").action == "ALLOW":
            safe_docs.append(doc)
        else:
            dropped.append(i)

    system = shield.harden_system_prompt(req.system_prompt)
    context = "\n\n".join(f"<document>\n{d}\n</document>" for d in safe_docs)
    user = f"{context}\n\n{req.message}" if context else req.message
    reply = await call_llm(system, user)

    out = shield.scan_output(reply, req.system_prompt)
    audit("chat", {"input_score": v.score, "dropped_docs": dropped, "output_action": out["action"]})
    if out["action"] == "BLOCK":
        return {"blocked": True, "stage": "output", "findings": out["findings"]}
    return {"blocked": False, "reply": out["redacted"], "dropped_documents": dropped,
            "input_verdict": v.action}


async def call_llm(system: str, user: str) -> str:
    if not UPSTREAM:
        return f"[mock LLM] received: {user[:200]}"
    async with httpx.AsyncClient(timeout=60) as client:
        r = await client.post(UPSTREAM, headers={"Authorization": f"Bearer {UPSTREAM_KEY}"}, json={
            "model": UPSTREAM_MODEL,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        })
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]
