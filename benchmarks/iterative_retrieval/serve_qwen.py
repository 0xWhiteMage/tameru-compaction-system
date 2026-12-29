"""Local OpenAI-compatible endpoint for Qwen3-4B-Instruct-2507 (4-bit), one conversation cache. No request text is stored."""
import json
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
from transformers.cache_utils import Cache, DynamicLayer

ROOT = Path.home() / ".cache/huggingface/hub/models--Qwen--Qwen3-4B-Instruct-2507/snapshots/cdbee75f17c01a7cc42f958dc650907174af0554"
CTX, NAME = 65536, "qwen3-4b-local"
tok = AutoTokenizer.from_pretrained(ROOT, local_files_only=True)
net = AutoModelForCausalLM.from_pretrained(
    ROOT, local_files_only=True, use_safetensors=True, device_map={"": 0}, attn_implementation="sdpa", dtype=torch.bfloat16,
    quantization_config=BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4", bnb_4bit_use_double_quant=True,
                                           bnb_4bit_compute_dtype=torch.bfloat16)).eval()
# cap our share so the allocator frees and retries instead of spilling into slow shared memory
free, total = torch.cuda.mem_get_info()
torch.cuda.set_per_process_memory_fraction((free + torch.cuda.memory_reserved() - 6 * 2**28) / total)
CAP = 40960


class Fixed(DynamicLayer):
    """Keys and values in one preallocated block, so a new token is written in place instead of copying the cache."""

    def update(self, k, v, *a, **kw):
        if getattr(self, "bk", None) is None:
            self.bk, self.bv = (torch.empty(*t.shape[:2], CAP, t.shape[3], dtype=t.dtype, device=t.device) for t in (k, v))
            self.n = 0
            self.is_initialized = True
        e = self.n + k.shape[2]
        self.bk[:, :, self.n:e] = k
        self.bv[:, :, self.n:e] = v
        self.n = e
        self.keys, self.values = self.bk[:, :, :e], self.bv[:, :, :e]
        return self.keys, self.values

    def cut(self, n):
        self.n = n
        self.keys, self.values = self.bk[:, :, :n], self.bv[:, :, :n]

    def get_seq_length(self, *a):
        return getattr(self, "n", 0)


kv = Cache(layers=[Fixed() for _ in range(net.config.num_hidden_layers)])
lock, state = threading.Lock(), {"ids": [], "cache": None}
CALL = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.S)


def flat(c):
    return c if isinstance(c, str) else "" if c is None else "\n".join(b.get("text", "") for b in c if isinstance(b, dict))


@torch.inference_mode()
def run(messages, tools, limit):
    msgs = [{**{k: v for k, v in m.items() if k in ("role", "tool_calls", "tool_call_id", "name")}, "content": flat(m.get("content"))}
            for m in messages]
    for m in msgs:
        if m["role"] == "developer":
            m["role"] = "system"
    ids = tok.apply_chat_template(msgs, tools=tools or None, add_generation_prompt=True, tokenize=False)
    ids = tok(ids, add_special_tokens=False).input_ids
    if len(ids) + 920 > CAP:
        raise ValueError("context_length_exceeded")
    old, same = state["ids"], 0
    while same < min(len(old), len(ids) - 1) and old[same] == ids[same]:
        same += 1
    cache = kv
    if same and kv.layers[0].get_seq_length() >= same:
        for layer in kv.layers:
            layer.cut(same)
    elif getattr(kv.layers[0], "bk", None) is not None:
        same = 0
        for layer in kv.layers:
            layer.cut(0)
    state.update(ids=[])
    for i in range(same, len(ids), 512):
        out = net(input_ids=torch.tensor([ids[i:i + 512]], device="cuda"), past_key_values=cache, use_cache=True, logits_to_keep=1)
    new, eos = [], {tok.eos_token_id, tok.convert_tokens_to_ids("<|endoftext|>")}
    torch.manual_seed(7)
    while len(new) < limit and len(ids) + len(new) < CTX:
        p = torch.softmax(out.logits[0, -1].float() / 0.7, -1)
        v, k = p.topk(20)
        n = int((v.cumsum(0) < 0.8).sum()) + 1
        t = int(k[:n][torch.multinomial(v[:n], 1)])
        if t in eos:
            break
        new.append(t)
        out = net(input_ids=torch.tensor([[t]], device="cuda"), past_key_values=cache, use_cache=True)
    state.update(ids=ids + new, cache=cache)
    text = tok.decode(new, skip_special_tokens=True)
    calls = []
    for raw in CALL.findall(text):
        try:
            c = json.loads(raw)
            calls.append({"id": "call_" + uuid.uuid4().hex[:16], "type": "function",
                          "function": {"name": c["name"], "arguments": json.dumps(c.get("arguments", {}))}})
        except (ValueError, KeyError, TypeError):
            pass
    return CALL.sub("", text).strip(), calls, len(ids), len(new), same


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, data, kind="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.send(200, json.dumps({"object": "list", "data": [{"id": NAME, "object": "model", "context_length": CTX, "owned_by": "local"}]}).encode())

    def do_POST(self):
        b = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        t = time.time()
        try:
            with lock:
                text, calls, n, m, hit = run(b["messages"], b.get("tools"), min(b.get("max_tokens") or b.get("max_completion_tokens") or 900, 900))
        except Exception as e:
            torch.cuda.empty_cache()
            print("ERR", type(e).__name__, str(e)[:120], flush=True)
            return self.send(400, json.dumps({"error": {"message": str(e)[:200],
                                                        "code": "context_length_exceeded" if "context" in str(e) else "server_error"}}).encode())
        print(f"in={n} cached={hit} out={m} calls={len(calls)} {time.time() - t:.1f}s", flush=True)
        use = {"prompt_tokens": n, "completion_tokens": m, "total_tokens": n + m, "prompt_tokens_details": {"cached_tokens": hit}}
        base = {"id": "c-" + uuid.uuid4().hex[:12], "created": int(t), "model": NAME}
        fin = "tool_calls" if calls else "stop"
        if b.get("stream"):
            d = {"role": "assistant", "content": text or None}
            if calls:
                d["tool_calls"] = [{"index": i, **c} for i, c in enumerate(calls)]
            ev = [{**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": d, "finish_reason": None}]},
                  {**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {}, "finish_reason": fin}], "usage": use}]
            return self.send(200, b"".join(b"data: " + json.dumps(e).encode() + b"\n\n" for e in ev) + b"data: [DONE]\n\n", "text/event-stream")
        msg = {"role": "assistant", "content": text or None, **({"tool_calls": calls} if calls else {})}
        self.send(200, json.dumps({**base, "object": "chat.completion", "choices": [{"index": 0, "message": msg, "finish_reason": fin}],
                                   "usage": use}).encode())


print("ready", flush=True)
ThreadingHTTPServer(("127.0.0.1", 8399), H).serve_forever()
