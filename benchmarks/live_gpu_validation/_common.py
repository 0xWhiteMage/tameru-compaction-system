"""Shared pinned-model loader and telemetry helpers for RTX 4080 live GPU experiments.

Pinned profile (local_files_only=True, zero network):
  Model:      Qwen/Qwen3-4B-Instruct-2507@cdbee75f17c01a7cc42f958dc650907174af0554
  Quant:      4-bit NF4 (bitsandbytes, bfloat16 compute)
  Decoding:   greedy (do_sample=False)

All measurements apply strictly to this pinned profile unless replicated elsewhere.
"""
from __future__ import annotations

import pathlib
import sys
import time
from typing import Any

MODEL_ID = "Qwen/Qwen3-4B-Instruct-2507"
MODEL_REV = "cdbee75f17c01a7cc42f958dc650907174af0554"
MODEL_SNAP = pathlib.Path(
    r"C:\Users\User\.cache\huggingface\hub\models--Qwen--Qwen3-4B-Instruct-2507\snapshots"
) / MODEL_REV

WORKTREE_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(WORKTREE_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(WORKTREE_ROOT / "src"))


def load_pinned_qwen4b() -> tuple[Any, Any, dict[str, Any]]:
    """Load pinned Qwen3-4B-Instruct-2507 in 4-bit NF4 on CUDA with provenance metadata."""
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    if not torch.cuda.is_available():
        raise RuntimeError("CUDA GPU required for live GPU validation")
    if not MODEL_SNAP.exists():
        raise RuntimeError(f"Pinned snapshot missing: {MODEL_SNAP}")

    t0 = time.perf_counter()
    tok = AutoTokenizer.from_pretrained(str(MODEL_SNAP), local_files_only=True)
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16,
    )
    model = AutoModelForCausalLM.from_pretrained(
        str(MODEL_SNAP),
        quantization_config=bnb,
        device_map="auto",
        local_files_only=True,
    )
    model.eval()
    torch.cuda.synchronize()
    load_s = round(time.perf_counter() - t0, 2)

    meta = {
        "model_id": MODEL_ID,
        "model_revision": MODEL_REV,
        "quantization": "4bit_nf4_bf16_compute",
        "decoding": "greedy_do_sample_false",
        "gpu": torch.cuda.get_device_name(0),
        "vram_total_gb": round(torch.cuda.get_device_properties(0).total_memory / 1e9, 2),
        "torch_version": torch.__version__,
        "load_seconds": load_s,
    }
    return tok, model, meta


def chat_generate(
    tok: Any,
    model: Any,
    messages: list[dict[str, str]],
    *,
    max_new_tokens: int = 128,
    logits_processor: Any = None,
    cooldown_s: float = 2.0,
) -> dict[str, Any]:
    """Deterministic greedy generation with CUDA-synchronized latency, exact token counts,
    and post-call cool-down pacing to keep GPU duty cycle and thermals gentle."""
    import torch

    prompt = tok.apply_chat_template(
        messages,
        tokenize=False,
        add_generation_prompt=True,
    )
    enc = tok(prompt, return_tensors="pt").to(model.device)
    in_tokens = int(enc["input_ids"].shape[1])

    kwargs: dict[str, Any] = {
        "max_new_tokens": max_new_tokens,
        "do_sample": False,
        "pad_token_id": tok.eos_token_id,
    }
    if logits_processor is not None:
        kwargs["logits_processor"] = logits_processor

    torch.cuda.synchronize()
    t0 = time.perf_counter()
    with torch.inference_mode():
        out_ids = model.generate(**enc, **kwargs)
    torch.cuda.synchronize()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)

    gen_ids = out_ids[0][in_tokens:]
    out_tokens = int(gen_ids.shape[0])
    text = tok.decode(gen_ids, skip_special_tokens=True).strip()
    del enc, out_ids
    torch.cuda.empty_cache()
    if cooldown_s > 0:
        time.sleep(cooldown_s)
    return {
        "text": text,
        "input_tokens": in_tokens,
        "output_tokens": out_tokens,
        "wall_ms": elapsed_ms,
    }
