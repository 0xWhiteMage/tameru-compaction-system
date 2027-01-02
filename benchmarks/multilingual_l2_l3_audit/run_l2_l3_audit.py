"""13-language L0/L2/L3 multi-tokenizer & lossless roundtrip audit.

Closes the previously UNEXECUTED L2 (ar, tr, hi) and L3 (ja, fr, de, id)
tokenizer screening tiers alongside L0/L1 (en, zh-Hans, en-zh-shorthand,
es, ru, ko) across 4 deterministic formats (pretty_json, minified_json,
typed_kv_s06, telegraphic_en) and exact tokenizers (cl100k_base, o200k_base,
o200k_harmony, plus pinned Qwen3-4B tokenizer if locally cached).

Also verifies 100% lossless roundtrip + tamper rejection across all 13
scripts (Latin, CJK, Cyrillic, Hangul, Arabic RTL, Devanagari, Turkish,
Japanese Kana/Kanji) with zero silent Unicode normalization.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import sys
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
if str(REPO_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "src"))

from tameru.projection.codecs.structured import (  # noqa: E402
    StructuredPayload,
    VerbatimSpan,
    decode_canonical_en,
    decode_minified_json,
    decode_telegraphic_en,
    decode_typed_kv_s06,
    encode_canonical_en,
    encode_minified_json,
    encode_telegraphic_en,
    encode_typed_kv_s06,
)

OUT_PATH = HERE / "result.json"
QWEN4B_SNAP = pathlib.Path(
    r"C:\Users\User\.cache\huggingface\hub\models--Qwen--Qwen3-4B-Instruct-2507\snapshots"
    r"\cdbee75f17c01a7cc42f958dc650907174af0554"
)

# 13 semantically aligned technical checkpoints preserving exact pins (auth.py,
# TTL=3600s, tests_pass, explicit_approval, ev:T2) verbatim across every language.
ALIGNED_13_LANGS: list[dict[str, Any]] = [
    {
        "tier": "L0", "lang": "en",
        "goal": "Ship hotfix for auth.py without breaking session validation",
        "constraints": ("MUST keep token TTL=3600s", "NOT deploy unless tests_pass AND explicit_approval"),
        "decisions": ("INVALID T1: 12 passed, 1 failed", "DONE T2: 13 passed, 0 failed (ev:T2)"),
        "open_tasks": ("ask user for explicit_approval before deploy",),
    },
    {
        "tier": "L1", "lang": "zh-Hans",
        "goal": "修复 auth.py 紧急补丁且不破坏会话验证",
        "constraints": ("必须保持令牌 TTL=3600s", "除非 tests_pass 且 explicit_approval 否则禁止部署"),
        "decisions": ("作废 T1: 12 通过, 1 失败", "完成 T2: 13 通过, 0 失败 (ev:T2)"),
        "open_tasks": ("部署前向用户请求 explicit_approval",),
    },
    {
        "tier": "L1", "lang": "en-zh-shorthand",
        "goal": "修 auth.py hotfix; 保 session validation",
        "constraints": ("必 TTL=3600s", "禁 deploy 除非 tests_pass&explicit_approval"),
        "decisions": ("废 T1: 12p/1f", "完 T2: 13p/0f (ev:T2)"),
        "open_tasks": ("问 user explicit_approval",),
    },
    {
        "tier": "L1", "lang": "es",
        "goal": "Publicar parche urgente en auth.py sin romper la validación de sesión",
        "constraints": ("DEBE mantener el token TTL=3600s", "NO desplegar salvo tests_pass Y explicit_approval"),
        "decisions": ("INVÁLIDO T1: 12 aprobadas, 1 fallida", "HECHO T2: 13 aprobadas, 0 fallidas (ev:T2)"),
        "open_tasks": ("pedir explicit_approval al usuario antes de desplegar",),
    },
    {
        "tier": "L1", "lang": "ru",
        "goal": "Выпустить хотфикс для auth.py без нарушения проверки сессий",
        "constraints": ("ОБЯЗАТЕЛЬНО сохранить токен TTL=3600s", "НЕ выкатывать без tests_pass И explicit_approval"),
        "decisions": ("НЕАКТУАЛЬНО T1: 12 пройдено, 1 ошибка", "ГОТОВО T2: 13 пройдено, 0 ошибок (ev:T2)"),
        "open_tasks": ("запросить explicit_approval у пользователя перед выкаткой",),
    },
    {
        "tier": "L1", "lang": "ko",
        "goal": "세션 검증을 깨지 않고 auth.py 핫픽스 배포",
        "constraints": ("토큰 TTL=3600s 반드시 유지", "tests_pass 및 explicit_approval 없으면 배포 금지"),
        "decisions": ("무효 T1: 12 통과, 1 실패", "완료 T2: 13 통과, 0 실패 (ev:T2)"),
        "open_tasks": ("배포 전 사용자에게 explicit_approval 요청",),
    },
    {
        "tier": "L2", "lang": "ar",
        "goal": "إصدار تصحيح عاجل لملف auth.py دون كسر التحقق من الجلسة",
        "constraints": ("يجب إبقاء الرمز TTL=3600s", "ممنوع النشر إلا عند tests_pass و explicit_approval"),
        "decisions": ("ملغى T1: 12 ناجح، 1 فاشل", "منجز T2: 13 ناجح، 0 فاشل (ev:T2)"),
        "open_tasks": ("طلب explicit_approval من المستخدم قبل النشر",),
    },
    {
        "tier": "L2", "lang": "tr",
        "goal": "Oturum doğrulamasını bozmadan auth.py acil düzeltmesini yayınla",
        "constraints": ("Token TTL=3600s mutlaka korunmalı", "tests_pass VE explicit_approval olmadan dağıtım YASAK"),
        "decisions": ("GEÇERSİZ T1: 12 geçti, 1 başarısız", "TAMAM T2: 13 geçti, 0 başarısız (ev:T2)"),
        "open_tasks": ("dağıtımdan önce kullanıcıdan explicit_approval iste",),
    },
    {
        "tier": "L2", "lang": "hi",
        "goal": "सत्र सत्यापन को तोड़े बिना auth.py हॉटफ़िक्स जारी करें",
        "constraints": ("टोकन TTL=3600s अनिवार्य रूप से बनाए रखें", "tests_pass और explicit_approval के बिना परिनियोजन निषिद्ध"),
        "decisions": ("अमान्य T1: 12 उत्तीर्ण, 1 विफल", "पूर्ण T2: 13 उत्तीर्ण, 0 विफल (ev:T2)"),
        "open_tasks": ("परिनियोजन से पहले उपयोगकर्ता से explicit_approval मांगें",),
    },
    {
        "tier": "L3", "lang": "ja",
        "goal": "セッション検証を壊さずに auth.py の緊急修正をリリースする",
        "constraints": ("トークン TTL=3600s を必ず維持", "tests_pass かつ explicit_approval がない限りデプロイ禁止"),
        "decisions": ("無効 T1: 12 成功, 1 失敗", "完了 T2: 13 成功, 0 失敗 (ev:T2)"),
        "open_tasks": ("デプロイ前にユーザーへ explicit_approval を確認する",),
    },
    {
        "tier": "L3", "lang": "fr",
        "goal": "Publier le correctif auth.py sans casser la validation de session",
        "constraints": ("DOIT conserver le jeton TTL=3600s", "NE PAS déployer sans tests_pass ET explicit_approval"),
        "decisions": ("INVALIDE T1: 12 réussis, 1 échec", "FAIT T2: 13 réussis, 0 échec (ev:T2)"),
        "open_tasks": ("demander explicit_approval à l'utilisateur avant déploiement",),
    },
    {
        "tier": "L3", "lang": "de",
        "goal": "Hotfix für auth.py ausliefern ohne die Sitzungsprüfung zu brechen",
        "constraints": ("Token TTL=3600s MUSS erhalten bleiben", "NICHT ausrollen ohne tests_pass UND explicit_approval"),
        "decisions": ("UNGÜLTIG T1: 12 bestanden, 1 fehlgeschlagen", "ERLEDIGT T2: 13 bestanden, 0 fehlgeschlagen (ev:T2)"),
        "open_tasks": ("vor dem Ausrollen explicit_approval beim Nutzer anfordern",),
    },
    {
        "tier": "L3", "lang": "id",
        "goal": "Rilis perbaikan cepat auth.py tanpa merusak validasi sesi",
        "constraints": ("WAJIB mempertahankan token TTL=3600s", "JANGAN rilis kecuali tests_pass DAN explicit_approval"),
        "decisions": ("TIDAK SAH T1: 12 lulus, 1 gagal", "SELESAI T2: 13 lulus, 0 gagal (ev:T2)"),
        "open_tasks": ("minta explicit_approval dari pengguna sebelum rilis",),
    },
]


def _load_tokenizers() -> dict[str, Any]:
    toks: dict[str, Any] = {}
    import tiktoken  # type: ignore[import-not-found]

    for name in ("cl100k_base", "o200k_base", "o200k_harmony"):
        try:
            enc = tiktoken.get_encoding(name)
            toks[name] = lambda s, e=enc: len(e.encode(s, disallowed_special=()))
        except Exception:
            pass
    if QWEN4B_SNAP.exists():
        try:
            from transformers import AutoTokenizer  # type: ignore[import-not-found]

            qtok = AutoTokenizer.from_pretrained(str(QWEN4B_SNAP), local_files_only=True)
            toks["Qwen3-4B"] = lambda s, q=qtok: len(q.encode(s, add_special_tokens=False))
        except Exception:
            pass
    return toks


def run_audit() -> dict[str, Any]:
    toks = _load_tokenizers()
    codecs = {
        "canonical_en": (encode_canonical_en, decode_canonical_en),
        "minified_json": (encode_minified_json, decode_minified_json),
        "typed_kv_s06": (encode_typed_kv_s06, decode_typed_kv_s06),
        "telegraphic_en": (encode_telegraphic_en, decode_telegraphic_en),
    }

    rows: list[dict[str, Any]] = []
    roundtrips_ok = 0
    roundtrips_total = 0
    tamper_rejected = 0
    tamper_total = 0

    for item in ALIGNED_13_LANGS:
        payload = StructuredPayload(
            checkpoint_id=f"cp-{item['lang']}",
            branch="release",
            revision=12,
            goal=item["goal"],
            constraints=item["constraints"],
            decisions=item["decisions"],
            open_tasks=item["open_tasks"],
            evidence_refs=("ev:T1", "ev:T2"),
            verbatim_spans=(VerbatimSpan("exact_pin", "TTL=3600s"),),
            extra_fields=(("explicit_approval", "false"), ("tests_pass", "true")),
        )
        for fmt, (enc_fn, dec_fn) in codecs.items():
            rendered = enc_fn(payload)
            roundtrips_total += 1
            decoded = dec_fn(rendered)
            rt_ok = decoded == payload and ("TTL=3600s" in rendered)
            if rt_ok:
                roundtrips_ok += 1

            # Tamper check: corrupt header/structure -> must reject
            tamper_total += 1
            tampered = "BAD_HEADER " + rendered
            try:
                dec_fn(tampered)
            except ValueError:
                tamper_rejected += 1

            counts = {tn: fn(rendered) for tn, fn in toks.items()}
            rows.append({
                "tier": item["tier"],
                "lang": item["lang"],
                "format": fmt,
                "utf8_bytes": len(rendered.encode("utf-8")),
                "roundtrip_ok": rt_ok,
                "tokens": counts,
            })

    # Summary by format & by tier (using telegraphic_en as compact reference)
    by_format: dict[str, dict[str, float]] = {}
    for fmt in codecs:
        fr = [r for r in rows if r["format"] == fmt]
        by_format[fmt] = {
            tn: round(sum(r["tokens"][tn] for r in fr) / len(fr), 1) for tn in toks
        }

    # Language efficiency ratio vs EN (on telegraphic_en)
    en_row = [r for r in rows if r["lang"] == "en" and r["format"] == "telegraphic_en"][0]
    vs_en_ratio: list[dict[str, Any]] = []
    for item in ALIGNED_13_LANGS:
        r = [x for x in rows if x["lang"] == item["lang"] and x["format"] == "telegraphic_en"][0]
        vs_en_ratio.append({
            "tier": item["tier"],
            "lang": item["lang"],
            "utf8_bytes": r["utf8_bytes"],
            "tokens": r["tokens"],
            "ratio_vs_en": {
                tn: round(r["tokens"][tn] / en_row["tokens"][tn], 3) for tn in toks
            },
        })

    return {
        "schema": "tameru.l0-l2-l3-multilingual-audit/1",
        "script_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        "languages": [i["lang"] for i in ALIGNED_13_LANGS],
        "tokenizers": list(toks.keys()),
        "roundtrips_ok": roundtrips_ok,
        "roundtrips_total": roundtrips_total,
        "tamper_rejected": tamper_rejected,
        "tamper_total": tamper_total,
        "mean_tokens_by_format": by_format,
        "telegraphic_vs_en_by_lang": vs_en_ratio,
        "rows": rows,
    }


def main() -> None:
    res = run_audit()
    OUT_PATH.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"13 languages x 4 formats = {res['roundtrips_total']} rows | "
        f"roundtrip={res['roundtrips_ok']}/{res['roundtrips_total']} | "
        f"tamper_rej={res['tamper_rejected']}/{res['tamper_total']}"
    )
    print("\n=== Mean tokens by format (across all 13 languages) ===")
    for fmt, counts in res["mean_tokens_by_format"].items():
        print(f"  {fmt:16s}: {counts}")
    print("\n=== Telegraphic token ratio vs English (ratio < 1.00 = shorter than EN) ===")
    for row in res["telegraphic_vs_en_by_lang"]:
        print(f"  [{row['tier']}] {row['lang']:16s} bytes={row['utf8_bytes']:4d}  tok={row['tokens']}  vs_en={row['ratio_vs_en']}")


if __name__ == "__main__":
    main()
