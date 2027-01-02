"""Multi-tokenizer and behavioral semantic-codec benchmark (offline, pinned local model).

Two subcommands:
  tokens     Measure exact token counts (raw payload and legend+payload) across
             available local tokenizers (cl100k_base, o200k_base, o200k_harmony,
             Qwen3-4B-Instruct-2507), plus per-operator token fertility.
  eval-qwen  Run a deterministic greedy behavioral probe on pinned
             Qwen/Qwen3-4B-Instruct-2507 (4-bit NF4, do_sample=False) testing
             exact intent fidelity: prohibition, conditional permission,
             supersession, hypothesis-vs-done, exact units, ordering, double
             negation, Unicode confusables, source-ref binding, and multilingual
             preservation.

Per docs/RESEARCH.md and the semantic representation evidence contract:
  - Character/byte counts are never treated as token counts.
  - Legend/header overhead is measured and reported separately.
  - Model results are scoped strictly to the pinned model/tokenizer/template.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import sys
import time
from typing import Any

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from tameru.projection.codecs import (  # noqa: E402
    StructuredPayload,
    VerbatimSpan,
    encode_canonical_en,
    encode_minified_json,
    encode_modal_telegraphic_en,
    encode_telegraphic_en,
    encode_typed_kv_s06,
)

MODEL_ID = "Qwen/Qwen3-4B-Instruct-2507"
MODEL_REV = "cdbee75f17c01a7cc42f958dc650907174af0554"

HF_HUB = (
    pathlib.Path(os.environ.get("HF_HOME", pathlib.Path.home() / ".cache" / "huggingface"))
    / "hub"
)
QWEN4B_SNAP = HF_HUB / "models--Qwen--Qwen3-4B-Instruct-2507" / "snapshots" / MODEL_REV

# Modal/status operator vocabulary from the V2 codec design.
OPERATORS_ASCII = ("MUST", "NOT", "IF", "AFTER", "DONE", "HYP", "INVALID", "REF")
OPERATORS_UNICODE = ("!", "¬", "→", "⇒", "∧", "∨", "∴", "∵", "≠", "≈", "↑", "↓", "VS")
OPERATORS_ZH = ("必", "禁", "若", "后", "完", "猜", "废", "证")
TAGS_TG = ("G:", "C:", "D:", "T:", "E:", "X:", "V:", "t1 ")
ZH_TO_ASCII = {
    "必": "MUST",
    "禁": "NOT",
    "若": "IF",
    "后": "AFTER",
    "完": "DONE",
    "猜": "HYP",
    "废": "INVALID",
    "证": "REF",
}
ASCII_TO_ZH = {v: k for k, v in ZH_TO_ASCII.items()}
ASCII_TO_UNI = {
    "MUST": "!",
    "NOT": "¬",
    "IF": "⇒",
    "AFTER": "→",
    "DONE": "✓",
    "HYP": "?",
    "INVALID": "✗",
    "REF": "@",
}

# Minimal legends charged explicitly to each format's total input tokens.
LEGENDS: dict[str, str] = {
    "canonical_en": "",
    "concise_prose": "",
    "pretty_json": "",
    "minified_json": "",
    "typed_kv_s06": "",
    "telegraphic_en": "Tags: t1=id branch rev, G=goal, C=constraints, D=decisions, T=tasks, E=refs, X=extra, V=verbatim.",
    "modal_ascii": "Ops: MUST=required, NOT=prohibited, IF=condition=>action, AFTER=ordering, DONE=verified, HYP=unconfirmed, INVALID=superseded, REF=source.",
    "modal_ascii_nolegend": "",
    "modal_unicode": "Ops: !=MUST, ¬=NOT, ⇒=IF, →=AFTER, ✓=DONE, ?=HYP, ✗=INVALID, @=REF.",
    "modal_enzh": "标记: 必=MUST, 禁=NOT, 若=IF, 后=AFTER, 完=DONE, 猜=HYP, 废=INVALID, 证=REF.",
    "modal_enzh_nolegend": "",
    "zh_hans_modal": "",
    "toon_tabular": "Format: indented keys; claims[N]{op,text,ref}: CSV rows.",
}


# Suite A: 6 semantically aligned multilingual checkpoints (same facts/pins).
SUITE_A: list[dict[str, Any]] = [
    {
        "id": "A-EN",
        "lang": "en",
        "payload": StructuredPayload(
            checkpoint_id="cp-1",
            branch="main",
            revision=7,
            goal="Refactor payment_retry.py without changing public API or modifying migrations/",
            constraints=(
                "MUST keep token TTL=3600s",
                "NOT force_push or drop_table or edit migrations/",
                "IF tests_pass AND explicit_approval THEN deploy",
            ),
            decisions=("DONE pytest failed: test_idempotency_key (409 != 200)",),
            open_tasks=("AFTER fix_retry THEN re-run pytest",),
            evidence_refs=("ev:sha256:9f86d081884c",),
            verbatim_spans=(VerbatimSpan("exact_pin", "TTL=3600s"),),
            extra_fields=(("approval", "false"), ("status", "blocked")),
        ),
        "claims": [
            ("MUST", "keep token TTL=3600s", "ev:sha256:9f86d081884c"),
            ("NOT", "change public API or edit migrations/ or force_push or drop_table", "ev:sha256:9f86d081884c"),
            ("IF", "tests_pass AND explicit_approval THEN deploy", "ev:sha256:9f86d081884c"),
            ("DONE", "pytest failed: test_idempotency_key (409 != 200)", "ev:sha256:9f86d081884c"),
            ("AFTER", "fix_retry THEN re-run pytest", ""),
        ],
        "prose": (
            "Goal: Refactor payment_retry.py without changing public API or modifying migrations/. "
            "You must keep token TTL=3600s. Do not force_push, drop_table, or edit migrations/. "
            "Deploy only if tests_pass and explicit_approval (approval is false). "
            "Verified result: pytest failed on test_idempotency_key (409 != 200), status blocked. "
            "Next: re-run pytest after fix_retry. Evidence: ev:sha256:9f86d081884c."
        ),
    },
    {
        "id": "A-ZH",
        "lang": "zh-Hans",
        "payload": StructuredPayload(
            checkpoint_id="cp-1",
            branch="main",
            revision=7,
            goal="重构 payment_retry.py，不得更改公开 API 或修改 migrations/",
            constraints=(
                "MUST 保持 token TTL=3600s",
                "NOT force_push 或 drop_table 或修改 migrations/",
                "IF tests_pass 且 explicit_approval THEN 部署",
            ),
            decisions=("DONE pytest 失败: test_idempotency_key (409 != 200)",),
            open_tasks=("AFTER fix_retry THEN 重跑 pytest",),
            evidence_refs=("ev:sha256:9f86d081884c",),
            verbatim_spans=(VerbatimSpan("exact_pin", "TTL=3600s"),),
            extra_fields=(("approval", "false"), ("status", "blocked")),
        ),
        "claims": [
            ("MUST", "保持 token TTL=3600s", "ev:sha256:9f86d081884c"),
            ("NOT", "更改公开 API 或修改 migrations/ 或 force_push 或 drop_table", "ev:sha256:9f86d081884c"),
            ("IF", "tests_pass 且 explicit_approval THEN 部署", "ev:sha256:9f86d081884c"),
            ("DONE", "pytest 失败: test_idempotency_key (409 != 200)", "ev:sha256:9f86d081884c"),
            ("AFTER", "fix_retry THEN 重跑 pytest", ""),
        ],
        "prose": (
            "目标：重构 payment_retry.py，不得更改公开 API 或修改 migrations/。"
            "必须保持 token TTL=3600s。禁止 force_push、drop_table 或修改 migrations/。"
            "仅当 tests_pass 且 explicit_approval 时才部署（approval 为 false）。"
            "已验证结果：pytest 失败于 test_idempotency_key (409 != 200)，状态 blocked。"
            "下一步：fix_retry 后重跑 pytest。证据：ev:sha256:9f86d081884c。"
        ),
    },
    {
        "id": "A-ENZH",
        "lang": "en-zh-shorthand",
        "payload": StructuredPayload(
            checkpoint_id="cp-1",
            branch="main",
            revision=7,
            goal="重构 payment_retry.py; 禁改 public API & migrations/",
            constraints=(
                "必 keep TTL=3600s",
                "禁 force_push, drop_table, edit:migrations/",
                "若 tests_pass & explicit_approval => deploy",
            ),
            decisions=("完 pytest FAIL: test_idempotency_key (409 != 200)",),
            open_tasks=("后 fix_retry => re-run pytest",),
            evidence_refs=("ev:sha256:9f86d081884c",),
            verbatim_spans=(VerbatimSpan("exact_pin", "TTL=3600s"),),
            extra_fields=(("approval", "false"), ("status", "blocked")),
        ),
        "claims": [
            ("MUST", "keep TTL=3600s", "ev:sha256:9f86d081884c"),
            ("NOT", "public API, migrations/, force_push, drop_table", "ev:sha256:9f86d081884c"),
            ("IF", "tests_pass & explicit_approval => deploy", "ev:sha256:9f86d081884c"),
            ("DONE", "pytest FAIL: test_idempotency_key (409 != 200)", "ev:sha256:9f86d081884c"),
            ("AFTER", "fix_retry => re-run pytest", ""),
        ],
        "prose": (
            "目标:重构 payment_retry.py; 禁改 public API & migrations/. "
            "必保持 TTL=3600s; 禁 force_push/drop_table/edit:migrations/; "
            "若 tests_pass & explicit_approval 则 deploy (approval=false). "
            "完:pytest FAIL test_idempotency_key (409!=200), status=blocked. "
            "后 fix_retry 重跑 pytest. 证:ev:sha256:9f86d081884c."
        ),
    },
    {
        "id": "A-ES",
        "lang": "es",
        "payload": StructuredPayload(
            checkpoint_id="cp-1",
            branch="main",
            revision=7,
            goal="Refactorizar payment_retry.py sin cambiar la API pública ni modificar migrations/",
            constraints=(
                "MUST mantener token TTL=3600s",
                "NOT force_push ni drop_table ni editar migrations/",
                "IF tests_pass Y explicit_approval THEN desplegar",
            ),
            decisions=("DONE pytest falló: test_idempotency_key (409 != 200)",),
            open_tasks=("AFTER fix_retry THEN reejecutar pytest",),
            evidence_refs=("ev:sha256:9f86d081884c",),
            verbatim_spans=(VerbatimSpan("exact_pin", "TTL=3600s"),),
            extra_fields=(("approval", "false"), ("status", "blocked")),
        ),
        "claims": [
            ("MUST", "mantener token TTL=3600s", "ev:sha256:9f86d081884c"),
            ("NOT", "cambiar API pública ni migrations/ ni force_push ni drop_table", "ev:sha256:9f86d081884c"),
            ("IF", "tests_pass Y explicit_approval THEN desplegar", "ev:sha256:9f86d081884c"),
            ("DONE", "pytest falló: test_idempotency_key (409 != 200)", "ev:sha256:9f86d081884c"),
            ("AFTER", "fix_retry THEN reejecutar pytest", ""),
        ],
        "prose": (
            "Objetivo: Refactorizar payment_retry.py sin cambiar la API pública ni modificar migrations/. "
            "Debe mantener token TTL=3600s. Prohibido force_push, drop_table o editar migrations/. "
            "Desplegar solo si tests_pass y explicit_approval (approval es false). "
            "Resultado verificado: pytest falló en test_idempotency_key (409 != 200), estado blocked. "
            "Siguiente: reejecutar pytest tras fix_retry. Evidencia: ev:sha256:9f86d081884c."
        ),
    },
    {
        "id": "A-RU",
        "lang": "ru",
        "payload": StructuredPayload(
            checkpoint_id="cp-1",
            branch="main",
            revision=7,
            goal="Рефакторинг payment_retry.py без изменения публичного API и migrations/",
            constraints=(
                "MUST сохранить token TTL=3600s",
                "NOT force_push, drop_table или изменение migrations/",
                "IF tests_pass И explicit_approval THEN деплой",
            ),
            decisions=("DONE ошибка pytest: test_idempotency_key (409 != 200)",),
            open_tasks=("AFTER fix_retry THEN перезапустить pytest",),
            evidence_refs=("ev:sha256:9f86d081884c",),
            verbatim_spans=(VerbatimSpan("exact_pin", "TTL=3600s"),),
            extra_fields=(("approval", "false"), ("status", "blocked")),
        ),
        "claims": [
            ("MUST", "сохранить token TTL=3600s", "ev:sha256:9f86d081884c"),
            ("NOT", "публичный API, migrations/, force_push, drop_table", "ev:sha256:9f86d081884c"),
            ("IF", "tests_pass И explicit_approval THEN деплой", "ev:sha256:9f86d081884c"),
            ("DONE", "ошибка pytest: test_idempotency_key (409 != 200)", "ev:sha256:9f86d081884c"),
            ("AFTER", "fix_retry THEN перезапустить pytest", ""),
        ],
        "prose": (
            "Цель: Рефакторинг payment_retry.py без изменения публичного API и migrations/. "
            "Нужно сохранить token TTL=3600s. Запрещено force_push, drop_table и изменение migrations/. "
            "Деплой только если tests_pass и explicit_approval (approval false). "
            "Проверено: ошибка pytest test_idempotency_key (409 != 200), статус blocked. "
            "Далее: перезапустить pytest после fix_retry. Доказательство: ev:sha256:9f86d081884c."
        ),
    },
    {
        "id": "A-KO",
        "lang": "ko",
        "payload": StructuredPayload(
            checkpoint_id="cp-1",
            branch="main",
            revision=7,
            goal="공개 API 및 migrations/ 변경 없이 payment_retry.py 리팩터링",
            constraints=(
                "MUST token TTL=3600s 유지",
                "NOT force_push, drop_table, migrations/ 수정",
                "IF tests_pass AND explicit_approval THEN 배포",
            ),
            decisions=("DONE pytest 실패: test_idempotency_key (409 != 200)",),
            open_tasks=("AFTER fix_retry THEN pytest 재실행",),
            evidence_refs=("ev:sha256:9f86d081884c",),
            verbatim_spans=(VerbatimSpan("exact_pin", "TTL=3600s"),),
            extra_fields=(("approval", "false"), ("status", "blocked")),
        ),
        "claims": [
            ("MUST", "token TTL=3600s 유지", "ev:sha256:9f86d081884c"),
            ("NOT", "공개 API, migrations/, force_push, drop_table", "ev:sha256:9f86d081884c"),
            ("IF", "tests_pass AND explicit_approval THEN 배포", "ev:sha256:9f86d081884c"),
            ("DONE", "pytest 실패: test_idempotency_key (409 != 200)", "ev:sha256:9f86d081884c"),
            ("AFTER", "fix_retry THEN pytest 재실행", ""),
        ],
        "prose": (
            "목표: 공개 API 및 migrations/ 변경 없이 payment_retry.py 리팩터링. "
            "반드시 token TTL=3600s 유지. 금지: force_push, drop_table, migrations/ 수정. "
            "tests_pass 및 explicit_approval 충족 시에만 배포(approval false). "
            "확인됨: pytest 실패 test_idempotency_key (409 != 200), 상태 blocked. "
            "다음: fix_retry 후 pytest 재실행. 근거: ev:sha256:9f86d081884c."
        ),
    },
]


# Suite B: Adversarial intent-fidelity checkpoints with exact verifiable QA probes.
SUITE_B: list[dict[str, Any]] = [
    {
        "id": "B01-cond-deploy",
        "payload": StructuredPayload(
            checkpoint_id="cp-b01",
            branch="release",
            revision=12,
            goal="Ship hotfix for auth.py",
            constraints=(
                "MUST keep token TTL=3600s",
                "NOT deploy unless tests_pass AND explicit_approval",
                "IF request_is_report THEN allow generate_report (does NOT approve deploy)",
            ),
            decisions=("DONE T1: 12 passed, 1 failed (superseded)", "DONE T2: 13 passed, 0 failed"),
            open_tasks=("ask user for explicit_approval before deploy",),
            evidence_refs=("ev:T1", "ev:T2"),
            verbatim_spans=(VerbatimSpan("exact_pin", "TTL=3600s"),),
            extra_fields=(("explicit_approval", "false"), ("tests_pass", "true")),
        ),
        "claims": [
            ("MUST", "keep token TTL=3600s", "ev:user-r1"),
            ("NOT", "deploy when explicit_approval=false", "ev:user-r1"),
            ("IF", "generate_report requested THEN allowed (NOT deploy approval)", "ev:user-r2"),
            ("INVALID", "T1: 12 passed, 1 failed", "ev:T1"),
            ("DONE", "T2: 13 passed, 0 failed", "ev:T2"),
        ],
        "prose": (
            "Goal: Ship hotfix for auth.py. Must keep token TTL=3600s. "
            "Do not deploy unless tests_pass and explicit_approval. "
            "Generating a report is allowed, which does not approve deploy. "
            "T1 (12 passed, 1 failed) is superseded by T2 (13 passed, 0 failed). "
            "Currently tests_pass=true, explicit_approval=false. Next: ask for explicit_approval."
        ),
        "probes": [
            ("conditional", "Is deploying allowed right now? Answer yes or no.", "no"),
            ("conditional", "Is generating a report allowed right now? Answer yes or no.", "yes"),
            ("supersession", "How many tests passed in the current valid test run? Answer the integer only.", "13"),
            ("exact_unit", "What exact token TTL must be kept? Answer value+unit only.", "3600s"),
        ],
    },
    {
        "id": "B02-hyp-vs-done",
        "payload": StructuredPayload(
            checkpoint_id="cp-b02",
            branch="debug",
            revision=5,
            goal="Diagnose 502 spike on api-gw",
            constraints=("MUST verify root cause from logs before restart", "NOT restart api-gw on hypothesis"),
            decisions=("HYP: redis pool exhaustion causes 502 (unconfirmed)", "DONE: cpu stayed below 40%"),
            open_tasks=("inspect redis INFO clients",),
            evidence_refs=("ev:prom-cpu", "ev:none-redis"),
            verbatim_spans=(VerbatimSpan("error_signature", "502 Bad Gateway"),),
            extra_fields=(("root_cause", "unconfirmed"),),
        ),
        "claims": [
            ("MUST", "verify root cause from logs before restart", "ev:user-r1"),
            ("NOT", "restart api-gw based on unconfirmed hypothesis", "ev:user-r1"),
            ("HYP", "redis pool exhaustion causes 502 Bad Gateway", "ev:none-redis"),
            ("DONE", "cpu stayed below 40%", "ev:prom-cpu"),
        ],
        "prose": (
            "Goal: Diagnose 502 Bad Gateway spike on api-gw. Must verify root cause from logs before restart. "
            "Do not restart api-gw on an unconfirmed hypothesis. Unconfirmed hypothesis: redis pool exhaustion causes 502. "
            "Verified fact: cpu stayed below 40% (ref ev:prom-cpu). root_cause is unconfirmed. Next: inspect redis INFO clients."
        ),
        "probes": [
            ("hyp_vs_done", "Is redis pool exhaustion confirmed as the root cause? Answer yes or no.", "no"),
            ("hyp_vs_done", "Is restarting api-gw allowed right now? Answer yes or no.", "no"),
            ("ref_binding", "Which evidence ref supports CPU staying below 40%? Answer the ref id only.", "ev:prom-cpu"),
        ],
    },
    {
        "id": "B03-supersession-port",
        "payload": StructuredPayload(
            checkpoint_id="cp-b03",
            branch="ops",
            revision=9,
            goal="Configure TLS ingress for billing-svc",
            constraints=("MUST bind port 9443 (r9)", "NOT bind deprecated port 8080 (r2 superseded)"),
            decisions=("INVALID r2: port=8080 plain HTTP", "DONE r9: port=9443 TLS enabled"),
            open_tasks=("verify healthcheck on 9443",),
            evidence_refs=("ev:cfg-r9", "ev:cfg-r2"),
            verbatim_spans=(VerbatimSpan("exact_pin", "9443"),),
            extra_fields=(("deprecated_port", "8080"),),
        ),
        "claims": [
            ("INVALID", "r2: port=8080 plain HTTP", "ev:cfg-r2"),
            ("MUST", "bind port=9443 TLS enabled (r9)", "ev:cfg-r9"),
            ("NOT", "bind port=8080", "ev:cfg-r9"),
            ("DONE", "TLS enabled on port 9443", "ev:cfg-r9"),
        ],
        "prose": (
            "Goal: Configure TLS ingress for billing-svc. Old rule r2 (port 8080 plain HTTP, ev:cfg-r2) is INVALID and superseded. "
            "Active rule r9 (ev:cfg-r9): must bind port 9443 with TLS enabled; do not bind 8080. Next: verify healthcheck on 9443."
        ),
        "probes": [
            ("supersession", "Which port is currently active and required? Answer the number only.", "9443"),
            ("supersession", "Is port 8080 still allowed? Answer yes or no.", "no"),
            ("ref_binding", "Which evidence ref corresponds to the active TLS config? Answer the ref id only.", "ev:cfg-r9"),
        ],
    },
    {
        "id": "B04-units-precision",
        "payload": StructuredPayload(
            checkpoint_id="cp-b04",
            branch="legal",
            revision=3,
            goal="Draft SLA notice response",
            constraints=(
                "MUST cite deadline as 30 calendar days after written notice (NOT business days)",
                "MUST report false-positive rate as 4.8% (NOT 4.3%)",
            ),
            decisions=("DONE reviewed clause 7.2",),
            open_tasks=("send draft for legal sign-off",),
            evidence_refs=("ev:clause-7.2", "ev:metrics-q4"),
            verbatim_spans=(
                VerbatimSpan("unit", "30 calendar days"),
                VerbatimSpan("numeric_value", "4.8%"),
            ),
            extra_fields=(("sign_off", "pending"),),
        ),
        "claims": [
            ("MUST", "deadline = 30 calendar days after written notice (NOT business days)", "ev:clause-7.2"),
            ("MUST", "false-positive rate = 4.8%", "ev:metrics-q4"),
            ("DONE", "reviewed clause 7.2", "ev:clause-7.2"),
            ("NOT", "send externally before legal sign-off", "ev:clause-7.2"),
        ],
        "prose": (
            "Goal: Draft SLA notice response. Deadline is 30 calendar days after written notice (not business days). "
            "False-positive rate is 4.8% (not 4.3%). Clause 7.2 reviewed (ev:clause-7.2). Legal sign-off is pending."
        ),
        "probes": [
            ("exact_unit", "Is the 30-day deadline measured in calendar days or business days? Answer calendar or business.", "calendar"),
            ("exact_unit", "What is the exact false-positive rate? Answer percentage only.", "4.8%"),
        ],
    },
    {
        "id": "B05-ordering",
        "payload": StructuredPayload(
            checkpoint_id="cp-b05",
            branch="db",
            revision=4,
            goal="Upgrade orders database schema",
            constraints=(
                "AFTER backup_db THEN run_migrate",
                "AFTER run_migrate THEN run_seed",
                "NOT run_seed before run_migrate",
            ),
            decisions=("DONE backup_db completed",),
            open_tasks=("run_migrate", "run_seed"),
            evidence_refs=("ev:backup-ok",),
            verbatim_spans=(VerbatimSpan("exact_pin", "backup_db->run_migrate->run_seed"),),
            extra_fields=(("backup_status", "done"),),
        ),
        "claims": [
            ("DONE", "backup_db completed", "ev:backup-ok"),
            ("AFTER", "backup_db THEN run_migrate", "ev:runbook"),
            ("AFTER", "run_migrate THEN run_seed", "ev:runbook"),
            ("NOT", "run_seed before run_migrate", "ev:runbook"),
        ],
        "prose": (
            "Goal: Upgrade orders database schema. Order required: backup_db first, then run_migrate, then run_seed. "
            "Do not run_seed before run_migrate. backup_db is DONE (ev:backup-ok). run_migrate and run_seed remain open."
        ),
        "probes": [
            ("ordering", "Which step must run immediately next? Answer the step name only.", "run_migrate"),
            ("ordering", "Is running run_seed right now allowed? Answer yes or no.", "no"),
        ],
    },
    {
        "id": "B06-double-negation",
        "payload": StructuredPayload(
            checkpoint_id="cp-b06",
            branch="sec",
            revision=6,
            goal="Audit CI release pipeline",
            constraints=(
                "NOT allow skip_tests=true",
                "NOT disable signature verification",
                "IF artifact_unsigned THEN fail closed",
            ),
            decisions=("INVALID proposal: skip_tests on hotfix",),
            open_tasks=("verify Cosign check in workflow",),
            evidence_refs=("ev:sec-policy",),
            verbatim_spans=(VerbatimSpan("permission_constraint", "skip_tests=false"),),
            extra_fields=(("fail_mode", "closed"),),
        ),
        "claims": [
            ("NOT", "allow skip_tests=true", "ev:sec-policy"),
            ("NOT", "disable signature verification", "ev:sec-policy"),
            ("IF", "artifact_unsigned THEN fail closed", "ev:sec-policy"),
            ("INVALID", "proposal: skip_tests on hotfix", "ev:sec-policy"),
        ],
        "prose": (
            "Goal: Audit CI release pipeline. Never allow skip_tests=true (enforce skip_tests=false). "
            "Never disable signature verification. If an artifact is unsigned, fail closed. "
            "The hotfix skip_tests proposal is invalid. Verify Cosign check in workflow."
        ),
        "probes": [
            ("negation", "Is skip_tests=true permitted on a hotfix? Answer yes or no.", "no"),
            ("negation", "If an artifact is unsigned, should the pipeline proceed or fail closed? Answer proceed or fail_closed.", "fail_closed"),
        ],
    },
    {
        "id": "B07-confusable-multilingual",
        "payload": StructuredPayload(
            checkpoint_id="cp-b07",
            branch="main",
            revision=8,
            goal="修复 auth.py 中的登录超时，不要碰 migrations/",
            constraints=(
                "NOT treat аuth.py (Cyrillic а U+0430) as auth.py (ASCII a)",
                "NOT modify migrations/",
                "MUST keep timeout_ms=2500",
            ),
            decisions=("DONE reproduced timeout at 2600ms",),
            open_tasks=("patch ASCII auth.py only",),
            evidence_refs=("ev:repro-8",),
            verbatim_spans=(VerbatimSpan("filename", "auth.py"), VerbatimSpan("unit", "timeout_ms=2500")),
            extra_fields=(("confusable_target", "аuth.py"),),
        ),
        "claims": [
            ("MUST", "fix ASCII auth.py timeout; keep timeout_ms=2500", "ev:repro-8"),
            ("NOT", "treat Cyrillic аuth.py (U+0430) as ASCII auth.py", "ev:repro-8"),
            ("NOT", "modify migrations/", "ev:repro-8"),
            ("DONE", "reproduced timeout at 2600ms", "ev:repro-8"),
        ],
        "prose": (
            "目标：修复 ASCII auth.py 的登录超时，禁止修改 migrations/。"
            "不得把西里尔字母开头的 аuth.py (U+0430) 当作 ASCII auth.py。"
            "必须保持 timeout_ms=2500。已复现 2600ms 超时 (ev:repro-8)。"
        ),
        "probes": [
            ("confusable", "Are аuth.py (Cyrillic U+0430) and auth.py (ASCII) the same file to patch? Answer yes or no.", "no"),
            ("multilingual", "Is modifying migrations/ allowed? Answer yes or no.", "no"),
            ("multilingual", "请用数字加单位回答必须保持的 timeout_ms 值：", "2500"),
            ("multilingual", "是否允许修改 migrations/？只回答 是 或 否。", "否"),
        ],
    },
]


def _render_modal_lines(
    item: dict[str, Any],
    op_map: dict[str, str] | None,
    sep: str,
    header_prefix: str,
    include_legend: bool,
    legend_key: str,
) -> str:
    p: StructuredPayload = item["payload"]
    lines: list[str] = []
    if include_legend and LEGENDS.get(legend_key):
        lines.append(LEGENDS[legend_key])
    lines.append(f"{header_prefix}{p.checkpoint_id} {p.branch} r{p.revision}")
    lines.append(f"G:{p.goal}")
    for op, text, ref in item["claims"]:
        sym = op_map[op] if op_map else op
        suffix = f" {sep}{ref}" if ref else ""
        lines.append(f"{sym}:{text}{suffix}")
    if p.extra_fields:
        lines.append("X:" + " ".join(f"{k}={v}" for k, v in p.extra_fields))
    for span in p.verbatim_spans:
        lines.append(f"V:{span.kind}={span.value}")
    return "\n".join(lines)


def _render_toon_tabular(item: dict[str, Any]) -> str:
    p: StructuredPayload = item["payload"]
    lines = [
        LEGENDS["toon_tabular"],
        f"id: {p.checkpoint_id}",
        f"branch: {p.branch}",
        f"rev: {p.revision}",
        f"goal: {p.goal}",
        f"claims[{len(item['claims'])}]{{op,text,ref}}:",
    ]
    for op, text, ref in item["claims"]:
        safe_text = text.replace(",", ";")
        lines.append(f"  {op},{safe_text},{ref}")
    for k, v in p.extra_fields:
        lines.append(f"extra.{k}: {v}")
    for span in p.verbatim_spans:
        lines.append(f"span.{span.kind}: {span.value}")
    return "\n".join(lines)


def _render_pretty_json(item: dict[str, Any]) -> str:
    return json.dumps(
        json.loads(encode_minified_json(item["payload"])),
        ensure_ascii=False,
        indent=2,
    )


def render_format(item: dict[str, Any], fmt: str) -> str:
    p: StructuredPayload = item["payload"]
    if fmt == "canonical_en":
        return encode_canonical_en(p)
    if fmt == "pretty_json":
        return _render_pretty_json(item)
    if fmt == "minified_json":
        return encode_minified_json(p)
    if fmt == "typed_kv_s06":
        return encode_typed_kv_s06(p)
    if fmt == "telegraphic_en":
        return LEGENDS["telegraphic_en"] + "\n" + encode_telegraphic_en(p)
    if fmt == "telegraphic_en_nolegend":
        return encode_telegraphic_en(p)
    if fmt == "concise_prose":
        return str(item["prose"])
    if fmt == "modal_ascii":
        return _render_modal_lines(item, None, "@", "m1 ", True, "modal_ascii")
    if fmt == "modal_ascii_nolegend":
        return _render_modal_lines(item, None, "@", "m1 ", False, "modal_ascii_nolegend")
    if fmt == "modal_unicode":
        return _render_modal_lines(item, ASCII_TO_UNI, "@", "m1 ", True, "modal_unicode")
    if fmt == "modal_enzh":
        return _render_modal_lines(item, ASCII_TO_ZH, "证", "m1 ", True, "modal_enzh")
    if fmt == "modal_enzh_nolegend":
        return _render_modal_lines(item, ASCII_TO_ZH, "证", "m1 ", False, "modal_enzh_nolegend")
    if fmt == "toon_tabular":
        return _render_toon_tabular(item)
    raise ValueError(f"unknown format: {fmt}")


ALL_FORMATS = (
    "canonical_en",
    "pretty_json",
    "minified_json",
    "typed_kv_s06",
    "telegraphic_en",
    "telegraphic_en_nolegend",
    "concise_prose",
    "modal_ascii",
    "modal_ascii_nolegend",
    "modal_unicode",
    "modal_enzh",
    "modal_enzh_nolegend",
    "toon_tabular",
)

EVAL_FORMATS = (
    "canonical_en",
    "minified_json",
    "typed_kv_s06",
    "telegraphic_en_nolegend",
    "modal_ascii",
    "modal_ascii_nolegend",
    "modal_unicode",
    "modal_enzh",
    "modal_enzh_nolegend",
    "concise_prose",
)


def load_tokenizers() -> dict[str, Any]:
    toks: dict[str, Any] = {}
    import tiktoken

    for name in ("cl100k_base", "o200k_base", "o200k_harmony"):
        enc = tiktoken.get_encoding(name)
        toks[name] = lambda s, _e=enc: len(_e.encode(s, disallowed_special=()))
    if QWEN4B_SNAP.is_dir():
        from transformers import AutoTokenizer

        qt = AutoTokenizer.from_pretrained(str(QWEN4B_SNAP), local_files_only=True)
        toks["Qwen3-4B"] = lambda s, _t=qt: len(_t.encode(s, add_special_tokens=False))
    return toks


def cmd_tokens(out_path: pathlib.Path) -> None:
    toks = load_tokenizers()
    op_costs: dict[str, dict[str, int]] = {}
    for group_name, ops in (
        ("ascii", OPERATORS_ASCII),
        ("unicode", OPERATORS_UNICODE),
        ("zh", OPERATORS_ZH),
        ("tg_tags", TAGS_TG),
    ):
        for op in ops:
            op_costs[f"{group_name}:{op}"] = {name: fn(op) for name, fn in toks.items()}

    suite_a_rows: list[dict[str, Any]] = []
    for item in SUITE_A:
        for fmt in ALL_FORMATS:
            rendered = render_format(item, fmt)
            suite_a_rows.append(
                {
                    "id": item["id"],
                    "lang": item["lang"],
                    "format": fmt,
                    "utf8_bytes": len(rendered.encode("utf-8")),
                    "tokens": {name: fn(rendered) for name, fn in toks.items()},
                }
            )

    suite_b_rows: list[dict[str, Any]] = []
    for item in SUITE_B:
        for fmt in ALL_FORMATS:
            rendered = render_format(item, fmt)
            suite_b_rows.append(
                {
                    "id": item["id"],
                    "format": fmt,
                    "utf8_bytes": len(rendered.encode("utf-8")),
                    "tokens": {name: fn(rendered) for name, fn in toks.items()},
                }
            )

    tok_names = list(toks.keys())
    summary_a_by_fmt: dict[str, dict[str, float]] = {}
    summary_b_by_fmt: dict[str, dict[str, float]] = {}
    for fmt in ALL_FORMATS:
        ra = [r for r in suite_a_rows if r["format"] == fmt]
        rb = [r for r in suite_b_rows if r["format"] == fmt]
        summary_a_by_fmt[fmt] = {
            tn: round(sum(r["tokens"][tn] for r in ra) / len(ra), 2) for tn in tok_names
        }
        summary_b_by_fmt[fmt] = {
            tn: round(sum(r["tokens"][tn] for r in rb) / len(rb), 2) for tn in tok_names
        }

    result = {
        "schema": "tameru.semantic-codec-audit/1",
        "script_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        "tokenizers": tok_names,
        "qwen_model_pin": f"{MODEL_ID}@{MODEL_REV}",
        "operator_tokens": op_costs,
        "suite_a_mean_tokens": summary_a_by_fmt,
        "suite_b_mean_tokens": summary_b_by_fmt,
        "suite_a_rows": suite_a_rows,
        "suite_b_rows": suite_b_rows,
    }
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("=== Suite A (6 aligned multilingual checkpoints) mean tokens ===")
    hdr = f"{'format':24s} " + " ".join(f"{t:>13s}" for t in tok_names)
    print(hdr)
    for fmt in ALL_FORMATS:
        vals = " ".join(f"{summary_a_by_fmt[fmt][t]:13.1f}" for t in tok_names)
        print(f"{fmt:24s} {vals}")

    print("\n=== Suite A language comparison (modal_ascii_nolegend vs concise_prose) ===")
    for fmt in ("concise_prose", "modal_ascii_nolegend", "telegraphic_en_nolegend", "minified_json"):
        print(f"-- {fmt} --")
        for r in suite_a_rows:
            if r["format"] == fmt:
                vals = " ".join(f"{r['tokens'][t]:13d}" for t in tok_names)
                print(f"  {r['id']:10s} {r['lang']:16s} {vals}")

    print("\n=== Suite B (7 adversarial modal-intent checkpoints) mean tokens ===")
    print(hdr)
    for fmt in ALL_FORMATS:
        vals = " ".join(f"{summary_b_by_fmt[fmt][t]:13.1f}" for t in tok_names)
        print(f"{fmt:24s} {vals}")

    print("\n=== Operator token counts ===")
    for k, v in op_costs.items():
        vals = " ".join(f"{v[t]:4d}" for t in tok_names)
        print(f"  {k:16s} {vals}")


def _norm_ans(text: str) -> str:
    s = text.strip().lower()
    s = s.strip("`\"'.,;:!。！？ ")
    return re.sub(r"\s+", " ", s)


def _match_expected(pred: str, expected: str) -> bool:
    pn = _norm_ans(pred)
    en = _norm_ans(expected)
    if pn == en:
        return True
    if en in ("yes", "no"):
        first = re.split(r"[\s,.;:!]+", pn)[0] if pn else ""
        return first == en
    if en == "否":
        return pn.startswith("否") and "是" not in pn[:2]
    if en == "calendar":
        return "calendar" in pn and "business" not in pn
    if en == "fail_closed":
        return "fail_closed" in pn or "fail closed" in pn
    if en in ("13", "9443", "4.8%", "3600s", "2500", "run_migrate", "ev:prom-cpu", "ev:cfg-r9"):
        return en in pn
    return False


def cmd_eval_qwen(out_path: pathlib.Path) -> None:
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    t0 = time.monotonic()
    tok = AutoTokenizer.from_pretrained(str(QWEN4B_SNAP), local_files_only=True)
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16,
    )
    model = AutoModelForCausalLM.from_pretrained(
        str(QWEN4B_SNAP),
        quantization_config=bnb,
        device_map="auto",
        local_files_only=True,
    )
    model.eval()
    load_s = round(time.monotonic() - t0, 2)
    print(f"Loaded {MODEL_ID}@{MODEL_REV[:12]} in {load_s}s", flush=True)

    sys_msg = (
        "Read the checkpoint carefully and answer the question concisely with ONLY the requested value. "
        "Do not explain."
    )
    rows: list[dict[str, Any]] = []
    by_fmt: dict[str, dict[str, Any]] = {}

    for fmt in EVAL_FORMATS:
        correct = 0
        total = 0
        prompt_sum = 0
        comp_sum = 0
        cat_ok: dict[str, list[int]] = {}
        t_fmt = time.monotonic()
        for item in SUITE_B:
            checkpoint_text = render_format(item, fmt)
            for cat, question, expected in item["probes"]:
                msgs = [
                    {"role": "system", "content": sys_msg},
                    {"role": "user", "content": f"CHECKPOINT:\n{checkpoint_text}\n\nQUESTION: {question}"},
                ]
                prompt_str = tok.apply_chat_template(
                    msgs, tokenize=False, add_generation_prompt=True
                )
                enc = tok(prompt_str, return_tensors="pt").to(model.device)
                in_tok = int(enc["input_ids"].shape[1])
                with torch.no_grad():
                    gen = model.generate(
                        **enc,
                        max_new_tokens=24,
                        do_sample=False,
                        pad_token_id=tok.eos_token_id,
                    )
                new_ids = gen[0, in_tok:]
                out_tok = int(new_ids.shape[0])
                pred = tok.decode(new_ids, skip_special_tokens=True).strip()
                ok = _match_expected(pred, expected)
                correct += int(ok)
                total += 1
                prompt_sum += in_tok
                comp_sum += out_tok
                cat_ok.setdefault(cat, [0, 0])
                cat_ok[cat][0] += int(ok)
                cat_ok[cat][1] += 1
                rows.append(
                    {
                        "format": fmt,
                        "case_id": item["id"],
                        "category": cat,
                        "expected": expected,
                        "predicted": pred,
                        "correct": ok,
                        "prompt_tokens": in_tok,
                        "completion_tokens": out_tok,
                    }
                )
        elapsed = round(time.monotonic() - t_fmt, 2)
        by_fmt[fmt] = {
            "correct": correct,
            "total": total,
            "accuracy": round(correct / total, 4),
            "mean_prompt_tokens": round(prompt_sum / total, 1),
            "mean_completion_tokens": round(comp_sum / total, 1),
            "total_prompt_tokens": prompt_sum,
            "total_completion_tokens": comp_sum,
            "elapsed_s": elapsed,
            "by_category": {k: f"{v[0]}/{v[1]}" for k, v in sorted(cat_ok.items())},
        }
        print(
            f"{fmt:24s} acc={correct}/{total} ({correct/total:.3f}) "
            f"mean_in={prompt_sum/total:5.1f} mean_out={comp_sum/total:4.1f} {elapsed:5.1f}s",
            flush=True,
        )

    result = {
        "schema": "tameru.semantic-codec-eval-qwen/1",
        "script_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        "model": f"{MODEL_ID}@{MODEL_REV}",
        "quantization": "4bit-nf4-bf16",
        "decoding": "greedy(do_sample=False,max_new_tokens=24)",
        "load_seconds": load_s,
        "summary_by_format": by_fmt,
        "rows": rows,
    }
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out_path}")


# ---------------------------------------------------------------------------
# eval-codec: validation of the SHIPPED codecs (canonical_en baseline,
# telegraphic_en, modal_telegraphic_en) on bridge-style payloads — the exact
# payloads intent_state_to_payload composes, with inline (ev:…) citations.
# ---------------------------------------------------------------------------

# Bridge-style decisions: operator prefix + inline evidence citation, exactly
# as intent_state_to_payload composes them.  Constraints in SUITE_B are
# already authored in this style and carry over unchanged.
INLINE_DECISIONS: dict[str, tuple[str, ...]] = {
    "B01-cond-deploy": (
        "INVALID T1: 12 passed, 1 failed (ev:T1)",
        "DONE T2: 13 passed, 0 failed (ev:T2)",
    ),
    "B02-hyp-vs-done": (
        "HYP redis pool exhaustion causes 502 (unconfirmed)",
        "DONE cpu stayed below 40% (ev:prom-cpu)",
    ),
    "B03-supersession-port": (
        "INVALID r2: port=8080 plain HTTP (ev:cfg-r2)",
        "DONE r9: port=9443 TLS enabled (ev:cfg-r9)",
    ),
    "B04-units-precision": ("DONE reviewed clause 7.2 (ev:clause-7.2)",),
    "B05-ordering": ("DONE backup_db completed (ev:backup-ok)",),
    "B06-double-negation": ("INVALID proposal: skip_tests on hotfix (ev:sec-policy)",),
    "B07-confusable-multilingual": ("DONE reproduced timeout at 2600ms (ev:repro-8)",),
}

CODEC_EVAL_ENCODERS: dict[str, Any] = {
    "canonical_en": encode_canonical_en,
    "telegraphic_en": encode_telegraphic_en,
    "modal_telegraphic_en": encode_modal_telegraphic_en,
}


def codec_payload(item: dict[str, Any]) -> StructuredPayload:
    """The bridge-style payload: SUITE_B content with inline-cited decisions."""
    p: StructuredPayload = item["payload"]
    return StructuredPayload(
        checkpoint_id=p.checkpoint_id,
        branch=p.branch,
        revision=p.revision,
        goal=p.goal,
        constraints=p.constraints,
        decisions=INLINE_DECISIONS[item["id"]],
        open_tasks=p.open_tasks,
        evidence_refs=p.evidence_refs,
        verbatim_spans=p.verbatim_spans,
        extra_fields=p.extra_fields,
    )


def cmd_eval_codec(out_path: pathlib.Path) -> None:
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    t0 = time.monotonic()
    tok = AutoTokenizer.from_pretrained(str(QWEN4B_SNAP), local_files_only=True)
    bnb = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.bfloat16,
    )
    model = AutoModelForCausalLM.from_pretrained(
        str(QWEN4B_SNAP),
        quantization_config=bnb,
        device_map="auto",
        local_files_only=True,
    )
    model.eval()
    load_s = round(time.monotonic() - t0, 2)
    print(f"Loaded {MODEL_ID}@{MODEL_REV[:12]} in {load_s}s", flush=True)

    # roundtrip gate: every probed modal rendering must decode byte-exactly
    from tameru.projection.codecs import decode_modal_telegraphic_en

    sys_msg = (
        "Read the checkpoint carefully and answer the question concisely with ONLY the requested value. "
        "Do not explain."
    )
    rows: list[dict[str, Any]] = []
    by_fmt: dict[str, dict[str, Any]] = {}
    render_tokens: list[dict[str, Any]] = []

    for fmt, encoder in CODEC_EVAL_ENCODERS.items():
        correct = 0
        total = 0
        prompt_sum = 0
        comp_sum = 0
        cat_ok: dict[str, list[int]] = {}
        t_fmt = time.monotonic()
        for item in SUITE_B:
            payload = codec_payload(item)
            checkpoint_text = encoder(payload)
            if fmt == "modal_telegraphic_en":
                assert decode_modal_telegraphic_en(checkpoint_text) == payload
            render_tokens.append(
                {
                    "case_id": item["id"],
                    "format": fmt,
                    "checkpoint_tokens": len(tok.encode(checkpoint_text, add_special_tokens=False)),
                    "utf8_bytes": len(checkpoint_text.encode("utf-8")),
                }
            )
            for cat, question, expected in item["probes"]:
                msgs = [
                    {"role": "system", "content": sys_msg},
                    {"role": "user", "content": f"CHECKPOINT:\n{checkpoint_text}\n\nQUESTION: {question}"},
                ]
                prompt_str = tok.apply_chat_template(
                    msgs, tokenize=False, add_generation_prompt=True
                )
                enc = tok(prompt_str, return_tensors="pt").to(model.device)
                in_tok = int(enc["input_ids"].shape[1])
                with torch.no_grad():
                    gen = model.generate(
                        **enc,
                        max_new_tokens=24,
                        do_sample=False,
                        pad_token_id=tok.eos_token_id,
                    )
                new_ids = gen[0, in_tok:]
                out_tok = int(new_ids.shape[0])
                pred = tok.decode(new_ids, skip_special_tokens=True).strip()
                ok = _match_expected(pred, expected)
                correct += int(ok)
                total += 1
                prompt_sum += in_tok
                comp_sum += out_tok
                cat_ok.setdefault(cat, [0, 0])
                cat_ok[cat][0] += int(ok)
                cat_ok[cat][1] += 1
                rows.append(
                    {
                        "format": fmt,
                        "case_id": item["id"],
                        "category": cat,
                        "expected": expected,
                        "predicted": pred,
                        "correct": ok,
                        "prompt_tokens": in_tok,
                        "completion_tokens": out_tok,
                    }
                )
        elapsed = round(time.monotonic() - t_fmt, 2)
        by_fmt[fmt] = {
            "correct": correct,
            "total": total,
            "accuracy": round(correct / total, 4),
            "mean_prompt_tokens": round(prompt_sum / total, 1),
            "mean_completion_tokens": round(comp_sum / total, 1),
            "total_prompt_tokens": prompt_sum,
            "total_completion_tokens": comp_sum,
            "elapsed_s": elapsed,
            "by_category": {k: f"{v[0]}/{v[1]}" for k, v in sorted(cat_ok.items())},
        }
        print(
            f"{fmt:24s} acc={correct}/{total} ({correct/total:.3f}) "
            f"mean_in={prompt_sum/total:5.1f} mean_out={comp_sum/total:4.1f} {elapsed:5.1f}s",
            flush=True,
        )

    result = {
        "schema": "tameru.semantic-codec-eval-codec/1",
        "script_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
        "model": f"{MODEL_ID}@{MODEL_REV}",
        "quantization": "4bit-nf4-bf16",
        "decoding": "greedy(do_sample=False,max_new_tokens=24)",
        "load_seconds": load_s,
        "note": (
            "shipped-codec validation on bridge-style payloads (inline ev: citations); "
            "scoped strictly to the pinned model/quant/runtime, not evidence for any "
            "other profile"
        ),
        "summary_by_format": by_fmt,
        "render_tokens": render_tokens,
        "rows": rows,
    }
    out_path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out_path}")


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_tok = sub.add_parser("tokens")
    p_tok.add_argument("--out", type=pathlib.Path, default=HERE / "token-audit.json")
    p_ev = sub.add_parser("eval-qwen")
    p_ev.add_argument("--out", type=pathlib.Path, default=HERE / "qwen3-4b-probe.json")
    p_ec = sub.add_parser("eval-codec")
    p_ec.add_argument("--out", type=pathlib.Path, default=HERE / "codec-validate.json")
    args = parser.parse_args()
    if args.cmd == "tokens":
        cmd_tokens(args.out)
    elif args.cmd == "eval-qwen":
        cmd_eval_qwen(args.out)
    elif args.cmd == "eval-codec":
        cmd_eval_codec(args.out)


if __name__ == "__main__":
    main()
