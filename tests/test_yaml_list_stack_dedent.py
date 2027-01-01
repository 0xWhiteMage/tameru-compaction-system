"""Regression tests for popping YAML list_stack on dedent in _adapt_yaml."""
from __future__ import annotations

from tameru.compress_context import compress_context
from tameru.format_adapters import FormatLimits, _adapt_yaml


SIBLING_SECTION_YAML = """\
services:
  - name: web
    port: 8080
    replicas: 3
  - name: worker
    port: 9090
    replicas: 2
  - name: scheduler
    port: 7070
    replicas: 1
monitoring:
  enabled: true
  interval: 30s
  retention: 14d
  endpoint: metrics.internal
database:
  host: db.internal
  port: 5432
  pool_size: 20
  ssl_mode: require
"""


def test_compress_context_keeps_later_sibling_section_after_yaml_list() -> None:
    result = compress_context(
        SIBLING_SECTION_YAML,
        "what is the db.internal host",
        ccr=False,
        citations=False,
    )
    assert "database:" in result.compressed_text
    assert "host: db.internal" in result.compressed_text
    assert "- name: scheduler" not in result.compressed_text
    assert "- name: web" not in result.compressed_text


def test_adapt_yaml_pops_list_stack_on_sibling_mapping_dedent() -> None:
    result = _adapt_yaml(SIBLING_SECTION_YAML, ("db.internal",), FormatLimits())
    assert result.applied
    assert "database:" in result.text
    assert "host: db.internal" in result.text
    assert "services:" not in result.text
    assert "- name: scheduler" not in result.text


def test_adapt_yaml_pops_list_stack_for_same_indent_sibling_mapping_key() -> None:
    text = """\
metadata:
  name: api-deploy
  namespace: prod
spec:
  containers:
  - name: app
    image: shop/app:1.0
  - name: sidecar
    image: shop/sidecar:1.0
  restartPolicy: Always
  nodeName: node-1
status:
  phase: Running
  podIP: 10.0.0.12
"""
    result = _adapt_yaml(text, ("restartPolicy",), FormatLimits())
    assert result.applied
    assert "restartPolicy: Always" in result.text
    assert "spec:" in result.text


def test_adapt_yaml_pops_inner_list_stack_while_preserving_outer_list_anchor() -> None:
    text = """\
groups:
  - name: team-a
    members:
      - alice
      - bob
    role:
      level: superadmin
      scope: global
  - name: team-b
    members:
      - charlie
      - dana
    role:
      level: viewer
      scope: local
"""
    result = _adapt_yaml(text, ("superadmin",), FormatLimits())
    assert result.applied
    assert "- name: team-a" in result.text
    assert "level: superadmin" in result.text
    assert "- name: team-b" not in result.text


def test_adapt_yaml_preserves_enclosing_list_anchor_for_child_match() -> None:
    text = """\
services:
  - name: web
    # comment inside list item
    port: 8080
    replicas: 3
  - name: worker
    port: 9090
    replicas: 2
database:
  host: db.internal
  port: 5432
"""
    result = _adapt_yaml(text, ("8080",), FormatLimits())
    assert result.applied
    assert "- name: web" in result.text
    assert "port: 8080" in result.text
    assert "- name: worker" not in result.text
    assert "db.internal" not in result.text


def test_adapt_yaml_document_separator_clears_prior_list_stack() -> None:
    text = """\
items:
  - name: alpha
    value: 1
  - name: beta
    value: 2
---
settings:
  endpoint: api.internal
  timeout: 30
  retries: 3
  tls: true
  region: us-east-1
"""
    result = _adapt_yaml(text, ("api.internal",), FormatLimits())
    assert result.applied
    assert "endpoint: api.internal" in result.text
    assert "- name: beta" not in result.text
