import importlib

c = importlib.import_module("tameru.compress_context")
lv = importlib.import_module("tameru.core.lexical_verify")


def test_source_key_collection_preserves_order_and_deduplicates(monkeypatch):
    monkeypatch.setattr(lv, "_extract_entities", lambda query: ["alpha", "beta", "alpha"])  # owner module
    monkeypatch.setattr(lv, "_extract_terms", lambda query: ["beta", "gamma", "missing"])  # owner module
    assert c._source_keys("query", "alpha beta gamma") == ["alpha", "beta", "gamma"]
    assert c._source_keys("query", "") == []
