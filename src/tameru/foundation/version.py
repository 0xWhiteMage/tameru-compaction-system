"""The engine release version, declared at the foundation layer.

The release bump keeps this in step with pyproject.toml and
src/tameru/__init__.py. Cache keys and memo versioning bind to it, so it
lives in layer 0 where every consumer can depend on it without cycles.
"""

ENGINE_VERSION = "2.0.0rc1"
