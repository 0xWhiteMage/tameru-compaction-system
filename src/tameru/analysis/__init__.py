"""Text analysis kernel (C01b): query terms, fingerprints, masking.

The analysis package holds the deterministic text-analysis primitives shared
by the reducers (C02), the compaction pipeline (C03) and the envelope (C05).
It may import the foundations (C01) but never any consumer layer, keeping the
kernel a leaf in the dependency DAG.
"""
