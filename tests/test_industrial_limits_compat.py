"""S1.8 compat bridge: ``IndustrialLimits().format_limits()`` keeps working
through the flat ``tameru.industrial`` and root ``tameru`` import surfaces.
The method was re-attached to the record in ``tameru.formats.profiles`` — the
foundation module itself still never imports the format layer.
"""
from __future__ import annotations


def test_format_limits_method_via_flat_import():
    from tameru.format_adapters import FormatLimits
    from tameru.industrial import IndustrialLimits

    limits = IndustrialLimits(max_records=7, max_record_chars=70, max_fields=700)
    got = limits.format_limits()
    assert isinstance(got, FormatLimits)
    assert (got.max_records, got.max_record_chars, got.max_fields) == (7, 70, 700)


def test_format_limits_method_via_root_import():
    import tameru

    limits = tameru.IndustrialLimits()
    got = limits.format_limits()
    assert (got.max_records, got.max_record_chars, got.max_fields) == (
        limits.max_records,
        limits.max_record_chars,
        limits.max_fields,
    )
