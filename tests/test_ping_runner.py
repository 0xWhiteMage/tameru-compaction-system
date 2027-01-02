from tameru.agent_formats import detect_test_runner, preprocess_test_output, _classify_ping
from tameru.compress_context import compress_context


def test_ping_detect_and_compress():
    text = (
        "PING db.internal (10.0.0.12) 56(84) bytes of data.\n"
        + "".join(
            f"64 bytes from 10.0.0.12: icmp_seq={i} ttl=64 time=0.{100 + i * 13 % 800} ms\n"
            for i in range(40)
        )
        + "Request timeout for icmp_seq 40\n"
        + "\n"
        + "--- db.internal ping statistics ---\n"
        + "50 packets transmitted, 40 received, 20% packet loss, time 49077ms\n"
        + "rtt min/avg/max/mdev = 0.101/0.512/0.998/0.201 ms\n"
    )

    assert detect_test_runner(text) == "ping"

    for query in ("", "is there packet loss"):
        out = compress_context(text, query, ccr=False, citations=False).compressed_text
        assert "20% packet loss" in out
        assert "PING db.internal" in out
        assert "Request timeout for icmp_seq 40" in out
        assert "rtt min/avg/max/mdev" in out
        assert len(out) < 0.35 * len(text)


def test_ping_classify_keeps_header_first_two_last_and_max():
    lines = (
        ["PING h (10.0.0.1) 56(84) bytes of data."]
        + [f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.{i} ms" for i in range(9)]
        + ["64 bytes from 10.0.0.1: icmp_seq=9 ttl=64 time=250 ms"]
        + [f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.0 ms" for i in range(10, 14)]
    )

    keep, _, _ = _classify_ping(lines)
    kept = [index for index, value in enumerate(keep) if value]

    assert kept == [0, 1, 2, 10, 14]


def test_ping_requires_at_least_eight_reply_lines():
    text = (
        "PING h (10.0.0.1) 56(84) bytes of data.\n"
        + "".join(
            f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.{i} ms\n"
            for i in range(7)
        )
    )

    assert detect_test_runner(text) != "ping"


def test_ping_malformed_time_tokens_do_not_raise_and_fail_open():
    malformed_multi_dot = "64 bytes from 10.0.0.1: icmp_seq=5 ttl=64 time=1.4.2 ms"
    malformed_lone_dot = "64 bytes from 10.0.0.1: icmp_seq=6 ttl=64 time=. ms"
    text = (
        "PING h (10.0.0.1) 56(84) bytes of data.\n"
        + "".join(
            f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.{i} ms\n"
            for i in range(5)
        )
        + f"{malformed_multi_dot}\n"
        + f"{malformed_lone_dot}\n"
        + "".join(
            f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.{i} ms\n"
            for i in range(7, 13)
        )
    )

    out = preprocess_test_output(text)
    assert out is not None
    assert malformed_multi_dot in out
    assert malformed_lone_dot in out

    keep, _, _ = _classify_ping(text.splitlines())
    lines = text.splitlines()
    assert keep[lines.index(malformed_multi_dot)] is True
    assert keep[lines.index(malformed_lone_dot)] is True


def test_ping_all_malformed_time_tokens_fail_open():
    text = (
        "PING h (10.0.0.1) 56(84) bytes of data.\n"
        + "".join(
            f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.4.{i} ms\n"
            for i in range(5)
        )
        + "".join(
            f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=. ms\n"
            for i in range(5, 10)
        )
    )

    assert detect_test_runner(text) != "ping"
    assert preprocess_test_output(text) is None


def test_ping_keeps_dup_reply_lines():
    dup_line = "64 bytes from 10.0.0.1: icmp_seq=3 ttl=64 time=1.5 ms (DUP!)"
    text = (
        "PING db.internal (10.0.0.1) 56(84) bytes of data.\n"
        + "".join(
            f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.{i} ms\n"
            for i in range(4)
        )
        + f"{dup_line}\n"
        + "".join(
            f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.{i} ms\n"
            for i in range(4, 15)
        )
        + "\n--- db.internal ping statistics ---\n"
        + "15 packets transmitted, 15 received, +1 duplicates, 0% packet loss, time 14012ms\n"
    )

    out = preprocess_test_output(text)
    assert out is not None
    assert dup_line in out

    lines = text.splitlines()
    keep, _, _ = _classify_ping(lines)
    assert keep[lines.index(dup_line)] is True

    compressed = compress_context(text, "", ccr=False, citations=False).compressed_text
    assert dup_line in compressed


def test_ping_keeps_other_trailing_annotations_and_allows_trailing_whitespace():
    annotated_line = "64 bytes from 10.0.0.2: icmp_seq=4 ttl=64 time=1.2 ms (DIFFERENT ADDRESS!)"
    lines = (
        ["PING h (10.0.0.1) 56(84) bytes of data."]
        + [f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.{i} ms  " for i in range(5)]
        + [annotated_line]
        + [f"64 bytes from 10.0.0.1: icmp_seq={i} ttl=64 time=1.{i} ms\r" for i in range(5, 11)]
    )

    keep, _, _ = _classify_ping(lines)
    assert keep[lines.index(annotated_line)] is True
    # Ordinary replies with trailing spaces/CR are still reduced
    assert keep.count(False) > 0
