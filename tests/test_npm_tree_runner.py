from tameru.agent_formats import detect_test_runner, preprocess_test_output, _classify_npm_tree
from tameru.compress_context import compress_context


def test_npm_tree_detect_and_compress():
    text = (
        "app@1.0.0 /srv/app\n"
        + "".join(f"├── pkg-{i}@1.{i}.0\n" for i in range(40))
        + "├── UNMET PEER DEPENDENCY react@18.2.0\n"
        + "└─┬ legacy-widget@0.3.1\n"
        + '  └── lodash@3.10.1 invalid: "^4.17.0" from legacy-widget\n'
        + "\n"
        + "npm ERR! code ELSPROBLEMS\n"
    )

    assert detect_test_runner(text) == "npm_tree"

    compressed = compress_context(text, "", ccr=False, citations=False).compressed_text
    assert "UNMET PEER DEPENDENCY react@18.2.0" in compressed
    assert "lodash@3.10.1 invalid" in compressed
    assert "legacy-widget@0.3.1" in compressed
    assert "app@1.0.0" in compressed
    assert "npm ERR! code ELSPROBLEMS" in compressed
    assert len(compressed) < len(text) / 2


def test_npm_tree_nested_ancestors():
    lines = [
        "app@1.0.0 /srv/app",
        "├── a@1.0.0",
        "├─┬ b@1.0.0",
        "│ ├── c@1.0.0",
        "│ └─┬ d@1.0.0",
        "│   └── e@1.0.0 extraneous",
        "└── f@1.0.0",
    ]

    keep = _classify_npm_tree(lines)[0]
    assert keep == [True, True, True, False, True, True, False]


def test_npm_tree_ascii_detect():
    text = (
        "app@1.0.0 C:\\app\n"
        + "".join(f"+-- pkg-{i}@1.0.0\n" for i in range(12))
        + "`-- missing-dep@2.0.0 missing\n"
    )

    assert detect_test_runner(text) == "npm_tree"


def test_npm_tree_negatives():
    plain_log = "\n".join(f"INFO step {i}" for i in range(20))
    assert detect_test_runner(plain_log) != "npm_tree"

    small_tree = "app@1.0.0 /srv/app\n" + "".join(
        f"├── pkg-{i}@1.0.0\n" for i in range(5)
    )
    assert detect_test_runner(small_tree) != "npm_tree"


def _tree_with_transitive_packages() -> str:
    return (
        "shop@1.0.0 /srv/shop\n"
        + "".join(f"├── plain-{i}@1.0.{i}\n" for i in range(12))
        + "├─┬ express@4.18.2\n"
        + "│ ├── accepts@1.3.8\n"
        + "│ ├─┬ body-parser@1.20.1\n"
        + "│ │ ├── bytes@3.1.2\n"
        + "│ │ └─┬ raw-body@2.5.1\n"
        + "│ │   └── unpipe@1.0.0\n"
        + "│ └── cookie@0.5.0\n"
        + "".join(f"├── tail-{i}@2.0.{i}\n" for i in range(12))
        + "└─┬ finalhandler@1.2.0\n"
        + "  └── statuses@2.0.1\n"
    )


def _kept_tree_lines(out: str | None) -> list[str]:
    assert out is not None
    return [line for line in out.splitlines() if "@" in line]


UNPIPE_PATH = [
    "├─┬ express@4.18.2",
    "│ ├─┬ body-parser@1.20.1",
    "│ │ └─┬ raw-body@2.5.1",
    "│ │   └── unpipe@1.0.0",
]
ALWAYS_KEPT = ["shop@1.0.0 /srv/shop", "├── plain-0@1.0.0"]


def test_npm_tree_query_hit_keeps_ancestor_chain():
    text = _tree_with_transitive_packages()
    query = "which dependency pulls in unpipe?"

    assert _kept_tree_lines(preprocess_test_output(text, query)) == ALWAYS_KEPT + UNPIPE_PATH
    compressed = compress_context(text, query, ccr=False, citations=False).compressed_text
    assert _kept_tree_lines(compressed) == ALWAYS_KEPT + UNPIPE_PATH


def test_npm_tree_query_hits_keep_every_chain():
    text = _tree_with_transitive_packages()

    # express is both a hit and an ancestor of the unpipe hit.
    out = preprocess_test_output(text, "unpipe express statuses")
    assert _kept_tree_lines(out) == ALWAYS_KEPT + UNPIPE_PATH + [
        "└─┬ finalhandler@1.2.0",
        "  └── statuses@2.0.1",
    ]


def test_npm_tree_query_hit_keeps_ascii_ancestor_chain():
    text = _tree_with_transitive_packages().translate(
        str.maketrans({"├": "+", "└": "`", "─": "-", "┬": "-", "│": "|"})
    )

    assert _kept_tree_lines(preprocess_test_output(text, "unpipe")) == [
        "shop@1.0.0 /srv/shop",
        "+-- plain-0@1.0.0",
        "+-- express@4.18.2",
        "| +-- body-parser@1.20.1",
        "| | `-- raw-body@2.5.1",
        "| |   `-- unpipe@1.0.0",
    ]


def test_npm_tree_top_level_query_hit_keeps_no_other_package():
    text = _tree_with_transitive_packages()
    out = preprocess_test_output(text, "tail-7")
    assert _kept_tree_lines(out) == ALWAYS_KEPT + ["├── tail-7@2.0.7"]


def test_npm_tree_broad_query_still_selects_nothing():
    text = _tree_with_transitive_packages()
    assert preprocess_test_output(text, "tail") == preprocess_test_output(text, "")
