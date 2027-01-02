"""Industrial format adapter contracts."""
from __future__ import annotations

import csv
import io
import json
import unittest

from tameru.compress_context import compress_context
from tameru.format_adapters import FormatLimits, _jsonl_candidate_line, adapt_format, detect_format


class FormatDetectionTests(unittest.TestCase):
    def test_detects_supported_industrial_formats(self):
        cases = {
            "ndjson": "{\"id\":1}\n{\"id\":2}\n{\"id\":3}",
            "csv": "id,name,status\n1,alpha,ok\n2,beta,fail",
            "tsv": "id\tname\tstatus\n1\talpha\tok\n2\tbeta\tfail",
            "markdown": "# Runbook\n\n## Deploy\nUse release-77.",
            "yaml": "services:\n  api:\n    host: prod-77\n",
            "xml": "<catalog>\n<item id=\"1\">alpha</item>\n</catalog>",
            "html": "<!doctype html><html><body>alpha</body></html>",
            "sql": "CREATE TABLE alpha (id int);\nCREATE TABLE beta (id int);",
            "ini": "[alpha]\nhost=alpha-1\n\n[beta]\nhost=beta-2",
            "vertical": "東\n京\n都\n庁\n舎\n案\n内",
        }
        for expected, text in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(detect_format(text), expected)


class NdjsonAdapterTests(unittest.TestCase):
    def test_cjk_selector_does_not_match_shared_single_grapheme(self):
        records = [
            {"id": 1, "city": "東京", "value": "wanted"},
            {"id": 2, "city": "東北", "value": "distractor"},
            {"id": 3, "city": "大阪", "value": "other"},
        ]
        source = "\n".join(json.dumps(record, ensure_ascii=False) for record in records)
        result = adapt_format(source, "東京")
        self.assertTrue(result.applied)
        self.assertEqual(result.kept_records, 1)
        self.assertIn('"city": "東京"', result.text)
        self.assertNotIn('"city": "東北"', result.text)

    def test_keeps_exact_matching_records_and_valid_ndjson(self):
        lines = [
            json.dumps({"id": index, "device": f"device-{index}", "status": "ok"})
            for index in range(100)
        ]
        source = "\n".join(lines)
        result = adapt_format(source, "status for device-77")
        self.assertTrue(result.applied)
        self.assertEqual(result.format, "ndjson")
        self.assertEqual(result.total_records, 100)
        self.assertEqual(result.kept_records, 1)
        self.assertEqual(result.text, lines[77])
        for line in result.text.splitlines():
            json.loads(line)

    def test_malformed_record_declines_without_rewrite(self):
        source = '{"id":1}\nnot-json\n{"id":2}'
        result = adapt_format(source, "id 2")
        self.assertFalse(result.applied)
        self.assertEqual(result.text, source)
        self.assertFalse(result.structurally_valid)

    def test_record_limit_declines(self):
        source = "\n".join(json.dumps({"id": index}) for index in range(5))
        result = adapt_format(source, "id 4", FormatLimits(max_records=4))
        self.assertFalse(result.applied)
        self.assertIn("record limit", result.reason)


class DelimitedAdapterTests(unittest.TestCase):
    def test_csv_preserves_quoted_commas_and_embedded_newlines(self):
        source = (
            'id,name,notes\r\n'
            '1,alpha,"ordinary, record"\r\n'
            '77,target,"first line\r\nsecond line device-77"\r\n'
            '120,other,"device-120"\r\n'
        )
        result = adapt_format(source, "device-77")
        self.assertTrue(result.applied)
        self.assertEqual(result.format, "csv")
        self.assertIn('77,target,"first line\r\nsecond line device-77"', result.text)
        self.assertNotIn("device-120", result.text)
        parsed = list(csv.reader(io.StringIO(result.text)))
        self.assertEqual(parsed[0], ["id", "name", "notes"])
        self.assertEqual(parsed[1][0], "77")

    def test_tsv_keeps_header_and_exact_identifier(self):
        source = "id\tname\tstatus\n12\twidget-12\tready\n120\twidget-120\tfailed"
        result = adapt_format(source, "widget-12")
        self.assertTrue(result.applied)
        self.assertEqual(result.format, "tsv")
        self.assertIn("widget-12", result.text)
        self.assertNotIn("widget-120", result.text)


class MarkdownAdapterTests(unittest.TestCase):
    def test_retains_heading_chain_and_atomic_fence(self):
        source = """# Operations

## Archive
Old material.

## Deployment
### Production
```yaml
host: prod-77
retry: 4
```
Explanation for prod-77.

## Appendix
Unrelated.
"""
        result = adapt_format(source, "prod-77")
        self.assertTrue(result.applied)
        self.assertEqual(result.format, "markdown")
        self.assertIn("# Operations", result.text)
        self.assertIn("## Deployment", result.text)
        self.assertIn("### Production", result.text)
        self.assertIn("```yaml\nhost: prod-77\nretry: 4\n```", result.text)
        self.assertNotIn("## Appendix", result.text)


class YamlAdapterTests(unittest.TestCase):
    def test_retains_only_matching_list_item_with_parent_key(self):
        source = """services:
  - host: prod-77
    role: api
  - host: worker-9
    role: worker
logging:
  level: info
"""
        result = adapt_format(source, "prod-77")
        self.assertTrue(result.applied)
        self.assertIn("services:", result.text)
        self.assertIn("  - host: prod-77", result.text)
        self.assertIn("    role: api", result.text)
        self.assertNotIn("worker-9", result.text)
        self.assertNotIn("logging:", result.text)

    def test_retains_parent_keys_and_matching_subtree(self):
        source = """services:
  api:
    host: prod-77
    port: 5432
  worker:
    host: worker-9
logging:
  level: info
"""
        result = adapt_format(source, "prod-77")
        self.assertTrue(result.applied)
        self.assertEqual(result.format, "yaml")
        self.assertIn("services:", result.text)
        self.assertIn("  api:", result.text)
        self.assertIn("    host: prod-77", result.text)
        self.assertIn("    port: 5432", result.text)
        self.assertNotIn("worker-9", result.text)
        self.assertNotIn("logging:", result.text)


class XmlAdapterTests(unittest.TestCase):
    def test_line_oriented_xml_keeps_balanced_root_and_exact_child(self):
        source = """<catalog>
<item id="12">widget-12</item>
<item id="120">widget-120</item>
</catalog>"""
        result = adapt_format(source, "widget-12")
        self.assertTrue(result.applied)
        self.assertEqual(result.format, "xml")
        self.assertEqual(
            result.text,
            '<catalog>\n<item id="12">widget-12</item>\n</catalog>',
        )
        self.assertNotIn("widget-120", result.text)

    def test_multiline_xml_declines_conservatively(self):
        source = "<catalog>\n<item>\nwidget-12\n</item>\n</catalog>"
        result = adapt_format(source, "widget-12")
        self.assertFalse(result.applied)
        self.assertEqual(result.text, source)


class SqlAdapterTests(unittest.TestCase):
    def test_keeps_exact_statements_and_ignores_semicolon_in_string(self):
        source = """CREATE TABLE users (id int, note text);
INSERT INTO users VALUES (1, 'ordinary; note');
CREATE TABLE orders_77 (id int, status text);
INSERT INTO orders_77 VALUES (77, 'ready; verified');
CREATE TABLE archive (id int);
"""
        result = adapt_format(source, "orders_77")
        self.assertTrue(result.applied)
        self.assertEqual(result.format, "sql")
        self.assertIn("CREATE TABLE orders_77", result.text)
        self.assertIn("'ready; verified'", result.text)
        self.assertNotIn("CREATE TABLE users", result.text)
        self.assertNotIn("CREATE TABLE archive", result.text)

    def test_backslash_quote_boundary_declines_because_sql_dialects_disagree(self):
        source = "select 'abc\\';\n-- don't\nselect ordinary;\nselect 'target';\nselect tail;"
        result = adapt_format(source, "target", format_name="sql")
        self.assertFalse(result.applied)
        self.assertEqual(result.text, source)
        self.assertFalse(result.structurally_valid)
        self.assertEqual(result.reason, "unsafe SQL statement boundaries")

        compressed = compress_context(source, "target", ccr=False, citations=False)
        self.assertTrue(compressed.fail_open)
        self.assertEqual(compressed.compressed_text, source)

    def test_even_backslashes_before_quote_keep_statement_boundary(self):
        source = "select 'abc\\\\';\nselect 'target';\nselect tail;"
        result = adapt_format(source, "target", format_name="sql")
        self.assertTrue(result.applied)
        self.assertEqual(result.text, "select 'target';")

    def test_backslash_inside_string_does_not_decline_when_not_before_quote(self):
        source = "select 'C:\\temp\\file';\nselect 'target';\nselect tail;"
        result = adapt_format(source, "target", format_name="sql")
        self.assertTrue(result.applied)
        self.assertEqual(result.text, "select 'target';")

    def test_hash_boundary_declines_because_comment_and_temp_table_dialects_disagree(self):
        source = "select 1; # mysql comment ; still comment\nselect 'target';\nselect tail;"
        result = adapt_format(source, "target", format_name="sql")
        self.assertFalse(result.applied)
        self.assertEqual(result.text, source)
        self.assertFalse(result.structurally_valid)
        self.assertEqual(result.reason, "unsafe SQL statement boundaries")

    def test_dash_dash_without_space_declines_because_mysql_parses_operators(self):
        source = "select 1--1;\nselect 'target';\nselect tail;"
        result = adapt_format(source, "target", format_name="sql")
        self.assertFalse(result.applied)
        self.assertEqual(result.text, source)
        self.assertFalse(result.structurally_valid)
        self.assertEqual(result.reason, "unsafe SQL statement boundaries")

    def test_dash_dash_comment_with_space_still_splits_statements(self):
        source = "select 1; -- mysql comment ; still comment\nselect 'target';\nselect tail;"
        result = adapt_format(source, "target", format_name="sql")
        self.assertTrue(result.applied)
        self.assertEqual(
            result.text,
            "-- mysql comment ; still comment\nselect 'target';",
        )
        self.assertNotIn("select tail", result.text)

    def test_dollar_tag_after_identifier_declines_statement_boundary(self):
        source = "select a$b$ from t;\nselect 'target';\nselect c$b$ from u;\nselect tail;"
        result = adapt_format(source, "target", format_name="sql")
        self.assertFalse(result.applied)
        self.assertEqual(result.text, source)
        self.assertEqual(result.reason, "unsafe SQL statement boundaries")

    def test_whitespace_separated_dollar_quote_still_splits_statements(self):
        source = "select $b$abc;$b$;\nselect 'target';\nselect tail;"
        result = adapt_format(source, "target", format_name="sql")
        self.assertTrue(result.applied)
        self.assertEqual(result.text, "select 'target';")

    def test_trigger_body_stays_whole_across_inner_semicolons(self):
        fill = "\n".join(
            f"CREATE TABLE tbl_{i} (id INTEGER PRIMARY KEY, name TEXT NOT NULL);"
            for i in range(40)
        )
        trigger = (
            "CREATE TRIGGER orders_audit AFTER UPDATE ON orders\n"
            "BEGIN\n"
            "  INSERT INTO audit_log(order_id) VALUES (new.id);\n"
            "  UPDATE stock_level SET qty = qty - new.qty WHERE sku = new.sku;\n"
            "END;\n"
        )
        source = fill + "\n" + trigger + fill.replace("tbl_", "aux_")

        by_body = adapt_format(source, "what updates stock_level", format_name="sql")
        self.assertTrue(by_body.applied)
        self.assertEqual(by_body.text, trigger.strip())

        by_name = adapt_format(source, "show the orders_audit trigger", format_name="sql")
        self.assertTrue(by_name.applied)
        self.assertEqual(by_name.text, trigger.strip())

        c_body = compress_context(source, "what updates stock_level", ccr=False, citations=False)
        self.assertFalse(c_body.fail_open)
        self.assertIn("CREATE TRIGGER orders_audit", c_body.compressed_text)
        self.assertIn("END;", c_body.compressed_text)

        c_name = compress_context(source, "show the orders_audit trigger", ccr=False, citations=False)
        self.assertFalse(c_name.fail_open)
        self.assertIn("CREATE TRIGGER orders_audit", c_name.compressed_text)
        self.assertIn("END;", c_name.compressed_text)

    def test_trigger_with_case_expression_and_end_if_stays_whole(self):
        trigger = (
            "CREATE TRIGGER orders_audit AFTER UPDATE ON orders\n"
            "FOR EACH ROW\n"
            "BEGIN\n"
            "  IF NEW.qty > 0 THEN\n"
            "    UPDATE stock_level\n"
            "    SET qty = CASE WHEN NEW.qty > 10 THEN qty - NEW.qty ELSE qty - 1 END,\n"
            "        note = 'END; BEGIN;'\n"
            "    WHERE sku = NEW.sku;\n"
            "  END IF;\n"
            "  -- END;\n"
            "  /* END; */\n"
            "  INSERT INTO audit_log(order_id) VALUES (NEW.id);\n"
            "END;"
        )
        source = f"CREATE TABLE alpha (id INT);\n{trigger}\nCREATE TABLE beta (id INT);"
        result = adapt_format(source, "stock_level", format_name="sql")
        self.assertTrue(result.applied)
        self.assertEqual(result.text, trigger)

    def test_trigger_with_nested_begin_and_case_statement_stays_whole(self):
        trigger = (
            "CREATE TRIGGER orders_nested AFTER INSERT ON orders\n"
            "BEGIN\n"
            "  BEGIN\n"
            "    CASE NEW.kind\n"
            "      WHEN 'a' THEN UPDATE stock_level SET qty = qty - 1 WHERE sku = NEW.sku;\n"
            "      ELSE INSERT INTO audit_log(order_id) VALUES (NEW.id);\n"
            "    END CASE;\n"
            "  END;\n"
            "  UPDATE windows SET end = NEW.end, begin = NEW.begin WHERE id = NEW.id;\n"
            "END;"
        )
        source = f"CREATE TABLE alpha (id INT);\n{trigger}\nCREATE TABLE beta (id INT);"
        result = adapt_format(source, "stock_level", format_name="sql")
        self.assertTrue(result.applied)
        self.assertEqual(result.text, trigger)

    def test_transaction_begin_and_column_names_still_split_normally(self):
        source = (
            "BEGIN TRANSACTION;\n"
            "CREATE TABLE intervals (id INT, begin INT, end INT);\n"
            "SELECT begin, end FROM intervals WHERE id = 77;\n"
            "COMMIT;\n"
            "BEGIN;\n"
            "INSERT INTO other VALUES (1);\n"
            "END;"
        )
        result = adapt_format(source, "intervals", format_name="sql")
        self.assertTrue(result.applied)
        self.assertIn("CREATE TABLE intervals", result.text)
        self.assertIn("SELECT begin, end FROM intervals", result.text)
        self.assertNotIn("INSERT INTO other", result.text)

    def test_unclosed_trigger_begin_declines_fail_open(self):
        source = (
            "CREATE TABLE alpha (id INT);\n"
            "CREATE TRIGGER broken AFTER UPDATE ON orders\n"
            "BEGIN\n"
            "  UPDATE stock_level SET qty = qty - new.qty WHERE sku = new.sku;\n"
        )
        result = adapt_format(source, "stock_level", format_name="sql")
        self.assertFalse(result.applied)
        self.assertFalse(result.structurally_valid)
        self.assertEqual(result.text, source)
        self.assertEqual(result.reason, "unsafe SQL statement boundaries")

        compressed = compress_context(source, "stock_level", ccr=False, citations=False)
        self.assertTrue(compressed.fail_open)
        self.assertEqual(compressed.compressed_text, source)

    def test_trigger_with_end_column_inside_case_and_end_if_stays_whole(self):
        trigger = (
            "CREATE TRIGGER windows_audit AFTER UPDATE ON windows\n"
            "BEGIN\n"
            "  UPDATE windows SET flag = CASE WHEN end > 1 THEN 1 ELSE 0 END;\n"
            "  UPDATE stock_level SET qty = qty - NEW.qty WHERE sku = NEW.sku;\n"
            "END;"
        )
        fill = "\n".join(
            f"CREATE TABLE tbl_{i} (id INTEGER PRIMARY KEY, name TEXT NOT NULL);"
            for i in range(40)
        )
        source = fill + "\n" + trigger + "\n" + fill.replace("tbl_", "aux_")

        result = adapt_format(source, "what updates stock_level", format_name="sql")
        self.assertTrue(result.applied)
        self.assertEqual(result.text, trigger)

        compressed = compress_context(source, "what updates stock_level", ccr=False, citations=False)
        self.assertFalse(compressed.fail_open)
        self.assertIn("CREATE TRIGGER windows_audit", compressed.compressed_text)
        self.assertIn("END;", compressed.compressed_text)

        case_with_if = (
            "CREATE TRIGGER case_if_audit AFTER UPDATE ON orders\n"
            "BEGIN\n"
            "  CASE NEW.kind\n"
            "    WHEN 'a' THEN\n"
            "      IF NEW.qty > 0 THEN\n"
            "        UPDATE stock_level SET qty = qty - 1 WHERE sku = NEW.sku;\n"
            "      END IF;\n"
            "  END CASE;\n"
            "  INSERT INTO audit_log(order_id) VALUES (NEW.id);\n"
            "END;"
        )
        source_if = f"CREATE TABLE alpha (id INT);\n{case_with_if}\nCREATE TABLE beta (id INT);"
        result_if = adapt_format(source_if, "audit_log", format_name="sql")
        self.assertTrue(result_if.applied)
        self.assertEqual(result_if.text, case_with_if)

    def test_array_literal_with_bracket_and_semicolon_in_string_stays_whole(self):
        # Previously silently emitted mid-string-truncated SQL ("needle'];\n-- don't\nSELECT 2;")
        # with applied=True when a later comment contained an apostrophe.
        target = "SELECT ARRAY['a]b; needle'];"
        source = f"SELECT 1;\n{target}\n-- don't\nSELECT 2;"
        result = adapt_format(source, "needle", format_name="sql")
        self.assertTrue(result.applied)
        self.assertEqual(result.text, target)

        for stmt in (
            "SELECT ARRAY['a]b', 'c; needle'];",
            "SELECT ARRAY['a''b]c; needle'];",
            "SELECT ARRAY[E'a]b; needle']::text[];",
            "SELECT ARRAY[$$a]b; needle$$];",
            "SELECT ARRAY[$tag$a]b; needle$tag$];",
        ):
            src = f"SELECT 1;\n{stmt}\nSELECT 2;"
            res = adapt_format(src, "needle", format_name="sql")
            self.assertTrue(res.applied, stmt)
            self.assertEqual(res.text, stmt, stmt)

    def test_subscript_bare_list_and_nested_arrays_with_quoted_brackets_stay_whole(self):
        # Previously silently truncated mid-string when followed by /* user's comment */.
        target = "SELECT m['k]1; needle'] FROM t;"
        source = f"SELECT 1;\n{target}\n/* user's comment */\nSELECT 2;"
        result = adapt_format(source, "needle", format_name="sql")
        self.assertTrue(result.applied)
        self.assertEqual(result.text, target)

        for stmt in (
            "SELECT m['a]b']['c; needle'] FROM t;",
            "SELECT ['a]b', 'c; needle'];",
            'SELECT m["col]1; needle"] FROM t;',
            "SELECT m[`col]1; needle`] FROM t;",
            "SELECT ARRAY[['a]b; needle'], ['c]d']];",
            "SELECT ARRAY[ARRAY[1], ARRAY[2]] AS needle;",
        ):
            src = f"SELECT 1;\n{stmt}\nSELECT 2;"
            res = adapt_format(src, "needle", format_name="sql")
            self.assertTrue(res.applied, stmt)
            self.assertEqual(res.text, stmt, stmt)

    def test_multiline_array_with_comments_containing_brackets_stays_whole(self):
        target = (
            "SELECT ARRAY[\n"
            "  -- comment with ] and ;\n"
            "  'a]b; needle',\n"
            "  /* block comment with ] and ; */\n"
            "  'c'\n"
            "];"
        )
        source = f"SELECT 1;\n{target}\nSELECT 2;"
        result = adapt_format(source, "needle", format_name="sql")
        self.assertTrue(result.applied)
        self.assertEqual(result.text, target)

    def test_tsql_bracketed_identifiers_with_escapes_and_apostrophes_stay_whole(self):
        for target in (
            "SELECT [prefix; needle-42]]suffix] FROM logs;",
            "SELECT [a]]b] AS needle FROM logs;",
            "SELECT [bob's; needle] FROM logs;",
        ):
            source = f"SELECT 1;\n{target}\nSELECT 2;"
            result = adapt_format(source, "needle", format_name="sql")
            self.assertTrue(result.applied, target)
            self.assertEqual(result.text, target, target)

        two_apostrophes = "SELECT [bob's] FROM t;\nSELECT [alice's; needle] FROM u;\nSELECT 2;"
        res = adapt_format(two_apostrophes, "needle", format_name="sql")
        self.assertTrue(res.applied)
        self.assertEqual(res.text, "SELECT [alice's; needle] FROM u;")

    def test_malformed_or_ambiguous_bracket_expressions_fail_open(self):
        for source in (
            "SELECT 1;\nSELECT ARRAY['a]b; needle';\n-- don't\nSELECT 2;",
            "SELECT 1;\nSELECT ARRAY['unterminated] FROM t;\nSELECT 'needle';",
            "SELECT 1;\nSELECT ARRAY['a\\'];\nSELECT 'needle';",
            "SELECT 1;\nSELECT ARRAY['a]b']] FROM t;\nSELECT 'needle';",
        ):
            result = adapt_format(source, "needle", format_name="sql")
            self.assertFalse(result.applied, source)
            self.assertFalse(result.structurally_valid, source)
            self.assertEqual(result.text, source, source)
            self.assertEqual(result.reason, "unsafe SQL statement boundaries", source)


class IniAdapterTests(unittest.TestCase):
    def _assert_valid_toml(self, text: str) -> dict | None:
        try:
            import tomllib  # Python 3.11+
        except ImportError:
            return None
        return tomllib.loads(text)

    def test_keeps_matching_section_exactly(self):
        source = """[alpha]
host=alpha-1
port=1001

[production]
host=prod-77
port=5432

[archive]
host=archive-9
"""
        result = adapt_format(source, "prod-77")
        self.assertTrue(result.applied)
        self.assertEqual(result.format, "ini")
        self.assertIn("[production]", result.text)
        self.assertIn("port=5432", result.text)
        self.assertNotIn("[archive]", result.text)

    def test_toml_triple_double_quoted_string_does_not_split_on_bracket_line(self):
        source = (
            '[docs]\n'
            'marker = "docs-hit"\n'
            'template = """\n'
            '[fake_section]\n'
            'needle = "inside-string"\n'
            '"""\n\n'
            '[database]\n'
            'host = "prod-db-01"\n'
            'port = 5432\n\n'
            '[cache]\n'
            'host = "redis-01"\n'
            'port = 6379\n'
        )
        result = adapt_format(source, "inside-string")
        self.assertTrue(result.applied)
        self.assertTrue(result.structurally_valid)
        self.assertEqual(result.total_records, 3)
        self.assertEqual(result.kept_records, 1)
        self.assertIn("[docs]", result.text)
        self.assertIn('template = """', result.text)
        self.assertNotIn("[database]", result.text)
        parsed = self._assert_valid_toml(result.text)
        if parsed is not None:
            self.assertEqual(list(parsed.keys()), ["docs"])
            self.assertIn("[fake_section]", parsed["docs"]["template"])

        compressed = compress_context(source, "docs-hit prod-db-01", ccr=False, citations=False)
        self.assertFalse(compressed.fail_open)
        format_result = compressed.receipt["industrial"]["format_result"]
        self.assertTrue(format_result["applied"])
        self.assertEqual(format_result["total_records"], 3)
        self.assertEqual(format_result["kept_records"], 2)
        stripped = "\n".join(
            ln for ln in compressed.compressed_text.splitlines() if ln.strip() != "[…]"
        )
        parsed_c = self._assert_valid_toml(stripped)
        if parsed_c is not None:
            self.assertIn("docs", parsed_c)
            self.assertIn("database", parsed_c)
            self.assertEqual(parsed_c["database"]["host"], "prod-db-01")
            self.assertIn("[fake_section]", parsed_c["docs"]["template"])

    def test_toml_triple_single_quoted_literal_with_trailing_backslash(self):
        source = (
            "[docs]\n"
            "template = '''\n"
            "[fake_literal]\n"
            "needle = 'inside-literal'\n"
            "\\'''\n\n"
            "[database]\n"
            'host = "prod-db-01"\n\n'
            "[cache]\n"
            'host = "redis-01"\n'
        )
        result = adapt_format(source, "inside-literal")
        self.assertTrue(result.applied)
        self.assertTrue(result.structurally_valid)
        self.assertEqual(result.total_records, 3)
        self.assertEqual(result.kept_records, 1)
        self.assertIn("[docs]", result.text)
        self.assertNotIn("[database]", result.text)
        parsed = self._assert_valid_toml(result.text)
        if parsed is not None:
            self.assertEqual(list(parsed.keys()), ["docs"])

    def test_toml_escaped_triple_quote_inside_basic_multiline_string(self):
        source = (
            '[docs]\n'
            'template = """\n'
            '\\"""\n'
            '[still_inside]\n'
            'needle = "escaped-hit"\n'
            '"""\n\n'
            '[database]\n'
            'host = "prod-db-01"\n\n'
            '[cache]\n'
            'host = "redis-01"\n'
        )
        result = adapt_format(source, "escaped-hit")
        self.assertTrue(result.applied)
        self.assertTrue(result.structurally_valid)
        self.assertEqual(result.total_records, 3)
        self.assertEqual(result.kept_records, 1)
        self.assertIn("[docs]", result.text)
        self.assertNotIn("[database]", result.text)
        parsed = self._assert_valid_toml(result.text)
        if parsed is not None:
            self.assertEqual(list(parsed.keys()), ["docs"])
            self.assertIn("[still_inside]", parsed["docs"]["template"])

    def test_toml_unterminated_triple_quoted_string_fails_open(self):
        source = (
            '[alpha]\n'
            'host = "alpha-1"\n\n'
            '[beta]\n'
            'template = """\n'
            '[fake]\n'
            'needle = "unclosed"\n'
        )
        result = adapt_format(source, "unclosed", format_name="ini")
        self.assertFalse(result.applied)
        self.assertFalse(result.structurally_valid)
        self.assertEqual(result.text, source)

        compressed = compress_context(source, "unclosed", ccr=False, citations=False)
        self.assertTrue(compressed.fail_open)
        self.assertEqual(compressed.compressed_text, source)

    def test_toml_array_of_tables_splits_each_entry_and_detects_format(self):
        source = (
            '[metadata]\n'
            'env = "prod"\n\n'
            '[[servers]]\n'
            'name = "alpha-srv"\n'
            'ip = "10.0.0.1"\n\n'
            '[[servers]]\n'
            'name = "beta-srv"\n'
            'ip = "10.0.0.2"\n'
        )
        self.assertEqual(detect_format(source), "ini")
        result = adapt_format(source, "beta-srv")
        self.assertTrue(result.applied)
        self.assertTrue(result.structurally_valid)
        self.assertEqual(result.total_records, 3)
        self.assertEqual(result.kept_records, 1)
        self.assertNotIn("[metadata]", result.text)
        self.assertNotIn("alpha-srv", result.text)
        self.assertIn("[[servers]]", result.text)
        self.assertIn("beta-srv", result.text)
        parsed = self._assert_valid_toml(result.text)
        if parsed is not None:
            self.assertEqual(parsed, {"servers": [{"name": "beta-srv", "ip": "10.0.0.2"}]})

    def test_toml_array_of_tables_not_glued_to_preceding_table(self):
        source = (
            '[metadata]\n'
            'env = "prod"\n\n'
            '[other]\n'
            'flag = true\n\n'
            '[[servers]]\n'
            'name = "alpha-srv"\n'
            'ip = "10.0.0.1"\n\n'
            '[[servers]]\n'
            'name = "beta-srv"\n'
            'ip = "10.0.0.2"\n'
        )
        result = adapt_format(source, "alpha-srv")
        self.assertTrue(result.applied)
        self.assertEqual(result.total_records, 4)
        self.assertEqual(result.kept_records, 1)
        self.assertNotIn("[other]", result.text)
        self.assertNotIn("beta-srv", result.text)
        parsed = self._assert_valid_toml(result.text)
        if parsed is not None:
            self.assertEqual(parsed, {"servers": [{"name": "alpha-srv", "ip": "10.0.0.1"}]})

    def test_toml_array_of_tables_keeps_subtables_with_owning_element(self):
        source = (
            '[[servers]]\n'
            'name = "alpha-srv"\n\n'
            '[servers.tls]\n'
            'cert = "alpha.pem"\n\n'
            '[[servers]]\n'
            'name = "beta-srv"\n\n'
            '[servers.tls]\n'
            'cert = "beta.pem"\n\n'
            '[database]\n'
            'host = "db-01"\n'
        )
        result = adapt_format(source, "beta.pem")
        self.assertTrue(result.applied)
        self.assertEqual(result.total_records, 3)
        self.assertEqual(result.kept_records, 1)
        self.assertNotIn("alpha-srv", result.text)
        self.assertNotIn("[database]", result.text)
        parsed = self._assert_valid_toml(result.text)
        if parsed is not None:
            self.assertEqual(
                parsed,
                {"servers": [{"name": "beta-srv", "tls": {"cert": "beta.pem"}}]},
            )

    def test_toml_hash_comment_without_leading_space_does_not_open_multiline_string(self):
        source = (
            '[docs]\n'
            'note = 1#"""\n'
            'marker = "docs-hit"\n\n'
            '[database]\n'
            'host = "prod-db-01"\n'
        )
        result = adapt_format(source, "docs-hit")
        self.assertTrue(result.applied)
        self.assertTrue(result.structurally_valid)
        self.assertEqual(result.total_records, 2)
        self.assertEqual(result.kept_records, 1)
        self.assertIn("[docs]", result.text)
        self.assertNotIn("[database]", result.text)
        parsed = self._assert_valid_toml(result.text)
        if parsed is not None:
            self.assertEqual(list(parsed.keys()), ["docs"])
            self.assertEqual(parsed["docs"]["note"], 1)

    def test_toml_escaped_quoted_subtable_key_stays_with_owner_array_element(self):
        source = (
            '[[servers]]\n'
            'name = "alpha-srv"\n\n'
            '["serve\\u0072s".tls]\n'
            'cert = "alpha.pem"\n\n'
            '[[servers]]\n'
            'name = "beta-srv"\n\n'
            '["serve\\u0072s".tls]\n'
            'cert = "beta.pem"\n\n'
            '[database]\n'
            'host = "db-01"\n'
        )
        result = adapt_format(source, "beta.pem")
        self.assertTrue(result.applied)
        self.assertTrue(result.structurally_valid)
        self.assertEqual(result.total_records, 3)
        self.assertEqual(result.kept_records, 1)
        self.assertNotIn("alpha-srv", result.text)
        self.assertNotIn("[database]", result.text)
        parsed = self._assert_valid_toml(result.text)
        if parsed is not None:
            self.assertEqual(
                parsed,
                {"servers": [{"name": "beta-srv", "tls": {"cert": "beta.pem"}}]},
            )

    def test_toml_preamble_triple_quoted_string_does_not_fabricate_section(self):
        source = (
            'banner = """\n'
            '[not_a_section]\n'
            'ignored = true\n'
            '"""\n\n'
            '[alpha]\n'
            'host = "alpha-host"\n\n'
            '[beta]\n'
            'host = "beta-host"\n'
        )
        result = adapt_format(source, "beta-host")
        self.assertTrue(result.applied)
        self.assertEqual(result.total_records, 2)
        self.assertEqual(result.kept_records, 1)
        self.assertIn("[not_a_section]", result.text)
        self.assertIn("[beta]", result.text)
        self.assertNotIn("[alpha]", result.text)
        parsed = self._assert_valid_toml(result.text)
        if parsed is not None:
            self.assertIn("banner", parsed)
            self.assertIn("beta", parsed)
            self.assertNotIn("alpha", parsed)


class HtmlAdapterTests(unittest.TestCase):
    def test_line_oriented_html_keeps_wrappers_and_matching_section(self):
        source = """<!doctype html>
<html>
<body>
<section id="alpha">ordinary</section>
<section id="prod-77">critical</section>
<section id="archive">old</section>
</body>
</html>"""
        result = adapt_format(source, "prod-77")
        self.assertTrue(result.applied)
        self.assertEqual(result.format, "html")
        self.assertIn("<!doctype html>", result.text)
        self.assertIn('<section id="prod-77">critical</section>', result.text)
        self.assertIn("ordinary", result.text)
        self.assertNotIn("archive", result.text)


class VerticalAdapterTests(unittest.TestCase):
    def test_vertical_ocr_columns_match_in_logical_source_order(self):
        source = "東\n京\n都\n庁\n舎\n\n大\n阪\n支\n店\n案\n内"
        result = adapt_format(source, "東京都庁舎")
        self.assertTrue(result.applied)
        self.assertEqual(result.format, "vertical")
        self.assertEqual(result.text, "東\n京\n都\n庁\n舎")


class SarifRecordTests(unittest.TestCase):
    @staticmethod
    def report():
        def note(i):
            return json.dumps({"ruleId": f"style.rule{i}", "level": "note",
                               "message": {"text": f"ordinary style issue {i}"}})
        finding = ('{"ruleId":"security.query", "level":"error",'
                   '"message":{"text":"SQL injection in checkout"},'
                   '"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/cart.py"},'
                   '"region":{"startLine":77}}}],"properties":{"score":1.10,"literal":"a  b"}}')
        source = ('{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"scanner"}},'
                  '"results":[' + ",".join([*(note(i) for i in range(60)), finding]) + ']}]}')
        return source, finding

    def test_retains_complete_raw_finding_and_metadata(self):
        source, finding = self.report()
        adapted = adapt_format(source, "what security finding")
        self.assertTrue(adapted.applied)
        self.assertIn(finding, adapted.text)
        self.assertEqual((adapted.total_records, adapted.kept_records), (61, 2))
        body = json.loads(adapted.text.split("\n", 1)[1])
        self.assertEqual(body["runs"][0]["tool"]["driver"]["name"], "scanner")
        self.assertEqual(len(body["runs"][0]["results"]), 2)

    def test_engine_does_not_detach_file_location_or_reorder_records(self):
        source, finding = self.report()
        result = compress_context(source, "what security finding", ccr=False, citations=False,
                                  reorder_best=True)
        self.assertFalse(result.fail_open)
        self.assertIn(finding, result.compressed_text)
        self.assertEqual(result.receipt["adapter"]["name"], "sarif")
        self.assertNotIn('"style.rule42"', result.compressed_text)
        again = compress_context(result.compressed_text, "what security finding",
                                 ccr=False, citations=False)
        self.assertEqual(again.compressed_text, result.compressed_text)

    def test_query_matching_note_is_kept(self):
        source, finding = self.report()
        result = adapt_format(source, "style.rule42")
        self.assertIn('"style.rule42"', result.text)
        self.assertIn(finding, result.text)
        self.assertEqual(result.kept_records, 3)

    def test_unknown_severity_and_missing_level_are_preserved(self):
        source, finding = self.report()
        for replacement in ('"level":"custom"', '"severity":"error"'):
            changed = source.replace('"level":"error"', replacement)
            result = adapt_format(changed, "security finding")
            self.assertIn(finding.replace('"level":"error"', replacement), result.text)

    def test_duplicate_keys_and_limits_fail_open(self):
        source, _ = self.report()
        duplicate = source.replace('"startLine":77', '"startLine":77,"startLine":88')
        for text, limits in ((duplicate, None), (source, FormatLimits(max_records=10))):
            result = adapt_format(text, "security finding", limits)
            self.assertFalse(result.applied)
            self.assertFalse(result.structurally_valid)
            self.assertEqual(result.text, text)
        result = compress_context(duplicate, "security finding", ccr=False, citations=False)
        self.assertTrue(result.fail_open)
        self.assertEqual(result.compressed_text, duplicate)

    def test_explicit_disable_leaves_report_unadapted(self):
        source, _ = self.report()
        result = adapt_format(source, "security finding", allow_reports=False)
        self.assertFalse(result.applied)
        self.assertEqual(result.text, source)

    def test_each_run_keeps_its_diagnostic_and_shared_metadata(self):
        source, _ = self.report()
        root = json.loads(source)
        second = json.loads(source)["runs"][0]
        second["results"][-1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = "src/other.py"
        root["runs"].append(second)
        result = adapt_format(json.dumps(root), "security finding")
        parsed = json.loads(result.text.split("\n", 1)[1])
        self.assertEqual([len(run["results"]) for run in parsed["runs"]], [2, 2])
        self.assertIn("src/cart.py", result.text)
        self.assertIn("src/other.py", result.text)
        self.assertEqual((result.total_records, result.kept_records), (122, 4))

    def test_nested_result_field_limit_is_enforced(self):
        source, _ = self.report()
        result = adapt_format(source, "security finding", FormatLimits(max_fields=3))
        self.assertFalse(result.structurally_valid)
        self.assertFalse(result.applied)
        self.assertEqual(result.text, source)

    def test_truncated_report_fails_open_instead_of_becoming_prose(self):
        source, _ = self.report()
        truncated = source[:-1]
        result = compress_context(truncated, "security finding", ccr=False, citations=False)
        self.assertTrue(result.fail_open)
        self.assertEqual(result.compressed_text, truncated)

    def test_custom_gap_marker_is_outside_the_json_document(self):
        source, finding = self.report()
        calls = []
        def marker(omitted, total):
            calls.append((omitted, total))
            return "<original available>"
        result = adapt_format(source, "security finding", gap_marker=marker)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1], len(source))
        self.assertGreater(calls[0][0], 0)
        self.assertIn(finding, result.text)
        json.loads(result.text.split("\n", 2)[2])


def _notebook():
    cell = '{"cell_type":"code","source":["import library_x9\\n"],"outputs":[]}'
    executed = '{"cell_type":"code","source":["counter += 1\\n"],"execution_count":7,"outputs":[]}'
    failing = ('{"cell_type":"code","source":["cart.total()\\n"],"id":"failed-cell","execution_count":9,'
               '"metadata":{"measurement":1.234567890123456789},'
               '"outputs":[{"output_type":"error","ename":"AttributeError",'
               '"evalue":"checkout.cart has no total","traceback":'
               '["Traceback (most recent call last)","AttributeError: checkout.cart has no total"]}]}')
    cells = ",".join([cell] * 60 + [executed, executed, failing])
    return ('{"nbformat":4,"nbformat_minor":2,"metadata":{"language_info":{"name":"python"}},'
            '"cells":[' + cells + ']}'), failing


def _graphql():
    errors = ",".join(
        '{"message":"warning %d","path":["field",%d],"extensions":{"severity":"WARN"}}' % (i, i)
        for i in range(40))
    internal = ('{"message":"INTERNAL_ERROR: cannot resolve cart.total",'
                '"path":["checkout","total"],"locations":[{"line":3,"column":5}],'
                '"extensions":{"code":"INTERNAL_ERROR"}}')
    return ('{"data":null,"errors":[' + errors + ',' + internal +
            '],"extensions":{"requestId":"req-9001","meta":1.234567890123456789}}')


class NotebookRecordTests(unittest.TestCase):
    def test_identical_unexecuted_cells_fold_once_with_positions(self):
        source, failing = _notebook()
        adapted = adapt_format(source, "why did the cell fail")
        self.assertTrue(adapted.applied)
        self.assertEqual(adapted.format, "notebook")
        self.assertEqual((adapted.total_records, adapted.kept_records), (63, 4))
        self.assertIn("original positions (1-based): 1,61,62,63", adapted.text)
        self.assertIn(failing, adapted.text)
        body = json.loads(adapted.text.split("\n", 1)[1])
        self.assertEqual([c for c in body["cells"] if c.get("execution_count") == 7],
                         [{"cell_type": "code", "source": ["counter += 1\n"],
                           "execution_count": 7, "outputs": []}] * 2)
        self.assertEqual(body["metadata"]["language_info"]["name"], "python")

    def test_engine_uses_notebook_adapter_and_stays_byte_stable(self):
        source, failing = _notebook()
        result = compress_context(source, "why did the cell fail", ccr=False, citations=False)
        self.assertFalse(result.fail_open)
        self.assertEqual(result.receipt["adapter"]["name"], "notebook")
        self.assertIn(failing, result.compressed_text)
        again = compress_context(result.compressed_text, "why did the cell fail",
                                 ccr=False, citations=False)
        self.assertEqual(again.compressed_text, result.compressed_text)
        spaced = failing.replace(',"metadata":', ',\n\n"metadata":')
        spaced_source = source.replace(failing, spaced)
        spaced_result = compress_context(spaced_source, "why did the cell fail",
                                         ccr=False, citations=False)
        self.assertIn(spaced, spaced_result.compressed_text)
        json.loads(spaced_result.compressed_text.split("\n", 1)[1])

    def test_query_matching_unexecuted_cells_keep_everything(self):
        source, _ = _notebook()
        adapted = adapt_format(source, "import library_x9")
        self.assertFalse(adapted.applied)
        self.assertEqual(adapted.text, source)
        self.assertEqual((adapted.total_records, adapted.kept_records), (63, 63))

    def test_truncated_pretty_notebook_preserves_the_original(self):
        import json as _json
        source, _ = _notebook()
        pretty = _json.dumps(_json.loads(source), indent=1)
        truncated = pretty[:len(pretty) - 50]
        adapted = adapt_format(truncated, "why did the cell fail")
        self.assertEqual(adapted.text, truncated)
        self.assertFalse(adapted.structurally_valid)
        engine = compress_context(truncated, "why did the cell fail", ccr=False, citations=False)
        self.assertEqual(engine.compressed_text, truncated)

    def test_malformed_notebook_structures_preserve_the_original(self):
        source, _ = _notebook()
        variants = (
            source.replace('"execution_count":7', '"execution_count":7,"execution_count":8', 1),
            source.replace('"execution_count":7', r'"execution_count":7,"execution_co\u0075nt":8', 1),
            source.replace('"cell_type":"code"', '"cell_type":"unknown"', 1),
            source[:len(source) - 50],
            source + '\nnot-json',
        )
        for text in variants:
            result = adapt_format(text, "why did the cell fail")
            self.assertEqual(result.text, text)
            self.assertFalse(result.structurally_valid)
        result = adapt_format(source, "why did the cell fail", FormatLimits(max_records=10))
        self.assertEqual(result.text, source)
        self.assertFalse(result.structurally_valid)
        for text in variants:
            engine = compress_context(text, "why did the cell fail", ccr=False, citations=False)
            self.assertEqual(engine.compressed_text, text)


class GraphqlRecordTests(unittest.TestCase):
    def test_errors_response_is_preserved_whole(self):
        source = _graphql()
        result = compress_context(source, "what failed", ccr=False, citations=False)
        self.assertEqual(result.compressed_text, source)
        adapted = adapt_format(source, "what failed")
        self.assertEqual(adapted.format, "graphql")
        self.assertEqual((adapted.total_records, adapted.kept_records), (41, 41))
        self.assertFalse(adapted.applied)

    def test_graphql_refusals_and_empty_errors(self):
        source = _graphql()
        duplicate = source.replace('"message":"warning 0"',
                                 '"message":"warning 0","message":"dup"', 1)
        result = adapt_format(duplicate, "what failed")
        self.assertEqual(result.text, duplicate)
        self.assertFalse(result.structurally_valid)
        result = adapt_format(source, "what failed", FormatLimits(max_records=10))
        self.assertEqual(result.text, source)
        self.assertFalse(result.structurally_valid)
        suffix = source + '\nnot-json'
        result = adapt_format(suffix, "what failed")
        self.assertEqual(result.text, suffix)
        self.assertFalse(result.structurally_valid)
        control = "\n".join(json.dumps({"id": i, "msg": "line"}) for i in range(5))
        self.assertTrue(adapt_format(control, "what failed").structurally_valid)
        glued = source + '{"also":"object"}'
        result = adapt_format(glued, "what failed")
        self.assertEqual(result.text, glued)
        self.assertFalse(result.structurally_valid)
        empty = '{"data":{"items":[]},"errors":[]}'
        self.assertNotEqual(adapt_format(empty, "what failed").format, "graphql")




class LcovRecordTests(unittest.TestCase):
    @staticmethod
    def _quiet(index=0):
        return ("SF:src/quiet%d.py\nDA:1,1\nDA:2,1\nLF:2\nLH:2\nend_of_record\n" % index)

    @staticmethod
    def _target():
        lines = ["TN:", "SF:src/checkout.py"]
        lines += ["DA:%d,%d" % (i, 0 if i in (77, 78) else 1) for i in range(1, 101)]
        lines += ["LF:100", "LH:98", "end_of_record"]
        return "\n".join(lines) + "\n"

    def test_uncovered_line_rows_survive_whole_file_selection(self):
        result = compress_context(self._target(), "uncovered checkout lines",
                                  ccr=False, citations=False)
        self.assertIn("DA:77,0", result.compressed_text)
        self.assertIn("DA:78,0", result.compressed_text)
        self.assertIn(self._target().rstrip("\n"), result.compressed_text)
        again = compress_context(result.compressed_text, "uncovered checkout lines",
                                 ccr=False, citations=False)
        self.assertEqual(again.compressed_text, result.compressed_text)
        source = "".join(self._quiet(i) for i in range(20)) + self._target()
        adapted = adapt_format(source, "uncovered checkout lines")
        self.assertEqual(adapted.format, "lcov")
        self.assertEqual((adapted.total_records, adapted.kept_records), (21, 2))
        self.assertIn("DA:77,0", adapted.text)
        self.assertIn("DA:78,0", adapted.text)
        quiet = ''.join(self._quiet(i) for i in range(20))
        broad = adapt_format(quiet, 'list all covered files')
        self.assertEqual(broad.text, quiet)
        self.assertFalse(broad.applied)

    def test_tn_inheritance_and_refusals(self):
        def covered(path):
            return "SF:%s\nDA:1,1\nLF:1\nLH:1\nend_of_record\n" % path
        fat = ("SF:src/skip.py\n" + "".join("DA:%d,1\n" % i for i in range(1, 81))
               + "LF:80\nLH:80\nend_of_record\n")
        source = ("TN:alpha\n" + covered("src/a.py") + "TN:beta\n" + covered("src/b.py")
                  + "TN:alpha\n" + fat + "SF:src/checkout.py\nDA:1,0\nDA:2,1\nLF:2\nLH:1\nend_of_record\n")
        adapted = adapt_format(source, "checkout")
        self.assertEqual((adapted.total_records, adapted.kept_records), (4, 3))
        self.assertIn("TN:alpha\nSF:src/checkout.py\n", adapted.text)
        unknown = covered("src/weird.py").replace("DA:1,1\n", "DA:1,1\nVER:9\n")
        variant = source + unknown
        adapted2 = adapt_format(variant, "checkout")
        self.assertEqual((adapted2.total_records, adapted2.kept_records), (5, 4))
        self.assertIn("SF:src/weird.py", adapted2.text)
        for text, limits in ((source, FormatLimits(max_records=3)),
                             (source, FormatLimits(max_record_chars=50)),
                             (source[: -len("end_of_record\n")], None)):
            result = adapt_format(text, "checkout", limits)
            self.assertEqual(result.text, text)
            self.assertFalse(result.structurally_valid)
if __name__ == "__main__":
    unittest.main()


def _junit(ns=""):
    t = ns
    xmlns = " xmlns:junit='urn:junit'" if ns else ""
    props = "".join(
        "<{p}property name='p{i}' value='v{i}'/>\n".format(p=t, i=i) for i in range(80))
    props = props.replace("value='v3'", "value='a>b'")
    failing = (
        "<{p}testcase name='checkout_fails' classname='cart.Cart' file='cart.py'\n"
        "time='1.234567890123456789'>\n"
        "<{p}properties>\n" + props + "</{p}properties>\n"
        "<{p}failure message='boom'><![CDATA[trace </{p}testcase> 日本語]]></{p}failure>\n"
        "</{p}testcase>").format(p=t)
    quiet = "".join(
        "<{p}testcase name='check{i}' classname='cart.Cart' time='0.00{i:02d}' file='cart.py' line='{i}'/>\n".format(p=t, i=i)
        for i in range(40))
    source = ("<?xml version='1.0' encoding='UTF-8'?>\n"
              "<{t}testsuites{xmlns}><{t}testsuite name='checkout' tests='41' failures='1'>\n"
              "<{t}properties><{t}property name='locale' value='日本語'/></{t}properties>\n"
              + quiet + failing +
              "\n<{t}system-out><![CDATA[boot log]]></{t}system-out>\n"
              "</{t}testsuite></{t}testsuites>").format(t=t, xmlns=xmlns)
    return source, failing


class JunitRecordTests(unittest.TestCase):
    def _check(self, source, failing, tag=""):
        import xml.etree.ElementTree as ET
        adapted = adapt_format(source, "which test failed")
        self.assertTrue(adapted.applied)
        self.assertTrue(adapted.structurally_valid)
        self.assertEqual(adapted.format, "junit")
        self.assertEqual((adapted.total_records, adapted.kept_records), (41, 2))
        self.assertIn(failing, adapted.text)
        body = adapted.text.split("\n", 1)[1]
        root = ET.fromstring(body.lstrip("\ufeff"))
        suite = root.find(tag + "testsuite")
        self.assertEqual(suite.get("tests"), "41")
        self.assertEqual(suite.get("failures"), "1")
        self.assertIsNotNone(suite.find(tag + "properties"))
        self.assertIsNotNone(suite.find(tag + "system-out"))
        self.assertLess(len(adapted.text), len(source))
        result = compress_context(source, "which test failed", ccr=False, citations=False)
        self.assertIn(failing, result.compressed_text)
        again = compress_context(result.compressed_text, "which test failed", ccr=False, citations=False)
        self.assertEqual(again.compressed_text, result.compressed_text)
        wrapped = json.dumps({"output": source, "exit_code": 1})
        wresult = compress_context(wrapped, "which test failed", ccr=False, citations=False)
        self.assertIn(failing, wresult.compressed_text)
        self.assertEqual(json.loads(wresult.compressed_text.split("\n", 1)[0])["exit_code"], 1)

    def test_complete_failure_record_and_suite_metadata(self):
        source, failing = _junit()
        self._check(source, failing)
        ns_source, ns_failing = _junit(ns="junit:")
        self._check(ns_source, ns_failing, tag="{urn:junit}")
        bom = "\ufeff" + source
        self._check(bom, failing)

    def test_conservative_boundaries(self):
        source, _ = _junit()
        unchanged = adapt_format(source, "slowest duration")
        self.assertEqual(unchanged.text, source)
        unknown = source.replace("line='39'/>", "line='39' odd='x'/>", 1)
        kept_unknown = adapt_format(unknown, "which test failed")
        self.assertEqual(kept_unknown.kept_records, 3)
        self.assertIn("odd='x'", kept_unknown.text)
        variants = [
            (source, FormatLimits(max_records=40)),
            (source, FormatLimits(max_record_chars=50)),
            (source, FormatLimits(max_fields=2)),
            (source[:len(source) - 100], None),
            (source.replace("file='cart.py'", "file='cart.py' file='dup.py'", 1), None),
            (source.replace("<testsuites>", "<!DOCTYPE testsuites [<!ENTITY e 'x'>]><testsuites>", 1), None),
            (source.replace("<testsuite name=", "<!-- note --><testsuite name=", 1), None),
        ]
        for text, limits in variants:
            result = adapt_format(text, "which test failed", limits)
            self.assertEqual(result.text, text)
            self.assertFalse(result.structurally_valid)
        plain = "<catalog><item id='1'>alpha</item></catalog>"
        self.assertNotEqual(adapt_format(plain, "alpha").format, "junit")


class TabIndentedNotYamlTests(unittest.TestCase):
    """1.10.0 (E7): YAML forbids tab indentation. A tab-indented table row that is neither a
    mapping entry nor a sequence item means the text is not YAML — the subtree adapter would
    delete rows it cannot parse (e.g. the FAULTED device row of `zpool status`)."""

    @staticmethod
    def _zpool_status() -> str:
        rows = [f"\t\tc0t{i}d0      ONLINE    0     0     0" for i in range(40)]
        rows[17] = "\t\tc0t17d0     FAULTED   0     0     0  too many errors"
        return "\n".join([
            "  pool: tank",
            " state: ONLINE",
            "  scan: scrub repaired 0B in 00:00:12 with 0 errors on Fri Jan  9 00:00:00 2026",
            "config:",
            "",
            "\tNAME        STATE     READ WRITE CKSUM",
            "\ttank        ONLINE       0     0     0",
            "\t  mirror-0  ONLINE       0     0     0",
            *rows,
            "",
            "errors: No known data errors",
        ])

    def test_zpool_tab_table_is_not_yaml(self):
        self.assertNotEqual(detect_format(self._zpool_status()), "yaml")

    def test_checkov_tab_children_stay_yaml(self):
        text = "\n".join([
            "results:",
            "\tPASSED for resource: aws_s3_bucket.data",
            "\tFile: /main.tf:1-10",
            "\tGuide: https://docs.bridgecrew.io/docs/s3_13-logging",
            "\tPASSED for resource: aws_s3_bucket.logs",
            "\tFile: /main.tf:20-30",
            "\tGuide: https://docs.bridgecrew.io/docs/s3_13-logging",
        ])
        self.assertEqual(detect_format(text), "yaml")

    def test_space_indented_yaml_unchanged(self):
        text = "services:\n  api:\n    host: prod-77\n    port: 8443\n  web:\n    host: prod-78\n"
        self.assertEqual(detect_format(text), "yaml")

    def test_faulted_row_survives_both_bench_profiles(self):
        text = self._zpool_status()
        query = "which device in pool tank is FAULTED"
        deepseek = compress_context(
            text, query, min_savings_ratio=0.25, ccr=False, citations=False, strategy="extract",
        )
        hermes = compress_context(
            text, query, ccr=False, citations=False, gap_marker=lambda o, t: "",
            inline_short_gaps=True, anchor_errors=True, prose_brief=True,
            recursion_markers=("[tameru:",), min_savings_ratio=0.10,
        )
        for profile, res in (("deepseek", deepseek), ("hermes", hermes)):
            with self.subTest(profile=profile):
                self.assertIn("FAULTED", res.compressed_text)


if __name__ == "__main__":
    unittest.main()


def test_pretty_json_summary_before_logs_stays_compressible():
    import json
    summary = json.dumps({"failed": 2, "suite": "orders"}, indent=1)
    logs = "\n".join(f"INFO worker processed order={i}" for i in range(20))
    for leading in ("", "\n", "  ", "\n  "):
        text = leading + summary + "\n" + logs
        result = compress_context(text, "which orders processed", ccr=False, citations=False)
        assert result.compressed_text != text
        assert "order=19" in result.compressed_text


def test_json_line_probe_is_linear_on_padded_numeric_columns():
    import time
    from tameru import structured_reports
    line = '12345' + ' ' * 8000 + ', next'
    started = time.perf_counter()
    for _ in range(100):
        assert not structured_reports._jsonish_line(line)
    assert time.perf_counter() - started < 1.0


def test_jsonish_scalars_allow_space_before_commas():
    from tameru import structured_reports
    assert structured_reports._jsonish_line('"source line" ,')
    assert structured_reports._jsonish_line('123 ,')



def test_json_summary_before_truncated_notebook_preserves_the_original():
    import json as _json
    summary = _json.dumps({"failed": 1, "suite": "orders"}, indent=1)
    source, _ = _notebook()
    notebook = _json.dumps(_json.loads(source), indent=1)
    truncated = notebook[:len(notebook) - 50]
    text = "\n  " + summary + "\n" + truncated
    result = compress_context(text, "why did the cell fail", ccr=False, citations=False)
    assert result.compressed_text == text



def test_json_summary_before_bracketed_logs_is_still_json_leading_text():
    summary = '{\n "failed": 1,\n "suite": "orders"\n}'
    logs = "\n".join(
        "[INFO] order=%d processed by worker-alpha" % i for i in range(20)
    ) + "\n" + "\n".join(
        "[2024-01-02T03:04:%02dZ] order=%d processed by worker-alpha" % (i, i) for i in range(20)
    ) + "\n[2024-01-02T03:05:00Z] [ERROR] order=19 failed checkout total"
    result = compress_context(summary + "\n" + logs, "which order failed", ccr=False, citations=False)
    assert result.compressed_text != summary + "\n" + logs
    assert "order=19" in result.compressed_text



def test_json_decoder_limit_in_structured_suffix_preserves_original_through_adapter():
    text = '{"failed": 1}\n[' + '9' * 5000 + ']'
    result = adapt_format(text, "which failed")
    assert not result.applied
    assert result.text == text


def test_malformed_object_suffix_with_unquoted_first_key_preserves_original():
    text = ('{"failed": 1}\n'
            '{nbformat: 4,\n'
            ' "cells": [\n'
            '  {"cell_type":"code","source":["print(1)"]}\n')
    result = compress_context(text, "which cell", ccr=False, citations=False)
    assert result.compressed_text == text



def test_recognized_report_prefix_with_long_log_tail_preserves_original():
    report = '{"errors":[{"message":"checkout failed"}],"data":null}'
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = report + "\n" + logs
    result = compress_context(text, "checkout failed", ccr=False, citations=False)
    assert result.compressed_text == text


def test_malformed_array_exponent_suffix_preserves_original():
    text = '{"failed": 1}\n[1e, 2, 3]\n' + "\n".join(
        '"detail": %d,' % i for i in range(20)
    )
    result = compress_context(text, "detail", ccr=False, citations=False)
    assert result.compressed_text == text


def test_json_summary_before_brace_tagged_logs_is_still_json_leading_text():
    summary = '{\n "failed": 1,\n "suite": "orders"\n}'
    logs = "\n".join("{INFO} order=%d processed" % i for i in range(30))
    logs += "\n{ERROR} order=19 failed checkout total"
    result = compress_context(summary + "\n" + logs, "which order failed", ccr=False, citations=False)
    assert result.compressed_text != summary + "\n" + logs
    assert "order=19" in result.compressed_text



def test_jsonl_first_record_with_report_shape_still_uses_ndjson_path():
    first = '{"errors":[{"message":"checkout failed"}],"data":null}'
    rest = "\n".join('{"message":"quiet %d"}' % i for i in range(30))
    text = first + "\n" + rest
    result = compress_context(text, "checkout failed", ccr=False, citations=False)
    assert result.compressed_text != text
    assert "checkout failed" in result.compressed_text


def test_malformed_object_suffix_with_hyphenated_key_preserves_original():
    text = ('{"failed": 1}\n'
            '{report-id: 7,\n'
            ' "cells": [\n'
            '  {"cell_type":"code","source":["print(1)"]}\n')
    result = compress_context(text, "which cell", ccr=False, citations=False)
    assert result.compressed_text == text



def test_json_scalar_before_pretty_notebook_preserves_original():
    import json as _json
    summary = '{"failed": 1, "suite": "orders"}'
    source, _ = _notebook()
    notebook = _json.dumps(_json.loads(source), indent=1)
    text = summary + "\n42\n" + notebook
    result = compress_context(text, "failed suite", ccr=False, citations=False)
    assert result.compressed_text == text


def test_banner_before_pretty_sarif_preserves_original():
    import json as _json
    summary = '{"failed": 1, "suite": "orders"}'
    sarif = _json.dumps({
        "version": "2.1.0",
        "runs": [{"results": [{"message": "checkout failed"}]}],
    }, indent=1)
    logs = "\n".join("INFO worker processed order=%d" % i for i in range(80))
    text = summary + "\nbanner output\n" + sarif + "\n" + logs
    result = compress_context(text, "failed suite", ccr=False, citations=False)
    assert result.compressed_text == text


def test_json_summary_before_report_and_long_logs_preserves_original():
    summary = '{"failed": 1, "suite": "orders"}'
    report = '{"errors":[{"message":"checkout failed"}],"data":null}'
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = summary + "\n" + report + "\n" + logs
    result = compress_context(text, "checkout failed", ccr=False, citations=False)
    assert result.compressed_text == text



def test_two_json_summaries_before_report_and_long_logs_preserve_original():
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    report = '{"errors":[{"message":"checkout failed"}],"data":null}'
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = first + "\n" + second + "\n" + report + "\n" + logs
    result = compress_context(text, "checkout failed", ccr=False, citations=False)
    assert result.compressed_text == text


def test_error_count_summaries_before_logs_stay_compressible():
    first = '{"errors": 0, "suite": "orders"}'
    second = '{"errors": 0, "data": {"checked": 18}}'
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = first + "\n" + second + "\n" + logs
    result = compress_context(text, "order 79", ccr=False, citations=False)
    assert result.compressed_text != text
    assert "order=79" in result.compressed_text


def test_warning_with_punctuation_led_continuation_survives_compaction():
    warning = "WARNING: null, retrying connection"
    before = "INFO connecting to worker-alpha"
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = before + "\n" + warning + "\n" + logs
    result = compress_context(text, "order 79", ccr=False, citations=False)
    assert warning in result.compressed_text
    assert before in result.compressed_text
    bracketed = '[worker-3] ERROR: "null"> retrying'
    text2 = bracketed + "\n" + logs
    result2 = compress_context(text2, "order 79", ccr=False, citations=False)
    assert bracketed in result2.compressed_text
    comma_plain = 'scan complete, "errors": null, "note": check'
    before2 = "INFO scan worker-alpha starting"
    text3 = before2 + "\n" + comma_plain + "\n" + logs
    result3 = compress_context(text3, "order 79", ccr=False, citations=False)
    assert comma_plain in result3.compressed_text
    assert before2 in result3.compressed_text
    unfinished = 'deploy log {"errors": null, "x": 1'
    quoted_diag = '{"errors: null}'
    before3 = "INFO deploy worker-beta starting"
    text4 = before3 + "\n" + unfinished + "\n" + quoted_diag + "\n" + logs
    result4 = compress_context(text4, "order 79", ccr=False, citations=False)
    assert unfinished in result4.compressed_text
    assert quoted_diag in result4.compressed_text
    assert before3 in result4.compressed_text
    bracketed_comma = '[WARNING: null, reason: value missing]'
    before4 = "WORKER-DELTA scan context established"
    text6 = before4 + "\n" + bracketed_comma + "\n" + logs
    result6 = compress_context(text6, "order 79", ccr=False, citations=False)
    assert bracketed_comma in result6.compressed_text
    assert before4 in result6.compressed_text
    decl_diag = 'WARNING: null> check the type definition'
    decl_before = "LOADER-GAMMA boot context established"
    text5 = '<!DOCTYPE t [ <!ENTITY x "a>b"> ]>' + "\n" + decl_before + "\n" + decl_diag + "\n" + logs
    result5 = compress_context(text5, "order 79", ccr=False, citations=False)
    assert decl_diag in result5.compressed_text
    assert decl_before in result5.compressed_text



def test_json_prefix_scan_budget_with_pending_report_preserves_original():
    from tameru.industrial import IndustrialLimits
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    report = '{"errors":[{"message":"checkout failed"}],"data":null}'
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = first + "\n" + second + "\n" + report + "\n" + logs
    limits = IndustrialLimits(max_records=2)
    result = compress_context(text, "checkout failed", ccr=False, citations=False, limits=limits)
    assert result.compressed_text == text


def test_malformed_graphql_error_object_before_logs_preserves_original():
    summary = '{"failed": 1}'
    report = '{"errors":{"message":"checkout failed"},"data":{"order":77}}'
    logs = "\n".join("INFO worker processed order=%d" % i for i in range(80))
    text = summary + "\n" + report + "\n" + logs
    result = compress_context(text, "checkout failed", ccr=False, citations=False)
    assert result.compressed_text == text



def test_over_limit_ndjson_scan_stays_within_record_budget(monkeypatch):
    import json as _json
    source = "\n".join(_json.dumps({"id": index}) for index in range(5))
    decode_calls = []
    original_raw_decode = _json.JSONDecoder.raw_decode

    def counting_raw_decode(decoder, text, *args, **kwargs):
        if text == source and not kwargs:
            decode_calls.append(args[0] if args else 0)
        elif text != source and not kwargs:
            decode_calls.append("suffix")
        return original_raw_decode(decoder, text, *args, **kwargs)

    monkeypatch.setattr(_json.JSONDecoder, "raw_decode", counting_raw_decode)
    result = adapt_format(source, "id 4", FormatLimits(max_records=4))
    assert not result.applied
    assert result.text == source
    assert len(decode_calls) == 4
    assert "suffix" not in decode_calls


def test_bracketed_log_after_scan_budget_stays_compressible():
    from tameru.industrial import IndustrialLimits
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    limits = IndustrialLimits(max_records=2)
    for tag in ("[INF]", "[INFO]"):
        logs = "\n".join(tag + " worker-alpha processed order=%d" % i for i in range(80))
        text = first + "\n" + second + "\n" + logs
        result = compress_context(text, "order 79", ccr=False, citations=False, limits=limits)
        assert result.compressed_text != text, tag
        assert "order=79" in result.compressed_text, tag


def test_quoted_error_count_before_logs_stays_compressible():
    summary = '{"errors": "0", "suite": "orders"}'
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = summary + "\n" + logs
    result = compress_context(text, "order 79", ccr=False, citations=False)
    assert result.compressed_text != text
    assert "order=79" in result.compressed_text

def test_graphql_error_message_before_logs_preserves_original():
    report = '{"errors": "checkout failed", "data": {"order": 77}}'
    logs = "\n".join("INFO worker processed order=%d" % i for i in range(80))
    text = report + "\n" + logs
    result = compress_context(text, "checkout failed", ccr=False, citations=False)
    assert result.compressed_text == text


def test_malformed_nan_array_rows_do_not_become_csv():
    source = "[0,0,0]\n" + "\n".join("[nan,%d,%d]" % (i, i) for i in range(1, 30))
    result = adapt_format(source, "29")
    assert result.format == "ndjson"
    assert not result.applied
    assert result.text == source


def test_nonfinite_array_at_scan_budget_preserves_original():
    from tameru.industrial import IndustrialLimits
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    pending = '[nan, 3, "order-77"]'
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = first + "\n" + second + "\n" + pending + "\n" + logs
    limits = IndustrialLimits(max_records=2)
    result = compress_context(text, "order-77", ccr=False, citations=False, limits=limits)
    assert result.compressed_text == text


def test_scientific_error_count_before_logs_stays_compressible():
    summary = '{"errors": "0e0", "data": {"checked": 18}}'
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = summary + "\n" + logs
    result = compress_context(text, "order 79", ccr=False, citations=False)
    assert result.compressed_text != text
    assert "order=79" in result.compressed_text


def test_array_led_ndjson_detection_decodes_each_sample_once(monkeypatch):
    import json as _json
    from tameru import format_adapters
    source = "\n".join("[%d,%d,\"row\"]" % (i, i) for i in range(4))
    decode_calls = []
    original_raw_decode = _json.JSONDecoder.raw_decode

    def counting_raw_decode(decoder, text, *args, **kwargs):
        decode_calls.append(text)
        return original_raw_decode(decoder, text, *args, **kwargs)

    monkeypatch.setattr(_json.JSONDecoder, "raw_decode", counting_raw_decode)
    assert format_adapters._looks_ndjson(source)
    assert len(decode_calls) == 4


def test_standalone_nonfinite_array_rows_do_not_become_csv():
    source = "[0,0,0]\n" + "\n".join("[nan]" for _ in range(20))
    result = adapt_format(source, "nan")
    assert result.format == "ndjson"
    assert not result.applied
    assert result.text == source


def test_pretty_nonfinite_array_at_scan_budget_preserves_original():
    from tameru.industrial import IndustrialLimits
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    pending = '[\nnan\n, "order-77"\n]'
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = first + "\n" + second + "\n" + pending + "\n" + logs
    limits = IndustrialLimits(max_records=2)
    result = compress_context(text, "order-77", ccr=False, citations=False, limits=limits)
    assert result.compressed_text == text


def test_unfinished_numeric_array_rows_do_not_become_csv():
    for token in ("1.", "1e", "1e+"):
        source = "[0,0,0]\n" + "\n".join("[%s,%d,%d]" % (token, i, i) for i in range(1, 30))
        result = adapt_format(source, "29")
        assert result.format == "ndjson", token
        assert not result.applied, token
        assert result.text == source, token


def test_bracketed_timestamps_are_not_ndjson_candidates():
    from tameru import format_adapters
    source = "[0,0,0]\n" + "\n".join("[2024-01-%02d] event" % i for i in range(1, 30))
    assert not format_adapters._looks_ndjson(source)


def test_timestamp_shape_with_long_whitespace_stays_bounded():
    import time
    from tameru.structured_reports import _json_numeric_array_shape
    starts = ("27. 11. 2026", "27 Nov 2026")
    began = time.monotonic()
    for start in starts:
        _json_numeric_array_shape(start + " " * 100000 + "x")
    assert time.monotonic() - began < 1.0


def test_json_shaped_scalar_arrays_at_scan_budget_preserve_original():
    from tameru.industrial import IndustrialLimits
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    logs = "\n".join("[INFO] worker processed order=%d" % i for i in range(80))
    limits = IndustrialLimits(max_records=2)
    padded_date_array = "[27. 11. 2026" + " " * 60 + ", 5, 6]"
    for pending in ("[]", "[0x20,1]", "[27. 11. 2026, 5, 6]", padded_date_array):
        text = first + "\n" + second + "\n" + pending + "\n" + logs
        result = compress_context(text, "order=79", ccr=False, citations=False, limits=limits)
        assert result.compressed_text == text, pending


def test_localized_timestamp_after_scan_budget_stays_compressible():
    from tameru.industrial import IndustrialLimits
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    limits = IndustrialLimits(max_records=2)
    stamps = (
        "[27. 11. 2026 15:30:%02d] order=%d processed",
        "[27. 11. 2026, 15:30:%02d] order=%d processed",
        "[1764280200.%03d 4242 4242 I OrderWorker] order=%d processed",
        "[27 Nov 2026 15:30:%02d] order=%d processed",
    )
    for stamp in stamps:
        logs = "\n".join(stamp % (i % 60 if stamp.count('%') == 2 else i % 1000, i) for i in range(80))
        text = first + "\n" + second + "\n" + logs
        result = compress_context(text, "order=79", ccr=False, citations=False, limits=limits)
        assert result.compressed_text != text, stamp
        assert "order=79" in result.compressed_text, stamp


def test_malformed_scalar_array_rows_do_not_become_csv():
    for row in ("[+1,%d,%d]", "[tru,%d,%d]", "['raw',%d,%d]"):
        lines = ["id,total"] + [row % (i, i * 10) for i in range(50)]
        lines.insert(10, "[1,2,3]")
        text = "\n".join(lines)
        assert adapt_format(text, "999").format != "csv", row


def test_semicolon_corrupted_numeric_jsonl_declines_unchanged():
    lines = ["[0]"] + ["[1];"] * 20
    text = "\n".join(lines)
    result = adapt_format(text, "999")
    assert result.format == "ndjson"
    assert not result.applied
    assert result.text == text
    assert not result.structurally_valid
    assert result.reason == "malformed JSON record"


def test_semicolon_tsv_cells_do_not_become_jsonl_candidates():
    lines = ["[1; 2]\talpha"] * 10 + ["[]\t"]
    text = "\n".join(lines)
    result = adapt_format(text, "alpha")
    assert result.format == "tsv"
    assert result.applied
    assert "[1; 2]\talpha" in result.text



def test_semicolon_log_rows_with_valid_array_stay_on_log_path():
    lines = ["[0]"] + [
        f"[{i}]; INFO worker heartbeat {i};" for i in range(1, 80)
    ]
    text = "\n".join(lines)
    assert detect_format(text) == "code"
    result = compress_context(text, "heartbeat 79", ccr=False, citations=False)
    assert result.compressed_text != text
    assert "[79]; INFO worker heartbeat 79;" in result.compressed_text


def test_nested_report_shaped_object_does_not_count_as_later_report():
    import json as _json
    from tameru.structured_reports import select_report
    outer = _json.dumps({
        "outer": {"errors": [{"message": "nested"}], "data": None},
    }, indent=1)
    text = '{"status": "ok"}\nbanner output\n' + outer + '\nplain output\n'
    assert select_report(text, [], max_records=5, max_record_chars=1000, max_fields=100) is None


def test_scan_budget_banner_before_pretty_sarif_preserves_original():
    import json as _json
    from tameru.industrial import IndustrialLimits
    first = '{"status": "ok"}'
    second = '{"passed": 18}'
    sarif = _json.dumps({
        "version": "2.1.0",
        "runs": [{"results": [{"message": "checkout failed"}]}],
    }, indent=1)
    logs = "\n".join("INFO worker processed order=%d" % i for i in range(80))
    text = first + "\n" + second + "\nbanner output\n" + sarif + "\n" + logs
    result = compress_context(
        text, "checkout failed", ccr=False, citations=False,
        limits=IndustrialLimits(max_records=2),
    )
    assert result.compressed_text == text


def test_ambiguous_later_report_object_fails_open():
    from tameru.structured_reports import select_report
    text = (
        '{"status": "ok"}\nbanner output\n'
        '{"version":"2.1.0","version":"2.1.0","runs":[]}'
    )
    selection = select_report(
        text, [], max_records=5, max_record_chars=1000, max_fields=100,
    )
    assert selection is not None
    assert not selection.safe


def test_malformed_hex_array_rows_preserve_original():
    lines = ["[0x20,alpha,beta]"] * 100
    lines.insert(10, "[1,2,3]")
    text = "\n".join(lines)
    result = compress_context(text, "1,2,3", ccr=False, citations=False)
    assert result.compressed_text == text


def test_missing_comma_numeric_array_rows_do_not_become_csv():
    source = "[0,0,0]\n" + "\n".join("[1 %d,%d]" % (i, i) for i in range(1, 30))
    result = adapt_format(source, "29")
    assert result.format == "ndjson"
    assert not result.applied
    assert result.text == source


def test_missing_comma_array_at_scan_budget_preserves_original():
    from tameru.industrial import IndustrialLimits
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    pending = '[1 2, "order-77"]'
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = first + "\n" + second + "\n" + pending + "\n" + logs
    limits = IndustrialLimits(max_records=2)
    result = compress_context(text, "order-77", ccr=False, citations=False, limits=limits)
    assert result.compressed_text == text



def test_hexadecimal_log_tags_do_not_look_like_ndjson_rows():
    lines = ["{\"type\":\"header\",\"id\":1}"]
    lines.extend("[0x1234] INFO heartbeat worker alpha" for _ in range(20))
    text = "\n".join(lines)
    result = adapt_format(text, "heartbeat")
    assert result.format != "ndjson"


def test_closed_hex_array_without_prose_still_counts_as_malformed_json():
    assert _jsonl_candidate_line("[0x20,alpha,beta]", False)
    assert _jsonl_candidate_line("[0x20 ,alpha,beta]", False)
    assert _jsonl_candidate_line("[0x20]", False)
    assert _jsonl_candidate_line("[0x20 ]", False)
    assert not _jsonl_candidate_line("[0x1234] INFO heartbeat", False)


def test_spaced_malformed_hex_array_rows_preserve_original():
    lines = ["[0x20 ,alpha,beta]"] * 50 + ["[0x30 ]"] * 50
    lines.insert(10, "[1,2,3]")
    text = "\n".join(lines)
    result = compress_context(text, "1,2,3", ccr=False, citations=False)
    assert result.compressed_text == text


def test_missing_separator_hex_array_rows_preserve_original():
    assert _jsonl_candidate_line("[0x20 alpha,beta]", False)
    lines = ["[0x20 alpha,beta]"] * 50 + ["[0x30 beta,gamma]"] * 50
    lines.insert(10, "[1,2,3]")
    text = "\n".join(lines)
    result = compress_context(text, "1,2,3", ccr=False, citations=False)
    assert result.compressed_text == text


def test_standalone_hex_array_at_scan_budget_preserves_original():
    from tameru.industrial import IndustrialLimits
    from tameru.structured_reports import _json_hex_array_shape
    assert _json_hex_array_shape("0x20]\nordinary next line")
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    pending = "[0x20]"
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = first + "\n" + second + "\n" + pending + "\n" + logs
    result = compress_context(
        text, "order=79", ccr=False, citations=False,
        limits=IndustrialLimits(max_records=2),
    )
    assert result.compressed_text == text


def test_scan_budget_log_before_hex_array_preserves_original():
    from tameru.industrial import IndustrialLimits
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    log = "[INFO] worker-alpha startup complete"
    pending = "[0x20]"
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = first + "\n" + second + "\n" + log + "\n" + pending + "\n" + logs
    result = compress_context(
        text, "order=79", ccr=False, citations=False,
        limits=IndustrialLimits(max_records=2),
    )
    assert result.compressed_text == text


def test_scan_budget_cr_delimited_hex_array_preserves_original():
    from tameru.industrial import IndustrialLimits
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    log = "[INFO] worker-alpha startup complete"
    pending = "[0x20]"
    logs = "\r".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = "\r".join((first, second, log, pending, logs))
    result = compress_context(
        text, "order=79", ccr=False, citations=False,
        limits=IndustrialLimits(max_records=2),
    )
    assert result.compressed_text == text


def test_cr_inside_hex_array_preserves_original_with_budget_available():
    from tameru.industrial import IndustrialLimits
    from tameru.structured_reports import _json_hex_array_shape
    assert _json_hex_array_shape("0x20\r] INFO worker")
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    malformed = "[0x20\r] INFO worker-alpha startup complete"
    records = []
    for _ in range(4):
        records.extend((first, second))
    text = "\n".join((*records, malformed))
    result = compress_context(
        text, "orders", ccr=False, citations=False,
        limits=IndustrialLimits(max_records=10),
    )
    assert result.compressed_text == text


def test_scan_budget_unicode_indented_hex_array_preserves_original():
    from tameru.industrial import IndustrialLimits
    first = '{"failed": 1, "suite": "orders"}'
    second = '{"passed": 18, "suite": "orders"}'
    log = "[INFO] worker-alpha startup complete"
    pending = "\u00a0[0x20]"
    logs = "\n".join("INFO worker-alpha processed order=%d" % i for i in range(80))
    text = first + "\n" + second + "\n" + log + "\n" + pending + "\n" + logs
    result = compress_context(
        text, "order=79", ccr=False, citations=False,
        limits=IndustrialLimits(max_records=2),
    )
    assert result.compressed_text == text


def test_report_probe_uses_physical_lines_and_shared_whitespace():
    from tameru.structured_reports import select_report
    sarif = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[]}]}'
    first = '{"failed": 1, "suite": "orders"}'
    for separator, indent in (("\r", ""), ("\n", "\u00a0")):
        text = separator.join((first, "ordinary prose", indent + sarif))
        selection = select_report(
            text, [], max_records=10, max_record_chars=2000, max_fields=100,
        )
        assert selection is not None
        assert not selection.safe
        assert selection.text == text


def test_numeric_log_exceptions_do_not_cross_physical_lines():
    from tameru.structured_reports import _json_numeric_array_shape
    assert _json_numeric_array_shape("123456789\r 123 456 I")
    assert _json_numeric_array_shape("27 Nov\r 2026")
    assert not _json_numeric_array_shape("123456789 123 456 I")
    assert not _json_numeric_array_shape("27 Nov 2026")


def test_nonfinite_array_cr_before_bracket_is_structural_evidence():
    from tameru.structured_reports import _json_nonfinite_array_shape
    assert _json_nonfinite_array_shape("nan\r] INFO worker")
    assert not _json_nonfinite_array_shape("nan \t] INFO worker")
    assert not _json_nonfinite_array_shape("nan] INFO worker")


def test_same_line_object_does_not_consume_report_probe_slot():
    from tameru.structured_reports import _line_start_report_after, select_report
    sarif = '{"version":"2.1.0","runs":[]}'
    for separator in ("\r", "\n", "\r\n"):
        text = '{"ordinary": 1} {"second": 2}' + separator + sarif
        assert _line_start_report_after(text, 0, "sarif", 2, 0, 100) is True

        prefixed = separator.join((
            '{"failed": 1, "suite": "orders"}',
            "ordinary prose",
            '{"ordinary": 1} {"second": 2}',
            sarif,
        ))
        selection = select_report(
            prefixed, [], max_records=3, max_record_chars=2000, max_fields=100,
        )
        assert selection is not None
        assert not selection.safe
        assert selection.text == prefixed
        assert selection.reason == 'recognized report has trailing output; original preserved'


def test_hex_array_extra_closer_and_concatenated_json_are_structured_evidence():
    from tameru.structured_reports import _json_structured_suffix
    assert _json_structured_suffix("[0xABCD]]")
    assert _json_structured_suffix("[0xABCD] [1,2]")
    assert _json_structured_suffix('[0xABCD] {"ok": 1}')
    assert not _json_structured_suffix("[0xABCD] INFO worker started")


def test_malformed_hex_rows_stay_json_shaped_and_fail_open_end_to_end():
    from tameru.compress_context import compress_context
    text = ('{"status":"deployed"}\n'
            + "\n".join("[0x%04x]]" % (0x1000 + i) for i in range(100)))
    adapted = adapt_format(text, "status")
    assert adapted.format == "json"
    assert adapted.text == text
    result = compress_context(text, "status", ccr=False, citations=False)
    assert result.compressed_text == text


def test_concatenated_hex_array_after_json_prefix_is_preserved():
    from tameru.structured_reports import select_report
    rows = "\n\n".join("[0x%04x] [1,2,3]" % i for i in range(1, 8))
    text = '{"status":"OK"}\n\n' + rows
    selection = select_report(text, ["status"], max_records=20,
                              max_record_chars=1000, max_fields=100)
    assert selection is not None
    assert not selection.safe
    assert selection.text == text
    assert selection.reason == "malformed JSON record; original preserved"


def test_adjacent_bracketed_log_levels_do_not_block_compaction():
    from tameru.compress_context import compress_context
    from tameru.structured_reports import _json_structured_suffix
    assert not _json_structured_suffix("[0xABCD] [INFO] worker started")
    assert not _json_structured_suffix("[nan] [INFO] worker started")
    assert not _json_structured_suffix("[0xABCD] [0xABCE] worker started")
    text = ('{"status":"OK"}\n'
            + "\n".join("[0x1234] [INFO] processed batch %d" % i for i in range(100))
            + "\nERROR: task rolled back")
    result = compress_context(text, "rolled back", ccr=False, citations=False)
    assert result.compressed_text != text
    assert len(result.compressed_text) < len(text)
    assert "ERROR: task rolled back" in result.compressed_text


def test_malformed_unquoted_object_after_hex_array_fails_open_end_to_end():
    from tameru.compress_context import compress_context
    from tameru.structured_reports import _json_structured_suffix
    assert _json_structured_suffix('[0xABCD] {status: "pending"}')
    text = ('{"status":"deployed"}\n'
            + "\n".join('[0x%04x] {status: "pending"}' % (0x1000 + i)
                        for i in range(100)))
    result = compress_context(text, "status", ccr=False, citations=False)
    assert result.compressed_text == text


def test_colon_delimited_log_tags_do_not_block_compaction():
    from tameru.compress_context import compress_context
    from tameru.structured_reports import _json_adjacent_array_shape
    assert not _json_adjacent_array_shape('{INFO:worker-alpha} heartbeat received')
    assert _json_adjacent_array_shape('{status: "pending"} trailing')
    text = ('{"status":"OK"}\n'
            + "\n".join("[0x%04x] {INFO:worker-alpha} heartbeat received" % i
                        for i in range(100))
            + "\nERROR: task rolled back")
    result = compress_context(text, "rolled back", ccr=False, citations=False)
    assert result.compressed_text != text
    assert len(result.compressed_text) < len(text)
    assert "ERROR: task rolled back" in result.compressed_text


def test_adjacent_structured_evidence_survives_log_tags_and_malformed_numbers():
    from tameru.compress_context import compress_context
    from tameru.structured_reports import _json_structured_suffix
    rows = (
        '[0x%04x] {"status":"ok"} [INFO] heartbeat',
        '[0x%04x] [INFO] {"status":"ok"} heartbeat',
        '[0x%04x] {ERROR:disk full, code: 42} recovery failed',
        '[0x%04x] {ERROR:disk full code: 42} recovery failed',
        '[0x%04x] {ERROR:disk full} recovery failed',
        '[0x%04x] {INFO:true} heartbeat',
        '[0x%04x] {DEBUG: True}',
        '[0x%04x] {DEBUG: None}',
        '[0x%04x] {INFO:undefined} heartbeat',
        '[0x%04x] {INFO:1e} heartbeat',
        '[0x%04x] {INFO:{worker: "alpha"}} heartbeat',
        '[0x%04x] {INFO:"worker-alpha"} heartbeat',
        '[0x%04x] [NaN 49]',
        '[0x%04x] [NaN123]',
        '[0x%04x] [0x1.8p+2, 49]',
        '[0x%04x] [0x1e+2, 49]',
        '[0x%04x] [1234], 42',
        '[0x%04x] [12:34:56] [1,2]',
        '[0x%04x] [123abc] [1,2]',
        '[0x%04x] [2024-01-02] [1,2]',
        '[0x%04x] [2024-01-02], [1,2]',
    )
    for row in rows:
        sample = row % 1
        assert _json_structured_suffix(sample), sample
        text = '{"status":"OK"}\n' + "\n".join(row % i for i in range(100))
        result = compress_context(text, "status", ccr=False, citations=False)
        assert result.compressed_text == text, sample
    assert not _json_structured_suffix(
        '[0x0001] {INFO:worker-alpha} heartbeat received')


def test_dotted_logger_and_numeric_thread_tags_do_not_block_compaction():
    from tameru.compress_context import compress_context
    from tameru.structured_reports import _json_structured_suffix
    rows = (
        '[0x%04x] {INFO:worker.alpha} heartbeat',
        '[0x%04x] {INFO:worker/alpha} heartbeat',
        '[0x%04x] [INFO] [1234] heartbeat',
        '[0x%04x] [INFO] [1234], heartbeat',
        '[0x%04x] [12:34:56] heartbeat',
        '[0x%04x] [2024-01-02] heartbeat',
        '[0x%04x] {INFO:worker.alpha}, heartbeat',
    )
    for row in rows:
        assert not _json_structured_suffix(row % 1)
        text = ('{"status":"OK"}\n'
                + "\n".join(row % i for i in range(100))
                + "\nERROR: task rolled back")
        result = compress_context(text, "rolled back", ccr=False, citations=False)
        assert result.compressed_text != text
        assert len(result.compressed_text) < len(text)
        assert "ERROR: task rolled back" in result.compressed_text
    assert _json_structured_suffix('[0x0001] [1234] [1,2]')
    assert _json_structured_suffix('[0x0001] [1234,2] worker')
    assert _json_structured_suffix('[0x0001] [12.5] worker')


def test_concatenated_integer_arrays_scan_iteratively_and_extra_braces_fail_open():
    from tameru.compress_context import compress_context
    from tameru.structured_reports import _json_structured_suffix
    chain = " ".join("[1234]" for _ in range(300))
    assert _json_structured_suffix("[0x0001] " + chain)
    rows = (
        '[0x%04x] [1234]}',
        '[0x%04x] {INFO:worker.alpha}}',
    )
    for row in rows:
        assert _json_structured_suffix(row % 1)
        text = '{"status":"OK"}\n' + "\n".join(row % i for i in range(100))
        result = compress_context(text, "status", ccr=False, citations=False)
        assert result.compressed_text == text, row


def test_comma_separated_braced_log_decorations_resume_at_next_candidate():
    from tameru.compress_context import compress_context
    from tameru.structured_reports import _json_structured_suffix
    log_rows = (
        '[0x%04x] {INFO:worker.alpha}, {WARN:worker.beta} heartbeat',
        '[0x%04x] {INFO:worker.alpha}, {WARN}',
    )
    for row in log_rows:
        assert not _json_structured_suffix(row % 1)
        text = ('{"status":"OK"}\n'
                + "\n".join(row % i for i in range(100))
                + "\nERROR: task rolled back")
        result = compress_context(text, "rolled back", ccr=False, citations=False)
        assert result.compressed_text != text
        assert len(result.compressed_text) < len(text)
        assert "ERROR: task rolled back" in result.compressed_text

    structured_rows = (
        '[0x%04x] {INFO:worker.alpha}, [1,2]',
        '[0x%04x] {INFO:worker.alpha}, {"status":"ok"}',
        '[0x%04x] {INFO:worker.alpha}, {WARN} [1,2]',
    )
    for structured_row in structured_rows:
        sample = structured_row % 1
        assert _json_structured_suffix(sample), sample
        structured_text = ('{"status":"OK"}\n'
                           + "\n".join(structured_row % i for i in range(100)))
        structured_result = compress_context(
            structured_text, "status", ccr=False, citations=False)
        assert structured_result.compressed_text == structured_text, sample


def test_comma_run_after_scalar_tag_remains_log_shaped():
    from tameru.structured_reports import _json_structured_suffix
    text = '[0x0001] [2024-01-02]' + ',' * 2000 + ' heartbeat'
    assert not _json_structured_suffix(text)


def test_ndjson_error_context_stays_in_source_order_when_recompressed():
    rows = ['{"event":"noise","id":%d}' % index for index in range(80)]
    rows.append('{"event":"failure","host":"db-prod-01","code":"XYZZY-778"}')
    rows.extend('{"event":"tail","id":%d}' % index for index in range(80))
    query = "find XYZZY-778"

    first = compress_context("\n".join(rows), query, ccr=False, citations=False)
    expected = (
        '{"event":"noise","id":79}\n'
        '{"event":"failure","host":"db-prod-01","code":"XYZZY-778"}'
    )
    assert first.compressed_text == expected

    second = compress_context(first.compressed_text, query, ccr=False, citations=False)
    assert second.compressed_text == first.compressed_text


def test_ndjson_null_error_field_does_not_pull_every_predecessor():
    rows = []
    for index in range(20):
        rows.append('{"id":"noise-%d","error":null}' % index)
        rows.append('{"id":"match-XYZ-%d","event":"ok","error":null}' % index)

    result = adapt_format("\n".join(rows), "find XYZ")

    assert result.applied
    assert result.kept_records == 20
    assert "noise-0" not in result.text
    assert "match-XYZ-0" in result.text


def test_ndjson_error_context_survives_small_extract_recompression():
    rows = [
        '{"kind":"noise%d","value":%d}' % (index % 7, index)
        for index in range(80)
    ]
    rows.extend(
        [
            '{"id":"9182","status":"ok"}',
            '{"id":"9183","status":"ok"}',
            '{"id":"9184","status":"failed 9182"}',
        ]
    )
    rows.extend(
        '{"kind":"tail%d","value":%d}' % (index % 7, index)
        for index in range(80)
    )
    query = "find 9182"

    first = compress_context("\n".join(rows), query, ccr=False, citations=False)
    second = compress_context(first.compressed_text, query, ccr=False, citations=False)

    assert first.compressed_text == (
        '{"id":"9182","status":"ok"}\n'
        '{"id":"9183","status":"ok"}\n'
        '{"id":"9184","status":"failed 9182"}'
    )
    assert second.compressed_text == first.compressed_text


def test_ndjson_percentage_measurement_is_failure_context_not_progress_noise():
    rows = [
        '{"kind":"noise%d","value":%d}' % (index % 7, index)
        for index in range(80)
    ]
    rows.extend(
        [
            '{"disk":"99% capacity"}',
            '{"event":"failed","code":"XYZZY-778"}',
        ]
    )
    rows.extend(
        '{"kind":"tail%d","value":%d}' % (index % 7, index)
        for index in range(80)
    )

    result = compress_context(
        "\n".join(rows), "find XYZZY-778", ccr=False, citations=False
    )

    assert result.compressed_text == (
        '{"disk":"99% capacity"}\n'
        '{"event":"failed","code":"XYZZY-778"}'
    )


def test_ndjson_hex_error_code_keeps_failure_context():
    rows = [
        '{"kind":"noise%d","value":%d}' % (index % 7, index)
        for index in range(80)
    ]
    rows.extend(
        [
            '{"event":"context","id":"ctx"}',
            '{"error":"0x80070005","code":"XYZZY"}',
        ]
    )
    rows.extend(
        '{"kind":"tail%d","value":%d}' % (index % 7, index)
        for index in range(80)
    )

    result = compress_context("\n".join(rows), "find XYZZY", ccr=False, citations=False)

    assert result.compressed_text == (
        '{"event":"context","id":"ctx"}\n'
        '{"error":"0x80070005","code":"XYZZY"}'
    )


def test_ndjson_zero_valued_error_fields_do_not_pull_context():
    for target in (
        '{"error":0.0,"code":"XYZZY"}',
        '{"error":0e0,"code":"XYZZY"}',
        '{"test_failed":false,"code":"XYZZY"}',
    ):
        rows = [
            '{"kind":"noise%d","value":%d}' % (index % 7, index)
            for index in range(80)
        ]
        rows.extend(['{"event":"context","id":"ctx"}', target])
        rows.extend(
            '{"kind":"tail%d","value":%d}' % (index % 7, index)
            for index in range(80)
        )

        result = compress_context("\n".join(rows), "find XYZZY", ccr=False, citations=False)

        assert result.compressed_text == target


def test_json_text_sequence_records_are_selectable():
    # `jq --seq` frames each JSON text with an ASCII record separator (RFC 7464);
    # the framing must not cost the stream its NDJSON detection and exact-record
    # selection.
    recs = []
    for index in range(1, 21):
        body = '{"id": %d, "event": "routine"}' % index
        if index == 5:
            body = '{"id": 5, "event": "uniqueneedle"}'
        recs.append("\x1e" + body)
    text = "\n".join(recs) + "\n"
    result = compress_context(text, "uniqueneedle", ccr=False, citations=False)
    industrial = result.receipt.get("industrial") or {}
    format_result = industrial.get("format_result") or {}
    assert format_result.get("format") == "ndjson"
    assert format_result.get("applied") is True
    assert "uniqueneedle" in result.compressed_text
    assert result.compressed_text.count('"event"') == 1
    # framing is preserved verbatim in the emitted record
    assert '\x1e{"id": 5, "event": "uniqueneedle"}' in result.compressed_text


def test_json_text_sequence_keeps_trailing_lf_on_final_record():
    # RFC 7464 terminates every record with LF, including the last selected
    # one — `jq --seq` discards a trailing top-level number without it.
    text = '\x1e{"alpha": 1}\n\x1e987654\n\x1e{"beta": 2}\n'
    result = compress_context(text, "987654", ccr=False, citations=False)
    assert result.compressed_text.endswith("\x1e987654\n")


def test_csv_error_context_stays_in_source_order_when_recompressed():
    rows = ["host,status"]
    rows.extend(f"host-{index},ok" for index in range(80))
    rows.append("db-prod-01,failed XYZZY-778")
    rows.extend(f"tail-{index},ok" for index in range(80))
    query = "find XYZZY-778"

    first = compress_context("\n".join(rows), query, ccr=False, citations=False)
    expected = "host,status\nhost-79,ok\ndb-prod-01,failed XYZZY-778"
    assert first.compressed_text == expected

    second = compress_context(first.compressed_text, query, ccr=False, citations=False)
    assert second.compressed_text == first.compressed_text


def test_csv_inert_false_flag_does_not_pull_error_context():
    # `failures=false` inside a CSV column is a complete inert field — the
    # comma that follows it is a field boundary, not prose — so the row is not
    # a failure and the preceding row must not be kept as error context.
    rows = ["request,details,status", "alpha,completed,200", "beta,failures=false,200"]
    rows += [f"gamma{index},routine,200" for index in range(30)]
    result = compress_context("\n".join(rows), "beta", ccr=False, citations=False)
    assert "beta,failures=false,200" in result.compressed_text
    assert "alpha,completed,200" not in result.compressed_text


def test_csv_quoted_field_comma_is_not_an_inert_boundary():
    # `"failures=false,retrying"` is one CSV cell — the comma is literal text,
    # not a column boundary — so the row keeps its error/retry classification
    # and the preceding row survives as error context.
    rows = ["request,details,status", "1,standby standby,200", '2,"failures=false,retrying",needle42']
    rows += [f"{index},routine pass,200" for index in range(3, 15)]
    result = compress_context("\n".join(rows), "needle42", ccr=False, citations=False)
    assert '2,"failures=false,retrying",needle42' in result.compressed_text
    assert "1,standby standby,200" in result.compressed_text


def test_csv_error_context_screen_drops_credential_shaped_row():
    rows = ["host,status"]
    rows.extend(f"host-{index},ok" for index in range(80))
    rows[-1] = "host-79,password=supersecretvalue123"
    rows.append("db-prod-01,failed XYZZY-778")
    rows.extend(f"tail-{index},ok" for index in range(80))

    result = compress_context(
        "\n".join(rows), "find XYZZY-778", ccr=False, citations=False
    )

    assert result.compressed_text == "host,status\ndb-prod-01,failed XYZZY-778"
    assert "supersecretvalue123" not in result.compressed_text


def test_csv_error_context_skips_dominant_stream_template():
    rows = ["host,status"]
    rows.extend(f"host-{index},ok" for index in range(300))
    rows.append("db-prod-01,failed XYZZY-778")

    result = compress_context(
        "\n".join(rows), "find XYZZY-778", ccr=False, citations=False,
        min_savings_ratio=0,
    )

    assert result.compressed_text == "host,status\ndb-prod-01,failed XYZZY-778"


def test_table_error_context_does_not_count_as_outlier_noise():
    rows = ["host,latency,status"]
    for index in range(80):
        if index % 8 == 7:
            rows.append(f"db-{index},100,failed")
        else:
            rows.append(f"host{'abcdefg'[index % 7]}-{index},10,ok")

    result = adapt_format("\n".join(rows), "status")

    assert result.applied
    assert result.kept_records == 20
    assert result.text.splitlines()[1:4] == [
        "hostg-6,10,ok",
        "db-7,100,failed",
        "hosta-14,10,ok",
    ]


def test_pipe_table_error_context_is_kept_with_matching_failure_row():
    rows = ["| host | status |", "|---|---|"]
    rows.extend(f"| host-{index} | ok |" for index in range(80))
    rows.append("| db-prod-01 | failed |")
    rows.extend(f"| tail-{index} | ok |" for index in range(80))

    result = adapt_format("\n".join(rows), "which host failed")

    assert result.applied
    assert result.kept_records == 2
    assert result.text.splitlines()[:4] == [
        "| host | status |",
        "|---|---|",
        "| host-79 | ok |",
        "| db-prod-01 | failed |",
    ]


def test_xml_zero_error_count_does_not_pull_unrelated_context():
    rows = ["<events>"]
    rows.extend(
        f"<event><id>{index}</id><status>ok</status></event>"
        for index in range(80)
    )
    rows.append('<event errors="0"><id>target</id><code>XYZZY</code></event>')
    rows.extend(
        f"<event><id>tail-{index}</id><status>ok</status></event>"
        for index in range(80)
    )
    rows.append("</events>")

    result = compress_context("\n".join(rows), "find XYZZY", ccr=False, citations=False)

    assert result.compressed_text == (
        "<events>\n"
        '<event errors="0"><id>target</id><code>XYZZY</code></event>\n'
        "</events>"
    )


def test_xml_error_context_stays_inside_root_when_recompressed():
    rows = ["<events>"]
    rows.extend(
        f"<event><host>host-{index}</host><status>ok</status></event>"
        for index in range(80)
    )
    rows.append("<event><host>db-prod-01</host><status>failed XYZZY-778</status></event>")
    rows.extend(
        f"<event><host>tail-{index}</host><status>ok</status></event>"
        for index in range(80)
    )
    rows.append("</events>")
    query = "find XYZZY-778"

    first = compress_context("\n".join(rows), query, ccr=False, citations=False)
    expected = (
        "<events>\n"
        "<event><host>host-79</host><status>ok</status></event>\n"
        "<event><host>db-prod-01</host><status>failed XYZZY-778</status></event>\n"
        "</events>"
    )
    assert first.compressed_text == expected

    second = compress_context(first.compressed_text, query, ccr=False, citations=False)
    assert second.compressed_text == first.compressed_text


def test_html_error_context_stays_inside_wrappers_when_recompressed():
    rows = ["<html>", "<body>"]
    rows.extend(f"<p>host-{index} ok</p>" for index in range(80))
    rows.append("<p>db-prod-01 failed XYZZY-778</p>")
    rows.extend(f"<p>tail-{index} ok</p>" for index in range(80))
    rows.extend(["</body>", "</html>"])
    query = "find XYZZY-778"

    first = compress_context("\n".join(rows), query, ccr=False, citations=False)
    expected = (
        "<html>\n<body>\n"
        "<p>host-79 ok</p>\n"
        "<p>db-prod-01 failed XYZZY-778</p>\n"
        "</body>\n</html>"
    )
    assert first.compressed_text == expected

    second = compress_context(first.compressed_text, query, ccr=False, citations=False)
    assert second.compressed_text == first.compressed_text
