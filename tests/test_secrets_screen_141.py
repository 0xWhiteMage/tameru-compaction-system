from tameru.compress_context import contains_secret


def test_google_api_key_matches():
    assert contains_secret("key=AIza" + "0" * 35)


def test_stripe_live_keys_match():
    assert contains_secret("sk_live_" + "0" * 16)
    assert contains_secret("rk_live_" + "0" * 16)


def test_bearer_tokens_match():
    assert contains_secret("Authorization: Bearer " + "a" * 20)
    assert contains_secret("Bearer " + "a" * 20)


def test_unquoted_assignments_match():
    assert contains_secret("API_KEY=" + "a" * 16)
    assert contains_secret("OPENAI_API_KEY=" + "a" * 16)
    assert contains_secret("password=" + "a" * 16)


def test_old_patterns_still_match():
    assert contains_secret("AKIA" + "A" * 16)
    assert contains_secret("ghp_" + "a" * 20)
    assert contains_secret("sk-ant-" + "a" * 20)
    assert contains_secret('password="abcdefghijklmnop"')


def test_negative_prose_does_not_match():
    for text in (
        "the secret is out",
        "password: see docs",
        "api_key = None",
        "token=abc",
    ):
        assert not contains_secret(text)


def test_code_expressions_are_not_unquoted_secrets():
    """Red-team (1.4.1): the unquoted-assignment pattern flagged ordinary code, so ``contains_secret`` was true for
    141 of 2,372 non-test Python files of a Hermes checkout (9 before 1.4.1), and the plugin's recovery store
    refused to keep those originals. A value that is a call, an index, an attribute chain or an interpolation
    names no credential."""
    for text in (
        "password = get_password_from_vault()",
        "api_key = os.getenv(self.config.api_key_env)",
        "api_key = agent._anthropic_api_key",
        "explicit_api_key=binding.explicit_api_key,",
        "otp_secret = normalize_otp_secret(str(secret.get('x')))",
        "db_password: ${DB_PASSWORD_FROM_ENV}",
        "auth_token=<redacted-by-server>",
        "access_token = token_response['access_token']",
        "explicit_api_key=_fb_explicit_key,",
        "stale_access_token=stale_access_token)",
    ):
        assert not contains_secret(text), text


def test_semicolon_delimited_code_references_are_not_secrets():
    """``;`` terminates a code reference exactly like ``,`` ``)`` ``]``
    ``}`` do — ``api_key = fallback_api_key;`` names a variable, not a
    credential."""
    for text in (
        "api_key = fallback_api_key;",
        "const api_key = settings.service_api_key;",
        "password = vault.get_password();",
        "api_secret = self.config.service_secret_key;",
    ):
        assert not contains_secret(text), text
    # a literal credential sharing the line still redacts
    assert contains_secret(
        "api_key = fallback_api_key; DB_PASSWORD=Xk9-2mQ_vL8+pR4/zT6=")


def test_unquoted_credentials_with_punctuation_still_match():
    assert contains_secret("password=p@ss!word#2024xyz")
    assert contains_secret("DB_PASSWORD=Xk9-2mQ_vL8+pR4/zT6=")
    assert contains_secret("api_key: abcdef0123456789abcdef")


def test_the_code_exclusions_stay_linear():
    import time

    for text in ("api_key=a" + "_a" * 200_000 + "!", "api_key=" + "ab." * 200_000 + "a!", "api_key=x_y " * 50_000):
        started = time.perf_counter()
        contains_secret(text)
        assert time.perf_counter() - started < 2.0


# ---- 1.4.1 fix-all (R3): whole-line env / YAML assignments -------------------------------------------------
def test_env_and_yaml_lines_with_identifier_like_values_match():
    assert contains_secret("DB_PASSWORD=correct_horse_battery_staple")
    assert contains_secret("export API_KEY=prod_key_for_billing_v2\n")
    assert contains_secret("HOST=db\npassword=hunter2.example.org.pass\nPORT=5432")
    assert contains_secret("AUTH_TOKEN=team.alpha.deploy.token.x")
    assert contains_secret("db:\n  secret: correct_horse_battery_staple\n")


def test_code_lines_with_identifier_values_still_do_not_match():
    for text in (
        "password = settings_default_password",
        "conn = connect(password=db_password_setting)",
        "    user_password=args.user_password,",
        "            app_secret=self._app_secret,",
        "api_key: pydantic.types.SecretStr",
        "PASSWORD=${DB_PASSWORD_FROM_VAULT}",
        "secret = self.config.secret_value_x",
        "  access_token: Optional[str] = None",
        "x = 1; password=fallback_password_value",   # not a whole line
    ):
        assert not contains_secret(text), text


def test_the_line_anchored_assignments_stay_linear():
    import time

    for text in ("db_" * 200_000 + "password=" + "a_" * 1000 + ",", ("secret_" * 2000 + "x\n") * 50, "API_KEY=" + "a_" * 300_000 + ")"):
        started = time.perf_counter()
        contains_secret(text)
        assert time.perf_counter() - started < 2.0


def test_yaml_and_env_lines_with_trailing_comments_and_key_decorations_match():
    """The line-anchored rules used to require the value to reach end of
    line, so a ``#`` comment, a ``- `` sequence marker, quotes or
    whitespace before the colon made an unquoted YAML password invisible
    to both the general rule (snake_case values are code-shaped) and the
    YAML safety net."""
    for text in (
        "password: correct_horse_battery_staple # rotate quarterly",
        "db_password: correct_horse_battery_staple # comment",
        "- password: correct_horse_battery_staple",
        "  - db_password: correct_horse_battery_staple # rotate",
        "password : correct_horse_battery_staple",
        '"password": correct_horse_battery_staple',
        "'password': correct_horse_battery_staple",
        "DB_PASSWORD=correct_horse_battery_staple # trailing note",
        "export DB_PASSWORD=correct_horse_battery_staple # comment",
        "users:\n  - name: bob\n    password: correct_horse_battery_staple # c",
    ):
        assert contains_secret(text), text


def test_decorated_yaml_lines_keep_the_code_exclusions():
    for text in (
        "api_key: pydantic.types.SecretStr # annotation",
        "api_key: foo.bar.baz # note",
        "password: correct_horse_battery_staple,",
        "* password: correct_horse_battery_staple",
        "# password: correct_horse_battery_staple",
        "note: password: correct_horse_battery_staple",
        "db_password: ${DB_PASSWORD_FROM_ENV} # from vault",
    ):
        assert not contains_secret(text), text


def test_database_aliases_short_literals_and_pgpass_are_screened():
    for text in (
        "DB_PASS=p1anted-db-pass-9f8e7d6c5b4a",
        "MYSQL_PWD=mys3cret-pw-1122334455",
        "PGPASSWORD=synthetic-password-12345",
        "REDISCLI_AUTH=synthetic-password-12345",
        "api_key=sh0rtk3y!",
        '\"api_key\": \"sh0rtk3y!\"',
        "db-1:5432:shop:svc:synthetic-pg-password",
        r"db-1:5432:shop:svc:synthetic\:password",
        "*:5432:*:svc:synthetic-password\r\n",
    ):
        assert contains_secret(text), text
        assert contains_secret("ordinary log\n" + text + "\nordinary log"), text


def test_new_credential_rules_leave_code_and_noncredential_colons_alone():
    for text in (
        "DB_PASS=os.getenv('DB_PASS')",
        "MYSQL_PWD=${MYSQL_PWD}",
        "api_key = key_from_config",
        'api_key = "short"',
        "PWD=/a/long/working/directory123",
        "2026-11-05 10:05:00 INFO request complete",
        "db-1:5432:shop:svc:",
        "# db-1:5432:shop:svc:example-password",
    ):
        assert not contains_secret(text), text
