"""Security regression tests. All fixtures are local, public demonstration data."""

import contextlib
import io
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

from python.examples import input_validation as validation
from python.examples.file_handling import safe_file_path
from python.examples.secure_auth import (
    RateLimiter, SessionManager, generate_secure_token,
    hash_password_pbkdf2, verify_password_pbkdf2,
)
from python.vulnerable import sql_injection_demo as sql


class InputValidationTests(unittest.TestCase):
    def test_email_rejects_malformed_and_non_string_values(self):
        for value in [None, True, 5, "", "user@example.com\n", ".a@example.com",
                      "a..b@example.com", "a@-example.com", "a@example..com",
                      "a@" + "x" * 64 + ".com"]:
            with self.subTest(value=value):
                self.assertFalse(validation.validate_email(value)[0])
        self.assertTrue(validation.validate_email("name+tag@example.com")[0])

    def test_username_rejects_trailing_newline(self):
        for value in ["alice\n", "alice\r\n", "a", "123alice", None, True, "álîce"]:
            with self.subTest(value=value):
                self.assertFalse(validation.validate_username(value)[0])
        self.assertTrue(validation.validate_username("alice_123")[0])

    def test_age_requires_whole_ascii_string(self):
        for value in [True, None, 12, 12.5, "12abc", "1e2", " 25", "25\n", "١٢", "-1", "151"]:
            with self.subTest(value=value):
                self.assertFalse(validation.validate_age(value)[0])
        for value in ["0", "25", "150"]:
            self.assertEqual(validation.validate_age(value)[1], int(value))

    def test_money_uses_exact_decimal_and_rejects_non_finite_values(self):
        self.assertEqual(validation.validate_amount("0.10")[1] + Decimal("0.20"), Decimal("0.30"))
        for value in ["NaN", "Infinity", "-Infinity", "1e2", "-1", "1.001",
                      "1_000", "12abc", "1.00\n", None, True, 1.5, "1" * 33, "1000001"]:
            with self.subTest(value=value):
                self.assertFalse(validation.validate_amount(value)[0])

    def test_invalid_maximum_is_a_configuration_error(self):
        for maximum in [True, float("inf"), float("nan"), -1, "100"]:
            with self.subTest(maximum=maximum), self.assertRaises(ValueError):
                validation.validate_amount("1", maximum)

    def test_passphrases_and_unicode_without_composition_rules(self):
        self.assertTrue(validation.validate_password("a long example passphrase")[0])
        self.assertTrue(validation.validate_password("界" * 15)[0])
        for value in [None, "short", " " * 15, "x" * 129, "passwordpassword"]:
            with self.subTest(value=value):
                self.assertFalse(validation.validate_password(value)[0])

    def test_html_text_encoding_preserves_text_and_encodes_markup(self):
        source = '<img src=x onerror="alert(1)"> & \'hello\''
        expected = "&lt;img src=x onerror=&quot;alert(1)&quot;&gt; &amp; &#x27;hello&#x27;"
        self.assertEqual(validation.escape_html_text(source), expected)
        self.assertEqual(validation.sanitize_html(source), expected)
        with self.assertRaises(TypeError):
            validation.escape_html_text(None)

    def test_filename_labels_are_bounded_and_portable(self):
        self.assertEqual(validation.sanitize_filename(r"..\..\CON.txt"), "file_CON.txt")
        self.assertEqual(validation.sanitize_filename("..."), "file")
        self.assertLessEqual(len(validation.sanitize_filename("x." + "a" * 500)), 120)
        with self.assertRaises(ValueError):
            validation.sanitize_filename(None)


class FilePathTests(unittest.TestCase):
    def test_rejects_path_components_and_reserved_names(self):
        with tempfile.TemporaryDirectory() as directory:
            for filename in ["../secret", "/etc/passwd", r"..\secret", "C:secret",
                             "", ".", "..", "CON.txt", "lpt1", "file.", "a\x00b", "x" * 121]:
                with self.subTest(filename=filename), self.assertRaises(ValueError):
                    safe_file_path(directory, filename)
            self.assertEqual(safe_file_path(directory, "report.json"), Path(directory).resolve() / "report.json")

    def test_symlink_to_sibling_with_same_prefix_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "uploads"
            sibling = Path(directory) / "uploads-private"
            root.mkdir()
            sibling.mkdir()
            (sibling / "secret.txt").write_text("public test fixture")
            try:
                (root / "link.txt").symlink_to(sibling / "secret.txt")
            except (OSError, NotImplementedError):
                self.skipTest("OS does not permit test symlinks")
            with self.assertRaises(ValueError):
                safe_file_path(root, "link.txt")


class AuthenticationTests(unittest.TestCase):
    def test_hashes_are_salted_and_passwords_verified(self):
        password = "a public example passphrase"
        first, salt = hash_password_pbkdf2(password)
        second, other_salt = hash_password_pbkdf2(password)
        self.assertNotEqual(salt, other_salt)
        self.assertNotEqual(first, second)
        self.assertTrue(verify_password_pbkdf2(password, first, salt))
        self.assertFalse(verify_password_pbkdf2("wrong password", first, salt))
        self.assertFalse(verify_password_pbkdf2(password, first, other_salt))

    def test_bad_hash_inputs_fail_closed(self):
        for value in [None, b"short", "not a digest"]:
            self.assertFalse(verify_password_pbkdf2("password", value, bytes(32)))
        self.assertFalse(verify_password_pbkdf2("x" * 129, bytes(32), bytes(32)))
        with self.assertRaises(ValueError):
            hash_password_pbkdf2("password", b"")
        for length in [0, 1, 31, True, 129]:
            with self.assertRaises(ValueError):
                generate_secure_token(length)

    def test_session_expiry_at_exact_boundary_and_capacity_cleanup(self):
        clock = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
        manager = SessionManager(1, max_sessions=1, clock=lambda: clock[0])
        token = manager.create_session(1, "127.0.0.1", "test")
        record = manager.validate_session(token)
        self.assertIsNotNone(record)
        self.assertNotIn(token, repr(record))
        with self.assertRaises(FrozenInstanceError):
            record.user_id = 2
        with self.assertRaises(RuntimeError):
            manager.create_session(2, "127.0.0.1", "test")
        clock[0] += timedelta(hours=1)
        self.assertIsNone(manager.validate_session(token))
        new_token = manager.create_session(2, "", "")
        self.assertTrue(manager.destroy_session(new_token))
        self.assertIsNone(manager.validate_session(new_token))

    def test_invalid_session_configuration(self):
        for duration in [0, -1, True, 169]:
            with self.assertRaises(ValueError):
                SessionManager(duration)
        with self.assertRaises(ValueError):
            SessionManager(max_sessions=0)

    def test_rate_limit_exact_expiry_and_no_extension_on_denial(self):
        clock = [0.0]
        limiter = RateLimiter(2, 10, clock=lambda: clock[0])
        self.assertEqual(limiter.try_acquire("alice"), (True, 1))
        self.assertEqual(limiter.try_acquire("alice"), (True, 0))
        clock[0] = 9.9
        self.assertEqual(limiter.try_acquire("alice"), (False, 0))
        clock[0] = 10.0
        self.assertEqual(limiter.try_acquire("alice"), (True, 1))

    def test_rate_limit_capacity_does_not_evict_active_identifiers(self):
        limiter = RateLimiter(1, 60, max_identifiers=1)
        self.assertTrue(limiter.try_acquire("alice")[0])
        self.assertFalse(limiter.try_acquire("bob")[0])
        self.assertFalse(limiter.try_acquire("alice")[0])

    def test_parallel_attempts_cannot_exceed_limit(self):
        limiter = RateLimiter(5, 60)
        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(lambda _: limiter.try_acquire("alice"), range(100)))
        self.assertEqual(sum(allowed for allowed, _ in results), 5)


class SqlLessonTests(unittest.TestCase):
    def setUp(self):
        self.connection = sql.setup_demo_database()
        self.addCleanup(self.connection.close)

    def test_injection_is_demonstrated_and_bound_query_resists_it(self):
        payload = "' OR '1'='1"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNotNone(sql.vulnerable_get_user(self.connection, payload))
            self.assertIsNone(sql.secure_get_user(self.connection, payload))
            self.assertTrue(sql.vulnerable_login(self.connection, "admin' --", "anything"))
        self.assertFalse(sql.secure_login(self.connection, "admin' --", "anything"))

    def test_login_requires_password_not_stored_hash(self):
        self.assertTrue(sql.secure_login(self.connection, "admin", "demo passphrase for admin"))
        self.assertFalse(sql.secure_login(self.connection, "admin", "wrong"))
        digest = self.connection.execute("SELECT password_hash FROM users WHERE username = 'admin'").fetchone()[0]
        self.assertFalse(sql.secure_login(self.connection, "admin", digest.hex()))
        self.assertFalse(sql.secure_login(self.connection, "missing", "wrong"))
        self.assertFalse(sql.secure_login(self.connection, "admin", "\ud800"))
        self.assertFalse(sql.secure_login(self.connection, "\ud800", "password"))

    def test_insert_binds_input_and_hashes_password(self):
        username = "user'; DROP TABLE users; --"
        password = "a public example passphrase"
        user_id = sql.secure_insert_user(self.connection, username, "fixture@example.com", password)
        self.assertTrue(sql.secure_login(self.connection, username, password))
        self.assertEqual(sql.secure_get_user_by_id(self.connection, user_id)["username"], username)
        with self.assertRaises(ValueError):
            sql.secure_get_user_by_id(self.connection, True)

    def test_like_wildcards_are_literal(self):
        self.assertEqual(sql.secure_search_users(self.connection, "%"), [])
        self.assertEqual(len(sql.secure_search_users(self.connection, "_")), 2)
        self.assertEqual(len(sql.secure_search_users(self.connection, "john")), 1)


if __name__ == "__main__":
    unittest.main()
