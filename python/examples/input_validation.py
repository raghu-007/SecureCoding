"""Bounded validation and HTML text encoding; see docs/BEST_PRACTICES.md.

These are explicit example policies, not universal email/password validators.
Input validation does not replace authorization, SQL parameters, or output encoding.
"""

import html
import re
from decimal import Decimal, InvalidOperation


DEMO_BLOCKLIST = frozenset({"passwordpassword", "123456789012345", "qwertyuiopasdfgh"})


def validate_email(email: str) -> tuple[bool, str]:
    """Accept a conservative ASCII mailbox shape; ownership needs verification."""
    if not isinstance(email, str) or not 3 <= len(email) <= 254:
        return False, "Email must be a string of at most 254 characters"
    if email.count("@") != 1:
        return False, "Invalid email format"
    local, domain = email.split("@")
    if (not 1 <= len(local) <= 64 or local.startswith(".") or local.endswith(".")
            or ".." in local or not re.fullmatch(r"[A-Za-z0-9._%+-]+", local)):
        return False, "Invalid email local part"
    labels = domain.split(".")
    if len(labels) < 2 or not re.fullmatch(r"[A-Za-z]{2,63}", labels[-1]):
        return False, "Invalid email domain"
    if any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
           for label in labels):
        return False, "Invalid email domain"
    return True, "Valid format; verify mailbox ownership separately"


def validate_password(password: str) -> tuple[bool, list[str]]:
    """Example single-factor policy: 15–128 code points, no composition rules.

    Spaces and Unicode are allowed, with no trimming or truncation. The tiny blocklist
    is illustrative; a real registration flow needs a maintained compromised-password
    check and context-specific restrictions. A passing result is not a strength score.
    """
    if not isinstance(password, str):
        return False, ["Password must be a string"]
    issues = []
    if not 15 <= len(password) <= 128:
        issues.append("Password must contain 15 to 128 characters")
    if not password or password.isspace():
        issues.append("Password cannot be empty or only whitespace")
    if password.casefold() in DEMO_BLOCKLIST:
        issues.append("Password appears in the demonstration blocklist")
    return not issues, issues


def validate_username(username: str) -> tuple[bool, str]:
    """Accept 3–20 ASCII characters, beginning with a letter."""
    if not isinstance(username, str) or not re.fullmatch(
        r"[A-Za-z][A-Za-z0-9_]{2,19}", username
    ):
        return False, "Use 3–20 ASCII letters, digits or underscores; start with a letter"
    return True, "Valid username"


def validate_age(age_input: str) -> tuple[bool, int | None, str]:
    """Accept a whole ASCII decimal string from 0 to 150, without coercion."""
    if not isinstance(age_input, str) or not re.fullmatch(r"[0-9]{1,3}", age_input):
        return False, None, "Age must be an ASCII integer string"
    age = int(age_input)
    if age > 150:
        return False, None, "Age cannot exceed 150"
    return True, age, "Valid age"


def validate_amount(
    amount_input: str, max_amount: Decimal | int | float = Decimal("1000000")
) -> tuple[bool, Decimal | None, str]:
    """Parse nonnegative money exactly, with at most two fractional digits.

    Return Decimal, not a binary float. Exponents, separators, signs, whitespace,
    NaN and infinity are outside this example's documented input format.
    """
    if isinstance(max_amount, bool) or not isinstance(max_amount, (Decimal, int, float)):
        raise ValueError("Maximum must be a finite, nonnegative number")
    try:
        maximum = Decimal(str(max_amount))
    except InvalidOperation as exc:
        raise ValueError("Invalid maximum") from exc
    if not maximum.is_finite() or maximum < 0:
        raise ValueError("Maximum must be finite and nonnegative")
    if (not isinstance(amount_input, str) or len(amount_input) > 32
            or not re.fullmatch(r"[0-9]+(?:\.[0-9]{1,2})?", amount_input)):
        return False, None, "Use decimal digits with at most two fractional digits"
    amount = Decimal(amount_input)
    if amount > maximum:
        return False, None, "Amount exceeds the configured maximum"
    return True, amount, "Valid amount"


def escape_html_text(text: str) -> str:
    """Encode plain text for HTML text content (not JS, CSS, URLs or rich HTML)."""
    if not isinstance(text, str):
        raise TypeError("Text must be a string")
    return html.escape(text, quote=True)


def sanitize_html(text: str) -> str:
    """Compatibility alias for HTML text encoding; this does not sanitize rich HTML."""
    return escape_html_text(text)


def sanitize_filename(filename: str) -> str:
    """Make a display label only. Collisions are possible; do not use as a path guard.

    For disk access, see file_handling.safe_file_path and choose a server-generated
    storage name. This label does not validate a file's content or extension.
    """
    if not isinstance(filename, str) or len(filename) > 4096:
        raise ValueError("Filename must be a string of at most 4096 characters")
    name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip(". ")[:120].rstrip(". ")
    if not name:
        return "file"
    stem = name.split(".", 1)[0].upper()
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
                *(f"LPT{i}" for i in range(1, 10))}
    if stem in reserved:
        name = "file_" + name
    return name[:120].rstrip(". ")


if __name__ == "__main__":
    print("Secure input validation — local examples")
    print("Email:", validate_email("user@example.com"))
    print("Username:", validate_username("alice\n"))
    print("Age:", validate_age("25"))
    print("Amount:", validate_amount("19.99"))
    print("Passphrase policy:", validate_password("a long example passphrase"))
    print("Encoded HTML text:", escape_html_text('<b>Hello</b> & goodbye'))
    print("Filename display label:", sanitize_filename("../../../CON.txt"))
