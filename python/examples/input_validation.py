"""
Secure Input Validation Examples
================================
Demonstrating proper input validation techniques in Python.
"""

import re
from typing import Tuple, Optional
from dataclasses import dataclass


# =============================================================================
# Basic Input Validation
# =============================================================================

def validate_email(email: str) -> Tuple[bool, str]:
    """
    Validate email format using regex.
    
    Args:
        email: The email address to validate
        
    Returns:
        Tuple of (is_valid, message)
    """
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    
    if not email:
        return False, "Email cannot be empty"
    
    if len(email) > 254:  # RFC 5321 limit
        return False, "Email too long"
    
    if re.match(pattern, email):
        return True, "Valid email"
    
    return False, "Invalid email format"


def validate_password(password: str) -> Tuple[bool, list]:
    """
    Validate password strength.
    
    Requirements:
    - Minimum 12 characters
    - At least one uppercase letter
    - At least one lowercase letter  
    - At least one digit
    - At least one special character
    
    Args:
        password: The password to validate
        
    Returns:
        Tuple of (is_valid, list of issues)
    """
    issues = []
    
    if len(password) < 12:
        issues.append("Password must be at least 12 characters")
    
    if not re.search(r'[A-Z]', password):
        issues.append("Password must contain an uppercase letter")
    
    if not re.search(r'[a-z]', password):
        issues.append("Password must contain a lowercase letter")
    
    if not re.search(r'\d', password):
        issues.append("Password must contain a digit")
    
    if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        issues.append("Password must contain a special character")
    
    return len(issues) == 0, issues


def validate_username(username: str) -> Tuple[bool, str]:
    """
    Validate username format.
    
    Rules:
    - 3-20 characters
    - Alphanumeric and underscores only
    - Must start with a letter
    
    Args:
        username: The username to validate
        
    Returns:
        Tuple of (is_valid, message)
    """
    if not username:
        return False, "Username cannot be empty"
    
    if len(username) < 3:
        return False, "Username must be at least 3 characters"
    
    if len(username) > 20:
        return False, "Username cannot exceed 20 characters"
    
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9_]*$', username):
        return False, "Username must start with letter, contain only letters, numbers, underscores"
    
    return True, "Valid username"


# =============================================================================
# Numeric Validation
# =============================================================================

def validate_age(age_input: str) -> Tuple[bool, Optional[int], str]:
    """
    Safely validate and convert age input.
    
    Args:
        age_input: String input for age
        
    Returns:
        Tuple of (is_valid, age_value, message)
    """
    try:
        age = int(age_input)
    except ValueError:
        return False, None, "Age must be a number"
    
    if age < 0:
        return False, None, "Age cannot be negative"
    
    if age > 150:
        return False, None, "Age seems unrealistic"
    
    return True, age, "Valid age"


def validate_amount(amount_input: str, max_amount: float = 1000000) -> Tuple[bool, Optional[float], str]:
    """
    Validate monetary amount.
    
    Args:
        amount_input: String input for amount
        max_amount: Maximum allowed amount
        
    Returns:
        Tuple of (is_valid, amount_value, message)
    """
    try:
        amount = float(amount_input)
    except ValueError:
        return False, None, "Amount must be a number"
    
    if amount < 0:
        return False, None, "Amount cannot be negative"
    
    if amount > max_amount:
        return False, None, f"Amount cannot exceed {max_amount}"
    
    # Check for reasonable precision (2 decimal places)
    if round(amount, 2) != amount:
        return False, None, "Amount can only have 2 decimal places"
    
    return True, amount, "Valid amount"


# =============================================================================
# Sanitization
# =============================================================================

def sanitize_html(text: str) -> str:
    """
    Remove HTML tags from text to prevent XSS.
    
    Args:
        text: Input text that may contain HTML
        
    Returns:
        Sanitized text with HTML tags removed
    """
    # Remove HTML tags
    clean = re.sub(r'<[^>]+>', '', text)
    
    # Escape special characters
    escape_chars = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#x27;',
    }
    
    for char, escape in escape_chars.items():
        clean = clean.replace(char, escape)
    
    return clean


def sanitize_filename(filename: str) -> str:
    """
    Sanitize a filename to prevent path traversal attacks.
    
    Args:
        filename: Original filename from user input
        
    Returns:
        Safe filename
    """
    import os
    
    # Remove path components (prevent path traversal)
    filename = os.path.basename(filename)
    
    # Remove null bytes
    filename = filename.replace('\x00', '')
    
    # Replace dangerous characters
    dangerous_chars = ['..', '/', '\\', ':', '*', '?', '"', '<', '>', '|']
    for char in dangerous_chars:
        filename = filename.replace(char, '_')
    
    # Limit length
    if len(filename) > 255:
        name, ext = os.path.splitext(filename)
        filename = name[:255-len(ext)] + ext
    
    return filename


# =============================================================================
# Demo Usage
# =============================================================================

if __name__ == "__main__":
    print("=" * 60)
    print("Secure Input Validation Demo")
    print("=" * 60)
    
    # Email validation
    print("\n📧 Email Validation:")
    emails = ["user@example.com", "invalid-email", "a" * 300 + "@test.com"]
    for email in emails:
        is_valid, msg = validate_email(email)
        status = "✅" if is_valid else "❌"
        print(f"  {status} '{email[:30]}...' - {msg}")
    
    # Password validation
    print("\n🔑 Password Validation:")
    passwords = ["weak", "StrongP@ssw0rd123"]
    for pwd in passwords:
        is_valid, issues = validate_password(pwd)
        status = "✅" if is_valid else "❌"
        print(f"  {status} '{pwd}' - {issues if issues else 'Strong password!'}")
    
    # Username validation
    print("\n👤 Username Validation:")
    usernames = ["john_doe", "123invalid", "ab"]
    for username in usernames:
        is_valid, msg = validate_username(username)
        status = "✅" if is_valid else "❌"
        print(f"  {status} '{username}' - {msg}")
    
    # HTML sanitization
    print("\n🛡️ HTML Sanitization:")
    dangerous = '<script>alert("XSS")</script>Hello'
    safe = sanitize_html(dangerous)
    print(f"  Input:  {dangerous}")
    print(f"  Output: {safe}")
    
    # Filename sanitization
    print("\n📁 Filename Sanitization:")
    dangerous_filename = "../../../etc/passwd"
    safe_filename = sanitize_filename(dangerous_filename)
    print(f"  Input:  {dangerous_filename}")
    print(f"  Output: {safe_filename}")
    
    print("\n" + "=" * 60)
    print("Demo complete!")
