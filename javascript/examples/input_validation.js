/**
 * Secure Input Validation Examples
 * =================================
 * Demonstrating proper input validation techniques in JavaScript.
 */

// =============================================================================
// Email Validation
// =============================================================================

/**
 * Validate email format.
 * @param {string} email - Email to validate
 * @returns {{isValid: boolean, message: string}}
 */
function validateEmail(email) {
    if (!email || typeof email !== 'string') {
        return { isValid: false, message: 'Email is required' };
    }

    if (email.length > 254) {
        return { isValid: false, message: 'Email too long' };
    }

    const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    
    if (emailRegex.test(email)) {
        return { isValid: true, message: 'Valid email' };
    }

    return { isValid: false, message: 'Invalid email format' };
}

// =============================================================================
// Password Validation
// =============================================================================

/**
 * Validate password strength.
 * @param {string} password - Password to validate
 * @returns {{isValid: boolean, issues: string[]}}
 */
function validatePassword(password) {
    const issues = [];

    if (!password || typeof password !== 'string') {
        return { isValid: false, issues: ['Password is required'] };
    }

    if (password.length < 12) {
        issues.push('Password must be at least 12 characters');
    }

    if (!/[A-Z]/.test(password)) {
        issues.push('Password must contain an uppercase letter');
    }

    if (!/[a-z]/.test(password)) {
        issues.push('Password must contain a lowercase letter');
    }

    if (!/\d/.test(password)) {
        issues.push('Password must contain a digit');
    }

    if (!/[!@#$%^&*(),.?":{}|<>]/.test(password)) {
        issues.push('Password must contain a special character');
    }

    return { isValid: issues.length === 0, issues };
}

// =============================================================================
// XSS Prevention - HTML Escaping
// =============================================================================

/**
 * Escape HTML special characters to prevent XSS.
 * @param {string} text - Text to escape
 * @returns {string} - Escaped text
 */
function escapeHtml(text) {
    if (typeof text !== 'string') {
        return '';
    }

    const escapeMap = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#x27;',
        '/': '&#x2F;'
    };

    return text.replace(/[&<>"'/]/g, char => escapeMap[char]);
}

/**
 * Sanitize text by removing HTML tags.
 * @param {string} text - Text that may contain HTML
 * @returns {string} - Clean text
 */
function stripHtmlTags(text) {
    if (typeof text !== 'string') {
        return '';
    }

    // Remove HTML tags
    return text.replace(/<[^>]*>/g, '');
}

// =============================================================================
// URL Validation
// =============================================================================

/**
 * Validate and sanitize a URL.
 * @param {string} url - URL to validate
 * @param {string[]} allowedProtocols - Allowed protocols
 * @returns {{isValid: boolean, sanitizedUrl: string|null, message: string}}
 */
function validateUrl(url, allowedProtocols = ['http:', 'https:']) {
    if (!url || typeof url !== 'string') {
        return { isValid: false, sanitizedUrl: null, message: 'URL is required' };
    }

    try {
        const parsed = new URL(url);

        // Check protocol
        if (!allowedProtocols.includes(parsed.protocol)) {
            return { 
                isValid: false, 
                sanitizedUrl: null, 
                message: `Protocol must be one of: ${allowedProtocols.join(', ')}` 
            };
        }

        // Prevent javascript: URLs (XSS)
        if (parsed.protocol === 'javascript:') {
            return { isValid: false, sanitizedUrl: null, message: 'JavaScript URLs are not allowed' };
        }

        return { isValid: true, sanitizedUrl: parsed.href, message: 'Valid URL' };
    } catch (e) {
        return { isValid: false, sanitizedUrl: null, message: 'Invalid URL format' };
    }
}

// =============================================================================
// Numeric Validation
// =============================================================================

/**
 * Safely parse and validate an integer.
 * @param {string|number} input - Input to parse
 * @param {number} min - Minimum allowed value
 * @param {number} max - Maximum allowed value
 * @returns {{isValid: boolean, value: number|null, message: string}}
 */
function validateInteger(input, min = Number.MIN_SAFE_INTEGER, max = Number.MAX_SAFE_INTEGER) {
    const num = parseInt(input, 10);

    if (isNaN(num)) {
        return { isValid: false, value: null, message: 'Must be a valid integer' };
    }

    if (num < min) {
        return { isValid: false, value: null, message: `Value must be at least ${min}` };
    }

    if (num > max) {
        return { isValid: false, value: null, message: `Value must be at most ${max}` };
    }

    return { isValid: true, value: num, message: 'Valid integer' };
}

// =============================================================================
// Object/JSON Validation
// =============================================================================

/**
 * Safely parse JSON with error handling.
 * @param {string} jsonString - JSON string to parse
 * @returns {{success: boolean, data: any, error: string|null}}
 */
function safeJsonParse(jsonString) {
    if (typeof jsonString !== 'string') {
        return { success: false, data: null, error: 'Input must be a string' };
    }

    try {
        const data = JSON.parse(jsonString);
        return { success: true, data, error: null };
    } catch (e) {
        return { success: false, data: null, error: 'Invalid JSON format' };
    }
}

/**
 * Validate an object against a schema.
 * @param {object} obj - Object to validate
 * @param {object} schema - Schema definition
 * @returns {{isValid: boolean, errors: string[]}}
 */
function validateObject(obj, schema) {
    const errors = [];

    if (typeof obj !== 'object' || obj === null) {
        return { isValid: false, errors: ['Input must be an object'] };
    }

    for (const [key, rules] of Object.entries(schema)) {
        const value = obj[key];

        // Required check
        if (rules.required && (value === undefined || value === null || value === '')) {
            errors.push(`${key} is required`);
            continue;
        }

        // Skip optional fields that are not present
        if (value === undefined || value === null) {
            continue;
        }

        // Type check
        if (rules.type && typeof value !== rules.type) {
            errors.push(`${key} must be of type ${rules.type}`);
        }

        // Min length (for strings)
        if (rules.minLength && typeof value === 'string' && value.length < rules.minLength) {
            errors.push(`${key} must be at least ${rules.minLength} characters`);
        }

        // Max length (for strings)
        if (rules.maxLength && typeof value === 'string' && value.length > rules.maxLength) {
            errors.push(`${key} must be at most ${rules.maxLength} characters`);
        }

        // Pattern (regex)
        if (rules.pattern && typeof value === 'string' && !rules.pattern.test(value)) {
            errors.push(`${key} has invalid format`);
        }
    }

    return { isValid: errors.length === 0, errors };
}

// =============================================================================
// Demo Usage
// =============================================================================

function runDemo() {
    console.log('='.repeat(60));
    console.log('Secure Input Validation Demo (JavaScript)');
    console.log('='.repeat(60));

    // Email validation
    console.log('\n📧 Email Validation:');
    const emails = ['user@example.com', 'invalid-email', 'a'.repeat(300) + '@test.com'];
    emails.forEach(email => {
        const result = validateEmail(email);
        const status = result.isValid ? '✅' : '❌';
        console.log(`  ${status} '${email.substring(0, 30)}...' - ${result.message}`);
    });

    // Password validation
    console.log('\n🔑 Password Validation:');
    const passwords = ['weak', 'StrongP@ssw0rd123'];
    passwords.forEach(pwd => {
        const result = validatePassword(pwd);
        const status = result.isValid ? '✅' : '❌';
        console.log(`  ${status} '${pwd}' - ${result.issues.length ? result.issues.join(', ') : 'Strong password!'}`);
    });

    // XSS prevention
    console.log('\n🛡️ XSS Prevention (HTML Escaping):');
    const dangerous = '<script>alert("XSS")</script>Hello';
    console.log(`  Input:  ${dangerous}`);
    console.log(`  Escaped: ${escapeHtml(dangerous)}`);
    console.log(`  Stripped: ${stripHtmlTags(dangerous)}`);

    // URL validation
    console.log('\n🔗 URL Validation:');
    const urls = ['https://example.com', 'javascript:alert(1)', 'ftp://files.com'];
    urls.forEach(url => {
        const result = validateUrl(url);
        const status = result.isValid ? '✅' : '❌';
        console.log(`  ${status} '${url}' - ${result.message}`);
    });

    // Object validation
    console.log('\n📋 Object Validation:');
    const schema = {
        username: { required: true, type: 'string', minLength: 3, maxLength: 20 },
        email: { required: true, type: 'string', pattern: /^[^\s@]+@[^\s@]+\.[^\s@]+$/ },
        age: { required: false, type: 'number' }
    };
    
    const validUser = { username: 'john_doe', email: 'john@example.com', age: 25 };
    const invalidUser = { username: 'ab', email: 'invalid', age: 'not a number' };
    
    console.log('  Valid user:', validateObject(validUser, schema));
    console.log('  Invalid user:', validateObject(invalidUser, schema));

    console.log('\n' + '='.repeat(60));
    console.log('Demo complete!');
}

// Run demo if executed directly
if (typeof require !== 'undefined' && require.main === module) {
    runDemo();
}

// Export for use as module
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        validateEmail,
        validatePassword,
        escapeHtml,
        stripHtmlTags,
        validateUrl,
        validateInteger,
        safeJsonParse,
        validateObject
    };
}
