/**
 * Dependency-free examples with explicit input contracts.
 * Validation is not authorization, HTML sanitization, or SSRF protection.
 */
'use strict';

const DEMO_BLOCKLIST = new Set([
    'passwordpassword', '123456789012345', 'qwertyuiopasdfgh'
]);

function validateEmail(email) {
    const invalid = { isValid: false, message: 'Invalid ASCII email format' };
    if (typeof email !== 'string' || email.length > 254 || /\s/u.test(email)) {
        return invalid;
    }
    const parts = email.split('@');
    if (parts.length !== 2) return invalid;
    const [local, domain] = parts;
    if (!local || local.length > 64 || local.startsWith('.') || local.endsWith('.')
        || local.includes('..') || !/^[A-Za-z0-9._%+-]+$/.test(local)) return invalid;
    const labels = domain.split('.');
    if (labels.length < 2 || !/^[A-Za-z]{2,63}$/.test(labels.at(-1))
        || labels.some(label => !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label))) {
        return invalid;
    }
    return { isValid: true, message: 'Valid format; verify mailbox ownership separately' };
}

/** Example single-factor policy. This tiny blocklist is not a breach database. */
function validatePassword(password) {
    if (typeof password !== 'string') {
        return { isValid: false, issues: ['Password must be a string'] };
    }
    const issues = [];
    // Bound allocation before counting Unicode code points.
    const length = password.length > 256 ? 129 : Array.from(password).length;
    if (length < 15 || length > 128) issues.push('Password must contain 15 to 128 characters');
    if (!password || /^\s*$/u.test(password)) issues.push('Password cannot be only whitespace');
    if (DEMO_BLOCKLIST.has(password.toLowerCase())) {
        issues.push('Password appears in the demonstration blocklist');
    }
    return { isValid: issues.length === 0, issues };
}

/** Encode plain HTML text, not JavaScript, CSS, URL values or rich HTML. */
function escapeHtml(text) {
    if (typeof text !== 'string') throw new TypeError('Text must be a string');
    const escapes = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#x27;' };
    return text.replace(/[&<>"']/g, char => escapes[char]);
}

/**
 * Validate an absolute HTTP(S) browser link. This does not make a server-side
 * fetch safe: private destinations, DNS changes and redirects need separate controls.
 */
function validateUrl(url, allowedProtocols = ['http:', 'https:']) {
    const invalid = { isValid: false, sanitizedUrl: null, message: 'Invalid HTTP(S) link' };
    if (typeof url !== 'string' || !url || url.length > 2048
        || /[\u0000-\u0020\u007f\\]/u.test(url)) return invalid;
    if (!Array.isArray(allowedProtocols)
        || allowedProtocols.some(protocol => !['http:', 'https:'].includes(protocol))) {
        throw new TypeError('Only http: and https: can be configured');
    }
    try {
        const parsed = new URL(url);
        if (!allowedProtocols.includes(parsed.protocol) || !parsed.hostname
            || parsed.username || parsed.password) return invalid;
        return { isValid: true, sanitizedUrl: parsed.href, message: 'Valid browser link' };
    } catch {
        return invalid;
    }
}

/** Accept a complete decimal integer string or a safe integer number. */
function validateInteger(input, min = Number.MIN_SAFE_INTEGER, max = Number.MAX_SAFE_INTEGER) {
    if (!Number.isSafeInteger(min) || !Number.isSafeInteger(max) || min > max) {
        throw new RangeError('Bounds must be ordered safe integers');
    }
    const invalid = { isValid: false, value: null, message: 'Must be a complete safe integer' };
    if (typeof input === 'string') {
        if (input.length > 17 || input.trim() !== input || !/^[+-]?[0-9]+$/.test(input)) return invalid;
    } else if (typeof input !== 'number') {
        return invalid;
    }
    const value = Number(input);
    if (!Number.isSafeInteger(value) || value < min || value > max) return invalid;
    return { isValid: true, value, message: 'Valid integer' };
}

/** Parse at most 64 Ki UTF-16 code units. Call validateObject for a record schema. */
function safeJsonParse(jsonString) {
    if (typeof jsonString !== 'string' || jsonString.length > 65536) {
        return { success: false, data: null, error: 'Expected JSON text of at most 65536 code units' };
    }
    try {
        return { success: true, data: JSON.parse(jsonString), error: null };
    } catch {
        return { success: false, data: null, error: 'Invalid JSON format' };
    }
}

function isRecord(value) {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
    const proto = Object.getPrototypeOf(value);
    return proto === Object.prototype || proto === null;
}

/**
 * Small flat-record schema for parsed JSON. Reject unknown/prototype-sensitive keys,
 * inherited values, accessors and non-finite numbers. Schema is trusted application
 * configuration. Use a maintained schema validator for nested or complex data.
 */
function validateObject(obj, schema) {
    if (!isRecord(schema)) throw new TypeError('Schema must be a plain record');
    if (!isRecord(obj)) return { isValid: false, errors: ['Input must be a plain record'] };
    const errors = [];
    const forbidden = new Set(['__proto__', 'constructor', 'prototype']);
    for (const key of Reflect.ownKeys(obj)) {
        if (typeof key !== 'string' || forbidden.has(key) || !Object.hasOwn(schema, key)) {
            errors.push('Unexpected or prohibited field');
        }
    }
    for (const [key, rules] of Object.entries(schema)) {
        if (forbidden.has(key) || !isRecord(rules)) throw new TypeError('Invalid field schema');
        if (rules.type !== undefined && !['string', 'number', 'boolean'].includes(rules.type)) {
            throw new TypeError('This example supports string, number and boolean fields');
        }
        for (const bound of ['minLength', 'maxLength']) {
            if (rules[bound] !== undefined && (!Number.isSafeInteger(rules[bound]) || rules[bound] < 0)) {
                throw new TypeError('Length bounds must be nonnegative integers');
            }
        }
        if (rules.pattern !== undefined && !(rules.pattern instanceof RegExp)) {
            throw new TypeError('Pattern must be a RegExp');
        }
        const descriptor = Object.getOwnPropertyDescriptor(obj, key);
        if (descriptor && !Object.hasOwn(descriptor, 'value')) {
            errors.push(key + ' cannot be an accessor');
            continue;
        }
        const value = descriptor?.value;
        if (value === undefined || value === null || value === '') {
            if (rules.required) errors.push(key + ' is required');
            if (value === undefined || value === null) continue;
        }
        if (rules.type && typeof value !== rules.type) {
            errors.push(key + ' has an invalid type');
            continue;
        }
        if (!['string', 'number', 'boolean'].includes(typeof value)) {
            errors.push(key + ' must be a primitive field');
            continue;
        }
        if (typeof value === 'number' && !Number.isFinite(value)) {
            errors.push(key + ' must be finite');
        }
        if (typeof value === 'string') {
            if (rules.minLength !== undefined && value.length < rules.minLength) {
                errors.push(key + ' is too short');
            }
            if (rules.maxLength !== undefined && value.length > rules.maxLength) {
                errors.push(key + ' is too long');
            }
            // A fresh expression prevents stateful /g or /y from changing later results.
            if (rules.pattern && !new RegExp(rules.pattern.source, rules.pattern.flags).test(value)) {
                errors.push(key + ' has invalid format');
            }
        }
    }
    return { isValid: errors.length === 0, errors };
}

if (typeof require !== 'undefined' && require.main === module) {
    console.log('Secure input validation — local examples');
    console.log('Email:', validateEmail('user@example.com'));
    console.log('Passphrase policy:', validatePassword('a long example passphrase'));
    console.log('Rejected integer suffix:', validateInteger('12abc'));
    console.log('Encoded HTML text:', escapeHtml('<b>Hello</b> & goodbye'));
    console.log('Browser link:', validateUrl('https://example.com'));
    console.log('Record:', validateObject(
        { username: 'alice', age: 25 },
        { username: { required: true, type: 'string', maxLength: 20 }, age: { type: 'number' } }
    ));
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        validateEmail, validatePassword, escapeHtml, validateUrl,
        validateInteger, safeJsonParse, validateObject
    };
}
