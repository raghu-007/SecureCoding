'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const v = require('../javascript/examples/input_validation.js');
const xss = require('../javascript/vulnerable/xss_demo.js');

test('integers reject truncation, coercion and unsafe precision', () => {
    for (const value of ['12abc', '12.5', '1e2', ' 12', '12\n', '', true, null, [], 1.5, Infinity, NaN, '9007199254740992']) {
        assert.equal(v.validateInteger(value).isValid, false, String(value));
    }
    for (const value of [0, 12, '-12', '+12', '9007199254740991']) {
        assert.equal(v.validateInteger(value).isValid, true);
    }
    assert.equal(v.validateInteger('12', 0, 10).isValid, false);
    assert.throws(() => v.validateInteger('1', NaN, 10), RangeError);
});

test('email shape rejects newline, malformed labels and non-strings', () => {
    for (const value of ['user@example.com\n', 'a..b@example.com', 'a@-example.com', 'a@example..com', '.a@example.com', null, true]) {
        assert.equal(v.validateEmail(value).isValid, false);
    }
    assert.equal(v.validateEmail('name+tag@example.com').isValid, true);
});

test('passphrase policy accepts Unicode and rejects short or blocklisted input', () => {
    assert.equal(v.validatePassword('a long example passphrase').isValid, true);
    assert.equal(v.validatePassword('界'.repeat(15)).isValid, true);
    assert.equal(v.validatePassword('😀'.repeat(15)).isValid, true);
    for (const value of [null, 'short', ' '.repeat(20), 'x'.repeat(129), 'passwordpassword']) {
        assert.equal(v.validatePassword(value).isValid, false);
    }
});

test('browser URLs reject executable protocols, credentials and controls', () => {
    for (const value of ['javascript:alert(1)', 'data:text/html,hello', '//example.com',
        'https://user:password@example.com', 'https://example.com\n', 'https:\\\\example.com', null]) {
        assert.equal(v.validateUrl(value).isValid, false);
    }
    assert.equal(v.validateUrl('https://example.com/a?b=c').isValid, true);
    // A valid browser link is deliberately not an SSRF-safe fetch destination.
    assert.equal(v.validateUrl('http://127.0.0.1').isValid, true);
    assert.throws(() => v.validateUrl('data:text/html,x', ['data:']), TypeError);
});

test('JSON parser is bounded and schema validation remains separate', () => {
    assert.equal(v.safeJsonParse('{bad').success, false);
    assert.equal(v.safeJsonParse(' '.repeat(65537)).success, false);
    assert.deepEqual(v.safeJsonParse('{"name":"alice"}').data, { name: 'alice' });
    assert.equal(v.safeJsonParse('null').success, true);
});

test('record validation rejects inherited, unknown, array and dangerous fields', () => {
    const schema = { name: { required: true, type: 'string' }, age: { type: 'number' } };
    for (const record of [[], Object.create({ name: 'alice' }), { name: 'alice', admin: true },
        JSON.parse('{"name":"alice","__proto__":{}}'), { name: 'alice', age: NaN }]) {
        assert.equal(v.validateObject(record, schema).isValid, false);
    }
    assert.equal(v.validateObject({ name: 'alice', age: 25 }, schema).isValid, true);
    assert.equal(v.validateObject({ name: { nested: 'alice' } }, { name: {} }).isValid, false);
});

test('record validation never executes getters and regex results are stable', () => {
    const record = {};
    Object.defineProperty(record, 'name', { enumerable: true, get() { throw new Error('getter ran'); } });
    assert.equal(v.validateObject(record, { name: { required: true } }).isValid, false);
    const schema = { name: { pattern: /^alice$/g } };
    assert.equal(v.validateObject({ name: 'alice' }, schema).isValid, true);
    assert.equal(v.validateObject({ name: 'alice' }, schema).isValid, true);
    assert.equal(v.validateObject({ name: 'x' }, { name: { maxLength: 0 } }).isValid, false);
});

test('HTML encoder encodes markup and preserves text', () => {
    assert.equal(v.escapeHtml('<b>"hi"</b> &'), '&lt;b&gt;&quot;hi&quot;&lt;/b&gt; &amp;');
    assert.throws(() => v.escapeHtml(null), TypeError);
});

test('arithmetic parser handles precedence, unary signs and parentheses', () => {
    for (const [source, expected] of [['2+3*4', 14], ['(2+3)*4', 20], ['-2 * (3 + .5)', -7],
        ['10 / 4', 2.5], ['1--2', 3], ['0', 0]]) {
        assert.equal(xss.secureCalculate(source), expected);
    }
});

test('arithmetic parser rejects code, silent rewriting and resource abuse', () => {
    for (const source of ['2junk+3', '1 2', '1;2', 'globalThis.process.exit()', '2**3',
        '1/0', '0/0', '1+(', '2(3)', '', null, '1'.repeat(513),
        '('.repeat(34) + '1' + ')'.repeat(34), '9'.repeat(309)]) {
        assert.ok(Number.isNaN(xss.secureCalculate(source)), String(source));
    }
});

test('safe DOM helpers insert text and reject executable links', () => {
    const previous = global.document;
    global.document = {
        createElement(tag) {
            return {
                tag, children: [], textContent: '',
                appendChild(child) { this.children.push(child); },
                set innerHTML(_) { throw new Error('HTML parsing is not permitted in safe helpers'); }
            };
        }
    };
    try {
        const payload = '<img src=x onerror="alert(1)">';
        assert.equal(xss.secureRenderComment(payload).textContent, payload);
        assert.equal(xss.secureTemplate(payload).textContent, 'Hello, ' + payload + '!');
        assert.equal(xss.secureRenderUserCard({ name: payload, email: payload }).children[0].textContent, payload);
        assert.equal(xss.secureSetLink('javascript:alert(1)').href, '#');
        assert.equal(xss.secureSetLink('https://user:pass@example.com').href, '#');
        assert.equal(xss.secureSetLink('https://example.com').href, 'https://example.com/');
    } finally {
        if (previous === undefined) delete global.document;
        else global.document = previous;
    }
});
