const test = require('node:test');
const assert = require('node:assert/strict');
const { normalizeCategoryColor } = require('../src/lib/categoryColor');

test('accepts automatic, theme slots and hex colours', () => {
  assert.deepEqual(normalizeCategoryColor(null), { ok: true, value: null });
  assert.deepEqual(normalizeCategoryColor(''), { ok: true, value: null });
  assert.deepEqual(normalizeCategoryColor(undefined), { ok: true, value: null });
  assert.deepEqual(normalizeCategoryColor('theme-1'), { ok: true, value: 'theme-1' });
  assert.deepEqual(normalizeCategoryColor(' theme-6 '), { ok: true, value: 'theme-6' });
  assert.deepEqual(normalizeCategoryColor('#7C5CFF'), { ok: true, value: '#7c5cff' });
});

test('rejects anything else, including CSS that could inject styles', () => {
  for (const bad of ['theme-0', 'theme-7', 'red', '#fff', '#12345g', 'url(x)', 'var(--x)', '#7c5cff; background:red', 42, {}]) {
    assert.deepEqual(normalizeCategoryColor(bad), { ok: false }, String(bad));
  }
});
