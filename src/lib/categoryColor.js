// A category's colour override, set by anyone with Manage Channels.
// - null: automatic (each category takes the next colour of the viewer's theme)
// - 'theme-1' .. 'theme-6': a fixed slot of the viewer's theme palette, so it
//   still suits whatever theme each member uses
// - '#rrggbb': a fixed custom colour

const THEME_SLOT = /^theme-[1-6]$/;
const HEX = /^#[0-9a-f]{6}$/i;

/**
 * Returns { ok: true, value } with the cleaned value (null for automatic), or
 * { ok: false } when the input isn't a valid colour.
 */
function normalizeCategoryColor(input) {
  if (input === null || input === undefined || input === '') return { ok: true, value: null };
  if (typeof input !== 'string') return { ok: false };
  const value = input.trim();
  if (THEME_SLOT.test(value)) return { ok: true, value };
  if (HEX.test(value)) return { ok: true, value: value.toLowerCase() };
  return { ok: false };
}

module.exports = { normalizeCategoryColor };
