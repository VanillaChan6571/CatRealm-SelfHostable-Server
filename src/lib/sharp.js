// The one place sharp is loaded, so its settings apply everywhere.
// Exports null when sharp is not installed; callers already handle that.
let sharp = null;
try {
  sharp = require('sharp');
  // libvips keeps up to 50MB of decoded images cached by default. Uploads are
  // processed once, so the cache only holds memory a small realm can't spare.
  sharp.cache(false);
} catch {
  sharp = null;
}

module.exports = sharp;
