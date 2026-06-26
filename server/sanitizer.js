const path = require('path');

// Replaces the five HTML-special characters with their named entities so
// user-supplied strings cannot break out of an HTML context.
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

// Resolves the joined path and rejects anything that escapes baseDir.
// Returns the resolved absolute path on success, null on traversal attempt.
function normalizePath(baseDir, userInput) {
  const base = path.resolve(baseDir);
  const resolved = path.resolve(baseDir, userInput);
  if (!resolved.startsWith(base + path.sep) && resolved !== base) {
    return null;
  }
  return resolved;
}

// Returns the trimmed input when it contains only safe characters,
// or null when shell metacharacters are detected.
function sanitizeCommand(input) {
  if (/[;&|`$(){}[\]<>\\"'!?*#~^]/.test(input)) {
    return null;
  }
  return input.trim();
}

module.exports = { escapeHtml, normalizePath, sanitizeCommand };
