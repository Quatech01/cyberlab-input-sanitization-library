const express = require('express');
const path = require('path');
const { escapeHtml, normalizePath, sanitizeCommand } = require('./sanitizer');

const app = express();
app.use(express.json());

// Simulated base directory — no files actually need to exist; the demo
// only proves whether path validation logic allows traversal.
const BASE_DIR = path.resolve(__dirname, 'files');

app.get('/health', (req, res) => {
  res.json({ status: 'ok' });
});

// ==========================================================================
// VULNERABLE endpoints — intentionally insecure for demonstration purposes
// ==========================================================================

// Embeds raw user input into an HTML string: any <script> tag passes through.
app.post('/vuln/html', (req, res) => {
  const input = req.body.input ?? '';
  res.json({ output: `<p>Hello, ${input}!</p>` });
});

// Concatenates the file parameter directly to the base path: ../sequences
// are preserved in the constructed path and can reach arbitrary locations.
app.get('/vuln/path', (req, res) => {
  const file = req.query.file ?? '';
  const constructed = './files/' + file;
  res.json({ file, constructed_path: constructed });
});

// Interpolates input into a command string without stripping metacharacters:
// a semicolon lets an attacker append a second command.
app.post('/vuln/command', (req, res) => {
  const input = req.body.input ?? '';
  const constructed = `ping -c 1 ${input}`;
  res.json({ input, constructed_command: constructed });
});

// ==========================================================================
// SAFE endpoints — each applies the corresponding sanitizer function
// ==========================================================================

// Entity-encodes all five HTML-special characters before embedding output.
app.post('/safe/html', (req, res) => {
  const input = req.body.input ?? '';
  res.json({ output: `<p>Hello, ${escapeHtml(input)}!</p>` });
});

// Resolves the full path and rejects anything that escapes BASE_DIR.
app.get('/safe/path', (req, res) => {
  const file = req.query.file ?? '';
  const safePath = normalizePath(BASE_DIR, file);
  if (!safePath) {
    return res.status(403).json({ error: 'Path traversal detected' });
  }
  res.json({ file, constructed_path: safePath });
});

// Rejects any input containing shell metacharacters.
app.post('/safe/command', (req, res) => {
  const input = req.body.input ?? '';
  const safe = sanitizeCommand(input);
  if (safe === null) {
    return res.status(400).json({ error: 'Command injection attempt detected' });
  }
  res.json({ input: safe, constructed_command: `ping -c 1 ${safe}` });
});

function start(port = 3000) {
  return new Promise((resolve) => {
    const server = app.listen(port, () => resolve(server));
  });
}

module.exports = { start };

if (require.main === module) {
  const port = process.env.PORT || 3000;
  start(port).then(() => console.log(`Server running on port ${port}`));
}
