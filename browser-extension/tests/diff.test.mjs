import test from 'node:test';
import assert from 'node:assert/strict';
import { structuredPatch } from 'diff';

// Verify diff engine & XSS escaping behavior used by the extension
function escapeHtml(input) {
  return input
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

test('structuredPatch produces expected additions and deletions', () => {
  const patch = structuredPatch(
    'src/lib.rs',
    'src/lib.rs',
    'fn main() {\n    println!("old");\n}\n',
    'fn main() {\n    println!("new <script>");\n}\n',
    '',
    '',
    { context: 3 },
  );
  assert.equal(patch.hunks.length, 1);
  const lines = patch.hunks[0].lines;
  assert.ok(lines.includes('-    println!("old");'));
  assert.ok(lines.includes('+    println!("new <script>");'));
  assert.equal(
    escapeHtml('<script>alert("x")</script>'),
    '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;',
  );
});
