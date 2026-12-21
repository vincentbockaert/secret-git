import { structuredPatch } from 'diff';

export function escapeHtml(input: string): string {
  return input
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export interface RenderedDiff {
  additions: number;
  deletions: number;
  html: string;
}

/**
 * Computes a unified plaintext diff and renders an XSS-safe HTML table styled for GitHub's light/dark themes.
 */
export function renderUnifiedDiffHtml(
  filePath: string,
  baseText: string,
  headText: string,
): RenderedDiff {
  const patch = structuredPatch(filePath, filePath, baseText, headText, '', '', {
    context: 3,
  });

  let additions = 0;
  let deletions = 0;
  const rows: string[] = [];

  for (const hunk of patch.hunks) {
    rows.push(
      `<tr class="sgit-diff-hunk"><td colspan="3">@@ -${hunk.oldStart},${hunk.oldLines} +${hunk.newStart},${hunk.newLines} @@</td></tr>`,
    );

    let oldLine = hunk.oldStart;
    let newLine = hunk.newStart;

    for (const rawLine of hunk.lines) {
      const prefix = rawLine[0] ?? ' ';
      const content = escapeHtml(rawLine.slice(1));

      if (prefix === '+') {
        additions += 1;
        rows.push(
          `<tr class="sgit-diff-add"><td class="sgit-ln"></td><td class="sgit-ln">${newLine}</td><td class="sgit-code">+${content}</td></tr>`,
        );
        newLine += 1;
      } else if (prefix === '-') {
        deletions += 1;
        rows.push(
          `<tr class="sgit-diff-del"><td class="sgit-ln">${oldLine}</td><td class="sgit-ln"></td><td class="sgit-code">-${content}</td></tr>`,
        );
        oldLine += 1;
      } else if (prefix === '\\') {
        rows.push(
          `<tr class="sgit-diff-meta"><td class="sgit-ln"></td><td class="sgit-ln"></td><td class="sgit-code">${escapeHtml(rawLine)}</td></tr>`,
        );
      } else {
        rows.push(
          `<tr class="sgit-diff-ctx"><td class="sgit-ln">${oldLine}</td><td class="sgit-ln">${newLine}</td><td class="sgit-code"> ${content}</td></tr>`,
        );
        oldLine += 1;
        newLine += 1;
      }
    }
  }

  if (rows.length === 0) {
    rows.push(
      '<tr class="sgit-diff-meta"><td colspan="3">Decrypted contents are identical (no plaintext changes).</td></tr>',
    );
  }

  const html = `
    <div class="sgit-panel">
      <div class="sgit-banner">
        <span>secret-git E2EE decrypted locally (X25519MLKEM768 + ChaCha20-Poly1305)</span>
        <span class="sgit-stats"><span class="sgit-stat-add">+${additions}</span> <span class="sgit-stat-del">-${deletions}</span></span>
      </div>
      <div class="sgit-table-wrap">
        <table class="sgit-diff-table"><tbody>${rows.join('')}</tbody></table>
      </div>
    </div>
  `;

  return { additions, deletions, html };
}

/**
 * Renders a decrypted single file with line numbers and XSS-safe escaping.
 */
export function renderPlaintextFileHtml(filePath: string, plaintext: string): string {
  const lines = plaintext.split('\n');
  const rows = lines
    .map(
      (line, idx) =>
        `<tr><td class="sgit-ln">${idx + 1}</td><td class="sgit-code">${escapeHtml(line)}</td></tr>`,
    )
    .join('');

  return `
    <div class="sgit-panel">
      <div class="sgit-banner">
        <span>secret-git decrypted: <strong>${escapeHtml(filePath)}</strong> (X25519MLKEM768)</span>
        <button type="button" class="sgit-copy-btn">Copy plaintext</button>
      </div>
      <div class="sgit-table-wrap">
        <table class="sgit-file-table"><tbody>${rows}</tbody></table>
      </div>
    </div>
  `;
}
