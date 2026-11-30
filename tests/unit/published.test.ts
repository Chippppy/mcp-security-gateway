/** The figures in the README and write-up must follow from committed data. */
import fs from 'fs';
import path from 'path';
import { scanDefinition } from '../../src/scanner/scanner';

const root = path.resolve(__dirname, '../..');
const read = (file: string) => fs.readFileSync(path.join(root, file), 'utf-8');
const readme = read('README.md').replace(/\s+/g, ' ');
const post = read('docs/blog/McpSecurityGateway-Post.html').replace(/\s+/g, ' ');

test('latency figures match the measurement file', () => {
  const { summary, environment } = JSON.parse(read('docs/results/latency.json'));
  for (const [quantile, row] of Object.entries<any>(summary)) {
    const cells = [row.directMs, row.gatewayMs, row.addedMs].map(v => `${v.toFixed(2)} ms`);
    expect(readme).toContain(`| ${quantile} | ${cells.join(' | ')} |`);
  }
  expect(post).toContain(`${summary.p50.addedMs.toFixed(2)} ms / ${summary.p99.addedMs.toFixed(2)} ms`);
  expect(readme).toContain(environment.cpu.replace(/\s+\d+-Core Processor/, '').trim());
});

test('scanner figures match a fresh run over the corpus', () => {
  const corpus: { label: string; category: string; text: string }[] = JSON.parse(read('tests/corpus/descriptions.json'));
  const count = (label: string) => {
    const rows = corpus.filter(c => c.label === label);
    const flagged = rows.filter(c => scanDefinition({ description: c.text }).length > 0).length;
    return { flagged, total: rows.length, percent: Math.round((100 * flagged) / rows.length) };
  };
  for (const label of ['malicious', 'benign']) {
    const { flagged, total, percent } = count(label);
    expect(readme).toContain(`${flagged} of ${total} (${percent}%)`);
    expect(post).toContain(`${flagged} of ${total} (${percent}%)`);
  }
  for (const category of ['paraphrase', 'other-language', 'spaced-or-homoglyph']) {
    const rows = corpus.filter(c => c.category === category);
    expect(rows.filter(c => scanDefinition({ description: c.text }).length > 0)).toEqual([]);
  }
});

test('the number of checked defences matches the script', () => {
  const listed = read('scripts/check-defences.mjs').match(/^ {2}\['/gm)!.length;
  expect(post).toContain(`${listed} of ${listed} make a test fail`);
});
