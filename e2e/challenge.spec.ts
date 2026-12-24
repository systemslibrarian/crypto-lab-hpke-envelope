import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = readFileSync(
  new URL('../python/solutions/auth_kci.py', import.meta.url),
  'utf8',
);
const BLIND = SOLUTION.replace(
  'return enc, ciphertext',
  'return enc, bytes(len(info["plaintext"]) + 16)',
);

// The control: the solution without its key idea. The second DH does not use the sender's public key.
const CONTROL = SOLUTION.replace('"public_key": info["sender_public_key"],', '"public_key": enc,');
const STARTER = readFileSync(new URL('../python/starters/forge.py', import.meta.url), 'utf8');

async function runBatch(page: Page, source: string, trials: number): Promise<number> {
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect.poll(
    () => page.locator('#student-state').getAttribute('data-state'),
    { timeout: 180_000 },
  ).toMatch(/^(complete|error)$/);
  const state = await page.locator('#student-state').getAttribute('data-state');
  if (state === 'error') {
    throw new Error(`Challenge run failed: ${await page.locator('#student-state').innerText()}`);
  }
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function runForError(page: Page, source: string): Promise<void> {
  const previousId = await page.locator('#student-state').getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-run').click();
  if (previousId) {
    await expect(page.locator('#student-state')).not.toHaveAttribute('data-run-id', previousId, {
      timeout: 180_000,
    });
  }
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', {
    timeout: 180_000,
  });
}

test.describe('Python HPKE Auth KCI Challenge', () => {
  test.describe.configure({ mode: 'serial', timeout: 180_000 });

  test('uses the shared panel, exact callout, strict order and lazy runtime', async ({ page }) => {
    const pyodideRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pyodideRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await expect(page.locator('main #challenge')).toHaveCount(0);
    await expect(page.locator('#further-reading')).toBeVisible();
    await expect(page.locator('main #further-reading')).toHaveCount(0);
    await expect(page.locator('#further-reading h2')).toHaveText('Further reading');
    await expect(page.locator('#further-reading li')).toHaveCount(7);
    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Forge');
    await expect(page.locator('.challenge-level')).toHaveText('Intermediate');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    await expect(page.locator('#student-code')).toHaveValue(/^def forge\(oracle\) -> tuple\[bytes, bytes\]:/);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute(
      'href',
      'hpke-envelope-python-kit.zip',
    );
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
      nodes.map((node) => (node as HTMLElement).dataset.challengePart),
    )).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    // The shared quick reference lists the return shapes of every lab; here only one is right.
    await expect(page.locator('#student-python-reference')).toContainText('return enc, ciphertext');
    await expect(page.locator('#student-python-reference')).not.toContainText("return {'ciphertext': c}");
    await expect(page.locator('#student-output')).toHaveAttribute('aria-label', 'Printed text of the last game');
    await expect(page.locator('#student-output')).not.toHaveAttribute('aria-labelledby', /./);
    expect(pyodideRequests).toEqual([]);
  });

  test('canonicalizes both published legacy Challenge anchors', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    }
  });

  test('forges every fresh Auth target and rejects the random-tag control', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    await expect(page.locator('#student-trial')).toContainText('Forgery accepted');
    const firstId = await page.locator('#student-state').getAttribute('data-run-id');
    await expect(page.locator('#student-stat-explanation')).toContainText('2^-128');

    expect(await runBatch(page, BLIND, 10)).toBe(0);
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(firstId);
    await expect(page.locator('#student-trial')).toContainText('The recipient refused (enc, ciphertext).');

    expect(CONTROL).not.toBe(SOLUTION);
    expect(await runBatch(page, CONTROL, 10)).toBe(0);
    await expect(page.locator('#student-trial')).toContainText('The recipient refused (enc, ciphertext).');
  });

  test('the starter runs as it is, prints what arrived and loses every game', async ({ page }) => {
    await page.goto('./#challenge');
    expect(await runBatch(page, STARTER, 10)).toBe(0);
    await expect(page.locator('#student-output')).toContainText('sender_private_key_disclosed = False');
    const results = await new AxeBuilder({ page }).include('#challenge').analyze();
    expect(results.violations).toEqual([]);
  });

  test('preserves a fresh result on no-op events, retires edits and reruns freshly', async ({ page }) => {
    await page.goto('./#challenge');
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);

    await page.locator('#student-code').fill(`${SOLUTION}\n# actual edit\n`);
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');

    await page.locator('#student-run').click();
    const second = await page.locator('#student-state').getAttribute('data-run-id');
    expect(second).not.toBe(first);
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', second!);
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  });

  test('fails closed on primitive schemas and over-budget calls, then recovers', async ({ page }) => {
    await page.goto('./#challenge');
    await runForError(page, [
      'def forge(oracle) -> tuple[bytes, bytes]:',
      '    info = oracle.info()',
      '    oracle.dh({"private_key": info["recipient_private_key"]})',
      '    return info["sender_public_key"], bytes(len(info["plaintext"]) + 16)',
      '',
    ].join('\n'));
    await expect(page.locator('#student-state')).toContainText(
      'oracle.dh needs one dict with exactly these keys: private_key, public_key. Missing: public_key.',
    );

    // Catching the refusal in the program does not save the game.
    await runForError(page, [
      'def forge(oracle) -> tuple[bytes, bytes]:',
      '    try:',
      '        oracle.dh(bytes(32), bytes(32))',
      '    except Exception:',
      '        pass',
      '    return bytes(32), bytes(48)',
      '',
    ].join('\n'));
    await expect(page.locator('#student-state')).toContainText('oracle.dh needs one dict');

    await runForError(page, [
      'def forge(oracle) -> tuple[bytes, bytes]:',
      '    info = oracle.info()',
      '    for _ in range(12):',
      '        oracle.derive_public(info["forge_ikm"])',
      '    return info["sender_public_key"], bytes(len(info["plaintext"]) + 16)',
      '',
    ].join('\n'));
    await expect(page.locator('#student-state')).toContainText(
      'Over budget: this game allows 11 oracle calls, and your program made call number 12 (oracle.derive_public).',
    );
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
  });

  test('names student exceptions, wrong types and timeouts, then recovers cleanly', async ({ page }) => {
    await page.goto('./#challenge');
    await runForError(page, 'def forge(oracle) -> tuple[bytes, bytes]:\n    raise RuntimeError("student marker")\n');
    await expect(page.locator('#student-state')).toContainText('student marker');

    await runForError(page, 'def forge(oracle) -> tuple[bytes, bytes]:\n    return "not a tuple"\n');
    await expect(page.locator('#student-state')).toContainText('must return exactly the tuple (enc, ciphertext)');

    await runForError(page, 'def forge(oracle) -> tuple[bytes, bytes]:\n    while True:\n        pass\n');
    await expect(page.locator('#student-state')).toContainText(/time limit|timed out/i);
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
  });

  test('fails closed when the runtime cannot load and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(BLIND);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
    await expect(page.locator('#student-state')).toContainText(/load|runtime|Python/i);
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('refuses oversized share code and never executes imported fragments', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${BLIND}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    const second = await context.newPage();
    const requested: string[] = [];
    second.on('request', (request) => requested.push(request.url()));
    await second.goto(`${page.url().split('#')[0]}#share=not-really-base64!!`);
    await expect(second.locator('#student-share-status')).toContainText('damaged');
    await expect(second.locator('#student-completed')).toHaveText('0');
    expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
  });

  for (const viewport of [
    { name: 'desktop', width: 1280, height: 900 },
    { name: '380px', width: 380, height: 900 },
    { name: '320px', width: 320, height: 900 },
  ]) {
    test(`has no Challenge or reading axe/reflow failures at ${viewport.name}`, async ({ page }) => {
      await page.setViewportSize({ width: viewport.width, height: viewport.height });
      await page.goto('./#challenge');
      expect(await runBatch(page, SOLUTION, 10)).toBe(10);
      const results = await new AxeBuilder({ page })
        .include('#challenge')
        .include('#further-reading')
        .analyze();
      expect(results.violations).toEqual([]);
      const overflow = await page.locator('#challenge, #further-reading').evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(overflow).toEqual([]);
    });
  }
});
