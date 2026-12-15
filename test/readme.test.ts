/**
 * Runs the README "Usage" snippet as written against the library. Import lines
 * are dropped. The four inputs the README names as external (an OTS client, an
 * OTS verifier and two block heights) are supplied here as test stand-ins.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import * as lib from '../src/index.js';
import { fakeOtsProof } from './helpers.js';

function usageCode(): string {
  const md = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const usage = md.slice(md.indexOf('## Usage'), md.indexOf('## API'));
  const blocks = [...usage.matchAll(/```ts\n([\s\S]*?)```/g)].map((m) => m[1]);
  return blocks.join('\n').replace(/import\s*\{[^}]*\}\s*from\s*'nostr-pq-shadow';/g, '');
}

describe('README', () => {
  it('usage snippet runs end to end', async () => {
    const code = usageCode();
    expect(code).toContain('createCommitment');
    const externals = {
      myOtsClient: { stamp: async (digest: Uint8Array) => fakeOtsProof(digest) },
      myOtsVerifier: () => ({ status: 'anchored' as const, blockHeight: 100, blockTime: 0 }),
      qDayHeight: 1000,
      tipHeight: 2000,
    };
    const names = Object.keys(lib).join(', ');
    const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor;
    const run = new AsyncFunction(
      'lib',
      'ext',
      `const { ${names} } = lib;\nconst { myOtsClient, myOtsVerifier, qDayHeight, tipHeight } = ext;\n{\n${code}\nreturn { standing, checked, backup };\n}`,
    );
    const out = await run(lib, externals);
    expect(out.standing.status).toBe('standing');
    expect(out.checked.ok).toBe(true);
    expect(out.backup.startsWith('pqshadowsec1')).toBe(true);
  });
});
