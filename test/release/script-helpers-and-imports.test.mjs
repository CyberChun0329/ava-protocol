import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, test } from 'node:test';
import { assertConsumerSpecifier } from '../../scripts/check_contract_app.mjs';
import { assertIndependentSdkImports, collectTsImportSpecifiers } from '../../scripts/consumer-imports.ts';
import {
  collectSolidityImportSpecifiers,
  parseGasSnapshot,
} from '../../scripts/script-helpers.mjs';

async function makeTempDir(t) {
  const dir = await mkdtemp(join(tmpdir(), 'ava-script-helpers-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  return dir;
}

describe('collectSolidityImportSpecifiers', () => {
  test('detects imports following a leading UTF-8 BOM', () => {
    assert.deepEqual(
      collectSolidityImportSpecifiers('\uFEFFimport "../../escape.sol";\n'),
      ['../../escape.sol'],
    );
    assert.deepEqual(
      collectSolidityImportSpecifiers('\uFEFFimport { Foo } from "./Foo.sol";\nimport "./Bar.sol";\n'),
      ['./Foo.sol', './Bar.sol'],
    );
    assert.deepEqual(
      collectSolidityImportSpecifiers('\uFEFF// header comment\nimport "./Baz.sol";\n'),
      ['./Baz.sol'],
    );
  });

  test('ignores import text inside comments and string literals', () => {
    const source = '// import "./comment.sol";\nstring constant S = "import \\"./str.sol\\";";\nimport "./real.sol";\n';
    assert.deepEqual(collectSolidityImportSpecifiers(source), ['./real.sol']);
  });
});

describe('parseGasSnapshot', () => {
  test('parses valid entries across CRLF and blank lines', () => {
    const snapshot = parseGasSnapshot(
      'FooTest:testOne() (gas: 123)\r\n\r\nBarTest:testTwo(uint256) (gas: -45)\r\n',
    );
    assert.deepEqual(
      [...snapshot.entries()],
      [
        ['FooTest:testOne()', '123'],
        ['BarTest:testTwo(uint256)', '-45'],
      ],
    );
  });

  test('rejects duplicate entries within the same snapshot', () => {
    assert.throws(
      () => parseGasSnapshot('FooTest:testOne() (gas: 100)\nFooTest:testOne() (gas: 100)\n'),
      /Duplicate gas snapshot entry: FooTest:testOne\(\)/,
    );
    assert.throws(
      () => parseGasSnapshot('FooTest:testOne() (gas: 100)\nFooTest:testOne() (gas: 200)\n'),
      /Duplicate gas snapshot entry: FooTest:testOne\(\)/,
    );
  });
});

describe('assertIndependentSdkImports and collectTsImportSpecifiers', () => {
  test('accepts supported imports, local helpers, resolve calls, and 2-arg dynamic import()', async (t) => {
    const dir = await makeTempDir(t);
    await mkdir(join(dir, 'node_modules'), { recursive: true });
    await writeFile(join(dir, 'node_modules/ignored.js'), "import 'unsupported-ignored-pkg';\n");
    await writeFile(join(dir, 'helper.ts'), 'export const value = 1;\n');
    await writeFile(join(dir, 'data.json'), '{"ok":true}\n');
    await writeFile(
      join(dir, 'index.ts'),
      [
        "import 'node:path';",
        "import '@ava-protocol/sdk';",
        "import '@ava-protocol/agent-sdk';",
        "import 'viem/chains';",
        "import { value } from './helper.js';",
        "export const resolved = require.resolve('@ava-protocol/sdk');",
        "export const metaResolved = import.meta.resolve('node:fs');",
        "export const loaded = import('./data.json', { with: { type: 'json' } });",
        'export { value };',
      ].join('\n'),
    );
    await assertIndependentSdkImports(dir);
  });

  test('rejects symlinked root directory, source file, and subdirectory', async (t) => {
    const outer = await makeTempDir(t);
    const realDir = join(outer, 'real');
    const outsideDir = join(outer, 'outside');
    const rootLink = join(outer, 'root-link');
    await mkdir(realDir, { recursive: true });
    await mkdir(outsideDir, { recursive: true });
    await writeFile(join(outsideDir, 'secret.ts'), 'export const secret = 1;\n');
    await symlink(realDir, rootLink, 'dir');

    await assert.rejects(
      () => assertIndependentSdkImports(rootLink),
      /must not contain symlinks/,
    );

    const fileLinkDir = await makeTempDir(t);
    await symlink(join(outsideDir, 'secret.ts'), join(fileLinkDir, 'linked.ts'), 'file');
    await assert.rejects(
      () => assertIndependentSdkImports(fileLinkDir),
      /must not contain symlinks/,
    );

    const dirLinkDir = await makeTempDir(t);
    await symlink(outsideDir, join(dirLinkDir, 'sub'), 'dir');
    await assert.rejects(
      () => assertIndependentSdkImports(dirLinkDir),
      /must not contain symlinks/,
    );
  });

  test('collects and rejects triple-slash reference path and types directives', async (t) => {
    const refPathSource = '/// <reference path="../escape.ts" />\nexport const x = 1;\n';
    assert.deepEqual(collectTsImportSpecifiers('index.ts', refPathSource), ['../escape.ts']);
    const dir1 = await makeTempDir(t);
    await writeFile(join(dir1, 'index.ts'), refPathSource);
    await assert.rejects(
      () => assertIndependentSdkImports(dir1),
      /escapes its project/,
    );

    const refTypesSource = '/// <reference types="evil-pkg" />\nexport const x = 1;\n';
    assert.deepEqual(collectTsImportSpecifiers('index.ts', refTypesSource), ['evil-pkg']);
    const dir2 = await makeTempDir(t);
    await writeFile(join(dir2, 'index.ts'), refTypesSource);
    await assert.rejects(
      () => assertIndependentSdkImports(dir2),
      /Unsupported consumer import/,
    );
  });

  test('rejects disallowed require.resolve() and import.meta.resolve() calls and multi-arg resolve', async (t) => {
    for (const source of [
      "require.resolve('evil-pkg');\n",
      "require.resolve('../escape.js');\n",
      "require.resolve('./helper.js', { paths: ['/tmp'] });\n",
      "import.meta.resolve('evil-pkg');\n",
      "import.meta.resolve('../escape.js');\n",
      "import.meta.resolve('./helper.js', 'file:///tmp/');\n",
    ]) {
      const dir = await makeTempDir(t);
      await writeFile(join(dir, 'index.ts'), source);
      await assert.rejects(() => assertIndependentSdkImports(dir));
    }
  });

  test('validates 2-arg dynamic import() specifiers and rejects 0/3-arg calls', async (t) => {
    assert.deepEqual(
      collectTsImportSpecifiers('index.ts', "import('./data.json', { with: { type: 'json' } });\n"),
      ['./data.json'],
    );
    assert.throws(
      () => collectTsImportSpecifiers('index.ts', 'import();\n'),
      /one or two arguments/,
    );
    assert.throws(
      () => collectTsImportSpecifiers('index.ts', "import('./a.js', {}, {});\n"),
      /one or two arguments/,
    );

    for (const source of [
      "import('evil-pkg', { with: { type: 'json' } });\n",
      "import('../escape.json', { with: { type: 'json' } });\n",
    ]) {
      const dir = await makeTempDir(t);
      await writeFile(join(dir, 'index.ts'), source);
      await assert.rejects(() => assertIndependentSdkImports(dir));
    }
  });

  test('rejects relative specifiers containing backslashes or NUL bytes', async (t) => {
    for (const source of [
      "import './sub\\\\..\\\\escape.js';\n",
      "import './helper.js\\0';\n",
    ]) {
      const dir = await makeTempDir(t);
      await writeFile(join(dir, 'index.ts'), source);
      await assert.rejects(
        () => assertIndependentSdkImports(dir),
        /Unsafe consumer relative import specifier/,
      );
    }
  });

  test('does not misclassify dot-prefixed bare specifiers as relative paths', async (t) => {
    for (const bare of ['.bin/foo', '..foo', '.\\escape.js']) {
      const dir = await makeTempDir(t);
      await writeFile(join(dir, 'index.ts'), `import ${JSON.stringify(bare)};\n`);
      await assert.rejects(
        () => assertIndependentSdkImports(dir),
        /Unsupported consumer import/,
      );
      assert.throws(
        () => assertConsumerSpecifier(dir, join(dir, 'index.ts'), bare),
        /Unexpected dependency/,
      );
    }
    assert.throws(
      () => assertConsumerSpecifier('/tmp/consumer', '/tmp/consumer/index.ts', '../escape.js'),
      /Import escapes consumer/,
    );
    assert.doesNotThrow(
      () => assertConsumerSpecifier('/tmp/consumer', '/tmp/consumer/index.ts', './helper.js'),
    );
  });
});
