import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { dirname, join, relative, resolve, sep } from 'node:path';
import ts from 'typescript';

const SKIPPED_DIRS = new Set(['node_modules', 'dist', '.git']);

async function collectSourceFiles(baseDir: string, relDir = ''): Promise<string[]> {
  const absDir = relDir ? resolve(baseDir, relDir) : baseDir;
  const entries = await readdir(absDir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (SKIPPED_DIRS.has(entry.name)) continue;
      const childRel = relDir ? join(relDir, entry.name) : entry.name;
      files.push(...await collectSourceFiles(baseDir, childRel));
    } else if (/\.(?:[cm]?[jt]s)$/.test(entry.name)) {
      files.push(relDir ? join(relDir, entry.name) : entry.name);
    }
  }
  return files.sort();
}

export function collectTsImportSpecifiers(fileName: string, source: string): string[] {
  const isJs = /\.[cm]?js$/.test(fileName);
  const specifiers: string[] = [];
  const visit = (node: ts.Node) => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier) {
      assert(ts.isStringLiteralLike(node.moduleSpecifier), `Expected literal module specifier in ${fileName}`);
      specifiers.push(node.moduleSpecifier.text);
    } else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      assert(
        node.moduleReference.expression && ts.isStringLiteralLike(node.moduleReference.expression),
        `Expected literal import= specifier in ${fileName}`,
      );
      specifiers.push(node.moduleReference.expression.text);
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      assert.equal(node.arguments.length, 1, `Dynamic import() must take one specifier in ${fileName}`);
      assert(ts.isStringLiteralLike(node.arguments[0]), 'Consumer imports must name explicit modules');
      specifiers.push(node.arguments[0].text);
    } else if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === 'require') {
      assert.equal(node.arguments.length, 1, 'Consumer require() calls must take a single module specifier');
      assert(ts.isStringLiteralLike(node.arguments[0]), 'Consumer require() calls must name explicit modules');
      specifiers.push(node.arguments[0].text);
    } else if (ts.isImportTypeNode(node)) {
      assert(
        ts.isLiteralTypeNode(node.argument) && ts.isStringLiteralLike(node.argument.literal),
        `import() type must name an explicit module in ${fileName}`,
      );
      specifiers.push(node.argument.literal.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(ts.createSourceFile(fileName, source, ts.ScriptTarget.ES2023, true, isJs ? ts.ScriptKind.JS : ts.ScriptKind.TS));
  return specifiers;
}

/** Static check that consumer files import only local modules or supported public packages. */
export async function assertIndependentSdkImports(directory: string): Promise<void> {
  const files = await collectSourceFiles(directory);
  for (const name of files) {
    const source = await readFile(resolve(directory, name), 'utf8');
    const specifiers = collectTsImportSpecifiers(name, source);
    for (const specifier of specifiers) {
      if (specifier.startsWith('.')) {
        const rel = relative(directory, resolve(dirname(resolve(directory, name)), specifier));
        assert(
          rel !== '..' && !rel.startsWith(`..${sep}`),
          `Consumer relative import escapes its project: ${name}: ${specifier}`,
        );
      } else {
        assert(
          specifier.startsWith('node:') || specifier === '@ava-protocol/sdk' || specifier === '@ava-protocol/agent-sdk'
            || /^viem(?:\/accounts|\/chains)?$/.test(specifier),
          `Unsupported consumer import: ${name}: ${specifier}`,
        );
      }
    }
  }
}
