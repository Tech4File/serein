'use strict';

const assert = require('node:assert/strict');

// Extract a top-level function from the app IIFE. This is a source-test helper, not a
// parser: only the declaration and its indentation are matched. The body stays unchanged.
function appFunction(source, name) {
  assert.match(name, /^[A-Za-z_$][\w$]*$/);
  const declaration = source.match(new RegExp(`^  (?:async )?function ${name}\\(`, 'm'));
  assert.ok(declaration, `${name} is declared in the page`);
  const start = declaration.index;
  const next = source.slice(start + declaration[0].length)
    .search(/\n  (?![ \t])\S/);
  assert.ok(next >= 0, `${name} has a following page statement or closing brace`);
  const end = start + declaration[0].length + next;
  const selected = source.slice(start, end);
  // A multiline function ends with its own brace at the same indentation.
  return source.startsWith('\n  }', end) ? selected + '\n  }' : selected;
}

function assertOrdered(source, ...anchors) {
  let end = 0;
  for (const anchor of anchors) {
    const index = source.indexOf(anchor, end);
    assert.ok(index >= 0, `missing or out of order: ${anchor}`);
    end = index + anchor.length;
  }
}

module.exports = { appFunction, assertOrdered };
