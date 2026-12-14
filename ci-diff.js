#!/usr/bin/env node
'use strict';

// CI helper for the change-watch GitHub Action. Compares a committed baseline
// report against a fresh scan, writes an issue-ready `diff.md`, and emits
// `changed` / `first_run` outputs to $GITHUB_OUTPUT.
//
//   node ci-diff.js <baseline.json> <new.json> [diff.md]
//
// Exit code is always 0 (the workflow branches on the outputs, not the code).

const fs = require('node:fs');
const { diffReports, renderDiffMarkdown } = require('./diff');

function setOutput(key, val) {
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `${key}=${val}\n`);
  console.log(`${key}=${val}`);
}

function main() {
  const [, , baselinePath, newPath, outMd = 'diff.md'] = process.argv;
  if (!baselinePath || !newPath) { console.error('usage: ci-diff.js <baseline.json> <new.json> [diff.md]'); process.exit(2); }

  let now;
  try { now = JSON.parse(fs.readFileSync(newPath, 'utf8')); }
  catch (e) { console.error(`cannot read new scan ${newPath}: ${e.message}`); process.exit(2); }

  if (!fs.existsSync(baselinePath)) {
    // First run — no baseline yet. The workflow will commit this scan as the baseline.
    setOutput('first_run', 'true');
    setOutput('changed', 'false');
    fs.writeFileSync(outMd, `## webrecon change-watch — ${now.target}\n\nBaseline established. Future runs will report changes here.`);
    return;
  }

  let base;
  try { base = JSON.parse(fs.readFileSync(baselinePath, 'utf8')); }
  catch (e) { console.error(`cannot read baseline ${baselinePath}: ${e.message}`); process.exit(2); }

  const ch = diffReports(base, now);
  fs.writeFileSync(outMd, renderDiffMarkdown(ch));
  setOutput('first_run', 'false');
  setOutput('changed', ch.hasChanges ? 'true' : 'false');
}

main();
