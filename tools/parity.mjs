// The two graders and inventory writers must agree word for word.
// Usage: python3 tools/parity.py | node tools/parity.mjs [file for some of the inventories]
import { writeFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

import { cbom } from '../public/cbom.js';
import { assess, assessIke, assessSsh } from '../src/assess.js';

const graders = { tls: assess, ssh: assessSsh, ike: assessIke, cbom: (report) => cbom(report, '00000000-0000-4000-8000-000000000000') };
const grades = {}, titles = new Set(), inventories = [];
let count = 0, different = 0;
for await (const line of createInterface({ input: process.stdin })) {
  const [kind, result, python] = JSON.parse(line);
  const javascript = graders[kind](result);
  count++;
  if (kind === 'cbom') inventories.push(javascript);
  else {
    grades[python.grade] = (grades[python.grade] ?? 0) + 1;
    for (const finding of python.findings) titles.add(finding.title);
  }
  for (const key of Object.keys(python)) {
    const [js, py] = [javascript[key], python[key]].map((v) => JSON.stringify(v));
    if (js === py) continue;
    let at = 0;
    while (js?.[at] === py[at]) at++;
    if (different++ < 5) console.log(`${kind} ${key}\n  JavaScript ...${js?.slice(Math.max(0, at - 60), at + 160)}\n  Python     ...${py.slice(Math.max(0, at - 60), at + 160)}`);
  }
}
if (process.argv[2]) writeFileSync(process.argv[2], JSON.stringify(inventories.slice(0, 500)));
console.log(`${count - inventories.length} random results and ${inventories.length} inventories, ${titles.size} different finding titles, grades ${JSON.stringify(grades)}: ${different} differences`);
if (different || !count) process.exit(1);
