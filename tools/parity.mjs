// The two graders must agree word for word. Usage: python3 tools/parity.py | node tools/parity.mjs
import { createInterface } from 'node:readline';

import { assess, assessIke, assessSsh } from '../src/assess.js';

const graders = { tls: assess, ssh: assessSsh, ike: assessIke };
const grades = {}, titles = new Set();
let count = 0, different = 0;
for await (const line of createInterface({ input: process.stdin })) {
  const [kind, result, python] = JSON.parse(line);
  const javascript = graders[kind](result);
  count++;
  grades[python.grade] = (grades[python.grade] ?? 0) + 1;
  for (const finding of python.findings) titles.add(finding.title);
  for (const key of Object.keys(python)) {
    const [js, py] = [javascript[key], python[key]].map((v) => JSON.stringify(v));
    if (js === py) continue;
    let at = 0;
    while (js?.[at] === py[at]) at++;
    if (different++ < 5) console.log(`${kind} ${key}\n  JavaScript ...${js?.slice(Math.max(0, at - 60), at + 160)}\n  Python     ...${py.slice(Math.max(0, at - 60), at + 160)}`);
  }
}
console.log(`${count} random results, ${titles.size} different finding titles, grades ${JSON.stringify(grades)}: ${different} differences`);
if (different || !count) process.exit(1);
