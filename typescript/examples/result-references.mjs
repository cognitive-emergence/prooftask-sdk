// Node 24. Local integration example for an already authorized holder of the entire signed file.
// Keep each saved citation with the corresponding business record, outside the incoming package.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const [verifier, record, trust, deliveryId, decisionId, criterionId, ...earlier] = process.argv.slice(2);
if (![verifier, record, trust].every(Boolean) || ![deliveryId, decisionId, criterionId].every(id => id && /^[A-Za-z0-9_.:-]+$/.test(id))) {
  throw Error('Usage: node result-references.mjs VERIFIER RECORD TRUST DELIVERY_ID DECISION_ID CRITERION_ID [PREDECESSOR ...]');
}

function check(selector, expected) {
  const paths = [verifier, record, trust].map(file => resolve(file));
  const args = [...paths, selector, ...earlier.map(file => '--predecessor=' + resolve(file))];
  const report = JSON.parse(execFileSync(process.execPath, args, { encoding: 'utf8', env: {}, maxBuffer: 16 * 1024 * 1024 }));
  if (report.selection !== expected || report.historicalOnly !== true || !report.fact || !report.citation)
    throw Error('Stop and inspect the record and verification limits.');
  return report;
}

// One invoice refers to a snapshot. A purchase order points to a delivery.
// An agent checks one criterion. An escrow reviewer checks one vote, without releasing funds.
const decision = '#/decisions/' + decisionId;
const selectors = {
  invoice: 'record',
  purchaseOrder: '#/deliveries/' + deliveryId,
  agent: decision + '/criteria/' + criterionId,
  escrowReview: decision,
};
const dir = mkdtempSync(join(tmpdir(), 'local-citations-'));
try {
  const examples = {};
  for (const [purpose, address] of Object.entries(selectors)) {
    const saved = join(dir, purpose + '.json');
    const selected = check('--address=' + address, 'RESOLVED');
    writeFileSync(saved, JSON.stringify(selected.citation), { mode: 0o600 });
    // In a real integration recheck a previously approved pin from your own storage.
    const checked = check('--expect-reference=' + saved, 'MATCH');
    if (purpose !== 'invoice' && checked.fact.deliveryId !== deliveryId) throw Error('Different delivery');
    examples[purpose] = checked;
  }
  console.log(JSON.stringify(examples, null, 2));
} finally {
  rmSync(dir, { recursive: true, force: true });
}
