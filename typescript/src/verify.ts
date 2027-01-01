/** Offline record verification by the published ProofTask verifier (verify-conformity.mjs, the file served at
 * /developers/verify-conformity.mjs). This module does not reimplement verification: it runs that exact verifier in a
 * child Node process that may read only the verifier and a private temporary directory holding your files.
 * Nothing is sent over the network. Verdicts are VERIFIED_WITH_LIMITATIONS, PARTIAL_DISCLOSURE, INDETERMINATE or INVALID;
 * read the report's reasons, which name what the check did not prove. */
import { execFile } from 'node:child_process';
import { existsSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { OfflineVerificationError } from './errors.ts';

type Input = string | Uint8Array | Record<string, unknown>;

export interface OfflineVerificationInput {
  /** The stored result record file (prooftask-result-record-<id>.json) or a Conformity Package, as bytes, text or parsed JSON. */
  record: Input;
  /** Issuer keys you trust: a ProofTask trust bundle (for example the copy in a continuity mirror) or a Conformity issuer policy.
   * Without it, the record's own keys are used only when they match the ProofTask keys pinned in the verifier. */
  trust?: Input;
  /** Check as of this canonical UTC time (default now), for example 2026-11-21T00:00:00.000Z. */
  checkedAt?: string;
  /** Saved signed status statement (--status=). */
  status?: Input;
  /** Previously saved copy to compare with (--previous=). */
  previous?: Input;
  /** Independently approved party keys (--participants=). */
  participants?: Input;
  /** Signed agreement files (--agreement-proofs=). */
  agreementProofs?: Input;
  /** Independently approved company authority policy (--authority=). */
  authority?: Input;
  /** Path of verify-conformity.mjs. Defaults to the copy shipped with this package. */
  verifierPath?: string;
  timeoutMs?: number;
}

export interface OfflineVerificationResult {
  /** VERIFIED_WITH_LIMITATIONS, PARTIAL_DISCLOSURE, INDETERMINATE or INVALID. */
  outcome: string;
  /** The verifier's exit status: 0 verified (read the limits), 1 INVALID, 3 cannot determine. */
  exitCode: number;
  /** The verifier's full JSON report. */
  report: Record<string, unknown>;
}

/** The verifier shipped in the package (verifier/), or the repository's generated bundle when running from a checkout. */
export function defaultVerifierPath(): string {
  for (const candidate of ['../verifier/verify-conformity.mjs', '../../../scripts/verify-conformity.mjs']) {
    const path = fileURLToPath(new URL(candidate, import.meta.url));
    if (existsSync(path)) return realpathSync(path);
  }
  throw new OfflineVerificationError('verify-conformity.mjs not found; pass verifierPath', null, '');
}

const UTC_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const encode = (value: Input) => typeof value === 'string' ? Buffer.from(value, 'utf8') : value instanceof Uint8Array ? value : Buffer.from(JSON.stringify(value), 'utf8');

/** A citation pins the selected object and the exact record snapshot. It is never an access token. */
export interface ResultCitation {
  address: string;
  reference: string;
  packageDigest: string;
  sourceEventDigest?: string;
}

/** A saved citation. Leave packageDigest out to check the record itself: it names the exact file bytes, which change when
 * evidence such as an independent timestamp is added beside the unchanged signed record. */
export type ExpectedCitation = Omit<ResultCitation, 'packageDigest'> & { packageDigest?: string };

export type ResultReferenceInput = Pick<OfflineVerificationInput, 'record' | 'status' | 'checkedAt' | 'verifierPath' | 'timeoutMs'> & {
  /** A ProofTask trust bundle obtained independently of the record. */
  trust: Input;
  predecessors?: readonly Input[];
} & ({ address: string; expectedReference?: never } | { expectedReference: ExpectedCitation; address?: never });

interface ReferenceReport {
  outcome: string;
  reasonCodes: string[];
  checkedAt: string;
  currentStatus: string;
  currentState: string | null;
  statusAsOf: string | null;
  freshUntil: string | null;
  historicalOnly: true;
  paymentAuthorization: 'NOT_ESTABLISHED';
  projectAcceptance: 'NOT_ESTABLISHED';
}

export type ResultReferenceReport = ReferenceReport & ({
  selection: 'RESOLVED' | 'MATCH';
  error?: never;
  citation: ResultCitation;
  targets?: string[];
  /** Members a match did not compare, because the saved citation leaves them out. */
  notCompared?: string[];
  fact: {
    kind: 'RECORD' | 'DELIVERY' | 'DECISION' | 'CRITERION';
    agreementDigest: string;
    agreementVersion: number;
    deliveryId?: string;
    decisionId?: string;
    action?: string;
    recordedAt?: string;
    criterionId?: string;
    verdict?: string;
  };
} | { selection: 'MISMATCH' | 'UNAVAILABLE'; error: string; citation?: never; fact?: never; targets?: never;
  /** For CITATION_MISMATCH: the members of the saved citation that do not match, and a sentence when only the file differs. */
  differs?: string[]; note?: string });

/** Resolve a local address, or recheck a saved citation. A match proves no payment or collective acceptance. */
export async function verifyResultReference(input: ResultReferenceInput): Promise<ResultReferenceReport> {
  if (input.trust == null || (input.address === undefined) === (input.expectedReference === undefined)) {
    throw new TypeError('Supply a trust bundle and exactly one of address or expectedReference');
  }
  if (input.address !== undefined && (typeof input.address !== 'string' || !input.address || input.address.length > 2048)) {
    throw new TypeError('Invalid result address');
  }
  const { record, trust, checkedAt, status, verifierPath, timeoutMs } = input;
  const { report, exitCode } = await runVerifier({ record, trust, checkedAt, status, verifierPath, timeoutMs }, input);
  const expectedSelection = input.address === undefined ? 'MATCH' : 'RESOLVED';
  // A compatible verifier must explicitly confirm both the selection and its scope, even on exit 0.
  if (report?.historicalOnly !== true || report.paymentAuthorization !== 'NOT_ESTABLISHED' || report.projectAcceptance !== 'NOT_ESTABLISHED'
    || (exitCode === 0 ? report.selection !== expectedSelection || report.outcome !== 'VERIFIED_WITH_LIMITATIONS' || !report.citation || !report.fact
      : (report.selection !== 'UNAVAILABLE' && report.selection !== 'MISMATCH') || !report.error || report.citation || report.fact)) {
    throw new OfflineVerificationError('Expected a result reference report from verify-conformity.mjs', exitCode, '');
  }
  return report as unknown as ResultReferenceReport;
}

export async function verifyRecordOffline(input: OfflineVerificationInput): Promise<OfflineVerificationResult> {
  return runVerifier(input);
}

async function runVerifier(input: OfflineVerificationInput, selection?: ResultReferenceInput): Promise<OfflineVerificationResult> {
  if (input.checkedAt !== undefined && !UTC_TIME.test(input.checkedAt)) throw new TypeError('checkedAt must be a canonical UTC time such as 2026-11-21T00:00:00.000Z');
  const verifier = input.verifierPath ? realpathSync(input.verifierPath) : defaultVerifierPath();
  const directory = mkdtempSync(join(realpathSync(tmpdir()), 'prooftask-verify-'));
  try {
    const file = (name: string, value: Input) => { const path = join(directory, name); writeFileSync(path, encode(value), { mode: 0o600 }); return path; };
    const args = [file('record.json', input.record)];
    if (input.trust !== undefined) args.push(file('trust.json', input.trust));
    if (selection) {
      args.push(selection.address !== undefined ? '--address=' + selection.address
        : '--expect-reference=' + file('citation.json', JSON.stringify(selection.expectedReference)));
      const earlier = selection.predecessors ?? [];
      if (!Array.isArray(earlier) || earlier.length > 20) throw new TypeError('At most 20 predecessor files are allowed');
      let total = 0;
      for (const [index, value] of earlier.entries()) {
        const data = encode(value);
        total += data.byteLength;
        if (data.byteLength > 17 * 1024 * 1024 || total > 64 * 1024 * 1024) throw new RangeError('Predecessor size limit exceeded');
        args.push('--predecessor=' + file('prior-' + index + '.json', data));
      }
    }
    if (input.checkedAt) args.push('--at=' + input.checkedAt);
    for (const [key, flag] of [['status', '--status='], ['previous', '--previous='], ['participants', '--participants='], ['agreementProofs', '--agreement-proofs='], ['authority', '--authority=']] as const) {
      const value = input[key]; if (value !== undefined) args.push(flag + file(key + '.json', value));
    }
    const { code, stdout, stderr } = await new Promise<{ code: number | null; stdout: string; stderr: string }>(resolve => {
      execFile(process.execPath, ['--permission', '--allow-fs-read=' + directory, '--allow-fs-read=' + verifier, verifier, ...args],
        { cwd: directory, env: {}, timeout: input.timeoutMs ?? 60000, maxBuffer: 64 * 1024 * 1024, encoding: 'utf8' },
        (error, stdout, stderr) => resolve({ code: error ? (typeof error.code === 'number' ? error.code : null) : 0, stdout, stderr }));
    });
    if (code !== 0 && code !== 1 && code !== 3 && !(selection && code === 4)) throw new OfflineVerificationError('The offline verifier could not run (exit ' + code + ')', code, stderr);
    const text = stdout.trim() || stderr.trim();
    let report: Record<string, unknown>;
    try { report = JSON.parse(text) as Record<string, unknown>; } catch { throw new OfflineVerificationError('The offline verifier returned no JSON report', code, stderr); }
    if (report === null || typeof report !== 'object') throw new OfflineVerificationError('Expected a JSON object', code, '');
    const outcome = typeof report.outcome === 'string' ? report.outcome : typeof report.status === 'string' ? report.status : code === 1 ? 'INVALID' : 'INDETERMINATE';
    return { outcome, exitCode: code, report };
  } finally { rmSync(directory, { recursive: true, force: true }); }
}
