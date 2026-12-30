import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveAwsEnv, appendBatchLog } from './scanner.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const MODULE_ROOT = path.resolve(__dirname, '..', '..');
const PY_SCRIPT = path.join(__dirname, 'ec2Inventory.py');

const RE_INSTANCE = /\b(i-[0-9a-f]{8,17})\b/i;
const RE_VOLUME = /\b(vol-[0-9a-f]{8,17})\b/i;
const RE_SG = /\b(sg-[0-9a-f]{8,17})\b/i;
const RE_ENI = /\b(eni-[0-9a-f]{8,17})\b/i;
const RE_EIP_ALLOC = /\b(eipalloc-[0-9a-f]{8,17})\b/i;
const RE_SNAP = /\b(snap-[0-9a-f]{8,17})\b/i;
const RE_AMI = /\b(ami-[0-9a-f]{8,17})\b/i;
const RE_IPV4 = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/;

function getPythonCandidates() {
  const list = [];
  if (process.env.PROWLER_PYTHON) list.push(process.env.PROWLER_PYTHON);
  if (process.env.PROWLER_BIN && process.env.PROWLER_BIN.includes(path.sep)) {
    const binDir = path.dirname(process.env.PROWLER_BIN);
    list.push(path.join(binDir, 'python.exe'));
    list.push(path.join(binDir, 'python3'));
    list.push(path.join(binDir, 'python'));
  }
  list.push(path.join(MODULE_ROOT, '.venv-prowler', 'Scripts', 'python.exe'));
  list.push(path.join(MODULE_ROOT, '.venv-prowler', 'bin', 'python3'));
  list.push(path.join(MODULE_ROOT, '.venv-prowler', 'bin', 'python'));
  list.push('python3');
  list.push('python');
  return list;
}

function resolvePythonBin() {
  for (const bin of getPythonCandidates()) {
    if (bin.includes(path.sep)) {
      if (fs.existsSync(bin)) return bin;
    } else {
      return bin;
    }
  }
  return 'python3';
}

/**
 * Classifies an EC2 finding into its concrete AWS resource type and ID.
 */
export function classifyEc2Resource(finding) {
  const uid = String(finding.resource_uid || '').trim();
  const title = String(finding.check_title || '');
  const hay = `${uid} ${finding.resource_name || ''} ${title}`;

  // Prefer matching explicit resource_uid first, then check_title
  const matchFirst = (re) => {
    const m1 = uid.match(re);
    if (m1) return m1[1];
    const m2 = hay.match(re);
    return m2 ? m2[1] : '';
  };

  const vol = matchFirst(RE_VOLUME);
  if (vol && (uid.toLowerCase().includes('volume') || RE_VOLUME.test(uid) || /ebs|volume/i.test(title))) {
    return { type: 'volume', id: vol.toLowerCase(), label: 'Volume ID' };
  }
  const sg = matchFirst(RE_SG);
  if (sg && (uid.toLowerCase().includes('security-group') || RE_SG.test(uid) || /security group/i.test(title))) {
    return { type: 'sg', id: sg.toLowerCase(), label: 'Security Group' };
  }
  const eni = matchFirst(RE_ENI);
  if (eni && (uid.toLowerCase().includes('network-interface') || RE_ENI.test(uid) || /network interface|\beni\b/i.test(title))) {
    return { type: 'eni', id: eni.toLowerCase(), label: 'Network Interface' };
  }
  const eipAlloc = matchFirst(RE_EIP_ALLOC);
  if (eipAlloc) {
    return { type: 'eip', id: eipAlloc.toLowerCase(), label: 'Elastic IP' };
  }
  const snap = matchFirst(RE_SNAP);
  if (snap && (uid.toLowerCase().includes('snapshot') || RE_SNAP.test(uid) || /snapshot/i.test(title))) {
    return { type: 'snapshot', id: snap.toLowerCase(), label: 'Snapshot' };
  }
  const ami = matchFirst(RE_AMI);
  if (ami && (uid.toLowerCase().includes('image/') || RE_AMI.test(uid) || /\bami\b|image/i.test(title))) {
    return { type: 'ami', id: ami.toLowerCase(), label: 'AMI' };
  }
  const inst = matchFirst(RE_INSTANCE);
  if (inst && (uid.toLowerCase().includes('instance/') || RE_INSTANCE.test(uid))) {
    return { type: 'instance', id: inst.toLowerCase(), label: 'Instance' };
  }
  if (/elastic ip|\beip\b/i.test(hay)) {
    const ip = uid.match(RE_IPV4) || hay.match(RE_IPV4);
    if (ip) return { type: 'eip', id: ip[1], label: 'Elastic IP' };
  }

  // Secondary fallback checks for plain resource IDs appearing anywhere
  if (vol) return { type: 'volume', id: vol.toLowerCase(), label: 'Volume ID' };
  if (sg) return { type: 'sg', id: sg.toLowerCase(), label: 'Security Group' };
  if (eni) return { type: 'eni', id: eni.toLowerCase(), label: 'Network Interface' };
  if (snap) return { type: 'snapshot', id: snap.toLowerCase(), label: 'Snapshot' };
  if (ami) return { type: 'ami', id: ami.toLowerCase(), label: 'AMI' };
  if (inst) return { type: 'instance', id: inst.toLowerCase(), label: 'Instance' };

  return { type: 'other', id: uid || 'ec2-resource', label: 'Resource' };
}

/**
 * Extracts per-region EC2 resource ID lists from failing EC2 findings.
 */
export function extractEc2ResourceRefs(findings = [], fallbackRegions = []) {
  const byRegion = new Map();
  const ensure = (r) => {
    const region = String(r || '').trim();
    if (!region || region === 'global') return null;
    if (!byRegion.has(region)) {
      byRegion.set(region, {
        region,
        instanceIds: new Set(),
        volumeIds: new Set(),
        sgIds: new Set(),
        eniIds: new Set(),
        eips: new Set(),
        snapshotIds: new Set(),
        amiIds: new Set(),
      });
    }
    return byRegion.get(region);
  };

  for (const f of findings) {
    if (String(f.status || 'FAIL').toUpperCase() !== 'FAIL') continue;
    const svc = String(f.service_name || '').toLowerCase().trim();
    if (svc !== 'ec2' && svc !== 'vpc') continue;
    const ref = classifyEc2Resource(f);
    if (ref.type === 'other' && svc !== 'ec2') continue;
    const bucket = ensure(f.region || fallbackRegions[0]);
    if (!bucket) continue;

    if (ref.type === 'instance') bucket.instanceIds.add(ref.id);
    else if (ref.type === 'volume') bucket.volumeIds.add(ref.id);
    else if (ref.type === 'sg') bucket.sgIds.add(ref.id);
    else if (ref.type === 'eni') bucket.eniIds.add(ref.id);
    else if (ref.type === 'eip') bucket.eips.add(ref.id);
    else if (ref.type === 'snapshot') bucket.snapshotIds.add(ref.id);
    else if (ref.type === 'ami') bucket.amiIds.add(ref.id);
  }

  return Array.from(byRegion.values()).map((b) => ({
    region: b.region,
    instanceIds: Array.from(b.instanceIds),
    volumeIds: Array.from(b.volumeIds),
    sgIds: Array.from(b.sgIds),
    eniIds: Array.from(b.eniIds),
    eips: Array.from(b.eips),
    snapshotIds: Array.from(b.snapshotIds),
    amiIds: Array.from(b.amiIds),
  }));
}

/**
 * Fetches read-only EC2 instance & associated resource inventory using the account's AWS credentials.
 * Never logs or persists credentials, and never throws/blocks report generation on lookup errors.
 */
export async function fetchEc2Inventory(account, regions, findings, batchId = null) {
  const regionRefs = extractEc2ResourceRefs(findings, regions);
  if (regionRefs.length === 0) return null;

  let envObj;
  try {
    envObj = resolveAwsEnv(account);
  } catch (err) {
    if (batchId) {
      appendBatchLog(batchId, `EC2 enrichment skipped (credentials unavailable): Unable to fetch`);
    }
    return { ok: false, error: 'Unable to fetch (credentials unavailable)', regions: {} };
  }

  const { env, roleArn, externalId } = envObj;
  env.PYTHONUNBUFFERED = '1';
  env.AWS_DEFAULT_REGION = regionRefs[0].region || 'us-east-1';
  env.AWS_REGION = env.AWS_DEFAULT_REGION;

  const pythonBin = resolvePythonBin();
  const payload = JSON.stringify({
    regions: regionRefs,
    role_arn: roleArn || '',
    external_id: externalId || '',
    role_session_name: account.role_session_name || 'ProwlerAuditSession',
  });

  if (batchId) {
    appendBatchLog(
      batchId,
      `Gathering read-only EC2 inventory details across ${regionRefs.length} region(s) (${regionRefs.map((r) => r.region).join(', ')})...`
    );
  }

  try {
    const result = await new Promise((resolve) => {
      const child = spawn(pythonBin, [PY_SCRIPT], { env, stdio: ['pipe', 'pipe', 'pipe'] });
      let stdout = '';
      let stderr = '';
      const timer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch {}
        resolve({ ok: false, error: 'Timed out after 120s', regions: {} });
      }, 120000);

      child.stdout.on('data', (chunk) => {
        stdout += chunk.toString('utf8');
      });
      child.stderr.on('data', (chunk) => {
        stderr += chunk.toString('utf8');
      });
      child.on('error', (err) => {
        clearTimeout(timer);
        resolve({ ok: false, error: err.message, regions: {} });
      });
      child.on('close', () => {
        clearTimeout(timer);
        try {
          const parsed = JSON.parse(stdout.trim() || '{}');
          if (!parsed || typeof parsed !== 'object' || !parsed.regions) {
            return resolve({ ok: false, error: 'Invalid EC2 inventory response', regions: {} });
          }
          resolve(parsed);
        } catch {
          resolve({ ok: false, error: stderr ? 'EC2 inventory script failed' : 'Invalid JSON output', regions: {} });
        }
      });

      child.stdin.write(payload);
      child.stdin.end();
    });

    if (batchId) {
      if (result.ok) {
        let instCount = 0;
        let errCount = 0;
        for (const r of Object.values(result.regions || {})) {
          instCount += Object.keys(r.instances || {}).length;
          errCount += (r.errors || []).length;
        }
        appendBatchLog(
          batchId,
          `EC2 inventory gathered: ${instCount} instance(s) indexed across ${Object.keys(result.regions || {}).length} region(s)${errCount > 0 ? ` (${errCount} partial lookup warning(s) marked "Unable to fetch")` : ''}.`
        );
      } else {
        appendBatchLog(batchId, `EC2 inventory lookup incomplete: ${result.error || 'Unable to fetch'} — report will still be generated.`);
      }
    }

    return result;
  } catch {
    if (batchId) {
      appendBatchLog(batchId, 'EC2 inventory lookup skipped: Unable to fetch — report will still be generated.');
    }
    return { ok: false, error: 'Unable to fetch', regions: {} };
  }
}

export function safeParseInventory(raw) {
  if (!raw) return null;
  if (typeof raw === 'object') return raw;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && parsed.regions ? parsed : null;
  } catch {
    return null;
  }
}
