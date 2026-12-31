import { enrichFinding, extractResourceName } from './knowledgeBase.js';

/**
 * RFC-4180-compatible delimiter-aware CSV line parser supporting quoted commas & escaped quotes.
 */
function parseDelimitedText(rawText, delimiter) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;

  const text = rawText.replace(/^\uFEFF/, '');
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === delimiter) {
      row.push(field);
      field = '';
    } else if (ch === '\r' && next === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
      i++;
    } else if (ch === '\n' || ch === '\r') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

function detectDelimiter(firstLine) {
  const candidates = [';', ',', '\t', '|'];
  let best = ';';
  let bestCount = -1;
  for (const d of candidates) {
    const count = (firstLine.match(new RegExp(`\\${d}`, 'g')) || []).length;
    if (count > bestCount) {
      bestCount = count;
      best = d;
    }
  }
  return best;
}

/**
 * Parses a Prowler CSV buffer into normalized failing findings.
 * Matches the user's attached Python script behavior (auto delimiter, strip BOM/spaces, STATUS === 'FAIL').
 */
export function parseProwlerCsv(buffer) {
  let text = buffer.toString('utf8');
  if (text.includes('\ufffd')) {
    text = buffer.toString('latin1');
  }
  const firstLine = (text.split(/\r?\n/)[0] || '').replace(/^\uFEFF/, '');
  if (!firstLine.trim()) {
    throw new Error('CSV file is empty');
  }

  const delimiter = detectDelimiter(firstLine);
  const rows = parseDelimitedText(text, delimiter);
  if (rows.length < 2) {
    throw new Error('CSV file must include a header row and at least one finding row');
  }

  const headers = rows[0].map((h) => String(h || '').trim().replace(/^\uFEFF/, '').toUpperCase());
  const statusIdx = headers.indexOf('STATUS');
  if (statusIdx === -1) {
    throw new Error(`'STATUS' column not found. Available columns: ${headers.slice(0, 12).join(', ')}`);
  }

  const getCol = (names) => {
    for (const n of names) {
      const idx = headers.indexOf(n);
      if (idx !== -1) return idx;
    }
    return -1;
  };

  const idxService = getCol(['SERVICE_NAME', 'SERVICE']);
  const idxTitle = getCol(['CHECK_TITLE', 'TITLE', 'CHECK_ID']);
  const idxSeverity = getCol(['SEVERITY']);
  const idxResourceUid = getCol(['RESOURCE_UID', 'RESOURCE_ID', 'RESOURCE_ARN']);
  const idxResourceName = getCol(['RESOURCE_NAME']);
  const idxRegion = getCol(['REGION']);
  const idxRisk = getCol(['RISK', 'DESCRIPTION', 'STATUS_EXTENDED']);
  const idxRemediation = getCol(['REMEDIATION_RECOMMENDATION_TEXT', 'REMEDIATION_TEXT', 'REMEDIATION']);
  const idxAccountUid = getCol(['ACCOUNT_UID', 'ACCOUNT_ID']);

  const findings = [];
  let passedCount = 0;
  let detectedAccountId = '';
  const regionSet = new Set();

  for (let i = 1; i < rows.length; i++) {
    const r = rows[i];
    if (!r || r.every((c) => !String(c || '').trim())) continue;
    const status = String(r[statusIdx] || '').trim().toUpperCase();
    if (status === 'PASS') {
      passedCount++;
      continue;
    }
    if (status !== 'FAIL') continue;

    if (!detectedAccountId && idxAccountUid !== -1 && r[idxAccountUid]) {
      detectedAccountId = String(r[idxAccountUid]).trim();
    }

    const sevRaw = idxSeverity !== -1 ? String(r[idxSeverity] || 'MEDIUM').trim().toUpperCase() : 'MEDIUM';
    const severity = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(sevRaw) ? sevRaw : 'LOW';
    const service_name = idxService !== -1 && r[idxService] ? String(r[idxService]).trim().toLowerCase() : 'other';
    const check_title = idxTitle !== -1 && r[idxTitle] ? String(r[idxTitle]).trim() : 'Untitled Shellkode Security Audit Check';
    const resource_uid = idxResourceUid !== -1 && r[idxResourceUid] ? String(r[idxResourceUid]).trim() : '';
    const resource_name = extractResourceName(resource_uid, idxResourceName !== -1 ? String(r[idxResourceName] || '').trim() : '');
    const region = idxRegion !== -1 && r[idxRegion] ? String(r[idxRegion]).trim() : 'global';
    const risk = idxRisk !== -1 && r[idxRisk] ? String(r[idxRisk]).trim() : '';
    const rawRem = idxRemediation !== -1 && r[idxRemediation] ? String(r[idxRemediation]).trim() : '';

    if (region && region !== 'global') regionSet.add(region);

    const enriched = enrichFinding({
      service_name,
      check_title,
      resource_uid,
      remediation_text: rawRem,
    });

    findings.push({
      service_name,
      check_title,
      severity,
      status: 'FAIL',
      resource_uid,
      resource_name,
      region,
      risk,
      remediation_text: enriched.remediation_text,
      cost_impact: enriched.cost_impact,
      infra_impact: enriched.infra_impact,
    });
  }

  return {
    findings,
    passedCount,
    detectedAccountId,
    regions: Array.from(regionSet),
  };
}
