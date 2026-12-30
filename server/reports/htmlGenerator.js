import fs from 'node:fs';
import path from 'node:path';
import { REPORTS_DIR } from '../config.js';
import { SEVERITY_ORDER } from '../constants.js';
import { formatServiceLabel, enrichFinding, extractResourceName } from './knowledgeBase.js';
import { buildEnrichedEc2Model } from './ec2Model.js';

function esc(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function scoreColor(score) {
  return score >= 85 ? 'var(--sec)' : score >= 60 ? 'var(--high)' : 'var(--crit)';
}

function sevBadge(sev) {
  const s = String(sev || 'LOW').toUpperCase();
  if (s === 'CRITICAL') return '<span class="badge badge-crit">CRITICAL</span>';
  if (s === 'HIGH') return '<span class="badge badge-high">HIGH</span>';
  if (s === 'MEDIUM') return '<span class="badge badge-med">MEDIUM</span>';
  return '<span class="badge badge-sec">LOW</span>';
}

const REPORT_CSS = `
    :root { --primary: #0f172a; --accent: #2563eb; --bg: #f8fafc; --card-bg: #ffffff; --border: #e2e8f0; --text: #0f172a; --text-muted: #64748b; --crit: #dc2626; --crit-bg: #fef2f2; --high: #ea580c; --high-bg: #fff7ed; --med: #d97706; --med-bg: #fffbeb; --sec: #16a34a; --sec-bg: #f0fdf4; }
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; }
    .container { max-width: 1240px; margin: 0 auto; }
    .header { background: linear-gradient(135deg, #090d16 0%, #1e1b4b 100%); color: #ffffff; padding: 28px; border-radius: 14px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 14px; }
    .header h1 { margin: 0; font-size: 22px; font-weight: 800; }
    .header p { margin: 6px 0 0; font-size: 13px; color: #cbd5e1; }
    .status-badge { background: rgba(220,38,38,0.2); border: 1px solid #ef4444; color: #fecaca; padding: 6px 14px; border-radius: 9999px; font-size: 11px; font-weight: 800; text-transform: uppercase; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 14px; margin-bottom: 24px; }
    .kpi-card { background: var(--card-bg); border: 1px solid var(--border); border-radius: 10px; padding: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.05); cursor: pointer; transition: transform 0.15s ease; }
    .kpi-card:hover { transform: translateY(-2px); }
    .kpi-label { font-size: 11px; font-weight: 700; text-transform: uppercase; color: var(--text-muted); }
    .kpi-value { font-size: 26px; font-weight: 800; margin: 4px 0; }
    .kpi-desc { font-size: 12px; color: var(--text-muted); }
    .controls-bar { background: var(--card-bg); border: 1px solid var(--border); border-radius: 10px; padding: 12px 16px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; box-shadow: 0 1px 3px rgba(0,0,0,0.05); }
    .filter-group { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
    .search-box { padding: 7px 12px; border: 1px solid var(--border); border-radius: 6px; font-size: 12px; width: 240px; outline: none; }
    .search-box:focus { border-color: var(--accent); }
    select { padding: 7px 10px; border: 1px solid var(--border); border-radius: 6px; font-size: 12px; font-weight: 700; background: #fff; min-width: 190px; }
    table { width: 100%; border-collapse: collapse; background: white; border-radius: 10px; overflow: hidden; border: 1px solid var(--border); margin-bottom: 30px; box-shadow: 0 1px 3px rgba(0,0,0,0.03); }
    th, td { padding: 12px 14px; text-align: left; border-bottom: 1px solid var(--border); border: 1px solid #cbd5e1; vertical-align: top; font-size: 0.82rem; }
    th { background: #f1f5f9; color: #334155; font-size: 0.8rem; text-transform: uppercase; font-weight: 700; border-bottom: 2px solid #94a3b8; }
    tbody tr:nth-child(even) { background: #f8fafc; }
    tbody tr:hover { background: #eef2ff; }
    .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 10px; font-weight: 800; text-transform: uppercase; }
    .badge-crit { background: var(--crit-bg); color: var(--crit); border: 1px solid #fca5a5; }
    .badge-high { background: var(--high-bg); color: var(--high); border: 1px solid #fdba74; }
    .badge-med { background: var(--med-bg); color: var(--med); border: 1px solid #fcd34d; }
    .badge-sec { background: var(--sec-bg); color: var(--sec); border: 1px solid #86efac; }
    .cell-pre { white-space: pre-wrap; font-size: 0.78rem; line-height: 1.45; }
    .sub { color: #64748b; font-size: 0.75rem; }
    .table-wrap { overflow-x: auto; }
`;

/**
 * Computes resource-grouped metrics and service tables for one account's findings.
 * Uses enriched EC2 instance/resource inventory when available without double-counting shared resources.
 */
export function buildAccountReportData(findings = [], ec2Inventory = null) {
  const failures = findings.filter((f) => String(f.status || 'FAIL').toUpperCase() === 'FAIL');
  const ec2Failures = [];
  const otherFailures = [];

  for (const raw of failures) {
    const svc = String(raw.service_name || 'other').toLowerCase().trim();
    if (svc === 'ec2') ec2Failures.push(raw);
    else otherFailures.push(raw);
  }

  const svcMap = new Map(); // service_name -> Map(resourceKey -> resourceObj)
  const regionSet = new Set();
  const openSgResources = new Set();

  for (const raw of failures) {
    const region = String(raw.region || 'global').trim();
    if (region && region !== 'global') regionSet.add(region);
  }

  for (const raw of otherFailures) {
    const svc = String(raw.service_name || 'other').toLowerCase().trim();
    const sev = String(raw.severity || 'LOW').toUpperCase();
    const region = String(raw.region || 'global').trim();

    const uid = String(raw.resource_uid || `${svc}-account`).trim();
    const name = extractResourceName(uid, raw.resource_name);
    const enriched = enrichFinding(raw);

    if (/0\.0\.0\.0\/0|::\/0/i.test(String(raw.check_title || '')) && svc === 'vpc') {
      openSgResources.add(uid);
    }

    if (!svcMap.has(svc)) svcMap.set(svc, new Map());
    const resMap = svcMap.get(svc);
    const resKey = `${uid}__${region}`;
    if (!resMap.has(resKey)) {
      resMap.set(resKey, {
        uid,
        name,
        region,
        service: svc,
        highestSev: sev,
        sevOrder: SEVERITY_ORDER[sev] || 99,
        findings: [],
        recs: new Set(),
        costs: new Set(),
        infras: new Set(),
      });
    }
    const r = resMap.get(resKey);
    if ((SEVERITY_ORDER[sev] || 99) < r.sevOrder) {
      r.highestSev = sev;
      r.sevOrder = SEVERITY_ORDER[sev] || 99;
    }
    const line = `[${sev}] ${uid}: ${raw.check_title}`;
    r.findings.push(line);
    r.recs.add(`• ${enriched.remediation_text}`);
    r.costs.add(enriched.cost_impact);
    r.infras.add(enriched.infra_impact);
  }

  const services = [];
  let totalResources = 0;
  let clearResources = 0;
  let totalC = 0;
  let totalH = 0;
  let totalM = 0;
  let totalL = 0;
  const resourceCountsBySev = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

  // Process EC2 via enriched EC2 model (instances + attached resources + EC2-Others + Unable to fetch)
  if (ec2Failures.length > 0) {
    const ec2Model = buildEnrichedEc2Model(ec2Failures, ec2Inventory);
    for (const sgUid of ec2Model.openSgResources) openSgResources.add(sgUid);

    // Count unique EC2 resources & severities (NO double-counting for shared SGs/volumes!)
    const ec2MainResourceCount = ec2Model.instanceRows.length + ec2Model.unableToFetchRows.length;
    const ec2OthersResourceCount = ec2Model.ec2OthersRows.length;

    for (const [resKey, sev] of ec2Model.resourceSevMap.entries()) {
      totalResources++;
      resourceCountsBySev[sev] = (resourceCountsBySev[sev] || 0) + 1;
      if (sev !== 'CRITICAL' && sev !== 'HIGH') {
        clearResources++;
      }
    }

    totalC += ec2Model.sevTotals.CRITICAL;
    totalH += ec2Model.sevTotals.HIGH;
    totalM += ec2Model.sevTotals.MEDIUM;
    totalL += ec2Model.sevTotals.LOW;

    if (ec2MainResourceCount > 0) {
      services.push({
        key: 'ec2',
        label: 'EC2',
        resources: [...ec2Model.instanceRows, ...ec2Model.unableToFetchRows],
        hasOtherAssocColumn: ec2Model.hasOtherAssocColumn,
        resourceCount: ec2MainResourceCount,
        findingCount: ec2Model.ec2MainFindingCount,
        critical: ec2Model.ec2MainSev.CRITICAL,
        high: ec2Model.ec2MainSev.HIGH,
        medium: ec2Model.ec2MainSev.MEDIUM,
        low: ec2Model.ec2MainSev.LOW,
      });
    }

    if (ec2OthersResourceCount > 0) {
      services.push({
        key: 'ec2-others',
        label: 'EC2-Others',
        resources: ec2Model.ec2OthersRows,
        resourceCount: ec2OthersResourceCount,
        findingCount: ec2Model.ec2OthersFindingCount,
        critical: ec2Model.ec2OthersSev.CRITICAL,
        high: ec2Model.ec2OthersSev.HIGH,
        medium: ec2Model.ec2OthersSev.MEDIUM,
        low: ec2Model.ec2OthersSev.LOW,
      });
    }
  }

  for (const [svcKey, resMap] of svcMap.entries()) {
    const resources = Array.from(resMap.values()).sort((a, b) => a.sevOrder - b.sevOrder || b.findings.length - a.findings.length);
    let c = 0;
    let h = 0;
    let m = 0;
    let l = 0;
    let findingCount = 0;

    for (const r of resources) {
      totalResources++;
      resourceCountsBySev[r.highestSev] = (resourceCountsBySev[r.highestSev] || 0) + 1;
      if (r.highestSev !== 'CRITICAL' && r.highestSev !== 'HIGH') {
        clearResources++;
      }
      for (const fl of r.findings) {
        findingCount++;
        if (fl.startsWith('[CRITICAL]')) c++;
        else if (fl.startsWith('[HIGH]')) h++;
        else if (fl.startsWith('[MEDIUM]')) m++;
        else l++;
      }
    }

    totalC += c;
    totalH += h;
    totalM += m;
    totalL += l;

    services.push({
      key: svcKey,
      label: formatServiceLabel(svcKey),
      resources,
      resourceCount: resources.length,
      findingCount,
      critical: c,
      high: h,
      medium: m,
      low: l,
    });
  }

  services.sort((a, b) => b.critical - a.critical || b.high - a.high || b.findingCount - a.findingCount);
  const grade = totalResources > 0 ? Math.round((clearResources / totalResources) * 100) : 100;

  return {
    services,
    regions: Array.from(regionSet).sort(),
    counts: resourceCountsBySev,
    C: totalC,
    H: totalH,
    M: totalM,
    L: totalL,
    F: failures.length,
    R: totalResources,
    clear: clearResources,
    grade,
    sg: openSgResources.size,
    nsvc: services.length,
  };
}

function renderServiceSummaryTable(data) {
  const rows = data.services
    .map(
      (s) =>
        `<tr><td><strong>${esc(s.label)}</strong></td><td>${s.resourceCount}</td><td>${s.findingCount}</td>` +
        `<td style="color:var(--crit);font-weight:700">${s.critical}</td>` +
        `<td style="color:var(--high);font-weight:700">${s.high}</td>` +
        `<td style="color:var(--med)">${s.medium}</td><td>${s.low}</td></tr>`
    )
    .join('');
  return `<div class="table-wrap"><table><thead><tr><th>Service</th><th>Resources</th><th>Findings</th><th>Critical</th><th>High</th><th>Medium</th><th>Low</th></tr></thead><tbody>${rows || '<tr><td colspan="7">No failing findings detected.</td></tr>'}</tbody></table></div>`;
}

function renderServiceDetailTable(svc) {
  if (svc.key === 'ec2') {
    const showOther = Boolean(svc.hasOtherAssocColumn);
    const rows = svc.resources
      .map((r) => {
        const title = r.isInstanceRow ? r.displayTitle : (r.name || r.uid);
        const sub = r.isInstanceRow
          ? r.displaySubtitle
          : `${r.subNote || 'Unable to fetch'} · ${r.region}`;
        const fCount = r.findingCount ?? (r.findings ? r.findings.length : 0);
        return `<tr class="filterable-item" data-severity="${esc(r.highestSev)}" data-name="${esc((title + ' ' + (r.instanceId || r.uid || '')).toLowerCase())}">
          <td><strong class="entity-name">${esc(title)}</strong><br><small class="sub">${esc(sub)}</small></td>
          <td>${sevBadge(r.highestSev)}<br><small class="sub">${fCount} finding${fCount === 1 ? '' : 's'}</small></td>
          <td><div class="cell-pre">${esc(r.ec2Text || 'No direct findings')}</div></td>
          <td><div class="cell-pre">${esc(r.ebsText || 'No findings')}</div></td>
          <td><div class="cell-pre">${esc(r.sgText || 'No findings')}</div></td>
          ${showOther ? `<td><div class="cell-pre">${esc(r.otherAssocText || 'No findings')}</div></td>` : ''}
          <td><div class="cell-pre">${esc(Array.from(r.recs).join('\n'))}</div></td>
          <td><div class="cell-pre">${esc(Array.from(r.costs).join('\n'))}</div></td>
          <td><div class="cell-pre">${esc(Array.from(r.infras).join('\n'))}</div></td>
        </tr>`;
      })
      .join('');
    return `<div class="table-wrap"><table><thead><tr><th>Instance</th><th>Risk Level</th><th>EC2 Findings</th><th>EBS Findings</th><th>Security Group Findings</th>${showOther ? '<th>Other Associated Findings</th>' : ''}<th>Remediation &amp; Recommendation</th><th>Cost Impact</th><th>Infra Impact</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  if (svc.key === 'ec2-others') {
    const rows = svc.resources
      .map(
        (r) => `<tr class="filterable-item" data-severity="${esc(r.highestSev)}" data-name="${esc((r.name + ' ' + r.uid).toLowerCase())}">
          <td><strong class="entity-name">${esc(r.name || r.uid)}</strong><br><small class="sub">Unassociated to Instance · ${esc(r.region)}</small></td>
          <td>${sevBadge(r.highestSev)}<br><small class="sub">${r.findings.length} finding${r.findings.length === 1 ? '' : 's'}</small></td>
          <td><div class="cell-pre">${esc(r.findings.join('\n'))}</div></td>
          <td><div class="cell-pre">${esc(Array.from(r.recs).join('\n'))}</div></td>
          <td><div class="cell-pre">${esc(Array.from(r.costs).join('\n'))}</div></td>
          <td><div class="cell-pre">${esc(Array.from(r.infras).join('\n'))}</div></td>
        </tr>`
      )
      .join('');
    return `<div class="table-wrap"><table><thead><tr><th>Resource</th><th>Risk Level</th><th>Findings</th><th>Remediation &amp; Recommendation</th><th>Cost Impact</th><th>Infra Impact</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  const rows = svc.resources
    .map(
      (r) => `<tr class="filterable-item" data-severity="${esc(r.highestSev)}" data-name="${esc((r.name + ' ' + r.uid).toLowerCase())}">
        <td><strong class="entity-name">${esc(r.name)}</strong><br><small class="sub">${esc(r.uid)} · ${esc(r.region)}</small></td>
        <td>${sevBadge(r.highestSev)}<br><small class="sub">${r.findings.length} findings</small></td>
        <td><div class="cell-pre">${esc(r.findings.join('\n'))}</div></td>
        <td><div class="cell-pre">${esc(Array.from(r.recs).join('\n'))}</div></td>
        <td><div class="cell-pre">${esc(Array.from(r.costs).join('\n'))}</div></td>
        <td><div class="cell-pre">${esc(Array.from(r.infras).join('\n'))}</div></td>
      </tr>`
    )
    .join('');
  return `<div class="table-wrap"><table><thead><tr><th>Resource</th><th>Risk Level</th><th>Findings</th><th>Remediation &amp; Recommendation</th><th>Cost Impact</th><th>Infra Impact</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

/**
 * Generates the Single-Account HTML report matching the user's attached template:
 * "<CLIENT> — AWS Security Posture & Resource-Based Findings"
 */
export function generateSingleAccountHtml({ scanId, clientName, accountId, accountName, regions, mode, liveInventory, findings, ec2Inventory = null, generatedAt, outputFileName = null }) {
  const data = buildAccountReportData(findings, ec2Inventory);
  const dateStr = String(generatedAt || new Date().toISOString()).slice(0, 10);
  const regionText = (regions && regions.length ? regions : data.regions).join(', ') || 'global';

  const svcOptions = [
    `<option value="tab-summary">Service Summary</option>`,
    ...data.services.map((s, i) => `<option value="tab-${i}" ${i === 0 ? 'selected' : ''}>${esc(s.label)} (${s.resourceCount})</option>`),
  ].join('');

  const svcTabs = [
    `<div id="tab-summary" class="tab-content" style="display:${data.services.length === 0 ? 'block' : 'none'};">${renderServiceSummaryTable(data)}</div>`,
    ...data.services.map(
      (s, i) => `<div id="tab-${i}" class="tab-content" style="display:${i === 0 ? 'block' : 'none'};">${renderServiceDetailTable(s)}</div>`
    ),
  ].join('');

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(clientName)} — ${esc(accountName)} AWS Security Posture &amp; Resource-Based Findings</title>
  <style>${REPORT_CSS}</style>
  <script>
    let currentSeverity = 'ALL';
    function switchTab(id) {
      document.querySelectorAll('.tab-content').forEach(b => b.style.display = 'none');
      const target = document.getElementById(id);
      if (target) target.style.display = 'block';
      filterItems();
    }
    function setSeverityFilter(sev) {
      currentSeverity = sev;
      filterItems();
    }
    function filterItems() {
      const search = (document.getElementById('searchInput') ? document.getElementById('searchInput').value : '').toLowerCase().trim();
      document.querySelectorAll('.filterable-item').forEach(item => {
        const itemSev = item.getAttribute('data-severity') || '';
        const itemName = item.getAttribute('data-name') || '';
        const text = item.innerText.toLowerCase();
        const matchesSev = (currentSeverity === 'ALL') || (itemSev === currentSeverity);
        const matchesSearch = !search || itemName.includes(search) || text.includes(search);
        item.style.display = (matchesSev && matchesSearch) ? '' : 'none';
      });
    }
    function goTab(t) {
      const el = document.getElementById('svcSelect');
      if (el) { el.value = t; switchTab(t); }
    }
    function goSev(s) {
      const el = document.getElementById('sevSelect');
      if (el) { el.value = s; setSeverityFilter(s); }
    }
  </script>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1>${esc(clientName)} — AWS Security Posture &amp; Resource-Based Findings</h1>
        <p>AWS Account: ${esc(accountId)} (${esc(accountName)}) | Region(s): ${esc(regionText)} | Source: ${esc(mode)}${liveInventory ? ' · Read-only live inventory validated' : ''} | Generated: ${esc(dateStr)}</p>
      </div>
      <div class="status-badge">Executive Security Report</div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card" onclick="goTab('tab-summary')" style="border-top:4px solid ${scoreColor(data.grade)};">
        <div class="kpi-label">Overall Security Score</div>
        <div class="kpi-value" style="color:${scoreColor(data.grade)};">${data.grade}%</div>
        <div class="kpi-desc">${data.clear} of ${data.R} resources clear of High/Critical</div>
      </div>
      <div class="kpi-card" onclick="goSev('CRITICAL')" style="border-top:4px solid var(--crit);">
        <div class="kpi-label">Critical Findings</div>
        <div class="kpi-value" style="color:var(--crit);">${data.C.toLocaleString()}</div>
        <div class="kpi-desc">Open SGs, plaintext secrets, root MFA (Click to filter)</div>
      </div>
      <div class="kpi-card" onclick="goSev('HIGH')" style="border-top:4px solid var(--high);">
        <div class="kpi-label">High Findings</div>
        <div class="kpi-value" style="color:var(--high);">${data.H.toLocaleString()}</div>
        <div class="kpi-desc">IAM admin/escalation, patching, IMDSv2, GuardDuty</div>
      </div>
      <div class="kpi-card" onclick="goTab('${data.services.findIndex((s) => s.key === 'ec2') >= 0 ? `tab-${data.services.findIndex((s) => s.key === 'ec2')}` : 'tab-summary'}')" style="border-top:4px solid var(--med);">
        <div class="kpi-label">Network Exposure</div>
        <div class="kpi-value" style="color:var(--med);">${data.sg} Res</div>
        <div class="kpi-desc">Resources with internet-open ingress rules</div>
      </div>
      <div class="kpi-card" style="border-top:4px solid var(--sec);">
        <div class="kpi-label">Coverage</div>
        <div class="kpi-value" style="color:var(--sec);">${data.F.toLocaleString()}</div>
        <div class="kpi-desc">Findings · ${data.nsvc} services · ${(regions && regions.length ? regions.length : data.regions.length) || 1} region(s)</div>
      </div>
    </div>

    <div class="controls-bar">
      <div class="filter-group">
        <label class="kpi-label">Service</label>
        <select id="svcSelect" onchange="switchTab(this.value)">${svcOptions}</select>
        <label class="kpi-label" style="margin-left:10px;">Severity</label>
        <select id="sevSelect" onchange="setSeverityFilter(this.value)">
          <option value="ALL">All</option>
          <option value="CRITICAL">Critical (${data.counts.CRITICAL || 0})</option>
          <option value="HIGH">High (${data.counts.HIGH || 0})</option>
          <option value="MEDIUM">Medium (${data.counts.MEDIUM || 0})</option>
          <option value="LOW">Low (${data.counts.LOW || 0})</option>
        </select>
      </div>
      <div class="filter-group">
        <input type="text" id="searchInput" class="search-box" placeholder="Search resource, ID or finding..." onkeyup="filterItems()" />
      </div>
    </div>

    ${svcTabs}
    <p class="sub" style="text-align:center;">Severity counts in filters are per resource (highest severity of that resource). Cost Impact shows direction only; Infra Impact lists what changes on the system.</p>
  </div>
</body>
</html>`;

  const safeClient = String(clientName || 'client').replace(/[^a-z0-9_-]/gi, '_');
  const safeAcc = String(accountName || accountId || 'account').replace(/[^a-z0-9_-]/gi, '_');
  const fileName = outputFileName || `${safeClient}_${safeAcc}_${accountId}_${scanId}.html`;
  const filePath = path.join(REPORTS_DIR, fileName);
  fs.writeFileSync(filePath, html, 'utf8');
  return { fileName, filePath, data };
}

/**
 * Generates the Consolidated Multi-Account HTML Report per client,
 * matching the downloaded "Multi-Account Security Report.html" template exactly!
 */
export function generateMultiAccountHtml({ clientId, clientName, accountsWithScans, generatedAt }) {
  const dateStr = String(generatedAt || new Date().toISOString()).slice(0, 10);
  const meta = {};
  const overviewRows = [];
  const accountTabBlocks = [];

  let orgClear = 0;
  let orgR = 0;
  let orgC = 0;
  let orgH = 0;
  let orgF = 0;
  let orgSg = 0;

  accountsWithScans.forEach((entry, idx) => {
    const key = String(idx);
    const data = buildAccountReportData(entry.findings || [], entry.ec2Inventory || null);
    const svcPairs = [[`a${idx}-sum`, 'Service Summary']];

    accountTabBlocks.push(
      `<div id="a${idx}-sum" class="tab-content" data-acc="${idx}" style="display:none;">${renderServiceSummaryTable(data)}</div>`
    );

    data.services.forEach((svc, sIdx) => {
      const tabId = `a${idx}-t${sIdx}`;
      svcPairs.push([tabId, `${svc.label} (${svc.resourceCount})`]);
      accountTabBlocks.push(
        `<div id="${tabId}" class="tab-content" data-acc="${idx}" style="display:none;">${renderServiceDetailTable(svc)}</div>`
      );
    });

    const isLive = Boolean(entry.liveInventory);
    meta[key] = {
      name: entry.accountName,
      id: entry.accountId,
      svc: svcPairs,
      counts: data.counts,
      C: data.C,
      H: data.H,
      F: data.F,
      R: data.R,
      clear: data.clear,
      grade: data.grade,
      sg: data.sg,
      live: isLive,
      nsvc: data.nsvc,
    };

    orgClear += data.clear;
    orgR += data.R;
    orgC += data.C;
    orgH += data.H;
    orgF += data.F;
    orgSg += data.sg;

    overviewRows.push({
      sortC: data.C,
      sortH: data.H,
      html: `<tr class="filterable-item" data-severity="${data.C > 0 ? 'CRITICAL' : data.H > 0 ? 'HIGH' : 'MEDIUM'}" data-name="${esc((entry.accountName + ' ' + entry.accountId).toLowerCase())}">
        <td><strong>${esc(entry.accountName)} (${esc(entry.accountId)})</strong></td>
        <td style="font-weight:700;color:${scoreColor(data.grade)}">${data.grade}%</td>
        <td>${data.R}</td>
        <td>${data.F.toLocaleString()}</td>
        <td style="color:var(--crit);font-weight:700">${data.C}</td>
        <td style="color:var(--high);font-weight:700">${data.H}</td>
        <td style="color:var(--med)">${data.M}</td>
        <td>${data.L}</td>
        <td>${isLive ? 'Yes' : 'No'}</td>
      </tr>`,
    });
  });

  overviewRows.sort((a, b) => b.sortC - a.sortC || b.sortH - a.sortH);

  const org = {
    grade: orgR > 0 ? Math.round((orgClear / orgR) * 100) : 100,
    clear: orgClear,
    R: orgR,
    C: orgC,
    H: orgH,
    F: orgF,
    sg: orgSg,
    n: accountsWithScans.length,
  };

  const accOptions = [
    `<option value="all">All Accounts (Overview)</option>`,
    ...accountsWithScans.map((e, idx) => `<option value="${idx}">${esc(e.accountName)} (${esc(e.accountId)})</option>`),
  ].join('');

  // Safely escape JSON embedded inside <script>
  const metaJson = JSON.stringify(meta).replace(/</g, '\\u003c');
  const orgJson = JSON.stringify(org).replace(/</g, '\\u003c');

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(clientName)} - Multi-Account AWS Security Posture</title>
  <style>${REPORT_CSS}</style>
  <script>
    const META = ${metaJson};
    const ORG = ${orgJson};
    let curAcc = 'all', curTab = 'org-sum', curSev = 'ALL';
    function col(g) { return g >= 85 ? 'var(--sec)' : (g >= 60 ? 'var(--high)' : 'var(--crit)'); }
    function setKpis() {
      const m = curAcc === 'all' ? ORG : META[curAcc];
      const ks = document.getElementById('k-score');
      ks.innerText = m.grade + '%';
      ks.style.color = col(m.grade);
      document.getElementById('k-score-d').innerText = m.clear + ' of ' + m.R + ' resources clear of High/Critical';
      document.getElementById('k-crit').innerText = m.C.toLocaleString();
      document.getElementById('k-high').innerText = m.H.toLocaleString();
      document.getElementById('k-cov').innerText = m.F.toLocaleString();
      document.getElementById('k-cov-d').innerText = curAcc === 'all' ? (m.n + ' accounts · findings') : (m.nsvc + ' service views' + (m.live ? ' · live inventory ✔' : ' · findings only'));
      document.getElementById('k-net').innerText = m.sg + ' Res';
      document.getElementById('hdr-acc').innerText = curAcc === 'all' ? 'All accounts (' + m.n + ')' : m.name + ' (' + m.id + ')';
    }
    function fillSvc() {
      const s = document.getElementById('svcSelect');
      s.innerHTML = '';
      if (curAcc === 'all') {
        s.add(new Option('Account Overview', 'org-sum'));
        s.disabled = true;
      } else {
        s.disabled = false;
        META[curAcc].svc.forEach(o => s.add(new Option(o[1], o[0])));
        s.value = META[curAcc].svc.length > 1 ? META[curAcc].svc[1][0] : META[curAcc].svc[0][0];
      }
      const v = document.getElementById('sevSelect');
      const c = curAcc === 'all' ? null : META[curAcc].counts;
      v.innerHTML = '';
      v.add(new Option('All', 'ALL'));
      ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].forEach(x => v.add(new Option(x.charAt(0) + x.slice(1).toLowerCase() + (c ? ' (' + (c[x] || 0) + ')' : ''), x)));
      v.value = curSev;
    }
    function switchAccount(a) { curAcc = a; fillSvc(); setKpis(); switchTab(document.getElementById('svcSelect').value); }
    function switchTab(id) { curTab = id; document.querySelectorAll('.tab-content').forEach(b => b.style.display = 'none'); const t = document.getElementById(id); if (t) t.style.display = 'block'; filterItems(); }
    function setSeverityFilter(s) { curSev = s; filterItems(); }
    function filterItems() {
      const q = (document.getElementById('searchInput').value || '').toLowerCase().trim();
      const t = document.getElementById(curTab);
      if (!t) return;
      t.querySelectorAll('.filterable-item').forEach(r => {
        const sv = r.getAttribute('data-severity');
        const ok = (curSev === 'ALL' || sv === curSev);
        const okq = !q || r.innerText.toLowerCase().includes(q);
        r.style.display = (ok && okq) ? '' : 'none';
      });
    }
    function goSev(s) { document.getElementById('sevSelect').value = s; setSeverityFilter(s); }
    function goTab(which) {
      if (curAcc === 'all') return;
      const svc = META[curAcc].svc;
      const o = which === 'sum' ? svc[0] : (svc.find(x => x[1].startsWith('EC2 (')) || svc[0]);
      document.getElementById('svcSelect').value = o[0];
      switchTab(o[0]);
    }
    window.addEventListener('DOMContentLoaded', () => { fillSvc(); setKpis(); });
  </script>
</head>
<body>
  <div class="container">
    <div class="header">
      <div>
        <h1>${esc(clientName)} — Multi-Account AWS Security Posture &amp; Resource-Based Findings</h1>
        <p><span id="hdr-acc">All accounts</span> | Security assessment findings consolidated across client AWS accounts (read-only) | Generated: ${esc(dateStr)}</p>
      </div>
      <div class="status-badge">Executive Security Report</div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card" onclick="goTab('sum')" style="border-top:4px solid var(--high);">
        <div class="kpi-label">Overall Security Score</div>
        <div class="kpi-value" id="k-score">–</div>
        <div class="kpi-desc" id="k-score-d"></div>
      </div>
      <div class="kpi-card" onclick="goSev('CRITICAL')" style="border-top:4px solid var(--crit);">
        <div class="kpi-label">Critical Findings</div>
        <div class="kpi-value" id="k-crit" style="color:var(--crit);">–</div>
        <div class="kpi-desc">Click to filter (per account)</div>
      </div>
      <div class="kpi-card" onclick="goSev('HIGH')" style="border-top:4px solid var(--high);">
        <div class="kpi-label">High Findings</div>
        <div class="kpi-value" id="k-high" style="color:var(--high);">–</div>
        <div class="kpi-desc">Click to filter (per account)</div>
      </div>
      <div class="kpi-card" onclick="goTab('ec2')" style="border-top:4px solid var(--med);">
        <div class="kpi-label">Network Exposure</div>
        <div class="kpi-value" id="k-net" style="color:var(--med);">–</div>
        <div class="kpi-desc">Resources with internet-open SG ports</div>
      </div>
      <div class="kpi-card" style="border-top:4px solid var(--sec);">
        <div class="kpi-label">Coverage</div>
        <div class="kpi-value" id="k-cov" style="color:var(--sec);">–</div>
        <div class="kpi-desc" id="k-cov-d"></div>
      </div>
    </div>

    <div class="controls-bar">
      <div class="filter-group">
        <label class="kpi-label">Account Name</label>
        <select id="accSelect" onchange="switchAccount(this.value)">${accOptions}</select>
        <label class="kpi-label" style="margin-left:10px;">Service</label>
        <select id="svcSelect" onchange="switchTab(this.value)"></select>
        <label class="kpi-label" style="margin-left:10px;">Severity</label>
        <select id="sevSelect" onchange="setSeverityFilter(this.value)"></select>
      </div>
      <div class="filter-group">
        <input type="text" id="searchInput" class="search-box" placeholder="Search resource, ID or finding..." onkeyup="filterItems()" />
      </div>
    </div>

    <div id="org-sum" class="tab-content" data-acc="all" style="display:block;">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Account</th>
              <th>Score</th>
              <th>Resources</th>
              <th>Findings</th>
              <th>Critical</th>
              <th>High</th>
              <th>Medium</th>
              <th>Low</th>
              <th>Live inventory</th>
            </tr>
          </thead>
          <tbody>
            ${overviewRows.map((r) => r.html).join('') || '<tr><td colspan="9">No completed scans for this client yet.</td></tr>'}
          </tbody>
        </table>
      </div>
    </div>

    ${accountTabBlocks.join('\n')}
    <p class="sub" style="text-align:center;">Severity counts in the filter are per resource (highest severity of that resource). Cost Impact shows direction only; Infra Impact lists what changes on the system. "Live inventory: No" = EC2 → EBS → SG linking not verified against the account.</p>
  </div>
</body>
</html>`;

  const safeClient = String(clientName || 'client').replace(/[^a-z0-9_-]/gi, '_');
  const fileName = `${safeClient}_Multi-Account_Security_Report_${clientId}.html`;
  const filePath = path.join(REPORTS_DIR, fileName);
  fs.writeFileSync(filePath, html, 'utf8');
  return { fileName, filePath, org };
}
