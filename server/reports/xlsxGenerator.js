import ExcelJS from 'exceljs';
import path from 'node:path';
import { REPORTS_DIR } from '../config.js';
import { SEVERITY_ORDER } from '../constants.js';
import { buildEnrichedEc2Model } from './ec2Model.js';

const SEVERITY_STYLES = {
  CRITICAL: { argbBg: 'FFFF0000', argbFont: 'FFFFFFFF' }, // Red with white text (exact match)
  HIGH: { argbBg: 'FFFFA500', argbFont: 'FF000000' },     // Orange
  MEDIUM: { argbBg: 'FFFFFF00', argbFont: 'FF000000' },   // Yellow
  LOW: { argbBg: 'FFADD8E6', argbFont: 'FF000000' },      // Light Blue
};

const THIN_BORDER = {
  top: { style: 'thin' },
  left: { style: 'thin' },
  bottom: { style: 'thin' },
  right: { style: 'thin' },
};

function sanitizeSheetName(raw, usedNames) {
  let clean = String(raw || 'other')
    .replace(/[:\\/?*[\]]/g, '_')
    .trim()
    .slice(0, 31);
  if (!clean) clean = 'Sheet';
  let candidate = clean;
  let counter = 1;
  while (usedNames.has(candidate.toLowerCase())) {
    const suffix = `_${counter++}`;
    candidate = `${clean.slice(0, 31 - suffix.length)}${suffix}`;
  }
  usedNames.add(candidate.toLowerCase());
  return candidate;
}

/**
 * Generates an XLSX report matching the user's attached Python script:
 * - 'Summary' sheet: deduplicated SERVICE_NAME, CHECK_TITLE, SEVERITY, RISK, REMEDIATION_RECOMMENDATION_TEXT
 *   globally sorted by severity (CRITICAL -> HIGH -> MEDIUM -> LOW) then SERVICE_NAME, with color-coded severity cells.
 * - Individual sheets per SERVICE_NAME (max 31 chars): CHECK_TITLE, SEVERITY, RESOURCE_UID, RISK, REMEDIATION_RECOMMENDATION_TEXT, REGION.
 */
export async function generateXlsxReport({ scanId, accountId, accountName, clientName, findings, ec2Inventory = null }) {
  const workbook = new ExcelJS.Workbook();
  workbook.creator = 'Shellkode Security Audit';
  workbook.created = new Date();

  const failures = (findings || []).filter((f) => String(f.status || 'FAIL').toUpperCase() === 'FAIL');
  const ec2Failures = failures.filter((f) => String(f.service_name || '').toLowerCase().trim() === 'ec2');
  const ec2Model = ec2Failures.length > 0 ? buildEnrichedEc2Model(ec2Failures, ec2Inventory) : null;

  // Prepare Summary (deduplicated & globally sorted by severity then SERVICE_NAME)
  const seen = new Set();
  const summaryRows = [];
  for (const f of failures) {
    const sev = String(f.severity || '').toUpperCase();
    const key = [
      String(f.service_name || ''),
      String(f.check_title || ''),
      sev,
      String(f.risk || ''),
      String(f.remediation_text || ''),
    ].join('|||');
    if (seen.has(key)) continue;
    seen.add(key);
    summaryRows.push({
      SERVICE_NAME: String(f.service_name || ''),
      CHECK_TITLE: String(f.check_title || ''),
      SEVERITY: sev,
      RISK: String(f.risk || ''),
      REMEDIATION_RECOMMENDATION_TEXT: String(f.remediation_text || ''),
    });
  }

  summaryRows.sort((a, b) => {
    const oa = SEVERITY_ORDER[a.SEVERITY] || 99;
    const ob = SEVERITY_ORDER[b.SEVERITY] || 99;
    if (oa !== ob) return oa - ob;
    return a.SERVICE_NAME.localeCompare(b.SERVICE_NAME);
  });

  const usedSheetNames = new Set(['summary']);
  const summarySheet = workbook.addWorksheet('Summary');
  const summaryHeaders = ['SERVICE_NAME', 'CHECK_TITLE', 'SEVERITY', 'RISK', 'REMEDIATION_RECOMMENDATION_TEXT'];

  const headerRow = summarySheet.addRow(summaryHeaders);
  headerRow.eachCell((cell) => {
    cell.font = { bold: true };
    cell.border = THIN_BORDER;
    cell.alignment = { wrapText: true, vertical: 'top' };
  });

  for (const row of summaryRows) {
    const r = summarySheet.addRow([
      row.SERVICE_NAME,
      row.CHECK_TITLE,
      row.SEVERITY,
      row.RISK,
      row.REMEDIATION_RECOMMENDATION_TEXT,
    ]);
    r.eachCell((cell, colNumber) => {
      cell.border = THIN_BORDER;
      cell.alignment = { wrapText: true, vertical: 'top' };
      if (colNumber === 3 && SEVERITY_STYLES[row.SEVERITY]) {
        const st = SEVERITY_STYLES[row.SEVERITY];
        cell.fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: st.argbBg } };
        cell.font = { color: { argb: st.argbFont } };
      }
    });
  }

  summaryHeaders.forEach((_, idx) => {
    summarySheet.getColumn(idx + 1).width = 40;
  });

  // Group by SERVICE_NAME for individual sheets
  const groups = new Map();
  for (const f of failures) {
    const svc = String(f.service_name || 'other');
    if (!groups.has(svc)) groups.set(svc, []);
    groups.get(svc).push(f);
  }

  const sortedServices = Array.from(groups.keys()).sort((a, b) => a.localeCompare(b));
  const detailHeaders = ['CHECK_TITLE', 'SEVERITY', 'RESOURCE_UID', 'RISK', 'REMEDIATION_RECOMMENDATION_TEXT', 'REGION'];

  for (const serviceName of sortedServices) {
    if (serviceName.toLowerCase() === 'ec2' && ec2Model) {
      const sheetName = sanitizeSheetName('ec2', usedSheetNames);
      const ws = workbook.addWorksheet(sheetName);
      const ec2Headers = [
        'INSTANCE',
        'INSTANCE_ID / NOTE',
        'SEVERITY',
        'EC2_FINDINGS',
        'EBS_FINDINGS',
        'SECURITY_GROUP_FINDINGS',
        'OTHER_ASSOCIATED_FINDINGS',
        'REMEDIATION_RECOMMENDATION_TEXT',
        'REGION',
      ];
      const hdr = ws.addRow(ec2Headers);
      hdr.eachCell((cell) => {
        cell.font = { bold: true };
        cell.border = THIN_BORDER;
        cell.alignment = { wrapText: true, vertical: 'top' };
      });

      for (const r of [...ec2Model.instanceRows, ...ec2Model.unableToFetchRows]) {
        const title = r.isInstanceRow ? r.displayTitle : (r.name || r.uid);
        const sub = r.isInstanceRow
          ? r.displaySubtitle
          : `${r.subNote || 'Unable to fetch'} · ${r.region}`;
        const row = ws.addRow([
          title,
          sub,
          r.highestSev,
          r.ec2Text || 'No direct findings',
          r.ebsText || 'No findings',
          r.sgText || 'No findings',
          r.otherAssocText || 'No findings',
          Array.from(r.recs).join('\n'),
          r.region,
        ]);
        row.eachCell((cell, colNumber) => {
          cell.border = THIN_BORDER;
          cell.alignment = { wrapText: true, vertical: 'top' };
          if (colNumber === 3 && SEVERITY_STYLES[r.highestSev]) {
            const st = SEVERITY_STYLES[r.highestSev];
            cell.fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: st.argbBg } };
            cell.font = { color: { argb: st.argbFont } };
          }
        });
      }

      ec2Headers.forEach((_, idx) => {
        ws.getColumn(idx + 1).width = idx === 8 ? 16 : 36;
      });

      if (ec2Model.ec2OthersRows.length > 0) {
        const othersSheetName = sanitizeSheetName('EC2-Others', usedSheetNames);
        const ows = workbook.addWorksheet(othersSheetName);
        const othersHeaders = ['RESOURCE', 'ASSOCIATION_STATUS', 'SEVERITY', 'FINDINGS', 'REMEDIATION_RECOMMENDATION_TEXT', 'REGION'];
        const ohdr = ows.addRow(othersHeaders);
        ohdr.eachCell((cell) => {
          cell.font = { bold: true };
          cell.border = THIN_BORDER;
          cell.alignment = { wrapText: true, vertical: 'top' };
        });

        for (const r of ec2Model.ec2OthersRows) {
          const row = ows.addRow([
            r.name || r.uid,
            'Unassociated to Instance',
            r.highestSev,
            r.findings.join('\n'),
            Array.from(r.recs).join('\n'),
            r.region,
          ]);
          row.eachCell((cell, colNumber) => {
            cell.border = THIN_BORDER;
            cell.alignment = { wrapText: true, vertical: 'top' };
            if (colNumber === 3 && SEVERITY_STYLES[r.highestSev]) {
              const st = SEVERITY_STYLES[r.highestSev];
              cell.fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: st.argbBg } };
              cell.font = { color: { argb: st.argbFont } };
            }
          });
        }

        othersHeaders.forEach((_, idx) => {
          ows.getColumn(idx + 1).width = idx === 5 ? 16 : 36;
        });
      }
      continue;
    }

    const sheetName = sanitizeSheetName(serviceName, usedSheetNames);
    const ws = workbook.addWorksheet(sheetName);
    const hdr = ws.addRow(detailHeaders);
    hdr.eachCell((cell) => {
      cell.font = { bold: true };
      cell.border = THIN_BORDER;
      cell.alignment = { wrapText: true, vertical: 'top' };
    });

    const items = groups.get(serviceName).slice().sort((a, b) => {
      const oa = SEVERITY_ORDER[String(a.severity || '').toUpperCase()] || 99;
      const ob = SEVERITY_ORDER[String(b.severity || '').toUpperCase()] || 99;
      return oa - ob;
    });

    for (const item of items) {
      const sev = String(item.severity || '').toUpperCase();
      const row = ws.addRow([
        String(item.check_title || ''),
        sev,
        String(item.resource_uid || ''),
        String(item.risk || ''),
        String(item.remediation_text || ''),
        String(item.region || ''),
      ]);
      row.eachCell((cell, colNumber) => {
        cell.border = THIN_BORDER;
        cell.alignment = { wrapText: true, vertical: 'top' };
        if (colNumber === 2 && SEVERITY_STYLES[sev]) {
          const st = SEVERITY_STYLES[sev];
          cell.fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: st.argbBg } };
          cell.font = { color: { argb: st.argbFont } };
        }
      });
    }

    detailHeaders.forEach((_, idx) => {
      ws.getColumn(idx + 1).width = 40;
    });
  }

  const safeClient = String(clientName || 'client').replace(/[^a-z0-9_-]/gi, '_');
  const safeAcc = String(accountName || accountId || 'account').replace(/[^a-z0-9_-]/gi, '_');
  const fileName = `${safeClient}_${safeAcc}_${accountId}_${scanId}.xlsx`;
  const filePath = path.join(REPORTS_DIR, fileName);
  await workbook.xlsx.writeFile(filePath);
  return { fileName, filePath };
}
