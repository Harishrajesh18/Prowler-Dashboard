import { SEVERITY_ORDER } from '../constants.js';
import { enrichFinding, extractResourceName } from './knowledgeBase.js';
import { classifyEc2Resource, safeParseInventory } from '../services/ec2Enricher.js';

function higherSev(currentSev, candidateSev) {
  const cur = SEVERITY_ORDER[currentSev] || 99;
  const nxt = SEVERITY_ORDER[candidateSev] || 99;
  return nxt < cur ? candidateSev : currentSev;
}

function getInventoryMapForType(regionData, type) {
  if (!regionData) return null;
  if (type === 'volume') return regionData.volumes || {};
  if (type === 'sg') return regionData.securityGroups || {};
  if (type === 'eni') return regionData.networkInterfaces || {};
  if (type === 'eip') return regionData.elasticIps || {};
  if (type === 'snapshot') return regionData.snapshots || {};
  if (type === 'ami') return regionData.amis || {};
  return null;
}

function groupLinesByResource(entries, headingLabel) {
  const byId = new Map();
  for (const e of entries) {
    if (!byId.has(e.resourceId)) byId.set(e.resourceId, []);
    byId.get(e.resourceId).push(e.line);
  }
  const blocks = [];
  for (const [resId, lines] of byId.entries()) {
    const label = headingLabel || entries.find((x) => x.resourceId === resId)?.label || 'Resource';
    blocks.push(`${label}: ${resId}\n${lines.join('\n')}`);
  }
  return blocks.join('\n\n');
}

/**
 * Formats an EC2 instance row's display title & subtitle per specification:
 * - Name tag present   -> name, subtitle: "<instanceId> · <region>"
 * - Lookup OK, no Name -> instanceId, subtitle: "(No Name Tag) · <region>"
 * - Lookup failed      -> instanceId, subtitle: "Unable to fetch · <region>"
 */
export function formatInstanceDisplay(row) {
  if (row.lookupStatus === 'OK' && row.hasNameTag && row.instanceName) {
    return {
      title: row.instanceName,
      subtitle: `${row.instanceId} · ${row.region}`,
      subtitleTag: '',
    };
  }
  if (row.lookupStatus === 'OK') {
    return {
      title: row.instanceId,
      subtitle: `(No Name Tag) · ${row.region}`,
      subtitleTag: '(No Name Tag)',
    };
  }
  return {
    title: row.instanceId,
    subtitle: `Unable to fetch · ${row.region}`,
    subtitleTag: 'Unable to fetch',
  };
}

/**
 * Builds the enriched EC2 Instance rows + EC2-Others unassociated rows + unresolved rows.
 *
 * IMPORTANT:
 * - Shared resources (e.g. an SG or volume attached to multiple instances) are rendered
 *   on EVERY matching instance row, but `totals` counts every finding EXACTLY ONCE.
 * - Resources whose lookup failed are marked "Unable to fetch" and NEVER treated as unassociated.
 * - Verified unassociated resources are separated into `ec2OthersRows` ("Unassociated to Instance").
 */
export function buildEnrichedEc2Model(ec2Findings = [], rawInventory = null) {
  const inventory = safeParseInventory(rawInventory);
  const instanceRowsMap = new Map(); // `${instanceId}__${region}` -> row
  const ec2OthersMap = new Map(); // `${resourceId}__${region}` -> row
  const unableToFetchMap = new Map(); // `${resourceId}__${region}` -> row

  const uniqueFindingCount = ec2Findings.length;
  const sevTotals = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  const resourceSevMap = new Map(); // unique resource key -> highest severity (no double-counting!)
  const openSgResources = new Set();

  const ensureInstanceRow = (instanceId, region) => {
    const key = `${instanceId}__${region}`;
    if (!instanceRowsMap.has(key)) {
      const regionData = inventory?.regions?.[region] || null;
      const instMeta = regionData?.instances?.[instanceId] || null;
      instanceRowsMap.set(key, {
        key,
        instanceId,
        region,
        instanceName: instMeta?.name || '',
        hasNameTag: Boolean(instMeta?.hasNameTag && instMeta?.name),
        lookupStatus: instMeta ? instMeta.lookupStatus || 'UNABLE_TO_FETCH' : 'UNABLE_TO_FETCH',
        highestSev: 'LOW',
        directFindingCount: 0,
        uniqueFindingRefs: new Set(),
        ec2Lines: [],
        ebsEntries: [],
        sgEntries: [],
        otherAssocEntries: [],
        recs: new Set(),
        costs: new Set(),
        infras: new Set(),
        isInstanceRow: true,
      });
    }
    return instanceRowsMap.get(key);
  };

  const ensureStandaloneRow = (map, resourceId, region, label, subNote, status) => {
    const key = `${resourceId}__${region}`;
    if (!map.has(key)) {
      map.set(key, {
        key,
        uid: resourceId,
        name: resourceId,
        region,
        label,
        subNote,
        status,
        highestSev: 'LOW',
        findings: [],
        recs: new Set(),
        costs: new Set(),
        infras: new Set(),
        isInstanceRow: false,
      });
    }
    return map.get(key);
  };

  ec2Findings.forEach((raw, idx) => {
    const sev = String(raw.severity || 'LOW').toUpperCase();
    const region = String(raw.region || 'global').trim();
    const uid = String(raw.resource_uid || 'ec2-resource').trim();
    const ref = classifyEc2Resource(raw);
    const enriched = enrichFinding(raw);
    const line = `[${sev}] ${ref.id || uid}: ${raw.check_title}`;
    const findingId = `f_${idx}`;

    if (sevTotals[sev] !== undefined) sevTotals[sev]++;
    else sevTotals.LOW++;

    const uniqueResKey = `${ref.type}:${ref.id}__${region}`;
    resourceSevMap.set(uniqueResKey, higherSev(resourceSevMap.get(uniqueResKey) || 'LOW', sev));

    if (/0\.0\.0\.0\/0|::\/0/i.test(String(raw.check_title || ''))) {
      openSgResources.add(uid);
    }

    // 1. Direct EC2 Instance finding
    if (ref.type === 'instance') {
      const row = ensureInstanceRow(ref.id, region);
      row.highestSev = higherSev(row.highestSev, sev);
      row.directFindingCount++;
      row.uniqueFindingRefs.add(findingId);
      row.ec2Lines.push(line);
      row.recs.add(`• ${enriched.remediation_text}`);
      row.costs.add(enriched.cost_impact);
      row.infras.add(enriched.infra_impact);
      return;
    }

    // 2. Associated EC2 resource types (Volume, SG, ENI, EIP, Snapshot, AMI)
    const isAssocType = ['volume', 'sg', 'eni', 'eip', 'snapshot', 'ami'].includes(ref.type);
    if (isAssocType) {
      const regionData = inventory?.regions?.[region] || null;
      const typeMap = getInventoryMapForType(regionData, ref.type);
      const meta = typeMap?.[ref.id] || null;

      if (meta?.status === 'ASSOCIATED' && Array.isArray(meta.instanceIds) && meta.instanceIds.length > 0) {
        // Show on EVERY attached instance row (findings counted only once via sevTotals/resourceSevMap)
        for (const iid of meta.instanceIds) {
          const row = ensureInstanceRow(iid, region);
          row.highestSev = higherSev(row.highestSev, sev);
          row.uniqueFindingRefs.add(findingId);
          const entry = { resourceId: ref.id, label: ref.label, line };
          if (ref.type === 'volume') row.ebsEntries.push(entry);
          else if (ref.type === 'sg') row.sgEntries.push(entry);
          else row.otherAssocEntries.push(entry);
          row.recs.add(`• ${enriched.remediation_text}`);
          row.costs.add(enriched.cost_impact);
          row.infras.add(enriched.infra_impact);
        }
        return;
      }

      if (meta?.status === 'UNASSOCIATED') {
        // Verified unassociated -> place under EC2-Others with "Unassociated to Instance"
        const otherRow = ensureStandaloneRow(
          ec2OthersMap,
          ref.id,
          region,
          ref.label,
          'Unassociated to Instance',
          'UNASSOCIATED'
        );
        otherRow.highestSev = higherSev(otherRow.highestSev, sev);
        otherRow.findings.push(line);
        otherRow.recs.add(`• ${enriched.remediation_text}`);
        otherRow.costs.add(enriched.cost_impact);
        otherRow.infras.add(enriched.infra_impact);
        return;
      }

      // Lookup failed, deleted, or inventory unavailable -> keep under EC2 with "Unable to fetch"
      // NEVER treat as unassociated!
      const unkRow = ensureStandaloneRow(
        unableToFetchMap,
        ref.id,
        region,
        ref.label,
        'Unable to fetch',
        'UNABLE_TO_FETCH'
      );
      unkRow.highestSev = higherSev(unkRow.highestSev, sev);
      unkRow.findings.push(line);
      unkRow.refType = ref.type;
      unkRow.recs.add(`• ${enriched.remediation_text}`);
      unkRow.costs.add(enriched.cost_impact);
      unkRow.infras.add(enriched.infra_impact);
      return;
    }

    // 3. Non-specific/account-level EC2 findings (cannot map to a single instance ID)
    const fallbackName = extractResourceName(uid, raw.resource_name);
    const otherRow = ensureStandaloneRow(
      unableToFetchMap,
      fallbackName,
      region,
      ref.label || 'Resource',
      inventory?.ok ? 'Unable to fetch' : 'Unable to fetch',
      'UNABLE_TO_FETCH'
    );
    otherRow.uid = uid;
    otherRow.highestSev = higherSev(otherRow.highestSev, sev);
    otherRow.findings.push(line);
    otherRow.refType = 'other';
    otherRow.recs.add(`• ${enriched.remediation_text}`);
    otherRow.costs.add(enriched.cost_impact);
    otherRow.infras.add(enriched.infra_impact);
  });

  // Finalize instance rows
  const instanceRows = Array.from(instanceRowsMap.values())
    .map((r) => {
      const display = formatInstanceDisplay(r);
      return {
        ...r,
        displayTitle: display.title,
        displaySubtitle: display.subtitle,
        subtitleTag: display.subtitleTag,
        findingCount: r.uniqueFindingRefs.size,
        ec2Text: r.ec2Lines.length > 0 ? r.ec2Lines.join('\n') : 'No direct findings',
        ebsText: groupLinesByResource(r.ebsEntries, 'Volume ID') || 'No findings',
        sgText: groupLinesByResource(r.sgEntries, 'Security Group') || 'No findings',
        otherAssocText: groupLinesByResource(r.otherAssocEntries) || 'No findings',
        hasOtherAssoc: r.otherAssocEntries.length > 0,
        sevOrder: SEVERITY_ORDER[r.highestSev] || 99,
      };
    })
    .sort((a, b) => a.sevOrder - b.sevOrder || b.findingCount - a.findingCount || a.displayTitle.localeCompare(b.displayTitle));

  // Finalize EC2 unresolved ("Unable to fetch") rows
  const unableToFetchRows = Array.from(unableToFetchMap.values())
    .map((r) => ({
      ...r,
      findingCount: r.findings.length,
      ec2Text: r.refType === 'volume' || r.refType === 'sg' || r.refType === 'eni' || r.refType === 'eip' || r.refType === 'snapshot' || r.refType === 'ami'
        ? 'No direct findings'
        : r.findings.join('\n'),
      ebsText: r.refType === 'volume' ? `${r.label}: ${r.uid}\n${r.findings.join('\n')}` : 'No findings',
      sgText: r.refType === 'sg' ? `${r.label}: ${r.uid}\n${r.findings.join('\n')}` : 'No findings',
      otherAssocText: ['eni', 'eip', 'snapshot', 'ami'].includes(r.refType)
        ? `${r.label}: ${r.uid}\n${r.findings.join('\n')}`
        : 'No findings',
      hasOtherAssoc: ['eni', 'eip', 'snapshot', 'ami'].includes(r.refType),
      sevOrder: SEVERITY_ORDER[r.highestSev] || 99,
    }))
    .sort((a, b) => a.sevOrder - b.sevOrder || b.findingCount - a.findingCount);

  // Finalize EC2-Others rows (verified unassociated only)
  const ec2OthersRows = Array.from(ec2OthersMap.values())
    .map((r) => ({
      ...r,
      findingCount: r.findings.length,
      sevOrder: SEVERITY_ORDER[r.highestSev] || 99,
    }))
    .sort((a, b) => a.sevOrder - b.sevOrder || b.findingCount - a.findingCount);

  // Compute unique EC2 vs EC2-Others finding splits (NO double-counting!)
  const ec2OthersFindingCount = ec2OthersRows.reduce((sum, r) => sum + r.findingCount, 0);
  const ec2OthersSev = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const r of ec2OthersRows) {
    for (const fl of r.findings) {
      if (fl.startsWith('[CRITICAL]')) ec2OthersSev.CRITICAL++;
      else if (fl.startsWith('[HIGH]')) ec2OthersSev.HIGH++;
      else if (fl.startsWith('[MEDIUM]')) ec2OthersSev.MEDIUM++;
      else ec2OthersSev.LOW++;
    }
  }
  const ec2MainSev = {
    CRITICAL: Math.max(0, sevTotals.CRITICAL - ec2OthersSev.CRITICAL),
    HIGH: Math.max(0, sevTotals.HIGH - ec2OthersSev.HIGH),
    MEDIUM: Math.max(0, sevTotals.MEDIUM - ec2OthersSev.MEDIUM),
    LOW: Math.max(0, sevTotals.LOW - ec2OthersSev.LOW),
  };

  return {
    instanceRows,
    unableToFetchRows,
    ec2OthersRows,
    hasOtherAssocColumn:
      instanceRows.some((r) => r.hasOtherAssoc) || unableToFetchRows.some((r) => r.hasOtherAssoc),
    uniqueFindingCount,
    ec2MainFindingCount: Math.max(0, uniqueFindingCount - ec2OthersFindingCount),
    ec2OthersFindingCount,
    sevTotals,
    ec2MainSev,
    ec2OthersSev,
    resourceSevMap,
    openSgResources,
    ec2OthersResourceKeys: new Set(ec2OthersRows.map((r) => r.key)),
  };
}
