// Framework pages: control rows, status words and references.
//
// New reports carry framework_<NAME>.controls (docs/dev-agents.md,
// "framework_<NAME> in api-full.json"). Older reports have only the
// `details` rows with HTML in them; controlsOf() reads those too.

import { decodeHtml } from './htmlDecoder';

// Control status, as in details[2] and controls[].status.
export const CONTROL_STATUS = {
  1: { label: 'Compliant', type: 'success' },
  '-1': { label: 'Need attention', type: 'error' },
  0: { label: 'Not assessed', type: 'stopped' }
};
export const controlStatus = (s) => CONTROL_STATUS[s] || CONTROL_STATUS[0];

export const NOT_ASSESSED_HELP =
  'No check in this scan maps to this control, or no mapped check could run. ' +
  'Review it by hand.';

// controls[].checks[].status: base frameworks use fail/pass/notRun,
// WAFS2027 adds its own outcomes.
const CHECK_STATUS = {
  fail: { label: 'Failed', type: 'error' },
  pass: { label: 'Passed', type: 'success' },
  notRun: { label: 'Not run', type: 'stopped' },
  notEvaluated: { label: 'Informational only', type: 'info' },
  unreadable: { label: 'Unable to evaluate', type: 'warning' },
  suppressed: { label: 'Failed, suppressed', type: 'stopped' },
  evidence: { label: 'Resource count', type: 'info' }
};
export const checkStatus = (s) => CHECK_STATUS[s] || CHECK_STATUS.notRun;

// Compliance rate thresholds, one set for badges, bars and words.
export const complianceLevel = (pct) => {
  if (pct === null || pct === undefined) return { type: 'stopped', label: 'Not assessed' };
  if (pct >= 80) return { type: 'success', label: 'Good' };
  if (pct >= 50) return { type: 'warning', label: 'Fair' };
  return { type: 'error', label: 'Poor' };
};

/**
 * Framework code as the frameworks/ folder spells it (RMiT, WAFS2027, CIS),
 * found from a URL name in any case ("rmit"). metadata.shortname is longer
 * ("BNM RMiT", "CIS AWS"), so it is not used here.
 */
export const frameworkLabel = (data, name) => {
  const want = String(name || '').replace(/^framework_/, '').toLowerCase();
  const key = Object.keys(data || {}).find(k => k.startsWith('framework_') && k.slice(10).toLowerCase() === want);
  return key ? key.slice(10) : String(name || '').replace(/^framework_/, '');
};

// Same rules as frameworks/Framework.py splitControlId.
export const splitControlId = (category = '', section = '') => {
  let [sid, ...rest] = section.split(' - ');
  let title = rest.join(' - ');
  if (!rest.length) {
    const i = section.indexOf(' ');
    sid = i < 0 ? section : section.slice(0, i);
    title = i < 0 ? '' : section.slice(i + 1);
  }
  sid = sid.trim();
  title = title.trim();
  if (category.endsWith('.')) return { id: category + sid, title };
  if (/^(BP)?\d+$/.test(sid)) return { id: `${category}-${sid}`, title };
  return { id: sid, title };
};

const isWebUrl = (url) => /^https?:\/\//i.test(url || '');

// <a ... href='URL'>TEXT</a> as utils/Tools.htmlLink writes it.
export const parseReferenceHtml = (html) => {
  const out = [];
  if (!html) return out;
  const re = /<a\b[^>]*\bhref=(['"])(.*?)\1[^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const url = decodeHtml(m[2]).trim();
    const title = decodeHtml(m[3]).replace(/<[^>]*>/g, '').trim();
    out.push({ title: title || url, url });
  }
  return out;
};

// One entry per URL (trailing slash ignored), web links only.
export const tidyReferences = (refs = []) => {
  const seen = new Set();
  const out = [];
  for (const r of refs) {
    if (!r || !isWebUrl(r.url)) continue;
    const key = r.url.replace(/\/+$/, '').toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ title: (r.title || '').trim() || r.url, url: r.url });
  }
  return out;
};

const GENERIC_TITLES = new Set(['aws docs', 'docs', 'documentation', 'guide', 'link', 'reference', 'read more', 'here']);

// "docs.aws.amazon.com", plus the page name when the title says nothing ("AWS Docs").
export const referenceSource = ({ title, url }) => {
  let u;
  try {
    u = new URL(url);
  } catch {
    return '';
  }
  const host = u.hostname.replace(/^www\./, '');
  if (!GENERIC_TITLES.has((title || '').trim().toLowerCase())) return host;
  const page = decodeURIComponent(u.pathname.split('/').filter(Boolean).pop() || '')
    .replace(/\.html?$/, '');
  const anchor = u.hash ? ` #${u.hash.slice(1)}` : '';
  return page ? `${host} › ${page}${anchor}` : host;
};

// Legacy description HTML: one entry per <dt>, as frameworks/Framework.py
// formatCheckAndLinks builds it. Kept only for reports without `controls`.
const parseLegacyChecks = (html) => {
  const items = [];
  if (!html) return items;
  const dtRegex = /<dt\s+class='text-(danger|success)'>\s*<i\s+class='fas fa-(?:times|check)'><\/i>\s*\[([^\]]+)\](.*?)<\/dt>([\s\S]*?)(?=<dt |<\/dl>|$)/gi;
  let match;
  while ((match = dtRegex.exec(html)) !== null) {
    const resources = [];
    const liRegex = /<li>(.*?)<\/li>/gi;
    let li;
    while ((li = liRegex.exec(match[4] || '')) !== null) {
      const rm = li[1].match(/^<b>\[(.*?)\]<\/b>([\s\S]*)$/i);
      resources.push(rm
        ? { region: decodeHtml(rm[1]), names: decodeHtml(rm[2]) }
        : { region: null, names: decodeHtml(li[1]) });
    }
    items.push({
      service: '',
      check: decodeHtml(match[2]),
      status: match[1] === 'success' ? 'pass' : 'fail',
      label: decodeHtml((match[3] || '').replace(/<\/?i>/gi, '').replace(/^\s*-\s*/, '').trim()),
      resources
    });
  }
  return items;
};

/**
 * Rows for the framework table, from `controls` when present, else from `details`.
 * @returns {Array<{key, id, title, category, status, checks, references, legacyHtml}>}
 */
export const controlsOf = (fw) => {
  if (!fw) return [];
  if (Array.isArray(fw.controls)) {
    return fw.controls.map((c, i) => ({
      key: i,
      id: c.id || '',
      title: c.title || '',
      category: c.category || '',
      status: c.status,
      checks: Array.isArray(c.checks) ? c.checks : [],
      references: tidyReferences(c.references),
      legacyHtml: null
    }));
  }
  const rows = Array.isArray(fw.details) ? fw.details : [];
  return rows.map((row, i) => {
    const category = row[0] || '';
    const { id, title } = splitControlId(category, row[1] || '');
    const checks = parseLegacyChecks(row[3] || '');
    return {
      key: i,
      id,
      title,
      category,
      status: row[2],
      checks,
      references: tidyReferences(parseReferenceHtml(row[4] || '')),
      // Nothing parsed (e.g. emptyCheckDefaultMsg or a WA Tool <h4>): show it as text.
      legacyHtml: checks.length === 0 ? (row[3] || '') : null
    };
  });
};

// "CloudTrail.1 - Ensure CloudTrail is enabled", or the id alone.
export const controlLabel = (c) => (c.title ? `${c.id} - ${c.title}` : c.id);
