/* InfraScan PDF Report Generator
 * Generates a standalone, beautifully formatted HTML document in a popup window
 * and triggers window.print() so the user can save it as PDF.
 */
function buildPdfDocument(results, summary, metadata, gradeReport) {
    const esc = (t) => t == null ? '' : String(t)
        .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');

    // Render as plain text with line breaks (no CDN dependencies)
    const parseMarkdown = (t) => {
        if (!t) return '';
        const s = esc(String(t));
        return s.replace(/\n/g, '<br>');
    };

    // ── Meta ──────────────────────────────────────────────────────────────────
    const repoName  = esc(metadata?.repository_name || metadata?.repository_url || '—');
    const repoUrl   = esc(metadata?.repository_url  || '');
    const branch    = esc(metadata?.branch           || 'default');
    const scanDate  = esc(metadata?.scan_timestamp   || new Date().toLocaleString());
    const resources = esc(metadata?.resource_count   || '—');
    const scannerLabel = {
        comprehensive: 'Comprehensive (Cost + Security + Containers)',
        regex:         'Fast — Cost Optimization Only',
        checkov:       'Security — IaC Security Only',
        containers:    'Containers — Container Vulnerabilities Only',
    }[summary?.scanner_used] || esc(summary?.scanner_used || '—');

    // Detect container scanner from findings
    const containerScannerName =
        results.some(r => r.scanner === 'grype')        ? 'Grype' :
        results.some(r => r.scanner === 'docker-scout') ? 'Docker Scout' : null;

    // ── Split findings ────────────────────────────────────────────────────────
    const costResults      = results.filter(r => r.scanner === 'regex');
    const iacResults       = results.filter(r => r.scanner === 'checkov');
    const containerResults = results.filter(r => r.scanner === 'grype' || r.scanner === 'docker-scout');

    // Group by rule_id, deduplicated
    function groupByRule(arr) {
        const map = {};
        arr.forEach(f => {
            const k = f.rule_id || f.rule_name;
            if (!map[k]) map[k] = [];
            if (!map[k].some(e => e.file === f.file && e.line === f.line && e.match_content === f.match_content))
                map[k].push(f);
        });
        const order = {Critical:0,High:1,Medium:2,Low:3,Info:4};
        return Object.entries(map).sort(([,a],[,b]) =>
            (order[a[0].severity]||9) - (order[b[0].severity]||9));
    }

    const costGroups = groupByRule(costResults);
    const iacGroups  = groupByRule(iacResults);

    // Container: group by image
    const imageMap = {};
    containerResults.forEach(f => {
        const img = f.image || 'Unknown Image';
        if (!imageMap[img]) imageMap[img] = [];
        imageMap[img].push(f);
    });

    // ── Helpers ───────────────────────────────────────────────────────────────
    // Colours: InfraScan Cloud's light theme (web/src/index.css), as in the HTML report's style.css.
    const SEV_FG = {Critical:'#b4232b',High:'#a34a06',Medium:'#765700',Low:'#1d5db8',Info:'#4f5968'};
    const SEV_BG = {Critical:'#fdecec',High:'#fef1e6',Medium:'#fdf6dc',Low:'#eaf2fe',Info:'#f0f2f5'};
    const SEV_BD = {Critical:'#f3bfc2',High:'#f6cba8',Medium:'#ebd891',Low:'#bcd4f7',Info:'#cbd2db'};
    const sevBadge = (s) =>
        `<span style="display:inline-block;padding:1px 6px;border:1px solid ${SEV_BD[s]||'#cbd2db'};border-radius:4px;font-size:0.66rem;font-weight:600;letter-spacing:.04em;white-space:nowrap;background:${SEV_BG[s]||'#f0f2f5'};color:${SEV_FG[s]||'#4f5968'};">${esc(String(s || 'Info').toUpperCase())}</span>`;
    const sevCount = (s, n) =>
        `<span style="display:inline-block;padding:0 6px;margin:2px 4px 0 0;border:1px solid ${SEV_BD[s]};border-radius:4px;font-size:0.66rem;font-weight:600;white-space:nowrap;background:${SEV_BG[s]};color:${SEV_FG[s]};">${n} ${s.toLowerCase()}</span>`;

    const GRADE_COLOR = {A:'#0e7a45',B:'#4d7c0f',C:'#8a6500',D:'#b45309',F:'#b4232b'};
    const gc = (l) => GRADE_COLOR[l] || '#5f6977';

    const trunc = (t, n=120) => t ? (t.length > n ? t.substring(0,n)+'…' : t) : '';

    // ── Grade cards ───────────────────────────────────────────────────────────
    // Cloud's GradeBox: the letter outlined in its grade's colour, with the name and counts beside it.
    function gradeCard(label, g) {
        if (!g) return '';
        const sb = g.severity_breakdown || {};
        const c = gc(g.letter);
        return `<div style="flex:1;min-width:150px;display:flex;gap:10px;align-items:flex-start;border:1px solid #e1e5ea;border-radius:10px;padding:10px 12px;">
            <div style="flex-shrink:0;width:44px;height:44px;display:flex;align-items:center;justify-content:center;border:2px solid ${c};border-radius:9px;color:${c};font-size:1.6rem;font-weight:700;line-height:1;">${esc(g.letter)}</div>
            <div style="min-width:0;">
                <div style="font-weight:600;">${label}</div>
                <div style="font-size:0.72rem;color:#5f6977;">${g.percentage}% · ${g.violations} issues</div>
                <div>
                    ${sb.critical>0 ? sevCount('Critical', sb.critical) : ''}
                    ${sb.high>0     ? sevCount('High', sb.high) : ''}
                    ${sb.medium>0   ? sevCount('Medium', sb.medium) : ''}
                    ${sb.low>0      ? sevCount('Low', sb.low) : ''}
                </div>
            </div>
        </div>`;
    }

    const gradesSection = gradeReport ? `
<section class="section">
  <h2 class="section-title">Grades</h2>
  <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:14px;">
    ${gradeCard('Overall',      gradeReport.overall)}
    ${gradeCard('Cost',         gradeReport.cost)}
    ${gradeCard('IaC security', gradeReport.security)}
    ${gradeCard('Containers',   gradeReport.container)}
    ${gradeCard('Dependencies', gradeReport.dependencies)}
  </div>
  ${(gradeReport.analysis?.recommendations?.length > 0) ? `
  <div class="infobox">
    <div class="infobox-title">Recommendations</div>
    <ul style="margin:6px 0 0 0;padding-left:18px;">
      ${gradeReport.analysis.recommendations.map(r=>`<li style="margin-bottom:3px;">${esc(r)}</li>`).join('')}
    </ul>
  </div>` : ''}
</section>` : '';

    // ── Cost table ────────────────────────────────────────────────────────────
    const TH = (txt, w='') =>
        `<th style="text-align:left;padding:7px 8px;font-weight:700;${w?'width:'+w+';':''}">${txt}</th>`;

    // Build a lookup: rule_id+file+line -> computed cost data from savings_estimate
    const perFindingLookup = {};
    (gradeReport?.metrics?.savings_estimate?.per_finding || []).forEach(pf => {
        const key = `${pf.rule_id}::${pf.file}::${pf.line}`;
        perFindingLookup[key] = pf;
    });

    // For a rule group, return the best computed saving string across all occurrences,
    // or fall back to the static estimated_savings text.
    function computedSavingStr(ruleId, findings, staticFallback) {
        let totalLow = 0, totalHigh = 0, hasData = false;
        findings.forEach(f => {
            const pf = perFindingLookup[`${ruleId}::${f.file}::${f.line}`];
            if (pf && (pf.saving_high > 0 || pf.before_usd > 0)) {
                totalLow  += pf.saving_low  || 0;
                totalHigh += pf.saving_high || 0;
                hasData = true;
            }
        });
        if (!hasData) return esc(staticFallback || '—');
        const fmtN = n => (n > 0 && n < 1) ? '<$1' : `$${Math.round(n).toLocaleString('en-US')}`;
        return totalLow === totalHigh
            ? `${fmtN(totalHigh)}/mo`
            : `${fmtN(totalLow)}–${fmtN(totalHigh)}/mo`;
    }

    function costTable() {
        if (costGroups.length === 0) return showIaC() || containerScannerName ? `
<section class="section">
  <h2 class="section-title">Cost Optimization</h2>
  <div class="empty-box">No cost issues found.</div>
</section>` : '';

        const rows = costGroups.map(([,findings],i) => {
            const f = findings[0];
            const bg = i%2 ? '#f7f8fa' : '#ffffff';
            const files = findings.slice(0,3).map(fi =>
                `<div class="cell-small" title="${esc(fi.file)}">${esc(trunc(fi.file,50))}${fi.line?':'+fi.line:''}</div>`).join('')
                + (findings.length>3 ? `<div class="cell-small muted">+${findings.length-3} more…</div>` : '');
            const savingDisplay = computedSavingStr(f.rule_id, findings, f.estimated_savings);
            return `<tr style="background:${bg};">
              <td class="td"><div class="rule-name">${esc(f.rule_name)}</div><div class="cell-small muted">${esc(f.description || '')}</div></td>
              <td class="td" style="text-align:center;">${sevBadge(f.severity)}</td>
              <td class="td" style="text-align:center;font-weight:700;">${findings.length}</td>
              <td class="td"><span style="font-weight:700;color:#0e7a45;">${savingDisplay}</span></td>
              <td class="td"><div class="cell-small">${esc(f.remediation || '')}</div>${files}</td>
            </tr>`;
        }).join('');

        return `<section class="section">
  <h2 class="section-title">Cost Optimization — ${costGroups.length} rules, ${costResults.length} occurrences</h2>
  <table class="data-table" style="--hdr:#f0f2f5;--hdr-bdr:#e1e5ea;--hdr-fg:#4f5968;">
    <thead><tr style="background:var(--hdr);border-bottom:2px solid var(--hdr-bdr);">
      ${TH('Rule / Description','30%')}${TH('Severity','9%')}${TH('Files','6%')}${TH('Savings','12%')}${TH('Fix & Locations')}
    </tr></thead>
    <tbody>${rows}</tbody>
  </table>
</section>`;
    }

    // ── IaC Security table ────────────────────────────────────────────────────
    function showIaC() { return iacResults.length > 0 || summary?.scanner_used === 'checkov' || summary?.scanner_used === 'comprehensive'; }

    function iacTable() {
        if (!showIaC() && iacGroups.length === 0) return '';
        if (iacGroups.length === 0) return `
<section class="section">
  <h2 class="section-title">IaC Security</h2>
  <div class="empty-box">No IaC security issues found.</div>
</section>`;

        const rows = iacGroups.map(([ruleId,findings],i) => {
            const f = findings[0];
            const bg = i%2 ? '#f7f8fa' : '#ffffff';
            const resources = findings.slice(0,4).map(fi => {
                const res = fi.match_content?.startsWith('Resource: ')
                    ? fi.match_content.replace('Resource: ','')
                    : `${fi.file}${fi.line?':'+fi.line:''}`;
                return `<div class="cell-small">${esc(trunc(res,60))}</div>`;
            }).join('') + (findings.length>4?`<div class="cell-small muted">+${findings.length-4} more…</div>`:'');
            return `<tr style="background:${bg};">
              <td class="td" style="font-family:'IBM Plex Mono',ui-monospace,monospace;font-size:0.72rem;white-space:normal;overflow-wrap:anywhere;word-break:break-word;">${esc(ruleId)}</td>
              <td class="td"><div class="rule-name">${esc(f.rule_name)}</div><div class="cell-small muted">${esc(f.description || '')}</div></td>
              <td class="td" style="text-align:center;">${sevBadge(f.severity)}</td>
              <td class="td" style="text-align:center;font-weight:700;">${findings.length}</td>
              <td class="td">${resources}</td>
              <td class="td"><div class="cell-small">${esc(f.remediation || '')}</div></td>
            </tr>`;
        }).join('');

        return `<section class="section">
  <h2 class="section-title">IaC Security — ${iacGroups.length} checks, ${iacResults.length} occurrences</h2>
  <table class="data-table" style="--hdr:#f0f2f5;--hdr-bdr:#e1e5ea;--hdr-fg:#4f5968;">
    <thead><tr style="background:var(--hdr);border-bottom:2px solid var(--hdr-bdr);">
      ${TH('Check ID','10%')}${TH('Check Name','24%')}${TH('Severity','9%')}${TH('Hits','5%')}${TH('Resources','22%')}${TH('Fix')}
    </tr></thead>
    <tbody>${rows}</tbody>
  </table>
</section>`;
    }

    // ── Container Security table ──────────────────────────────────────────────
    function containerTable() {
        if (!containerScannerName && containerResults.length === 0) return '';
        if (containerResults.length === 0) return `
<section class="section">
  <h2 class="section-title">Container Security</h2>
  <div class="empty-box">No container vulnerabilities found.</div>
</section>`;

        const sortedImages = Object.entries(imageMap).sort((a,b) => {
            const val = {Critical:4,High:3,Medium:2,Low:1,Info:0};
            const worstOf = arr => Math.max(...arr.map(f=>val[f.severity]||0));
            return worstOf(b[1]) - worstOf(a[1]);
        });

        const rows = sortedImages.flatMap(([image, vulns],imgIdx) => {
            // Worst severity first; within a severity, highest EPSS (exploit probability) first
            const epssOf = f => typeof f.epss_score === 'number' ? f.epss_score : -1;
            const ordered = [...vulns].sort((a,b)=>{
                const v={Critical:4,High:3,Medium:2,Low:1,Info:0};
                return ((v[b.severity]||0)-(v[a.severity]||0)) || (epssOf(b)-epssOf(a));
            });
            const imgBg = '#f0f2f5';
            const imgRow = `<tr>
              <td class="td img-cell" colspan="5" style="background:${imgBg};font-weight:600;color:#16191f;padding:8px 10px;font-family:'IBM Plex Mono',ui-monospace,monospace;">
                ${esc(image)}
                <span style="font-weight:400;color:#5f6977;font-size:0.75rem;margin-left:8px;">${vulns.length} vulnerabilities</span>
                ${containerScannerName ? `<span style="font-weight:400;color:#5f6977;font-size:0.72rem;margin-left:6px;">via ${esc(containerScannerName)}</span>` : ''}
              </td>
            </tr>`;
            const cveRows = ordered.map(v => {
                const hasRichDesc = v.description && (v.description.includes('**') || v.description.includes('##') || v.description.includes('`'));
                return `<tr>
              <td class="td" style="font-family:'IBM Plex Mono',ui-monospace,monospace;font-size:0.72rem;white-space:normal;overflow-wrap:anywhere;word-break:break-word;">${esc(v.rule_id||'—')}</td>
              <td class="td"><div class="rule-name">${esc(v.package)}</div><div class="cell-small muted">v${esc(v.package_version)}</div></td>
              <td class="td" style="text-align:center;">${sevBadge(v.severity)}${typeof v.epss_score === 'number' ? `<div class="cell-small" style="margin-top:3px;white-space:nowrap;${v.epss_score >= 0.1 ? 'color:#b4232b;font-weight:700;' : 'color:#5f6977;'}" title="EPSS: probability of exploitation in the next 30 days">EPSS ${(v.epss_score*100) >= 99.95 && v.epss_score < 1 ? '>99.9' : (v.epss_score*100) >= 1 ? (v.epss_score*100).toFixed(1) : (v.epss_score*100).toFixed(2)}%</div>` : ''}</td>
              <td class="td" style="font-size:0.72rem;">${v.fix_version && v.fix_version!=='N/A' ? `<span style="color:#0e7a45;font-weight:700;">→ ${esc(v.fix_version)}</span>` : '<span class="muted">No fix yet</span>'}</td>
              <td class="td"><div class="markdown-desc" style="font-size:0.75rem;line-height:1.5;">${parseMarkdown(v.description || v.full_description || '')}</div></td>
            </tr>`;
            }).join('');
            return [imgRow, cveRows];
        }).join('');

        return `<section class="section">
  <h2 class="section-title">Container Security — ${containerResults.length} vulnerabilities in ${Object.keys(imageMap).length} image(s)${containerScannerName ? ` · Scanner: <span style="font-weight:600;">${esc(containerScannerName)}</span>` : ''}</h2>
  <table class="data-table" style="--hdr:#f0f2f5;--hdr-bdr:#e1e5ea;--hdr-fg:#4f5968;">
    <thead><tr style="background:var(--hdr);border-bottom:2px solid var(--hdr-bdr);">
      ${TH('CVE / ID','12%')}${TH('Package','16%')}${TH('Severity / EPSS','10%')}${TH('Fix Version','11%')}${TH('Description')}
    </tr></thead>
    <tbody>${rows}</tbody>
  </table>
</section>`;
    }

    // ── Assemble full document ────────────────────────────────────────────────
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>InfraScan Report — ${repoName}</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: 'IBM Plex Sans', system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
    font-size: 12px;
    color: #16191f;
    background: #ffffff;
    padding: 28px 32px;
    line-height: 1.5;
  }
  @page { size: A4 portrait; margin: 12mm 10mm 16mm 10mm; }
  @media print {
    body { padding: 0; }
    .no-print { display: none !important; }
    section { page-break-inside: avoid; }
    tr { page-break-inside: avoid; }
  }

  /* ── Header ── */
  .pdf-header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    border-bottom: 2px solid #0052cc;
    padding-bottom: 14px;
    margin-bottom: 20px;
  }
  .pdf-header > div { min-width: 0; }
  .pdf-logo-block { display: flex; align-items: center; gap: 12px; }
  .pdf-logo-name {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 1.3rem;
    font-weight: 700;
    letter-spacing: -0.01em;
  }
  .pdf-badge {
    padding: 1px 6px;
    border-radius: 4px;
    background: rgba(0, 82, 204, 0.09);
    color: #0052cc;
    font-size: 0.62rem;
    font-weight: 600;
    letter-spacing: 0;
  }
  .pdf-logo-tag {
    font-size: 0.7rem;
    color: #5f6977;
    font-weight: 500;
    letter-spacing: 0.05em;
    text-transform: uppercase;
  }
  .pdf-report-title {
    font-size: 0.8rem;
    font-weight: 600;
    color: #0052cc;
    text-align: right;
  }
  .pdf-soldevelo {
    font-size: 0.72rem;
    color: #5f6977;
    text-align: right;
    margin-top: 2px;
  }

  /* ── Sections ── */
  .section { margin-bottom: 24px; }
  .section-title {
    font-size: 0.9rem;
    font-weight: 700;
    padding-bottom: 6px;
    border-bottom: 2px solid #e1e5ea;
    margin-bottom: 12px;
  }

  /* ── Metadata table ── */
  .meta-table { width: 100%; border-collapse: collapse; margin-bottom: 0; }
  .meta-table td { padding: 5px 10px; font-size: 0.78rem; border-bottom: 1px solid #f0f2f5; }
  .meta-table td:first-child { color: #5f6977; font-weight: 600; width: 160px; white-space: nowrap; }
  .meta-table td:last-child  { color: #16191f; }
  .meta-table tr:last-child td { border-bottom: none; }

  /* ── Data tables ── */
  .data-table { width: 100%; border-collapse: collapse; table-layout: fixed; font-size: 0.75rem; }
  .data-table thead th,
  .data-table tbody td { word-break: break-word; white-space: normal; overflow-wrap: anywhere; }
  .data-table thead th { padding: 7px 8px; color: var(--hdr-fg); font-weight: 700; }
  .data-table tbody tr { border-bottom: 1px solid #f0f2f5; }
  .data-table tbody tr:last-child { border-bottom: none; }
  .td { padding: 6px 8px; vertical-align: top; min-width: 0; }
  .rule-name { font-weight: 600; color: #16191f; margin-bottom: 2px; }
  .cell-small { font-size: 0.7rem; color: #4f5968; line-height: 1.4; overflow-wrap: anywhere; word-break: break-word; }
  .muted { color: #5f6977 !important; }
  .img-cell { border-top: 1px solid #cbd2db; }

  /* ── Markdown-rendered description ── */
  .markdown-desc p { margin: 0 0 6px 0; }
  .markdown-desc p:last-child { margin-bottom: 0; }
  .markdown-desc strong { font-weight: 700; color: #16191f; }
  .markdown-desc code { background: #f0f2f5; padding: 1px 5px; border-radius: 3px; font-size: 0.78em; font-family: 'IBM Plex Mono', ui-monospace, monospace; color: #0052cc; }
  .markdown-desc ul { margin: 4px 0 4px 16px; padding: 0; }
  .markdown-desc li { margin-bottom: 2px; }
  .markdown-desc blockquote { border-left: 3px solid #cbd2db; padding: 4px 8px; margin: 4px 0; color: #4f5968; background: #f4f6f8; border-radius: 0 4px 4px 0; }
  .markdown-desc a { color: #0052cc; text-decoration: none; word-break: break-all; }
  .markdown-desc h1, .markdown-desc h2, .markdown-desc h3 { font-size: 0.8rem; font-weight: 700; margin: 6px 0 3px; color: #16191f; }

  /* ── Info box ── */
  .infobox {
    background: #f4f6f8;
    border: 1px solid #e1e5ea;
    border-radius: 8px;
    padding: 10px 14px;
    font-size: 0.78rem;
    color: #4f5968;
  }
  .infobox-title { font-weight: 700; color: #16191f; margin-bottom: 4px; }
  .empty-box {
    background: #f4f6f8;
    border: 1px dashed #cbd2db;
    border-radius: 6px;
    padding: 14px;
    text-align: center;
    color: #5f6977;
    font-size: 0.8rem;
  }

  /* ── Footer ── */
  .pdf-footer {
    margin-top: 28px;
    padding-top: 10px;
    border-top: 1px solid #e1e5ea;
    font-size: 0.7rem;
    color: #5f6977;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }

  /* ── Print button (hidden in print) ── */
  .print-btn {
    position: fixed; bottom: 24px; right: 24px;
    background: #0052cc; color: #fff; border: none;
    border-radius: 8px; padding: 10px 20px;
    font-size: 0.85rem; font-weight: 600;
    cursor: pointer; box-shadow: 0 4px 12px rgba(0,82,204,.35);
    transition: background .2s;
  }
  .print-btn:hover { background: #003d99; }
</style>
</head>
<body>

<!-- ── HEADER ── -->
<header class="pdf-header">
  <div class="pdf-logo-block">
    <div>
      <div class="pdf-logo-name"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#0052cc" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6l8-3z"/><path d="M8.5 12.5l2.3 2.3 4.7-5"/></svg>InfraScan<span class="pdf-badge">Report</span></div>
      <div class="pdf-logo-tag">Infrastructure Security Report</div>
    </div>
  </div>
  <div>
    <div class="pdf-report-title">${repoName}</div>
    <div class="pdf-soldevelo">by SolDevelo</div>
  </div>
</header>

<!-- ── SCAN METADATA ── -->
<section class="section">
  <h2 class="section-title">Scan Information</h2>
  <table class="meta-table">
    <tr><td>Repository</td><td><a href="${repoUrl}" style="color:#0052cc;text-decoration:none;">${repoName}</a></td></tr>
    <tr><td>Branch</td><td>${branch}</td></tr>
    <tr><td>Scan Date</td><td>${scanDate}</td></tr>
    <tr><td>Analysis Scope</td><td>${scannerLabel}</td></tr>
    ${containerScannerName ? `<tr><td>Container Scanner</td><td>${esc(containerScannerName)}</td></tr>` : ''}
    <tr><td>Resources Scanned</td><td>${resources}</td></tr>
    <tr><td>Total Findings</td><td><strong>${results.length}</strong>
      (${costResults.length} Cost · ${iacResults.length} IaC Security · ${containerResults.length} Container)</td></tr>
  </table>
</section>

<!-- ── GRADE REPORT CARD ── -->
${gradesSection}

<!-- ── SAVINGS BANNER ── -->
${(() => {
    const est = gradeReport?.metrics?.savings_estimate;
    if (!est) return '';
    const low   = est.low_usd_month  || 0;
    const high  = est.high_usd_month || 0;
    if (high === 0) return '';
    const total  = est.total_infra_cost_usd_month;
    const pctLo  = est.savings_pct_of_total_low;
    const pctHi  = est.savings_pct_of_total_high;
    const fmt    = n => `$${Math.round(n).toLocaleString('en-US')}`;
    const rangeStr = low === high ? `${fmt(high)}/mo` : `${fmt(low)} – ${fmt(high)}/mo`;
    const pctStr   = (pctLo != null && total)
        ? `${pctLo}%–${pctHi}% of ${fmt(total)}/mo total infrastructure cost`
        : (total ? `vs. ${fmt(total)}/mo measured infrastructure cost` : '');
    return `<section class="section" style="border:1px solid #e1e5ea;border-radius:10px;padding:14px 18px;margin-bottom:16px;">
  <div style="font-size:0.72rem;color:#5f6977;margin-bottom:2px;">Estimated savings (from code)</div>
  <div style="font-size:1.8rem;font-weight:700;color:#0e7a45;line-height:1.2;letter-spacing:-0.01em;">${rangeStr}</div>
  ${pctStr ? `<div style="font-size:0.78rem;color:#4f5968;margin-top:2px;">${pctStr} · on-demand prices</div>` : ''}
</section>`;
})()}

<!-- ── COST FINDINGS ── -->
${costTable()}

<!-- ── IAC SECURITY FINDINGS ── -->
${iacTable()}

<!-- ── CONTAINER SECURITY FINDINGS ── -->
${containerTable()}

<!-- ── FOOTER ── -->
<div class="pdf-footer">
  <span>Generated by <strong>InfraScan</strong> · <a href="https://github.com/SolDevelo/InfraScan" style="color:#0052cc;text-decoration:none;">GitHub</a></span>
  <span>© 2026 <a href="https://soldevelo.com" style="color:#0052cc;text-decoration:none;">SolDevelo</a> · ${scanDate}</span>
</div>

<!-- ── PRINT BUTTON (hidden when printing) ── -->
<button class="print-btn no-print" onclick="window.print()">Save as PDF</button>

</body>
</html>`;
}
