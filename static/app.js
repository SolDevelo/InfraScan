function initReport() {
    const resultsArea = document.getElementById('results-area');
    const resultsContent = document.getElementById('results-content');
    const scrollTopBtn = document.getElementById('scroll-to-top');

    setupThemeToggle();

    let data;
    try {
        data = JSON.parse(decodeURIComponent(escape(atob(window.CLI_INJECTED_DATA_B64))));
    } catch (error) {
        console.error('Failed to decode report data:', error);
        resultsArea.classList.remove('hidden');
        resultsContent.textContent = 'Could not load report data.';
        return;
    }

    const currentResults = data.results;
    const currentSummary = data.summary;
    const currentMetadata = data.metadata || {};
    const currentGradeReport = {
        overall: data.overall,
        cost: data.cost,
        security: data.security,
        container: data.container,
        dependencies: data.dependencies,
        analysis: data.analysis,
        metrics: data.metrics
    };

    displayResults(currentResults, currentSummary, currentMetadata, currentGradeReport);
    setupPdfExport();

    window.addEventListener('scroll', () => {
        scrollTopBtn.classList.toggle('hidden', window.scrollY <= 400);
    });
    scrollTopBtn.addEventListener('click', () => {
        window.scrollTo({ top: 0, behavior: 'smooth' });
    });

    // Dark / Light, like InfraScan Cloud's sidebar toggle. The choice is saved under the
    // same key the Cloud uses; until one is made, the system preference applies.
    function setupThemeToggle() {
        const buttons = document.querySelectorAll('.theme-toggle [data-theme-value]');
        const sync = () => {
            const current = document.documentElement.getAttribute('data-theme') || 'dark';
            buttons.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.themeValue === current)));
        };
        buttons.forEach(b => b.addEventListener('click', () => {
            document.documentElement.setAttribute('data-theme', b.dataset.themeValue);
            try { localStorage.setItem('isc-theme', b.dataset.themeValue); } catch (e) { /* file:// without storage */ }
            sync();
        }));
        sync();
    }

    function setupPdfExport() {
        const exportPdfBtn = document.getElementById('export-pdf-btn');
        if (!exportPdfBtn) return;

        // Remove old listener if any (to prevent doubles)
        const newBtn = exportPdfBtn.cloneNode(true);
        exportPdfBtn.parentNode.replaceChild(newBtn, exportPdfBtn);
        const label = newBtn.querySelector('.export-pdf-label');

        newBtn.addEventListener('click', async () => {
            if (!currentResults) return;

            newBtn.classList.add('exporting');
            newBtn.disabled = true;
            if (label) label.textContent = 'Preparing PDF…';

            try {
                const html = buildPdfDocument(
                    currentResults,
                    currentSummary,
                    currentMetadata,
                    currentGradeReport
                );
                const win = window.open('', '_blank', 'width=1050,height=820,scrollbars=yes,resizable=yes');
                if (!win) {
                    alert('Popup blocked! Please allow popups to export PDF.');
                    return;
                }
                win.document.open();
                win.document.write(html);
                win.document.close();
                win.focus();

                // Wait for fonts to load before printing for perfect rendering
                if (win.document.fonts) {
                    await win.document.fonts.ready;
                }
                win.print();
            } catch (e) {
                console.error('PDF generation error:', e);
                alert('Could not generate PDF: ' + e.message);
            } finally {
                newBtn.classList.remove('exporting');
                newBtn.disabled = false;
                if (label) label.textContent = 'Export PDF';
            }
        });
    }

    // ── Shared pieces (the same components as InfraScan Cloud's scan page) ──────
    // Functions only, no consts: displayResults() runs before later statements in initReport.

    function sevClass(severity) {
        const s = String(severity || '').toLowerCase();
        return ['critical', 'high', 'medium', 'low', 'info'].includes(s) ? s : 'info';
    }

    function severityChip(severity, extraClass = '') {
        return `<span class="severity-chip ${sevClass(severity)}${extraClass ? ' ' + extraClass : ''}">${escapeHtml(String(severity || 'Info').toUpperCase())}</span>`;
    }

    // "19 critical": a count chip that names its severity, so colour isn't the only cue.
    function severityCount(severity, n) {
        return `<span class="severity-count ${sevClass(severity)}">${n} ${escapeHtml(String(severity).toLowerCase())}</span>`;
    }

    function severityCounts(breakdown) {
        if (!breakdown) return '';
        const chips = ['critical', 'high', 'medium', 'low']
            .filter(k => breakdown[k] > 0)
            .map(k => severityCount(k, breakdown[k]))
            .join('');
        return chips ? `<div class="severity-counts">${chips}</div>` : '';
    }

    function gradeBox(letter, size = 'lg', label = 'Grade') {
        const known = ['A', 'B', 'C', 'D', 'F'].includes(letter);
        const text = known ? letter : '–';
        const aria = known ? `${label} grade ${letter}` : `${label}: not graded`;
        return `<span class="grade-box ${size} ${known ? 'grade-' + letter.toLowerCase() : 'grade-none'}" role="img" aria-label="${escapeHtml(aria)}" title="${escapeHtml(aria)}">${escapeHtml(text)}</span>`;
    }

    function confidenceDot(level, extraTitle = '') {
        const labels = {
            high: 'High confidence: price read directly from config',
            medium: 'Medium confidence: partially inferred (variable reference or missing field)',
            low: 'Low confidence: inferred from variable defaults or fallback estimate'
        };
        const l = level === 'high' || level === 'medium' ? level : 'low';
        const title = [labels[l], extraTitle].filter(Boolean).join('\n');
        return `<span class="conf-dot conf-${l}" title="${escapeHtml(title)}"><span class="sr-only">${l} confidence</span></span>`;
    }

    function chevron(id) {
        return `<svg class="chevron" ${id ? `id="${id}"` : ''} width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg>`;
    }

    function fact(label, value) {
        return `<div class="fact"><dt>${escapeHtml(label)}</dt><dd>${value}</dd></div>`;
    }

    function countUniqueRules(results) {
        return new Set((results || []).map(r => r.rule_id)).size;
    }

    function displayResults(results, summary, metadata, gradeReport) {
        resultsArea.classList.remove('hidden');
        results = results || [];

        // Determine which sections to show based on scanner_used
        const scannerUsed = (summary && summary.scanner_used) ? summary.scanner_used : 'comprehensive';
        const isComprehensive = scannerUsed === 'comprehensive' || scannerUsed === 'both' || scannerUsed === 'all';
        const usedScanners = scannerUsed.split(',').map(s => s.trim());

        const showCost = isComprehensive || usedScanners.includes('regex');
        const showIaC = isComprehensive || usedScanners.includes('checkov');
        const showContainers = isComprehensive || usedScanners.includes('containers');

        // Group results by rule_id
        const dependencyFindings = results.filter(
            finding => finding.scanner === 'osv-scanner'
        );

        const groupedResults = groupByRule(
            results.filter(
                finding => finding.scanner !== 'osv-scanner'
            )
        );

        const dependencyTotal = Number(
            metadata?.dependency_manifests_total || 0
        );

        const dependencyScanned = Number(
            metadata?.dependency_manifests_scanned || 0
        );

        const dependencyCoverage =
            metadata?.dependency_coverage || [];

        const showDependencies =
            usedScanners.includes('dependencies') ||
            dependencyTotal > 0 ||
            dependencyFindings.length > 0 ||
            dependencyCoverage.length > 0;

        // Sort groups by severity
        const severityOrder = { 'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4 };
        const sortedGroups = Object.entries(groupedResults).sort(([, a], [, b]) => {
            return severityOrder[a[0].severity] - severityOrder[b[0].severity];
        });

        const costFindings = sortedGroups.filter(([ruleId, findings]) => findings[0].scanner === 'regex');
        const iacSecurityFindings = sortedGroups.filter(([ruleId, findings]) => findings[0].scanner === 'checkov');
        const containerFindings = sortedGroups.filter(([ruleId, findings]) => findings[0].scanner === 'docker-scout' || findings[0].scanner === 'grype');

        let html = renderScanHeader(metadata, summary);
        html += renderSummaryCard(results, summary, metadata, gradeReport);
        html += renderInsights(results, gradeReport);
        html += '<div id="soft-sell-slot"></div>';

        html += renderFindingSections({
            gradeReport, showCost, showIaC, showContainers, showDependencies,
            costFindings, iacSecurityFindings, containerFindings, dependencyFindings,
            dependencyTotal, dependencyScanned, dependencyCoverage
        });

        resultsContent.innerHTML = html;
        setupExpandButtons();

        // The "Want us to fix this?" card sits between the overview and the findings.
        const softSell = document.querySelector('.soft-sell');
        const slot = document.getElementById('soft-sell-slot');
        if (softSell && slot) slot.replaceWith(softSell);
    }

    function emptyState(text) {
        return `<div class="empty-state">${checkIcon()}<span>${escapeHtml(text)}</span></div>`;
    }

    function checkIcon() {
        return '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6L9 17l-5-5"/></svg>';
    }

    function renderScanHeader(metadata, summary) {
        const title = metadata?.repository_name || 'Scan results';
        const meta = [];
        if (metadata?.repository_url) {
            meta.push(`<a href="${escapeHtml(safeUrl(metadata.repository_url))}" target="_blank" rel="noopener noreferrer" class="mono">${escapeHtml(metadata.repository_name || metadata.repository_url)}<span class="sr-only"> (opens in a new tab)</span></a>`);
        }
        if (metadata?.branch) {
            meta.push(`<span class="mono"><span class="sr-only">Branch </span>${escapeHtml(metadata.branch)}</span>`);
        }
        if (metadata?.scan_timestamp) {
            meta.push(`<span>${escapeHtml(metadata.scan_timestamp)}</span>`);
        }
        meta.push(`<span class="status-ok">${checkIcon()}Completed</span>`);
        return `
            <div class="scan-header">
                <h1>${escapeHtml(title)}</h1>
                <div class="scan-meta">${meta.join('')}</div>
            </div>
        `;
    }

    function renderSummaryCard(results, summary, metadata, gradeReport) {
        const facts = [];
        if (metadata?.repository_url) {
            facts.push(fact('Repository', `<a href="${escapeHtml(safeUrl(metadata.repository_url))}" target="_blank" rel="noopener noreferrer">${escapeHtml(metadata.repository_name || metadata.repository_url)}</a>`));
        }
        if (metadata?.branch) facts.push(fact('Branch', `<span class="mono">${escapeHtml(metadata.branch)}</span>`));
        if (metadata?.scan_timestamp) facts.push(fact('Scanned', escapeHtml(metadata.scan_timestamp)));
        if (metadata?.resource_count) facts.push(fact('Resources scanned', escapeHtml(metadata.resource_count)));
        if (summary) {
            facts.push(fact('Scanner used', escapeHtml(formatScannerName(summary.scanner_used))));
            facts.push(fact('Total findings', escapeHtml(summary.total ?? results.length)));
            const uniqueRules = summary.unique_rules ?? gradeReport?.metrics?.unique_rules_triggered ?? countUniqueRules(results);
            facts.push(fact('Unique rules', escapeHtml(uniqueRules)));
            if (summary.regex_findings !== undefined) facts.push(fact('Cost findings', escapeHtml(summary.regex_findings)));
            if (summary.checkov_findings !== undefined) facts.push(fact('IaC security', escapeHtml(summary.checkov_findings)));
            if (summary.grype_findings !== undefined) facts.push(fact('Container vulnerabilities', escapeHtml(summary.grype_findings)));
        }

        const grades = renderGradeReport(gradeReport);
        const savings = renderSavingsHeadline(gradeReport?.metrics?.savings_estimate);

        return `
            <section class="card summary-card" aria-label="Scan summary">
                ${facts.length ? `<dl class="facts">${facts.join('')}</dl>` : ''}
                ${facts.length && (grades || savings) ? '<div class="divider"></div>' : ''}
                ${(grades || savings) ? `
                <div class="grades-row${savings ? ' has-savings' : ''}">
                    ${grades}
                    ${savings}
                </div>` : ''}
            </section>
        `;
    }

    function renderSavingsHeadline(est) {
        if (!est || (est.low_usd_month === 0 && est.high_usd_month === 0 && !est.total_infra_cost_usd_month)) return '';
        const lo = est.low_usd_month || 0;
        const hi = est.high_usd_month || 0;
        const tot = est.total_infra_cost_usd_month;
        const fmt = n => `$${Math.round(n).toLocaleString('en-US')}`;
        const savingStr = lo === hi ? fmt(lo) : `${fmt(lo)} – ${fmt(hi)}`;
        const pctLo = est.savings_pct_of_total_low;
        const pctHi = est.savings_pct_of_total_high;
        const note = (pctLo != null && tot && pctHi < 99)
            ? `${pctLo}%–${pctHi}% of ${fmt(tot)} / month total infra cost`
            : (tot ? `vs. ${fmt(tot)} / month measured infra cost <span class="help-inline" title="Savings may exceed measured cost; pricing model covers ${(est.covered_resource_types || []).length} resource types">ⓘ</span>` : '');
        return `
            <div class="savings-headline">
                <span class="label">Estimated savings (from code)</span>
                <span class="savings-amount">${savingStr}<span class="savings-unit"> / month</span></span>
                ${note ? `<span class="savings-note">${note} · on-demand prices</span>` : '<span class="savings-note">Estimated from resource definitions · on-demand prices</span>'}
            </div>
        `;
    }

    function renderInsights(results, gradeReport) {
        // Severity counters: the overall breakdown when there is one, else count the findings.
        let breakdown = gradeReport?.overall?.severity_breakdown;
        if (!breakdown) {
            breakdown = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
            results.forEach(r => { breakdown[sevClass(r.severity)] += 1; });
        }
        const shown = ['critical', 'high', 'medium', 'low'];
        if ((breakdown.info || 0) > 0) shown.push('info');
        const severityCard = `
            <section class="card severity-card" aria-labelledby="sev-heading">
                <div class="card-heading">
                    <h2 id="sev-heading">Severity</h2>
                    <span class="card-hint">All findings in this report</span>
                </div>
                <div class="severity-counters cols-${shown.length}">
                    ${shown.map(s => `
                        <div class="severity-counter" aria-label="${s}: ${breakdown[s] || 0} findings">
                            ${severityChip(s)}
                            <span class="counter-value">${breakdown[s] || 0}</span>
                        </div>`).join('')}
                </div>
            </section>
        `;

        // Only show recommendations when there are real actionable alerts,
        // not the generic fallback "no significant issues" placeholder.
        const recommendations = [...(gradeReport?.analysis?.recommendations || [])];
        const actionableRecs = recommendations.filter(r => !r.startsWith('✅'));
        const recsCard = actionableRecs.length ? `
            <section class="card recommendations-section" aria-labelledby="recs-heading">
                <div class="card-heading">
                    <h2 id="recs-heading">Recommendations</h2>
                </div>
                <ul class="recommendations-list">
                    ${actionableRecs.map(rec => `<li>${escapeHtml(rec)}</li>`).join('')}
                </ul>
            </section>` : '';

        const savingsPanel = renderSavingsPanel(gradeReport);

        return `
            <div class="insights-row${recsCard ? ' has-recs' : ''}">
                ${severityCard}
                ${recsCard}
            </div>
            ${savingsPanel}
        `;
    }

    // ── Findings: one expandable list per category (InfraScan Cloud's grouped findings) ──
    // Collapsed, a category shows its grade and statistics; expanded, one row per problem,
    // and each row opens to its details. Native <details>, so it works by keyboard and
    // screen reader without any script.

    // Functions, not consts: displayResults() runs before later statements in initReport.
    function sevRank(severity) {
        return { critical: 0, high: 1, medium: 2, low: 3, info: 4 }[sevClass(severity)];
    }

    function worstSeverity(findings) {
        return findings.reduce((w, f) => (sevRank(f.severity) < sevRank(w) ? f.severity : w), findings[0].severity);
    }

    function countBySeverity(findings) {
        const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        findings.forEach(f => { counts[sevClass(f.severity)] += 1; });
        return counts;
    }

    function plural(n, one, many) {
        return `${n} ${n === 1 ? one : (many || one + 's')}`;
    }

    function hasFix(f) {
        return !!(f.fix_version && f.fix_version !== 'N/A');
    }

    function compareVersions(a, b) {
        return String(a).localeCompare(String(b), undefined, { numeric: true });
    }

    // What updating a package does (Cloud's packageFix): "update to 2.9.10.8" when every CVE
    // has a fix (the highest fixed version covers them all), "2 of 6 have no fix yet" otherwise.
    function packageFix(members) {
        const fixed = members.filter(hasFix).map(f => f.fix_version);
        if (fixed.length === 0) return 'no fix yet';
        const highest = fixed.reduce((h, v) => (compareVersions(v, h) > 0 ? v : h));
        if (fixed.length === members.length) return `update to ${highest}`;
        return `${members.length - fixed.length} of ${members.length} have no fix yet`;
    }

    function rowChevron() {
        return `<span class="row-chevron" aria-hidden="true">${chevron()}</span>`;
    }

    function categoryEmpty(title, grade, text) {
        return `
            <section class="category card is-empty" aria-label="${escapeHtml(title)}">
                <div class="category-summary">
                    <span class="row-chevron placeholder" aria-hidden="true"></span>
                    ${grade ? gradeBox(grade.letter, 'sm', title) : ''}
                    <div class="category-main">
                        <h2 class="category-title">${escapeHtml(title)}</h2>
                        <span class="category-stats status-ok">${checkIcon()}${escapeHtml(text)}</span>
                    </div>
                </div>
            </section>
        `;
    }

    function category({ kind, title, grade, stats, counts, aside, body }) {
        return `
            <details class="category card" data-kind="${kind}">
                <summary class="category-summary">
                    ${rowChevron()}
                    ${grade ? gradeBox(grade.letter, 'sm', title) : ''}
                    <div class="category-main">
                        <h2 class="category-title">${escapeHtml(title)}</h2>
                        <span class="category-stats">${stats}</span>
                        ${severityCounts(counts)}
                    </div>
                    ${aside ? `<span class="category-aside">${aside}</span>` : ''}
                </summary>
                <div class="category-body">${body}</div>
            </details>
        `;
    }

    function renderFindingSections(ctx) {
        const { gradeReport, showCost, showIaC, showContainers, showDependencies,
            costFindings, iacSecurityFindings, containerFindings, dependencyFindings,
            dependencyTotal, dependencyScanned, dependencyCoverage } = ctx;
        const sections = [];

        if (showCost) sections.push(renderCostCategory(costFindings, gradeReport));
        if (showIaC) sections.push(renderIacCategory(iacSecurityFindings, gradeReport));
        if (showContainers) sections.push(renderContainerCategory(containerFindings, gradeReport));
        if (showDependencies) {
            sections.push(renderDependencyCategory(dependencyFindings, dependencyTotal,
                dependencyScanned, dependencyCoverage, gradeReport?.dependencies));
        }
        if (!sections.length) return '';

        return `
            <section class="findings" aria-labelledby="findings-heading">
                <div class="findings-heading">
                    <h2 id="findings-heading">Findings</h2>
                    <div class="findings-actions">
                        <button type="button" class="link-btn" data-expand="open">Expand all</button>
                        <button type="button" class="link-btn" data-expand="close">Collapse all</button>
                    </div>
                </div>
                ${sections.join('')}
            </section>
        `;
    }

    // "Expand all" opens the categories only: a container category can hold hundreds of CVEs.
    function setupExpandButtons() {
        document.querySelectorAll('.findings-actions [data-expand]').forEach(btn => {
            btn.addEventListener('click', () => {
                const open = btn.dataset.expand === 'open';
                document.querySelectorAll('details.category').forEach(d => { d.open = open; });
            });
        });
    }

    // ── Cost and IaC: one row per rule ─────────────────────────────────────────

    function renderCostCategory(groups, gradeReport) {
        const title = 'Cost optimization';
        if (!groups.length) return categoryEmpty(title, gradeReport?.cost, 'No cost issues found.');
        const all = groups.flatMap(([, fs]) => fs);
        const est = gradeReport?.metrics?.savings_estimate;
        const lo = est?.low_usd_month || 0;
        const hi = est?.high_usd_month || 0;
        const fmt = n => `$${Math.round(n).toLocaleString('en-US')}`;
        const aside = hi > 0
            ? `<span class="aside-amount good">${lo === hi ? fmt(hi) : `${fmt(lo)} – ${fmt(hi)}`}<span class="saving-unit"> / mo</span></span><span class="aside-label">potential savings</span>`
            : '';
        return category({
            kind: 'cost', title, grade: gradeReport?.cost,
            stats: `${plural(groups.length, 'rule')} · ${plural(all.length, 'finding')}`,
            counts: countBySeverity(all), aside,
            body: `<ul class="row-list">${groups.map(g => `<li>${renderRuleRow(g)}</li>`).join('')}</ul>`
        });
    }

    function renderIacCategory(groups, gradeReport) {
        const title = 'IaC security';
        if (!groups.length) return categoryEmpty(title, gradeReport?.security, 'No IaC security issues found.');
        const all = groups.flatMap(([, fs]) => fs);
        const files = new Set(all.map(f => f.file));
        return category({
            kind: 'security', title, grade: gradeReport?.security,
            stats: `${plural(groups.length, 'check')} · ${plural(all.length, 'finding')} in ${plural(files.size, 'file')}`,
            counts: countBySeverity(all), aside: '',
            body: `<ul class="row-list">${groups.map(g => `<li>${renderRuleRow(g)}</li>`).join('')}</ul>`
        });
    }

    // The savings of all occurrences of a cost rule: the amount for the row, the box for its details.
    function ruleSavings(first, fileCount) {
        const perFinding = currentGradeReport?.metrics?.savings_estimate?.per_finding || [];
        const allMatches = perFinding.filter(pf => pf.rule_id === first.rule_id);
        const totalLow  = allMatches.reduce((s, pf) => s + (pf.saving_low  || 0), 0);
        const totalHigh = allMatches.reduce((s, pf) => s + (pf.saving_high || 0), 0);
        const totalBefore = allMatches.reduce((s, pf) => s + (pf.before_usd || 0), 0);
        // For confidence: use lowest across all matches
        const confRank = { high: 2, medium: 1, low: 0 };
        const minConf = allMatches.reduce((c, pf) => {
            const r = confRank[pf.confidence] ?? 0;
            return r < confRank[c] ? pf.confidence : c;
        }, 'high');
        if (totalHigh > 0) {
            const fmt2 = n => `$${n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
            const savingStr = Math.abs(totalLow - totalHigh) < 0.01
                ? fmt2(totalLow)
                : `${fmt2(totalLow)} – ${fmt2(totalHigh)}`;
            const countNote = allMatches.length > 1 ? ` across ${allMatches.length} occurrences` : '';
            const assumptions = allMatches[0]?.assumptions?.join('; ') || '';
            let afterStr = '';
            if (totalBefore > 0) {
                const afterBest  = Math.max(0, totalBefore - totalHigh);
                const afterWorst = Math.max(0, totalBefore - totalLow);
                afterStr = Math.abs(afterBest - afterWorst) < 0.01
                    ? fmt2(afterBest)
                    : `${fmt2(afterBest)}–${fmt2(afterWorst)}`;
            }
            return {
                amount: `${savingStr}<span class="saving-unit"> / mo</span>`,
                box: `<div class="saving-box">
                    <span class="saving-label">Estimated saving</span>
                    <span class="saving-value" title="${escapeHtml(assumptions)}">${savingStr}<span class="saving-unit"> / mo</span></span>
                    ${confidenceDot(minConf, assumptions)}
                    <span class="saving-note">${countNote ? countNote.trim() : ''}${afterStr ? `${countNote ? ' · ' : ''}current ${fmt2(totalBefore)} → after ${afterStr}` : ''}</span>
                </div>`
            };
        }
        // Fall back to the static estimated_savings text — try to multiply by occurrence count
        const rawSavings = first.estimated_savings || '';
        if (!rawSavings) return { amount: '', box: '' };
        let aggregatedSavings = rawSavings;
        if (fileCount > 1) {
            // Match "$10-50" or "$10–50" or "$10-50+"
            const rangeMatch = rawSavings.match(/\$(\d+(?:\.\d+)?)\s*[-–]\s*\$?(\d+(?:\.\d+)?)\+?/);
            // Match single "$10" or "$10+"
            const singleMatch = !rangeMatch && rawSavings.match(/\$(\d+(?:\.\d+)?)\+?/);
            if (rangeMatch) {
                const lo = (parseFloat(rangeMatch[1]) * fileCount).toFixed(0);
                const hi = (parseFloat(rangeMatch[2]) * fileCount).toFixed(0);
                aggregatedSavings = `$${lo}–$${hi}/mo across ${fileCount} occurrences`;
            } else if (singleMatch) {
                const v = (parseFloat(singleMatch[1]) * fileCount).toFixed(0);
                aggregatedSavings = `$${v}+/mo across ${fileCount} occurrences`;
            }
        }
        return {
            amount: '',
            box: `<div class="saving-box">
                <span class="saving-label">Potential savings</span>
                <span class="saving-value text">${escapeHtml(aggregatedSavings)}</span>
            </div>`
        };
    }

    function renderOccurrence(f) {
        let text = `<span class="mono">${escapeHtml(f.file)}${f.line ? `:${escapeHtml(f.line)}` : ''}</span>`;
        if (f.scanner === 'checkov' && f.match_content && f.match_content.startsWith('Resource: ')) {
            // Checkov - show resource name
            const resourceName = f.match_content.replace('Resource: ', '');
            text = `<span class="mono">${escapeHtml(resourceName)}</span> <span class="occurrence-file mono">${escapeHtml(f.file)}:${escapeHtml(f.line)}</span>`;
        }
        const code = f.scanner !== 'checkov' && f.match_content
            ? `<div class="code-block">${escapeHtml(f.match_content)}</div>` : '';
        return `<li class="occurrence-item"><div>${text}</div>${code}</li>`;
    }

    function renderRuleRow([ruleId, findings]) {
        const first = findings[0];
        const n = findings.length;
        const savings = first.scanner === 'regex' ? ruleSavings(first, n) : { amount: '', box: '' };
        const where = first.scanner === 'checkov' ? plural(n, 'resource') : plural(n, 'location');
        return `
            <details class="finding-row">
                <summary class="row-summary">
                    ${rowChevron()}
                    <span class="row-chip">${severityChip(worstSeverity(findings))}</span>
                    <span class="row-main">
                        <span class="row-title">${escapeHtml(first.rule_name)}</span>
                        <span class="row-sub">${where} · <span class="mono">${escapeHtml(first.rule_id)}</span></span>
                    </span>
                    ${savings.amount ? `<span class="row-amount good">${savings.amount}</span>` : ''}
                </summary>
                <div class="row-body">
                    ${first.description && first.description !== 'null'
                        ? `<p class="finding-text" title="${escapeHtml(first.full_description || first.description)}">${escapeHtml(first.description)}</p>` : ''}
                    ${savings.box}
                    <div>
                        <span class="section-label">${first.scanner === 'checkov' ? 'Resources' : 'Locations'}</span>
                        <ul class="occurrences-list">${findings.map(renderOccurrence).join('')}</ul>
                    </div>
                    <div class="fix-block">
                        <span class="section-label">How to fix</span>
                        <div>${linkifyUrls(first.remediation, 500)}</div>
                    </div>
                </div>
            </details>
        `;
    }

    // ── Containers: image → severity → CVE ─────────────────────────────────────

    function renderContainerCategory(groups, gradeReport) {
        const title = 'Container security';
        if (!groups.length) return categoryEmpty(title, gradeReport?.container, 'No container vulnerabilities found.');
        const all = groups.flatMap(([, fs]) => fs);

        // Group by image, worst image first
        const imageMap = {};
        all.forEach(f => {
            const image = f.image || 'Unknown Image';
            (imageMap[image] = imageMap[image] || []).push(f);
        });
        const images = Object.entries(imageMap).sort(([, a], [, b]) =>
            sevRank(worstSeverity(a)) - sevRank(worstSeverity(b)) || b.length - a.length);

        const packages = new Set(all.map(f => `${f.image}|${f.package}@${f.package_version}`));
        const fixable = all.filter(hasFix).length;
        const notable = all.filter(isNotableEpss).length;
        const stats = [
            plural(images.length, 'image'),
            `${plural(all.length, 'vulnerability', 'vulnerabilities')} in ${plural(packages.size, 'package')}`,
            fixable ? `fix available for ${fixable}` : '',
            notable ? `<span class="epss-notice" title="EPSS (FIRST.org): probability of exploitation in the next 30 days">${notable} with EPSS ≥ 10%</span>` : ''
        ].filter(Boolean).join(' · ');

        return category({
            kind: 'container', title, grade: gradeReport?.container, stats,
            counts: countBySeverity(all), aside: '',
            body: `<ul class="row-list">${images.map(([image, fs]) => `<li>${renderImageRow(image, fs)}</li>`).join('')}</ul>`
        });
    }

    function renderImageRow(image, findings) {
        const packages = new Set(findings.map(f => `${f.package}@${f.package_version}`));
        const fixable = findings.filter(hasFix).length;
        const notable = findings.filter(isNotableEpss).length;
        // Most likely exploited (EPSS) first within a severity
        const bySeverity = ['Critical', 'High', 'Medium', 'Low', 'Info']
            .map(s => [s, findings.filter(f => sevClass(f.severity) === s.toLowerCase()).sort(byEpssDesc)])
            .filter(([, vulns]) => vulns.length);
        return `
            <details class="finding-row">
                <summary class="row-summary">
                    ${rowChevron()}
                    <span class="row-chip">${severityChip(worstSeverity(findings))}</span>
                    <span class="row-main">
                        <span class="row-title mono">${escapeHtml(image)}</span>
                        <span class="row-sub">${plural(findings.length, 'vulnerability', 'vulnerabilities')} in ${plural(packages.size, 'package')}${fixable ? ` · <span class="fixable-notice">fix available for ${fixable}</span>` : ''}${notable ? ` · <span class="epss-notice">${notable} with EPSS ≥ 10%</span>` : ''}</span>
                        ${severityCounts(countBySeverity(findings))}
                    </span>
                </summary>
                <div class="row-body flush">
                    ${bySeverity.map(([severity, vulns], i) => `
                        <details class="severity-group"${i === 0 ? ' open' : ''}>
                            <summary class="group-summary">${rowChevron()}${severityChip(severity)}<span class="group-count">${vulns.length}</span></summary>
                            <ul class="row-list nested">${vulns.map(v => `<li>${renderCveRow(v)}</li>`).join('')}</ul>
                        </details>
                    `).join('')}
                </div>
            </details>
        `;
    }

    function renderCveRow(v) {
        const fix = hasFix(v) ? ` → ${escapeHtml(v.fix_version)}` : '';
        const shortDesc = v.description ? v.description.substring(0, 90) + (v.description.length > 90 ? '…' : '') : '';
        return `
            <details class="finding-row cve-row">
                <summary class="row-summary">
                    ${rowChevron()}
                    <span class="row-main">
                        <span class="row-title"><span class="mono">${escapeHtml(v.rule_id)}</span> ${renderEpssChip(v)}</span>
                        <span class="row-sub mono">${escapeHtml(v.package)}@${escapeHtml(v.package_version)}${fix}</span>
                        ${shortDesc ? `<span class="row-sub">${escapeHtml(shortDesc)}</span>` : ''}
                    </span>
                </summary>
                <div class="row-body">
                    ${(v.full_description || v.description) ? `
                        <div class="cve-detail-section">
                            <span class="section-label">Description</span>
                            <div class="markdown-rendered">${escapeHtml(v.description || v.full_description)}</div>
                        </div>` : ''}
                    ${renderEpssDetail(v)}
                    <div class="cve-detail-section">
                        <span class="section-label">Package</span>
                        <div class="mono">${escapeHtml(v.package)}@${escapeHtml(v.package_version)}</div>
                    </div>
                    ${v.remediation ? `
                        <div class="fix-block">
                            <span class="section-label">${hasFix(v) ? 'How to fix' : 'Status'}</span>
                            <div>${linkifyUrls(v.remediation, 500)}</div>
                        </div>` : ''}
                </div>
            </details>
        `;
    }

    // ── Java dependencies: package → CVE ───────────────────────────────────────

    function renderDependencyCategory(findings, total, scanned, coverage, grade) {
        const title = 'Java dependencies';
        let emptyMessage = 'No Java dependency vulnerabilities found.';
        if (total === 0 && findings.length === 0) {
            emptyMessage = 'No supported Java dependency manifests found.';
        } else if (scanned === 0) {
            emptyMessage = 'Java dependency manifests could not be scanned.';
        } else if (coverage.length > 0) {
            emptyMessage = 'No vulnerabilities found in checked dependencies. Coverage is incomplete.';
        }

        const coverageBox = coverage.length ? `
            <div class="coverage-box">
                <span class="section-label">Dependency scan coverage</span>
                ${coverage.map(entry => `
                    <div class="coverage-item">
                        <div><span class="mono">${escapeHtml(entry.file)}</span>
                            <span class="status-tag">${escapeHtml(String(entry.status || 'unknown').toUpperCase())}</span></div>
                        <div class="muted wrap-anywhere">${escapeHtml(entry.reason)}</div>
                    </div>
                `).join('')}
            </div>` : '';

        const manifests = `${escapeHtml(scanned)}/${escapeHtml(total)} manifests scanned`;
        if (!findings.length) {
            // Still expandable when there is coverage to explain.
            if (!coverage.length) return categoryEmpty(title, grade, emptyMessage);
            return category({
                kind: 'dependencies', title, grade,
                stats: `${manifests} · ${escapeHtml(emptyMessage)}`, counts: null, aside: '',
                body: `<div class="category-pad">${coverageBox}</div>`
            });
        }

        // One row per package and version: one update fixes all of its CVEs.
        const pkgMap = {};
        findings.forEach(f => {
            const key = `${f.package || 'Unknown'}@${f.package_version || ''}`;
            (pkgMap[key] = pkgMap[key] || []).push(f);
        });
        const pkgs = Object.values(pkgMap)
            .map(members => [...members].sort((a, b) => sevRank(a.severity) - sevRank(b.severity)))
            .sort((a, b) => sevRank(a[0].severity) - sevRank(b[0].severity) || b.length - a.length);
        const fixable = findings.filter(hasFix).length;

        return category({
            kind: 'dependencies', title, grade,
            stats: [manifests,
                `${plural(findings.length, 'vulnerability', 'vulnerabilities')} in ${plural(pkgs.length, 'package')}`,
                fixable ? `fix available for ${fixable}` : '',
                coverage.length ? '<span class="epss-notice">coverage incomplete</span>' : ''
            ].filter(Boolean).join(' · '),
            counts: countBySeverity(findings), aside: '',
            body: `${coverageBox ? `<div class="category-pad">${coverageBox}</div>` : ''}
                <ul class="row-list">${pkgs.map(members => `<li>${renderPackageRow(members)}</li>`).join('')}</ul>`
        });
    }

    function renderPackageRow(members) {
        const lead = members[0];
        return `
            <details class="finding-row">
                <summary class="row-summary">
                    ${rowChevron()}
                    <span class="row-chip">${severityChip(worstSeverity(members))}</span>
                    <span class="row-main">
                        <span class="row-title">${escapeHtml(lead.package || 'Unknown')} <span class="mono muted">${escapeHtml(lead.package_version || '')}</span></span>
                        <span class="row-sub">${plural(members.length, 'vulnerability', 'vulnerabilities')} · ${escapeHtml(packageFix(members))} · <span class="mono">${escapeHtml(lead.file)}${lead.line ? `:${escapeHtml(lead.line)}` : ''}</span></span>
                    </span>
                </summary>
                <div class="row-body flush">
                    <ul class="row-list nested">${members.map(f => `<li>${renderDependencyCveRow(f)}</li>`).join('')}</ul>
                </div>
            </details>
        `;
    }

    function renderDependencyCveRow(f) {
        return `
            <details class="finding-row cve-row">
                <summary class="row-summary">
                    ${rowChevron()}
                    <span class="row-chip">${severityChip(f.severity)}</span>
                    <span class="row-main">
                        <span class="row-title mono">${escapeHtml(f.rule_id)}</span>
                        <span class="row-sub">${escapeHtml(f.description || f.rule_name || '')}</span>
                    </span>
                </summary>
                <div class="row-body">
                    <dl class="kv">
                        <dt>Installed version</dt><dd class="mono">${escapeHtml(f.package_version || 'Unknown')}</dd>
                        <dt>Fixed version</dt><dd class="mono">${escapeHtml(f.fix_version || 'N/A')}</dd>
                        <dt>Manifest</dt><dd class="mono">${escapeHtml(f.file)}${f.line ? `:${escapeHtml(f.line)}` : ''}</dd>
                    </dl>
                    ${f.remediation ? `
                        <div class="fix-block">
                            <span class="section-label">How to fix</span>
                            <div>${escapeHtml(f.remediation)}</div>
                        </div>` : ''}
                </div>
            </details>
        `;
    }

    // EPSS (FIRST.org): probability, 0-1, that a CVE is exploited in the next
    // 30 days. Shown next to severity; within a severity, highest first.
    // Functions only: results can render before later statements in initReport run.
    function hasEpss(f) {
        return typeof f.epss_score === 'number';
    }
    function isNotableEpss(f) {
        return hasEpss(f) && f.epss_score >= 0.1;  // matches EPSS_NOTABLE in scanner/epss.py
    }
    function formatEpssPct(value) {
        const pct = value * 100;
        if (pct >= 99.95 && value < 1) return '>99.9%';
        return pct >= 1 ? `${pct.toFixed(1)}%` : `${pct.toFixed(2)}%`;
    }
    function byEpssDesc(a, b) {
        return (hasEpss(b) ? b.epss_score : -1) - (hasEpss(a) ? a.epss_score : -1);
    }
    function renderEpssChip(f) {
        if (!hasEpss(f)) return '<span class="cve-epss cve-epss-none" title="No EPSS score for this vulnerability">EPSS —</span>';
        const notable = isNotableEpss(f);
        return `<span class="cve-epss${notable ? ' cve-epss-notable' : ''}" title="EPSS: ${formatEpssPct(f.epss_score)} probability of exploitation in the next 30 days">EPSS ${formatEpssPct(f.epss_score)}</span>`;
    }
    function renderEpssDetail(f) {
        if (!hasEpss(f)) return '';
        const pctl = typeof f.epss_percentile === 'number'
            ? ` · scores higher than ${(Math.floor(f.epss_percentile * 1000) / 10).toFixed(1)}% of all CVEs` : '';
        const date = f.epss_date ? ` (${escapeHtml(f.epss_date)})` : '';
        return `
                <div class="cve-detail-section">
                    <span class="section-label">Exploit probability (<a href="https://www.first.org/epss/" target="_blank" rel="noopener noreferrer" class="remediation-link">EPSS</a>)</span>
                    <div>${formatEpssPct(f.epss_score)} chance of exploitation in the next 30 days${pctl}${date}</div>
                </div>`;
    }

    function groupByRule(results) {
        const grouped = {};
        results.forEach(finding => {
            if (!grouped[finding.rule_id]) {
                grouped[finding.rule_id] = [];
            }

            // Check for duplicates - same file and line
            const isDuplicate = grouped[finding.rule_id].some(existing =>
                existing.file === finding.file &&
                existing.line === finding.line &&
                existing.match_content === finding.match_content
            );

            if (!isDuplicate) {
                grouped[finding.rule_id].push(finding);
            }
        });
        return grouped;
    }

    function escapeHtml(text) {
        if (text === null || text === undefined) return '';
        return String(text)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    }

    // Defense-in-depth: escapeHtml() alone does not stop a javascript: URL from
    // being placed in an href attribute, since such URLs need no HTML escaping.
    function safeUrl(url) {
        try {
            const parsed = new URL(url);
            return (parsed.protocol === 'http:' || parsed.protocol === 'https:') ? parsed.href : '#';
        } catch (e) {
            return '#';
        }
    }

    function truncateText(text, maxLength = 100) {
        if (text === null || text === undefined) return '';
        const str = String(text);
        if (str.length <= maxLength) return str;
        return str.substring(0, maxLength) + '...';
    }

    function linkifyUrls(text, maxLength = null) {
        if (text === null || text === undefined) return '';
        const str = String(text);

        // First escape HTML to prevent XSS
        let escaped = escapeHtml(str);

        // Find URLs and replace them with links
        const urlPattern = /(https?:\/\/[^\s<]+)/g;
        escaped = escaped.replace(urlPattern, (fullUrl) => {
            // Keep full URL for href
            // Show full URL text (allow CSS to line-break long URLs)
            const displayUrl = fullUrl;
            return `<a href="${fullUrl}" target="_blank" rel="noopener noreferrer" class="remediation-link">${displayUrl}</a>`;
        });

        // If the whole text (not just URLs) needs truncating
        if (maxLength && str.length > maxLength && !str.match(urlPattern)) {
            escaped = escapeHtml(truncateText(str, maxLength));
        }

        return escaped;
    }

    // Per-resource savings table, joined on block_file/block_line. The headline amount is in the summary card.
    function renderSavingsPanel(gradeReport) {
        const est = gradeReport?.metrics?.savings_estimate;
        if (!est || (est.low_usd_month === 0 && est.high_usd_month === 0 && !est.total_infra_cost_usd_month)) return '';
        const fmt = n => `$${Math.round(n).toLocaleString('en-US')}`;

        // Group per_finding by block coords (new) or finding coords (old scans)
        const findingsByBlock = {};
        (est.per_finding || []).forEach(pf => {
            const bf = pf.block_file != null ? pf.block_file : pf.file;
            const bl = pf.block_line  != null ? pf.block_line  : pf.line;
            const key = `${bf}::${bl}`;
            if (!findingsByBlock[key]) findingsByBlock[key] = [];
            findingsByBlock[key].push(pf);
        });

        // Attach per-resource savings and sort by savings desc
        const resources = (gradeReport.metrics?.resource_costs || [])
            .filter(r => r.total_usd_month > 0)
            .map(r => {
                const matched = findingsByBlock[`${r.file}::${r.line}`] || [];
                // Spot savings (COST-012) apply to EC2 compute only, not attached
                // storage — cap at 90 % of resource cost so we don't imply the
                // instance is free even when EC2+EBS combined is $9 vs $8 saving.
                const hasSpot = matched.some(pf => pf.rule_id === 'COST-012');
                const cap = hasSpot ? r.total_usd_month * 0.90 : r.total_usd_month;
                const sLow  = Math.min(matched.reduce((s, pf) => s + pf.saving_low,  0), cap);
                const sHigh = Math.min(matched.reduce((s, pf) => s + pf.saving_high, 0), cap);
                return { ...r, savings_low: sLow, savings_high: sHigh };
            })
            .sort((a, b) => b.savings_high - a.savings_high || b.total_usd_month - a.total_usd_month);

        const makeRow = r => {
            const confLevel = r.confidence === 'high' ? 'high' : r.confidence === 'medium' ? 'medium' : 'low';
            const fmtS = n => n < 1 ? `<$1` : `$${Math.round(n).toLocaleString('en-US')}`;
            const sStr = r.savings_high > 0
                ? `<span class="good">${
                    r.savings_low === r.savings_high
                      ? `${fmtS(r.savings_high)} / mo`
                      : `${fmtS(r.savings_low)}–${fmtS(r.savings_high)} / mo`
                  }</span>`
                : `<span class="muted">–</span>`;
            return `<tr>
                <td class="mono">${escapeHtml(r.resource_type.replace('aws_', ''))}</td>
                <td class="muted">${escapeHtml(r.resource_name || (r.file||'').split('/').pop())}</td>
                <td>${sStr}</td>
                <td class="muted">${fmt(r.total_usd_month)} / mo</td>
                <td>${confidenceDot(confLevel, (r.assumptions || []).join('\n'))}</td>
            </tr>`;
        };

        const colgroup = `<colgroup>
            <col style="width:20%"><col style="width:30%">
            <col style="width:22%"><col style="width:22%"><col style="width:6%">
        </colgroup>`;
        const thead = `<thead><tr><th>Type</th><th>Resource</th><th>Savings</th><th>Cost</th><th title="Confidence">Conf.</th></tr></thead>`;

        const top  = resources.slice(0, 3);
        // In expanded section only show resources that have savings to review
        const rest = resources.slice(3).filter(r => r.savings_high > 0);

        const coverageNote = (() => {
            const total = est.total_block_count || 0;
            const covered = est.covered_block_count || 0;
            const unpriced = (est.uncovered_resource_types || [])
                .filter(t => !['aws_vpc','aws_subnet','aws_route_table','aws_route','aws_internet_gateway',
                    'aws_security_group','aws_security_group_rule','aws_iam_role','aws_iam_policy',
                    'aws_iam_role_policy','aws_iam_role_policy_attachment','aws_iam_instance_profile',
                    'aws_network_acl','aws_network_acl_rule','aws_vpc_dhcp_options',
                    'aws_vpc_dhcp_options_association','aws_main_route_table_association',
                    'aws_route_table_association','aws_vpc_endpoint','aws_vpn_gateway',
                    'aws_customer_gateway','aws_acm_certificate','aws_acm_certificate_validation',
                    'aws_key_pair','aws_placement_group','aws_ssm_parameter','aws_secretsmanager_secret',
                    'aws_secretsmanager_secret_version','aws_kms_key','aws_kms_alias',
                    'aws_cloudwatch_log_subscription_filter'].includes(t));
            if (!total || covered >= total) return '';
            const unpriced3 = unpriced.slice(0,3).map(t => t.replace('aws_','')).join(', ');
            const more = unpriced.length > 3 ? ` +${unpriced.length - 3} more` : '';
            return `<p class="card-footnote">Priced ${covered} of ${total} resources${unpriced.length ? ` · potentially unpriced: ${unpriced3}${more}` : ''}</p>`;
        })();

        if (!top.length && !coverageNote) return '';

        return `
        <section class="card savings-panel" aria-labelledby="savings-heading">
            <div class="card-heading">
                <h2 id="savings-heading">Cost savings by resource</h2>
                <span class="card-hint">Monthly, on-demand prices</span>
            </div>
            ${top.length ? `
            <div class="table-scroll">
            <table class="savings-table">
                ${colgroup}${thead}
                <tbody>${top.map(makeRow).join('')}</tbody>
            </table>
            </div>` : ''}
            ${rest.length ? `
            <details class="savings-expand">
                <summary>${chevron()}<span>${rest.length} more resource${rest.length !== 1 ? 's' : ''} with savings</span></summary>
                <div class="table-scroll">
                <table class="savings-table">
                    ${colgroup}<tbody>${rest.map(makeRow).join('')}</tbody>
                </table>
                </div>
            </details>` : ''}
            ${coverageNote}
        </section>`;
    }

    function renderGradeReport(gradeReport) {
        if (!gradeReport || !gradeReport.overall) return '';

        const getGradeExplanation = (title) => {
            const explanations = {
                'Overall': 'Weighted average of applicable Cost, IaC Security, Container Security and Dependency Security categories. Categories with nothing to check are left out.\nSeverity caps: Critical → max C, High → max B.\nSeverity breakdown aggregates findings from all applicable categories.',
                'Cost': 'Formula: 100 - (Weighted Score / Max Score × 100)\nWeighted Score = Σ(severity × count)\nMax Score = (resources + rules) × 4\nSeverity weights: Critical=4, High=3, Medium=2, Low=1, Info=0.5',
                'IaC security': 'Only most severe finding per resource scored.\nFormula: 100 - (Weighted Score / Max Score × 100)\nMax Score = resource_count × 4\nSeverity weights: Critical=4, High=3, Medium=2, Low=1, Info=0.5',
                'Containers': 'Aggregated by container image - worst severity per image counted.\nFormula: 100 - (Σ severity_weight / scanned_images × 4 × 100)\nSeverity breakdown shows total vulnerability counts.\nSeverity weights: Critical=4, High=3, Medium=0.5, Low=0.1, Info=0\nCVEs with no fix available are graded one level lower.',
                'Dependencies': 'Only the most severe finding per scanned Java manifest is scored. All detected vulnerabilities are included in the severity breakdown.'
            };
            return explanations[title] || '';
        };

        const renderGradeItem = (title, grade) => {
            if (!grade) return '';

            // Context-aware label for violations
            let noun = grade.violations === 1 ? 'finding' : 'findings';
            if (title === 'Containers' || title === 'Dependencies') {
                noun = grade.violations === 1 ? 'vulnerability' : 'vulnerabilities';
            } else if (title === 'Overall') {
                noun = grade.violations === 1 ? 'issue in total' : 'issues in total';
            }

            return `
                <div class="grade-item">
                    ${gradeBox(grade.letter, 'lg', title)}
                    <div class="grade-text">
                        <span class="grade-title">${escapeHtml(title)}
                            <span class="help-icon" title="${escapeHtml(getGradeExplanation(title))}" aria-label="How the ${escapeHtml(title)} grade is calculated" role="img">?</span>
                        </span>
                        <span class="grade-sub">${escapeHtml(grade.percentage)}% · ${escapeHtml(grade.violations)} ${noun}</span>
                        ${grade.cap_reason ? `<span class="grade-cap-reason">${escapeHtml(grade.cap_reason)}</span>` : ''}
                        ${severityCounts(grade.severity_breakdown)}
                    </div>
                </div>
            `;
        };
        const singleScannerMode = gradeReport.metrics?.single_scanner_mode;

        return `
            <div class="grades">
                ${!singleScannerMode && gradeReport.overall
                    ? renderGradeItem('Overall', gradeReport.overall)
                    : ''}
                ${renderGradeItem('Cost', gradeReport.cost)}
                ${renderGradeItem('IaC security', gradeReport.security)}
                ${renderGradeItem('Containers', gradeReport.container)}
                ${renderGradeItem('Dependencies', gradeReport.dependencies)}
            </div>
        `;
    }

    function formatScannerName(name) {
        if (!name) return 'Unknown';
        // "regex,checkov" -> "Cost + Security", like the Cloud's scanner label.
        if (name.includes(',')) {
            return name.split(',').map(s => s.trim()).filter(Boolean).map(formatScannerName).join(' + ');
        }
        if (name === 'regex') return 'Cost';
        if (name === 'checkov') return 'Security';
        if (name === 'containers') return 'Containers';
        if (name === 'dependencies') return 'Dependencies';
        if (name === 'comprehensive' || name === 'both') return 'Comprehensive';
        return name;
    }

}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initReport);
} else {
    initReport();
}
