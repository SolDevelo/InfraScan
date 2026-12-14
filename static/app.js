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

        html += '<div class="results-grid-layout">';

        // Cost Column
        if (showCost) {
            html += renderColumn('Cost optimization', 'cost', costFindings,
                costFindings.length > 0 ? renderFindingsList(costFindings) : emptyState('No cost issues found.'));
        }

        // IaC Security Column
        if (showIaC) {
            html += renderColumn('IaC security', 'security', iacSecurityFindings,
                iacSecurityFindings.length > 0 ? renderFindingsList(iacSecurityFindings) : emptyState('No IaC security issues found.'));
        }

        // Container Security Column
        if (showContainers) {
            const images = new Set();
            containerFindings.forEach(([, fs]) => fs.forEach(f => images.add(f.image || 'Unknown Image')));
            html += renderColumn('Container security', 'container', containerFindings,
                containerFindings.length > 0 ? renderContainerFindings(containerFindings) : emptyState('No container vulnerabilities found.'),
                images.size ? `${images.size} ${images.size === 1 ? 'image' : 'images'}` : '');
        }

        html += '</div>';

        if (showDependencies) {
            html += renderDependencyFindings(
                dependencyFindings,
                dependencyTotal,
                dependencyScanned,
                dependencyCoverage,
                gradeReport?.dependencies
            );
        }

        resultsContent.innerHTML = html;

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

    function renderColumn(title, kind, groups, body, countNote = '') {
        const n = groups.length;
        const count = countNote || (n ? `${n} ${n === 1 ? 'rule' : 'rules'}` : '');
        return `
            <section class="results-column card" aria-label="${escapeHtml(title)}">
                <div class="column-header">
                    <h2 class="column-title" data-kind="${kind}">${escapeHtml(title)}</h2>
                    ${count ? `<span class="column-count">${escapeHtml(count)}</span>` : ''}
                </div>
                <div class="column-body">${body}</div>
            </section>
        `;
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

    function renderDependencyFindings(
        findings,
        total,
        scanned,
        coverage,
        grade
    ) {
        const severityOrder = {
            Critical: 0,
            High: 1,
            Medium: 2,
            Low: 3,
            Info: 4
        };

        const sortedFindings = [...findings].sort(
            (a, b) =>
                (severityOrder[a.severity] ?? 5) -
                (severityOrder[b.severity] ?? 5)
        );

        let emptyMessage = 'No Java dependency vulnerabilities found.';

        if (total === 0 && findings.length === 0) {
            emptyMessage = 'No supported Java dependency manifests found.';
        } else if (scanned === 0) {
            emptyMessage = 'Java dependency manifests could not be scanned.';
        } else if (coverage.length > 0) {
            emptyMessage = 'No vulnerabilities found in checked dependencies. Coverage is incomplete.';
        }

        return `
            <section class="card dependency-section" aria-labelledby="deps-heading">
                <div class="column-header">
                    <h2 class="column-title" data-kind="dependencies" id="deps-heading">Java dependency security</h2>
                    <span class="column-count">${sortedFindings.length} ${sortedFindings.length === 1 ? 'vulnerability' : 'vulnerabilities'}</span>
                </div>
                <div class="column-body">
                    <dl class="facts compact">
                        ${!grade ? fact('Dependency security', 'N/A') : ''}
                        ${fact('Manifests scanned', `${escapeHtml(scanned)}/${escapeHtml(total)}`)}
                        ${fact('Total vulnerabilities', escapeHtml(sortedFindings.length))}
                    </dl>

                    ${coverage.length ? `
                        <div class="coverage-box">
                            <h3 class="section-label">Dependency scan coverage</h3>
                            ${coverage.map(entry => `
                                <div class="coverage-item">
                                    <div><span class="mono">${escapeHtml(entry.file)}</span>
                                        <span class="status-tag">${escapeHtml(String(entry.status || 'unknown').toUpperCase())}</span></div>
                                    <div class="muted wrap-anywhere">${escapeHtml(entry.reason)}</div>
                                </div>
                            `).join('')}
                        </div>
                    ` : ''}

                    ${sortedFindings.length ? `<div class="dependency-grid">${sortedFindings.map(
                        finding => `
                            <article class="finding-card">
                                <div class="finding-header">
                                    ${severityChip(finding.severity)}
                                    <span class="rule-id">${escapeHtml(finding.rule_id)}</span>
                                </div>
                                <h3 class="finding-title">${escapeHtml(finding.package || 'Unknown')}</h3>
                                <p class="finding-text">${escapeHtml(finding.description || finding.rule_name || '')}</p>
                                <dl class="kv">
                                    <dt>Installed version</dt><dd class="mono">${escapeHtml(finding.package_version || 'Unknown')}</dd>
                                    <dt>Fixed version</dt><dd class="mono">${escapeHtml(finding.fix_version || 'N/A')}</dd>
                                    <dt>Manifest</dt><dd class="mono">${escapeHtml(finding.file)}${finding.line ? `:${escapeHtml(finding.line)}` : ''}</dd>
                                </dl>
                                ${finding.remediation ? `
                                    <div class="fix-block">
                                        <span class="section-label">How to fix</span>
                                        <div>${escapeHtml(finding.remediation)}</div>
                                    </div>
                                ` : ''}
                            </article>
                        `
                    ).join('')}</div>` : emptyState(emptyMessage)}
                </div>
            </section>
        `;
    }

    function renderFindingsList(groups) {
        return groups.map(([ruleId, findings]) => {
            const first = findings[0];
            const fileCount = findings.length;
            return `
                <article class="finding-card">
                    <div class="finding-header">
                        ${severityChip(first.severity)}
                        <span class="rule-id">${escapeHtml(first.rule_id)}</span>
                    </div>
                    <h3 class="finding-title">${escapeHtml(first.rule_name)}</h3>
                ${first.description && first.description !== 'null' ? `
                <p class="finding-text" title="${escapeHtml(first.full_description || first.description)}">${escapeHtml(first.description)}</p>
                ` : ''}
                ${first.scanner === 'regex' ? (() => {
                    // Aggregate savings across ALL occurrences of this rule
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
                        const fmt2 = n => `$${n.toFixed(2)}`;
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
                        return `<div class="saving-box">
                            <span class="saving-label">Estimated saving</span>
                            <span class="saving-value" title="${escapeHtml(assumptions)}">${savingStr}<span class="saving-unit"> / mo</span></span>
                            ${confidenceDot(minConf, assumptions)}
                            <span class="saving-note">${countNote ? countNote.trim() : ''}${afterStr ? `${countNote ? ' · ' : ''}current ${fmt2(totalBefore)} → after ${afterStr}` : ''}</span>
                        </div>`;
                    }
                    // Fall back to the static estimated_savings text — try to multiply by occurrence count
                    const rawSavings = first.estimated_savings || '';
                    let aggregatedSavings = rawSavings;
                    if (fileCount > 1 && rawSavings) {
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
                    return `<div class="saving-box">
                        <span class="saving-label">Potential savings</span>
                        <span class="saving-value text">${escapeHtml(aggregatedSavings)}</span>
                    </div>`;
                })() : ''}
                <details class="occurrences-expand">
                    <summary class="occurrences-summary">
                        ${chevron()}
                        <span>${fileCount} ${fileCount === 1 ? 'location' : 'locations'}</span>
                    </summary>
                <div class="occurrences-list">
                    ${findings.map(f => {
                // Different display for different scanners
                let displayText = `<span class="mono">${escapeHtml(f.file)}${f.line ? `:${escapeHtml(f.line)}` : ''}</span>`;

                if (f.scanner === 'checkov' && f.match_content && f.match_content.startsWith('Resource: ')) {
                    // Checkov - show resource name
                    const resourceName = f.match_content.replace('Resource: ', '');
                    displayText = `<span class="mono">${escapeHtml(resourceName)}</span> <span class="occurrence-file mono">${escapeHtml(f.file)}:${escapeHtml(f.line)}</span>`;
                } else if ((f.scanner === 'docker-scout' || f.scanner === 'grype') && f.image) {
                    // Docker Scout / Grype - show image and package info
                    const cveNumber = f.rule_id || 'UNKNOWN';
                    displayText = `<span class="mono">${escapeHtml(f.image)}</span><br/><span class="occurrence-file">Package: ${escapeHtml(f.package)}@${escapeHtml(f.package_version)}</span><br/><span class="occurrence-cve mono">${escapeHtml(cveNumber)}</span>`;
                }

                return `
                        <div class="occurrence-item">
                            <div>${displayText}</div>
                            ${f.scanner !== 'checkov' && f.scanner !== 'docker-scout' && f.scanner !== 'grype' && f.match_content ? `<div class="code-block">${escapeHtml(f.match_content)}</div>` : ''}
                        </div>
                    `}).join('')}
                </div>
                </details>
                <div class="fix-block">
                    <span class="section-label">How to fix</span>
                    <div>${linkifyUrls(first.remediation, 500)}</div>
                </div>
            </article>
        `;
        }).join('');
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

    function renderContainerFindings(groups) {
        // Flatten all findings from groups
        const allFindings = [];
        groups.forEach(([ruleId, findings]) => {
            findings.forEach(f => allFindings.push(f));
        });

        // Group by image
        const imageMap = {};
        allFindings.forEach(finding => {
            const image = finding.image || 'Unknown Image';
            if (!imageMap[image]) {
                imageMap[image] = [];
            }
            imageMap[image].push(finding);
        });

        // Sort images by severity (worst first)
        const severityValue = { 'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0 };
        const sortedImages = Object.entries(imageMap).sort((a, b) => {
            const maxSevA = Math.max(...a[1].map(f => severityValue[f.severity] || 0));
            const maxSevB = Math.max(...b[1].map(f => severityValue[f.severity] || 0));
            return maxSevB - maxSevA;
        });

        return sortedImages.map(([image, findings]) => {
            // Count by severity
            const severityCount = { 'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0 };
            const packages = new Set();
            let fixableCount = 0;
            let notableEpssCount = 0;

            findings.forEach(f => {
                severityCount[f.severity] = (severityCount[f.severity] || 0) + 1;
                if (f.package) packages.add(f.package);
                if (f.fix_version && f.fix_version !== 'N/A' && f.fix_version !== null) fixableCount++;
                if (isNotableEpss(f)) notableEpssCount++;
            });

            const imageId = `image-${image.replace(/[^a-zA-Z0-9]/g, '-')}`;

            // Group findings by severity for display, most likely exploited (EPSS) first
            const bySeverity = {
                'Critical': findings.filter(f => f.severity === 'Critical').sort(byEpssDesc),
                'High': findings.filter(f => f.severity === 'High').sort(byEpssDesc),
                'Medium': findings.filter(f => f.severity === 'Medium').sort(byEpssDesc),
                'Low': findings.filter(f => f.severity === 'Low').sort(byEpssDesc)
            };

            // Determine which severity group to auto-expand (highest with findings)
            const firstNonEmptySeverity =
                bySeverity.Critical.length > 0 ? 'Critical' :
                    bySeverity.High.length > 0 ? 'High' :
                        bySeverity.Medium.length > 0 ? 'Medium' :
                            bySeverity.Low.length > 0 ? 'Low' : '';

            return `
                <article class="image-card">
                    <button type="button" class="image-card-header" aria-expanded="false" aria-controls="${imageId}" onclick="toggleImageCard('${imageId}')">
                        <span class="image-card-title">
                            <span class="image-name mono">${escapeHtml(image)}</span>
                            <span class="expand-icon" id="${imageId}-icon">${chevron()}</span>
                        </span>
                        <span class="severity-counts">
                            ${['Critical', 'High', 'Medium', 'Low'].filter(s => severityCount[s] > 0).map(s => severityCount_(s, severityCount[s])).join('')}
                        </span>
                        <span class="image-meta">
                            <span>${packages.size} ${packages.size === 1 ? 'package' : 'packages'} affected</span>
                            ${fixableCount > 0 ? `<span class="fixable-notice">Fix available for ${fixableCount} ${fixableCount === 1 ? 'issue' : 'issues'}</span>` : ''}
                            ${notableEpssCount > 0 ? `<span class="epss-notice" title="EPSS (FIRST.org): probability of exploitation in the next 30 days">${notableEpssCount} ${notableEpssCount === 1 ? 'CVE' : 'CVEs'} with EPSS ≥ 10%</span>` : ''}
                        </span>
                    </button>
                    <div class="image-card-content" id="${imageId}" style="display: none;">
                        ${Object.entries(bySeverity).map(([severity, vulns]) => {
                if (vulns.length === 0) return '';
                const severityGroupId = `severity-${imageId}-${severity}`;

                // Auto-expand the highest severity group with findings
                const isExpanded = severity === firstNonEmptySeverity;

                return `
                                <div class="severity-group">
                                    <button type="button" class="severity-group-header" aria-expanded="${isExpanded}" aria-controls="${severityGroupId}" onclick="toggleSeverityGroup('${severityGroupId}')">
                                        <span class="severity-expand-icon${isExpanded ? ' open' : ''}" id="${severityGroupId}-icon">${chevron()}</span>
                                        ${severityChip(severity)}
                                        <span class="group-count">${vulns.length}</span>
                                    </button>
                                    <div class="cve-list" id="${severityGroupId}" style="display: ${isExpanded ? 'flex' : 'none'};">
                                        ${vulns.map((v, idx) => {
                    const cveId = `cve-${imageId}-${severity}-${idx}`;
                    return `
                                                <div class="cve-item">
                                                    <button type="button" class="cve-summary" aria-expanded="false" aria-controls="${cveId}" onclick="toggleCVE('${cveId}')">
                                                        <span class="cve-id mono">${escapeHtml(v.rule_id)}</span>
                                                        ${renderEpssChip(v)}
                                                        <span class="cve-package mono">${escapeHtml(v.package)}@${escapeHtml(v.package_version)}${v.fix_version && v.fix_version !== 'N/A' && v.fix_version !== null ? ` → ${escapeHtml(v.fix_version)}` : ''}</span>
                                                        <span class="cve-short-desc">${v.description ? escapeHtml(v.description.substring(0, 60) + (v.description.length > 60 ? '...' : '')) : ''}</span>
                                                        <span class="cve-expand-icon" id="${cveId}-icon">${chevron()}</span>
                                                    </button>
                                                    <div class="cve-details" id="${cveId}" style="display: none;">
                                                        ${(v.full_description || v.description) ? `
                                                            <div class="cve-detail-section">
                                                                <span class="section-label">Description</span>
                                                                <div class="markdown-rendered">${escapeHtml(v.description || v.full_description)}</div>
                                                            </div>
                                                        ` : ''}
                                                        ${renderEpssDetail(v)}
                                                        <div class="cve-detail-section">
                                                            <span class="section-label">Package</span>
                                                            <div class="mono">${escapeHtml(v.package)}@${escapeHtml(v.package_version)}</div>
                                                        </div>
                                                        ${v.remediation ? `
                                                            <div class="cve-detail-section">
                                                                <span class="section-label">${v.fix_version && v.fix_version !== 'N/A' && v.fix_version !== null ? 'How to fix' : 'Status'}</span>
                                                                <div>${linkifyUrls(v.remediation, 500)}</div>
                                                            </div>
                                                        ` : ''}
                                                    </div>
                                                </div>
                                            `;
                }).join('')}
                                    </div>
                                </div>
                            `;
            }).join('')}
                    </div>
                </article>
            `;
        }).join('');
    }

    // Wrapper so the per-image `severityCount` object above doesn't shadow the chip helper.
    function severityCount_(severity, n) {
        return severityCount(severity, n);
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

// Expand/collapse helpers, called from inline onclick handlers in the rendered report.
function toggleSection(contentId, openDisplay) {
    const content = document.getElementById(contentId);
    const icon = document.getElementById(`${contentId}-icon`);
    if (!content) return;
    const open = content.style.display === 'none';
    content.style.display = open ? openDisplay : 'none';
    if (icon) icon.classList.toggle('open', open);
    const control = document.querySelector(`[aria-controls="${contentId}"]`);
    if (control) control.setAttribute('aria-expanded', String(open));
}

function toggleImageCard(imageId) {
    toggleSection(imageId, 'block');
}

function toggleSeverityGroup(severityGroupId) {
    toggleSection(severityGroupId, 'flex');
}

function toggleCVE(cveId) {
    toggleSection(cveId, 'block');
}
