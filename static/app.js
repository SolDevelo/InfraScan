function initApp() {
    const tabs = document.querySelectorAll('.tab-btn');
    const tabContents = document.querySelectorAll('.tab-content');
    const scanRepoBtn = document.getElementById('scan-repo-btn');
    const repoUrlInput = document.getElementById('repo-url');

    const scannerTypeSelect = document.getElementById('scanner-type');
    const loading = document.getElementById('loading');
    const resultsArea = document.getElementById('results-area');
    const resultsContent = document.getElementById('results-content');
    const shareBtn = document.getElementById('share-btn');
    const shareLinkContainer = document.getElementById('share-link-container');
    const shareUrlInput = document.getElementById('share-url');
    const copyShareBtn = document.getElementById('copy-share-btn');
    const scanInputContainer = document.getElementById('scan-input-container');
    const privateScanToggle = document.getElementById('private-scan-toggle');
    const newScanBtn = document.getElementById('new-scan-btn');
    const mainContainer = document.querySelector('.container');
    const scrollTopBtn = document.getElementById('scroll-to-top');
    const landingInfo = document.querySelector('.landing-info');
    const branchSelectionContainer = document.getElementById('branch-selection-container');
    const branchSelect = document.getElementById('branch-select');
    const repoLoader = document.getElementById('repo-loader');

    // Feedback Elements
    const feedbackModal = document.getElementById('feedback-modal');
    const openFeedbackBtn = document.getElementById('open-feedback-btn');
    const closeFeedbackBtn = document.getElementById('close-feedback-btn');
    const submitFeedbackBtn = document.getElementById('submit-feedback-btn');
    const stars = document.querySelectorAll('.star');
    const feedbackReview = document.getElementById('feedback-review');
    const feedbackContact = document.getElementById('feedback-contact');
    let selectedRating = 0;

    // Newsletter Elements
    const newsletterModal = document.getElementById('newsletter-modal');
    const closeNewsletterBtn = document.getElementById('close-newsletter-btn');
    const subscribeBtn = document.getElementById('subscribe-btn');
    const newsletterEmail = document.getElementById('newsletter-email');
    const newsletterConsent = document.getElementById('newsletter-consent');

    let currentResults = null;
    let currentSummary = null;
    let currentMetadata = null;
    let currentGradeReport = null;
    let currentScanId = null;
    let hasAutoOpenedFeedback = false;

    // Pagination State for Recent Scans
    let allRecentScans = [];
    let recentScansCurrentPage = 1;
    const recentScansPageSize = 5;

    let progressInterval = null;
    let lastFetchedUrl = '';
    let fetchBranchesTimeout = null;

    // Check for CLI Injected Data (Standalone HTML Report)
    if (window.CLI_INJECTED_DATA || window.CLI_INJECTED_DATA_B64) {
        let data = null;
        if (window.CLI_INJECTED_DATA_B64) {
            try {
                // Decode base64 to string, then parse JSON.
                // Using decodeURIComponent(escape(atob())) to gracefully handle UTF-8 chars
                data = JSON.parse(decodeURIComponent(escape(atob(window.CLI_INJECTED_DATA_B64))));
            } catch (e) {
                console.error("Failed to decode Base64 CLI data", e);
                data = window.CLI_INJECTED_DATA;
            }
        } else {
            data = window.CLI_INJECTED_DATA;
        }

        if (!data) return;

        const isHostedReport = window.location.pathname.startsWith('/report/');

        if (!isHostedReport) {
            // Hide all web app specific UI parts for standalone CLI
            if (scanInputContainer) scanInputContainer.style.display = 'none';
            if (document.querySelector('.tabs')) document.querySelector('.tabs').style.display = 'none';
            if (landingInfo) landingInfo.style.display = 'none';
            document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
            if (newsletterModal) newsletterModal.style.display = 'none';
            if (feedbackModal) feedbackModal.style.display = 'none';
        } else {
            if (scanInputContainer) scanInputContainer.classList.add('hidden');
            if (landingInfo) landingInfo.classList.add('collapsed');
        }

        const gradeReport = {
            overall: data.overall,
            cost: data.cost,
            security: data.security,
            container: data.container,
            dependencies: data.dependencies,
            analysis: data.analysis,
            metrics: data.metrics
        };

        currentResults = data.results;
        currentSummary = data.summary;
        currentMetadata = data.metadata || {};
        currentGradeReport = gradeReport;

        displayResults(data.results, data.summary, data.metadata, gradeReport);

        // Setup PDF export for standalone mode
        setupPdfExport();

        // Hide elements that don't make sense in standalone report
        if (!isHostedReport) {
            if (newScanBtn) newScanBtn.style.display = 'none';
            if (shareBtn) shareBtn.style.display = 'none';
        } else {
            // We need currentScanId to be populated for sharing to work
            const pathParts = window.location.pathname.split('/');
            const lastPart = pathParts[pathParts.length - 1];
            // Extract UUID from the last part (e.g. clean-repo-name-uuid)
            const uuidMatch = lastPart.match(/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i);
            if (uuidMatch) {
                currentScanId = uuidMatch[1];
            }

            // Register hosted-report button listeners (must happen before early return)
            if (newScanBtn) {
                newScanBtn.addEventListener('click', () => {
                    window.location.href = '/';
                });
            }

            if (shareBtn) {
                shareBtn.addEventListener('click', () => {
                    if (!currentScanId) return;
                    let cleanRepo = 'report';
                    if (currentMetadata && currentMetadata.repository_name) {
                        cleanRepo = currentMetadata.repository_name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'report';
                    }
                    const shareUrl = `${window.location.origin}/report/${cleanRepo}-${currentScanId}`;
                    if (shareUrlInput) shareUrlInput.value = shareUrl;
                    if (shareLinkContainer) shareLinkContainer.classList.remove('hidden');
                    shareBtn.textContent = 'Results Shared';
                });
            }

            if (copyShareBtn) {
                copyShareBtn.addEventListener('click', () => {
                    if (shareUrlInput) shareUrlInput.select();
                    document.execCommand('copy');
                    copyShareBtn.textContent = 'Copied!';
                    setTimeout(() => { copyShareBtn.textContent = 'Copy'; }, 2000);
                });
            }
        }

        // Ensure container is correctly styled for full-width report
        if (mainContainer) mainContainer.classList.add('expanded');

        return; // Skip normal web app initialization
    }

    // Check scanner availability on load
    checkScannerStatus();
    loadSharedResults();

    // Trigger Newsletter Modal after 3 seconds if not already closed
    if (!localStorage.getItem('newsletter_closed') && !window.location.search.includes('scan_id') && !window.location.pathname.startsWith('/report/')) {
        setTimeout(() => {
            if (newsletterModal) newsletterModal.classList.remove('hidden');
        }, 3000);
    }

    async function checkScannerStatus() {
        try {
            const response = await fetch('/api/scanner/status');
            if (!response.ok) return;

            const status = await response.json();

            const helpText = document.querySelector('.help-text');
            let warnings = [];

            // Check if comprehensive scanning is possible
            if (!status.comprehensive) {
                // No security or container scanners available
                const containersOption = scannerTypeSelect.querySelector('option[value="containers"]');
                const checkovOption = scannerTypeSelect.querySelector('option[value="checkov"]');
                const comprehensiveOption = scannerTypeSelect.querySelector('option[value="comprehensive"]');
                if (containersOption) containersOption.disabled = true;
                if (checkovOption) checkovOption.disabled = true;
                if (comprehensiveOption) comprehensiveOption.disabled = true;

                warnings.push('⚠️ Security scanners not installed (Checkov & container scanner)');
            } else {
                // At least one is available, but warn about missing ones
                if (!status.checkov) {
                    warnings.push('ℹ️ Checkov not installed (IaC security checks disabled)');
                }
                if (!status.containers) {
                    warnings.push('ℹ️ Container scanner not available');
                }
            }

            // Add warnings to help text
            if (helpText && warnings.length > 0) {
                helpText.innerHTML += ' <strong style="color: var(--warning);">' + warnings.join(' ') + '</strong>';
            }
        } catch (error) {
            console.error('Failed to check scanner status:', error);
        }
    }

    function setupPdfExport() {
        const exportPdfBtn = document.getElementById('export-pdf-btn');
        if (!exportPdfBtn) return;

        // Remove old listener if any (to prevent doubles)
        const newBtn = exportPdfBtn.cloneNode(true);
        exportPdfBtn.parentNode.replaceChild(newBtn, exportPdfBtn);

        newBtn.addEventListener('click', async () => {
            if (!currentResults) return;

            newBtn.classList.add('exporting');
            newBtn.disabled = true;
            newBtn.innerHTML = '<span class="export-pdf-icon">⏳</span> Preparing PDF...';

            try {
                const html = buildPdfDocument(
                    currentResults,
                    currentSummary,
                    currentMetadata,
                    currentGradeReport
                );
                const win = window.open('', '_blank', 'width=1050,height=820,scrollbars=yes,resizable=yes');
                if (!win) {
                    alert('Popup blocked! Please allow popups for this site to export PDF.');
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
                newBtn.innerHTML = '<span class="export-pdf-icon">⬇</span> Export PDF';
            }
        });
    }

    async function loadSharedResults() {
        const urlParams = new URLSearchParams(window.location.search);
        const scanId = urlParams.get('scan_id');

        if (scanId) {
            resetScanProgress();

            // Hide tabs during shared result loading
            const tabsNav = document.querySelector('.tabs');
            if (tabsNav) tabsNav.style.display = 'none';
            tabContents.forEach(c => c.classList.remove('active'));

            const progressDetails = document.querySelector('.progress-bar-container');
            const stepsDetails = document.querySelector('.loading-steps');
            const titleEl = document.getElementById('loading-title');
            const statusEl = document.getElementById('loading-status');

            if (titleEl) titleEl.textContent = 'Loading Report';
            if (statusEl) statusEl.textContent = 'Fetching shared results from server...';
            if (progressDetails) progressDetails.style.display = 'none';
            if (stepsDetails) stepsDetails.style.display = 'none';

            loading.classList.remove('hidden');
            try {
                const response = await fetch(`/api/results/${scanId}`);

                let data = {};
                if (response.headers.get('content-type')?.includes('application/json')) {
                    data = await response.json();
                }

                if (!response.ok) throw new Error(data.error || `Failed to load results (${response.status})`);

                currentResults = data.results;
                currentSummary = data.summary;
                currentMetadata = data.metadata || {};
                currentScanId = scanId;

                // Reconstruct grade report from saved data
                if (data.overall) {
                    currentGradeReport = {
                        overall: data.overall,
                        cost: data.cost,
                        security: data.security,
                        container: data.container,
                        analysis: data.analysis,
                        metrics: data.metrics
                    };
                }

                displayResults(data.results, data.summary, data.metadata, currentGradeReport);

                // Hide share button when viewing shared results (or keep it to resharing)
                // shareBtn.classList.add('hidden');
            } catch (error) {
                console.error('Error loading shared results:', error);
                alert('Could not load shared results: ' + error.message);
            } finally {
                loading.classList.add('hidden');
            }
        }
    }

    // Helper to open feedback modal
    function openFeedbackModal() {
        feedbackModal.classList.remove('hidden');
    }

    // Tab Switching
    tabs.forEach(tab => {
        tab.addEventListener('click', (e) => {
            const targetTab = tab.dataset.tab;
            if (!targetTab) return; // Allow normal link navigation for non-tab buttons

            tabs.forEach(t => t.classList.remove('active'));
            tabContents.forEach(c => c.classList.remove('active'));

            tab.classList.add('active');
            document.getElementById(`${targetTab}-tab`).classList.add('active');

            // Handle results visibility and container width
            if (targetTab === 'github') {
                if (currentResults) {
                    resultsArea.classList.remove('hidden');
                    if (scanInputContainer) scanInputContainer.classList.add('hidden');
                    if (mainContainer) mainContainer.classList.add('expanded');
                } else {
                    resultsArea.classList.add('hidden');
                    if (scanInputContainer) scanInputContainer.classList.remove('hidden');
                    if (landingInfo) landingInfo.classList.remove('collapsed');
                    if (mainContainer) mainContainer.classList.remove('expanded');
                }
            } else if (targetTab === 'recent-scans') {
                resultsArea.classList.add('hidden');
                if (mainContainer) mainContainer.classList.remove('expanded');
                loadRecentScans();
            } else {
                resultsArea.classList.add('hidden');
                if (mainContainer) mainContainer.classList.remove('expanded');
                // Ensure tabs are visible if switching to non-github tab
                const tabsNav = document.querySelector('.tabs');
                if (tabsNav) tabsNav.style.display = 'flex';
            }
        });
    });

    function showToast(message, type = 'error') {
        const container = document.getElementById('toast-container');
        if (!container) return;

        const toast = document.createElement('div');
        toast.className = `toast ${type}`;

        const icon = type === 'error' ? '❌' : '✅';
        toast.innerHTML = `<span>${icon}</span> <span>${escapeHtml(message)}</span>`;

        container.appendChild(toast);

        // Auto remove
        setTimeout(() => {
            toast.classList.add('fadeOut');
            setTimeout(() => toast.remove(), 300);
        }, 4000);
    }

    // Scan Repo
    scanRepoBtn.addEventListener('click', async () => {
        const url = repoUrlInput.value.trim();
        if (!url) {
            showToast('Please enter a repository URL');
            return;
        }

        const recipient = '';
        const isPrivate = privateScanToggle ? privateScanToggle.checked : false;

        await performScan('/api/scan/github', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({
                url,
                branch: (branchSelectionContainer && !branchSelectionContainer.classList.contains('hidden')) ? branchSelect.value : 'main',
                scanner: scannerTypeSelect ? scannerTypeSelect.value : 'comprehensive',
                recipient,
                is_private: isPrivate
            })
        });
    });

    // Branch Fetching Logic

    repoUrlInput.addEventListener('input', () => {
        const url = repoUrlInput.value.trim();
        if (url === lastFetchedUrl) return;

        if (fetchBranchesTimeout) clearTimeout(fetchBranchesTimeout);
        fetchBranchesTimeout = setTimeout(() => {
            fetchBranches(url);
        }, 1000);
    });

    // Also fetch on blur to be sure
    repoUrlInput.addEventListener('blur', () => {
        const url = repoUrlInput.value.trim();
        if (url !== lastFetchedUrl) {
            if (fetchBranchesTimeout) clearTimeout(fetchBranchesTimeout);
            fetchBranches(url);
        }
    });

    async function fetchBranches(url) {
        if (!url || (!url.startsWith('http') && !url.includes('git@'))) {
            if (branchSelectionContainer) branchSelectionContainer.classList.add('hidden');
            return;
        }

        lastFetchedUrl = url;
        if (repoLoader) repoLoader.classList.remove('hidden');
        if (branchSelectionContainer) branchSelectionContainer.classList.add('hidden');

        try {
            const response = await fetch('/api/repo/branches', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url })
            });

            if (!response.ok) throw new Error('Failed to fetch branches');

            const data = await response.json();
            if (data.branches && data.branches.length > 0) {
                if (branchSelect) {
                    branchSelect.innerHTML = data.branches.map(b => `<option value="${escapeHtml(b)}">${escapeHtml(b)}</option>`).join('');
                    // Pre-select the repository's actual default branch when available
                    if (data.default_branch) {
                        const defaultOption = branchSelect.querySelector(`option[value="${CSS.escape(data.default_branch)}"]`);
                        if (defaultOption) defaultOption.selected = true;
                    }
                }
                if (branchSelectionContainer) branchSelectionContainer.classList.remove('hidden');
            }
        } catch (error) {
            console.error('Error fetching branches:', error);
            // Fallback: hide branch selection on error
            if (branchSelectionContainer) branchSelectionContainer.classList.add('hidden');
        } finally {
            if (repoLoader) repoLoader.classList.add('hidden');
        }
    }

    // Share Results
    shareBtn.addEventListener('click', async () => {
        if (!currentResults) return;

        shareBtn.disabled = true;
        shareBtn.textContent = 'Saving...';

        try {
            if (currentScanId) {
                let cleanRepo = "report";
                if (currentMetadata && currentMetadata.repository_name) {
                    cleanRepo = currentMetadata.repository_name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || "report";
                }
                const shareUrl = `${window.location.origin}/report/${cleanRepo}-${currentScanId}`;
                shareUrlInput.value = shareUrl;
                shareLinkContainer.classList.remove('hidden');
                shareBtn.textContent = 'Results Shared';
                return;
            }

            const response = await fetch('/api/results/save', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    results: currentResults,
                    summary: currentSummary,
                    metadata: currentMetadata,
                    overall: currentGradeReport ? currentGradeReport.overall : null,
                    cost: currentGradeReport ? currentGradeReport.cost : null,
                    security: currentGradeReport ? currentGradeReport.security : null,
                    container: currentGradeReport ? currentGradeReport.container : null,
                    analysis: currentGradeReport ? currentGradeReport.analysis : null,
                    metrics: currentGradeReport ? currentGradeReport.metrics : null,
                    is_private: currentMetadata ? currentMetadata.is_private : false
                })
            });
            let data = {};
            if (response.headers.get('content-type')?.includes('application/json')) {
                data = await response.json();
            }

            if (!response.ok) throw new Error(data.error || `Server error (${response.status})`);

            currentScanId = data.id;
            const shareUrl = data.share_url || `${window.location.origin}/report/${data.id}`;
            shareUrlInput.value = shareUrl;
            shareLinkContainer.classList.remove('hidden');
            shareBtn.textContent = 'Results Shared';
        } catch (error) {
            alert('Error sharing results: ' + error.message);
            shareBtn.textContent = 'Share Results';
            shareBtn.disabled = false;
        }
    });

    copyShareBtn.addEventListener('click', () => {
        shareUrlInput.select();
        document.execCommand('copy');
        copyShareBtn.textContent = 'Copied!';
        setTimeout(() => {
            copyShareBtn.textContent = 'Copy';
        }, 2000);
    });

    // New Scan Button
    if (newScanBtn) {
        newScanBtn.addEventListener('click', () => {
            if (window.location.pathname.startsWith('/report/')) {
                window.location.href = '/';
                return;
            }
            resultsArea.classList.add('hidden');
            if (scanInputContainer) scanInputContainer.classList.remove('hidden');
            if (landingInfo) landingInfo.classList.remove('collapsed');
            repoUrlInput.value = ''; // Optional: clear input or keep it

            // Restore tabs
            const tabsNav = document.querySelector('.tabs');
            if (tabsNav) tabsNav.style.display = 'flex';
            const activeTabBtn = document.querySelector('.tab-btn.active');
            if (activeTabBtn) {
                const targetTab = activeTabBtn.dataset.tab;
                const tabEl = document.getElementById(`${targetTab}-tab`);
                if (tabEl) tabEl.classList.add('active');
            }

            // Reset results
            currentResults = null;
            currentSummary = null;
            currentMetadata = null;
            currentGradeReport = null;
            if (mainContainer) mainContainer.classList.remove('expanded');
        });
    }

    // Export PDF Button
    setupPdfExport();


    function resetScanProgress() {
        if (progressInterval) clearInterval(progressInterval);
        const steps = ['step-clone', 'step-init', 'step-iac', 'step-containers', 'step-report'];
        steps.forEach(id => {
            const el = document.getElementById(id);
            if (el) {
                el.classList.remove('active', 'completed');
                const icon = el.querySelector('.step-icon');
                if (icon) icon.textContent = '⏳';
            }
        });
        const bar = document.getElementById('progress-bar-fill');
        if (bar) bar.style.width = '0%';
        const status = document.getElementById('loading-status');
        if (status) status.textContent = 'Connecting to repository...';

        const titleEl = document.getElementById('loading-title');
        if (titleEl) titleEl.textContent = 'Analyzing Infrastructure';

        const progressDetails = document.querySelector('.progress-bar-container');
        const stepsDetails = document.querySelector('.loading-steps');
        if (progressDetails) progressDetails.style.display = 'block';
        if (stepsDetails) stepsDetails.style.display = 'flex';
    }

    function startScanProgress() {
        resetScanProgress();
        let progress = 0;
        const bar = document.getElementById('progress-bar-fill');
        const status = document.getElementById('loading-status');

        const steps = [
            { id: 'step-clone', threshold: 15, text: 'Cloning repository...' },
            { id: 'step-init', threshold: 30, text: 'Initializing scanners...' },
            { id: 'step-iac', threshold: 60, text: 'Running IaC Security & Cost Audit...' },
            { id: 'step-containers', threshold: 85, text: 'Scanning for container vulnerabilities...' },
            { id: 'step-report', threshold: 95, text: 'Finalizing report...' }
        ];

        let currentStepIdx = 0;

        progressInterval = setInterval(() => {
            // Slower progress as it gets higher to avoid "finishing" too early
            const increment = progress < 70 ? 0.8 : (progress < 90 ? 0.3 : 0.05);
            progress = Math.min(progress + increment, 98);

            if (bar) bar.style.width = `${progress}%`;

            // Update steps based on progress
            steps.forEach((step, idx) => {
                const el = document.getElementById(step.id);
                if (!el) return;

                if (progress >= step.threshold) {
                    if (!el.classList.contains('completed')) {
                        el.classList.add('completed');
                        el.classList.remove('active');
                        const icon = el.querySelector('.step-icon');
                        if (icon) icon.textContent = '✅';
                    }
                } else {
                    // Check if this should be the active step
                    const prevStepCompleted = idx === 0 || progress >= steps[idx - 1].threshold;
                    if (prevStepCompleted && !el.classList.contains('completed')) {
                        if (!el.classList.contains('active')) {
                            el.classList.add('active');
                            if (status) status.textContent = step.text;
                            currentStepIdx = idx;
                        }
                    }
                }
            });
        }, 100);
    }

    function completeScanProgress() {
        if (progressInterval) clearInterval(progressInterval);
        const bar = document.getElementById('progress-bar-fill');
        if (bar) {
            bar.style.width = '100%';
            bar.style.transition = 'width 0.2s ease-out';
        }

        const steps = ['step-clone', 'step-init', 'step-iac', 'step-containers', 'step-report'];
        steps.forEach(id => {
            const el = document.getElementById(id);
            if (el) {
                el.classList.add('completed');
                el.classList.remove('active');
                const icon = el.querySelector('.step-icon');
                if (icon) icon.textContent = '✅';
            }
        });
        const status = document.getElementById('loading-status');
        if (status) status.textContent = 'Scan completed successfully!';
    }

    async function performScan(url, options) {
        loading.classList.remove('hidden');
        resultsArea.classList.add('hidden');

        // Hide tabs and active content to avoid "empty bar" during loading
        const tabsNav = document.querySelector('.tabs');
        if (tabsNav) tabsNav.style.display = 'none';
        tabContents.forEach(c => c.classList.remove('active'));

        if (scanInputContainer) scanInputContainer.classList.add('hidden'); // Hide input
        resultsContent.innerHTML = '';
        currentScanId = null;

        startScanProgress();

        try {
            const response = await fetch(url, options);

            let data = {};
            if (response.headers.get('content-type')?.includes('application/json')) {
                data = await response.json();
            }

            if (!response.ok) {
                throw new Error(data.error || `Scan failed (${response.status})`);
            }

            completeScanProgress();

            // Small delay to let the user see the "100%" state
            await new Promise(resolve => setTimeout(resolve, 500));

            currentResults = data.results;
            currentSummary = data.summary;
            currentMetadata = data.metadata || {};
            currentGradeReport = {
                overall: data.overall,
                cost: data.cost,
                security: data.security,
                container: data.container,
                analysis: data.analysis,
                metrics: data.metrics
            };

            displayResults(data.results, data.summary, data.metadata, currentGradeReport);

            // Auto-save scan so it appears in Recent Scans history
            autoSaveScan(data);

            // Reset share state
            shareLinkContainer.classList.add('hidden');
            shareBtn.textContent = 'Share Results';
            shareBtn.disabled = false;
        } catch (error) {
            if (progressInterval) clearInterval(progressInterval);
            showToast(error.message);

            // Restore tabs and active content on failure
            const tabsNav = document.querySelector('.tabs');
            if (tabsNav) tabsNav.style.display = 'flex';
            const activeTabBtn = document.querySelector('.tab-btn.active');
            if (activeTabBtn) {
                const targetTab = activeTabBtn.dataset.tab;
                const tabEl = document.getElementById(`${targetTab}-tab`);
                if (tabEl) tabEl.classList.add('active');
            }

            if (scanInputContainer) scanInputContainer.classList.remove('hidden'); // Show input again on failure
            if (landingInfo) landingInfo.classList.remove('collapsed'); // Show info cards again on failure
            if (mainContainer) mainContainer.classList.remove('expanded');
        } finally {
            loading.classList.add('hidden');
            resetScanProgress();
        }
    }

    async function autoSaveScan(data) {
        try {
            const response = await fetch('/api/results/save', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    results: data.results,
                    summary: data.summary,
                    metadata: data.metadata,
                    overall: data.overall,
                    cost: data.cost,
                    security: data.security,
                    container: data.container,
                    analysis: data.analysis,
                    metrics: data.metrics,
                    is_private: data.metadata ? data.metadata.is_private : false
                })
            });
            if (!response.ok) {
                console.warn(`Auto-save failed with status ${response.status}`);
                return;
            }

            const result = await response.json();
            if (result.id) {
                currentScanId = result.id;
            }
        } catch (e) {
            // Silent fail – auto-save is best-effort
            console.warn('Auto-save failed:', e);
        }
    }

    async function loadRecentScans() {
        const loadingEl = document.getElementById('recent-scans-loading');
        const emptyEl = document.getElementById('recent-scans-empty');
        const listEl = document.getElementById('recent-scans-list');
        const paginationEl = document.getElementById('recent-scans-pagination');

        if (!listEl) return;

        loadingEl.classList.remove('hidden');
        emptyEl.classList.add('hidden');
        if (paginationEl) paginationEl.classList.add('hidden');
        listEl.innerHTML = '';

        try {
            const response = await fetch('/api/scans/recent');
            if (!response.ok) throw new Error(`Server error (${response.status})`);

            const data = await response.json();
            allRecentScans = data.scans || [];
            recentScansCurrentPage = 1;

            loadingEl.classList.add('hidden');

            if (allRecentScans.length === 0) {
                emptyEl.classList.remove('hidden');
                return;
            }

            displayRecentScansPage();
        } catch (e) {
            loadingEl.classList.add('hidden');
            listEl.innerHTML = `<p class="recent-scans-error">Could not load scan history.</p>`;
        }
    }

    function displayRecentScansPage() {
        const listEl = document.getElementById('recent-scans-list');
        const paginationEl = document.getElementById('recent-scans-pagination');
        if (!listEl) return;

        const start = (recentScansCurrentPage - 1) * recentScansPageSize;
        const end = start + recentScansPageSize;
        const pageScans = allRecentScans.slice(start, end);

        listEl.innerHTML = pageScans.map(scan => renderScanHistoryCard(scan)).join('');

        if (allRecentScans.length > recentScansPageSize) {
            if (paginationEl) paginationEl.classList.remove('hidden');
            updatePaginationControls();
        } else {
            if (paginationEl) paginationEl.classList.add('hidden');
        }
    }

    function updatePaginationControls() {
        const prevBtn = document.getElementById('prev-page-btn');
        const nextBtn = document.getElementById('next-page-btn');
        const pageNumbers = document.getElementById('page-numbers');

        const totalPages = Math.ceil(allRecentScans.length / recentScansPageSize);

        if (prevBtn) prevBtn.disabled = recentScansCurrentPage === 1;
        if (nextBtn) nextBtn.disabled = recentScansCurrentPage === totalPages;

        if (pageNumbers) {
            let html = '';
            // Show up to 5 page buttons
            let startPage = Math.max(1, recentScansCurrentPage - 2);
            let endPage = Math.min(totalPages, startPage + 4);
            if (endPage - startPage < 4) startPage = Math.max(1, endPage - 4);

            for (let i = startPage; i <= endPage; i++) {
                html += `<div class="page-number ${i === recentScansCurrentPage ? 'active' : ''}" data-page="${i}">${i}</div>`;
            }

            if (totalPages > 1) {
                html += `<span class="pagination-info">Page ${recentScansCurrentPage} of ${totalPages}</span>`;
            }

            pageNumbers.innerHTML = html;

            // Add listeners to page numbers
            pageNumbers.querySelectorAll('.page-number').forEach(btn => {
                btn.onclick = () => {
                    recentScansCurrentPage = parseInt(btn.dataset.page);
                    displayRecentScansPage();
                    document.getElementById('recent-scans-tab').scrollTop = 0;
                };
            });
        }
    }

    // Add event listeners for pagination buttons
    const prevPageBtn = document.getElementById('prev-page-btn');
    const nextPageBtn = document.getElementById('next-page-btn');

    if (prevPageBtn) {
        prevPageBtn.onclick = () => {
            if (recentScansCurrentPage > 1) {
                recentScansCurrentPage--;
                displayRecentScansPage();
                document.getElementById('recent-scans-tab').scrollTop = 0;
            }
        };
    }

    if (nextPageBtn) {
        nextPageBtn.onclick = () => {
            const totalPages = Math.ceil(allRecentScans.length / recentScansPageSize);
            if (recentScansCurrentPage < totalPages) {
                recentScansCurrentPage++;
                displayRecentScansPage();
                document.getElementById('recent-scans-tab').scrollTop = 0;
            }
        };
    }

    function renderScanHistoryCard(scan) {
        const gradeColor = { A: '#10b981', B: '#3b82f6', C: '#f59e0b', D: '#ef4444', F: '#dc2626' };

        const gradePill = (grade, label) => {
            if (!grade) return '';
            const color = gradeColor[grade.letter] || '#6b7280';
            return `<span class="grade-pill" style="background:${color}22; border-color:${color}; color:${color}" title="${escapeHtml(label)}: ${grade.percentage}%">${escapeHtml(label)} ${escapeHtml(grade.letter)}</span>`;
        };

        const recipientBadge = '';

        let cleanRepo = "report";
        if (scan.repository_name) {
            cleanRepo = scan.repository_name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || "report";
        }
        const viewUrl = `${window.location.origin}/report/${cleanRepo}-${scan.id}`;

        return `
        <div class="scan-history-card">
            <div class="scan-history-main">
                <a class="scan-repo-name" href="${viewUrl}" target="_blank">
                    <span class="scan-repo-icon">📦</span>${escapeHtml(scan.repository_name)}
                </a>
                <div class="scan-grades">
                    ${gradePill(scan.overall_grade, 'Overall')}
                    ${gradePill(scan.cost_grade, 'Cost')}
                    ${gradePill(scan.security_grade, 'Sec')}
                    ${scan.container_grade ? gradePill(scan.container_grade, 'Container') : ''}
                </div>
            </div>
            <div class="scan-history-meta">
                <span class="scan-date">🕐 ${escapeHtml(scan.scan_timestamp)}</span>
                ${scan.branch ? `<span class="scan-branch"><svg style="display:inline-block;vertical-align:text-bottom;margin-right:4px;" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="3" x2="6" y2="15"></line><circle cx="18" cy="6" r="3"></circle><circle cx="6" cy="18" r="3"></circle><path d="M18 9a9 9 0 0 1-9 9"></path></svg>${escapeHtml(scan.branch)}</span>` : ''}
                <span class="scan-type">🔬 ${escapeHtml(formatScannerName(scan.scanner_type))}</span>
                <span class="scan-findings">⚠️ ${scan.total_findings} findings</span>
                ${recipientBadge}
            </div>
            <div class="scan-history-actions">
                <a class="scan-view-btn" href="${viewUrl}" target="_blank">View Full Report →</a>
            </div>
        </div>`;
    }

    function displayResults(results, summary, metadata, gradeReport) {
        resultsArea.classList.remove('hidden');
        if (landingInfo) landingInfo.classList.add('collapsed');
        if (mainContainer) mainContainer.classList.add('expanded');

        // Add metadata header if available
        let metadataHtml = '';
        if (metadata && metadata.repository_url) {
            metadataHtml = `
                <div class="report-metadata">
                    <div class="metadata-header">
                        <h3>📋 Report Information</h3>
                    </div>
                    <div class="metadata-grid">
                        <div class="metadata-item">
                            <span class="metadata-label">Repository:</span>
                            <span class="metadata-value">
                                <a href="${escapeHtml(safeUrl(metadata.repository_url))}" target="_blank" rel="noopener noreferrer">
                                    ${escapeHtml(metadata.repository_name || metadata.repository_url)}
                                </a>
                            </span>
                        </div>

                        ${metadata.scan_timestamp ? `
                        <div class="metadata-item">
                            <span class="metadata-label">Scanned:</span>
                            <span class="metadata-value">${escapeHtml(metadata.scan_timestamp)}</span>
                        </div>
                        ` : ''}
                        ${metadata.branch ? `
                        <div class="metadata-item">
                            <span class="metadata-label"><svg style="display:inline-block;vertical-align:text-bottom;margin-right:4px;opacity:0.7;" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="3" x2="6" y2="15"></line><circle cx="18" cy="6" r="3"></circle><circle cx="6" cy="18" r="3"></circle><path d="M18 9a9 9 0 0 1-9 9"></path></svg> Branch:</span>
                            <span class="metadata-value">${escapeHtml(metadata.branch)}</span>
                        </div>
                        ` : ''}
                        ${metadata.resource_count ? `
                        <div class="metadata-item">
                            <span class="metadata-label">Resources Scanned:</span>
                            <span class="metadata-value">${escapeHtml(metadata.resource_count)}</span>
                        </div>
                        ` : ''}
                    </div>
                </div>
            `;
        }

        // Add grade report if available
        let gradeHtml = '';
        if (gradeReport) {
            gradeHtml = renderGradeReport(gradeReport);
        }

        // Add summary if available
        let summaryHtml = '';
        if (summary) {
            summaryHtml = `
                <div class="summary-grid">
                    <div class="stat-card total">
                        <div class="stat-value">${summary.total}</div>
                        <div class="stat-label">Total Findings</div>
                    </div>
                    <div class="stat-card">
                        <div class="stat-value">${summary.unique_rules || 0}</div>
                        <div class="stat-label">Unique Rules</div>
                    </div>
                    ${summary.regex_findings !== undefined ? `
                    <div class="stat-card">
                        <div class="stat-value">${summary.regex_findings}</div>
                        <div class="stat-label">Cost Findings</div>
                    </div>` : ''}
                    ${summary.checkov_findings !== undefined ? `
                    <div class="stat-card">
                        <div class="stat-value">${summary.checkov_findings}</div>
                        <div class="stat-label">IaC Security</div>
                    </div>` : ''}
                    ${summary.grype_findings !== undefined ? `
                    <div class="stat-card">
                        <div class="stat-value">${summary.grype_findings}</div>
                        <div class="stat-label">Container Vulnerabilities</div>
                    </div>` : ''}
                    <div class="stat-card">
                        <div class="stat-value scanner-name">${formatScannerName(summary.scanner_used)}</div>
                        <div class="stat-label">Scanner Used</div>
                    </div>
                </div>
            `;
        }

        resultsContent.innerHTML = metadataHtml + gradeHtml + summaryHtml;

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

        let html = '<div class="results-grid-layout">';

        // Cost Column
        if (showCost) {
            html += `
                <div class="results-column">
                    <h3 class="column-title cost">💰 Cost Optimization</h3>
                    ${costFindings.length > 0 ? renderFindingsList(costFindings) : '<div class="empty-state">✅ No cost issues found.</div>'}
                </div>
            `;
        }

        // IaC Security Column
        if (showIaC) {
            html += `
                <div class="results-column">
                    <h3 class="column-title security">🔒 IaC Security</h3>
                    ${iacSecurityFindings.length > 0 ? renderFindingsList(iacSecurityFindings) : '<div class="empty-state">✅ No IaC security issues found.</div>'}
                </div>
            `;
        }

        // Container Security Column
        if (showContainers) {
            html += `
                <div class="results-column">
                    <h3 class="column-title security">🐳 Container Security</h3>
                    ${containerFindings.length > 0 ? renderContainerFindings(containerFindings) : '<div class="empty-state">✅ No container vulnerabilities found.</div>'}
                </div>
            `;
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

        resultsContent.innerHTML += html;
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
            <div class="grade-report-section">
                <h3 class="section-title">
                    Java Dependency Security
                </h3>

                ${!grade ? `
                    <div class="finding-detail">
                        <strong>Dependency Security:</strong> N/A
                    </div>
                ` : ''}

                <div class="finding-detail">
                    <strong>Manifests scanned:</strong>
                    ${escapeHtml(scanned)}/${escapeHtml(total)}
                </div>

                <div class="finding-detail">
                    <strong>Total vulnerabilities:</strong>
                    ${sortedFindings.length}
                </div>

                ${coverage.length ? `
                    <div class="finding-card">
                        <h4>Dependency Scan Coverage</h4>

                        ${coverage.map(entry => `
                            <div class="finding-detail">
                                <strong>
                                    ${escapeHtml(entry.file)}
                                    —
                                    ${escapeHtml(
                                        String(
                                            entry.status || 'unknown'
                                        ).toUpperCase()
                                    )}
                                </strong>
                                <div style="overflow-wrap:anywhere;">
                                    ${escapeHtml(entry.reason)}
                                </div>
                            </div>
                        `).join('')}
                    </div>
                ` : ''}

                ${sortedFindings.length ? sortedFindings.map(
                    finding => `
                        <div class="finding-card ${escapeHtml(finding.severity)}">
                            <div class="finding-header">
                                <span class="finding-title">
                                    ${escapeHtml(finding.rule_id)}
                                </span>

                                <span class="severity-badge ${escapeHtml(finding.severity)}">
                                    ${escapeHtml(finding.severity)}
                                </span>
                            </div>

                            <div class="finding-detail">
                                ${escapeHtml(
                                    finding.description ||
                                    finding.rule_name ||
                                    ''
                                )}
                            </div>

                            <div class="finding-detail">
                                <strong>Package:</strong>
                                ${escapeHtml(finding.package || 'Unknown')}
                            </div>

                            <div class="finding-detail">
                                <strong>Installed version:</strong>
                                ${escapeHtml(finding.package_version || 'Unknown')}
                            </div>

                            <div class="finding-detail">
                                <strong>Fixed version:</strong>
                                ${escapeHtml(finding.fix_version || 'N/A')}
                            </div>

                            <div class="finding-detail">
                                <strong>Manifest:</strong>
                                ${escapeHtml(finding.file)}${finding.line ? `:${escapeHtml(finding.line)}` : ''}
                            </div>

                            ${finding.remediation ? `
                                <div class="finding-detail">
                                    <strong>Fix:</strong>
                                    ${escapeHtml(finding.remediation)}
                                </div>
                            ` : ''}
                        </div>
                    `
                ).join('') : `
                    <div class="empty-state">
                        ${escapeHtml(emptyMessage)}
                    </div>
                `}
            </div>
        `;
    }

    function renderFindingsList(groups) {
        return groups.map(([ruleId, findings]) => {
            const first = findings[0];
            const fileCount = findings.length;
            return `
                <div class="finding-card ${escapeHtml(first.severity)}">
                    <div class="finding-header">
                        <span class="finding-title">${escapeHtml(first.rule_name)}</span>
                        <span class="severity-badge ${escapeHtml(first.severity)}">${escapeHtml(first.severity)}</span>
                    </div>
                ${first.description && first.description !== 'null' ? `
                <div class="finding-detail" title="${escapeHtml(first.full_description || first.description)}">
                    <strong>Problem:</strong> ${escapeHtml(first.description)}
                </div>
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
                    const confIcon = minConf === 'high' ? '🟢' : minConf === 'medium' ? '🟡' : '⚪';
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
                        return `<div class="finding-detail">
                            <strong>Estimated Saving:</strong>
                            <span style="color:var(--success);font-weight:600;" title="${escapeHtml(assumptions)}">${savingStr}/mo ${confIcon}</span>${countNote}
                            ${afterStr ? `<span style="color:var(--text-secondary);font-size:0.85em;margin-left:6px;">current: ${fmt2(totalBefore)} → after: ${afterStr}</span>` : ''}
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
                    return `<div class="finding-detail">
                        <strong>Potential Savings:</strong> <span style="color: var(--success); font-weight: 600;">${escapeHtml(aggregatedSavings)}</span>
                    </div>`;
                })() : ''}
                <details class="occurrences-expand">
                    <summary class="finding-detail occurrences-summary">
                        <strong>Occurrences:</strong> ${fileCount} ${fileCount === 1 ? 'location' : 'locations'}
                    </summary>
                <div class="occurrences-list">
                    ${findings.map(f => {
                // Different display for different scanners
                let displayText = `📄 ${escapeHtml(f.file)}${f.line ? `:${escapeHtml(f.line)}` : ''}`;

                if (f.scanner === 'checkov' && f.match_content && f.match_content.startsWith('Resource: ')) {
                    // Checkov - show resource name
                    const resourceName = f.match_content.replace('Resource: ', '');
                    displayText = `🔹 ${escapeHtml(resourceName)} <span style="color: var(--text-secondary); font-size: 0.9em;">(${escapeHtml(f.file)}:${escapeHtml(f.line)})</span>`;
                } else if ((f.scanner === 'docker-scout' || f.scanner === 'grype') && f.image) {
                    // Docker Scout / Grype - show image and package info
                    const cveNumber = f.rule_id || 'UNKNOWN';
                    displayText = `🐳 ${escapeHtml(f.image)}<br/><span style="color: var(--text-secondary); font-size: 0.9em;">Package: ${escapeHtml(f.package)}@${escapeHtml(f.package_version)}</span><br/><span style="color: var(--warning); font-size: 0.85em; font-weight: 500;">${escapeHtml(cveNumber)}</span>`;
                }

                return `
                        <div class="occurrence-item">
                            <strong>${displayText}</strong>
                            ${f.scanner !== 'checkov' && f.scanner !== 'docker-scout' && f.scanner !== 'grype' && f.match_content ? `<div class="code-block">${escapeHtml(f.match_content)}</div>` : ''}
                        </div>
                    `}).join('')}
                </div>
                </details>
                <div class="finding-detail">
                    <strong>Fix:</strong> <span>${linkifyUrls(first.remediation, 500)}</span>
                </div>
            </div>
        `;
        }).join('');
    }

    // EPSS (FIRST.org): probability, 0-1, that a CVE is exploited in the next
    // 30 days. Shown next to severity; within a severity, highest first.
    // Functions only: results can render before later statements in initApp run.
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
                                                                <strong>Exploit probability (<a href="https://www.first.org/epss/" target="_blank" rel="noopener noreferrer" class="remediation-link">EPSS</a>):</strong> ${formatEpssPct(f.epss_score)} chance of exploitation in the next 30 days${pctl}${date}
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
            const totalVulns = findings.length;

            // Determine highest severity for border color
            const highestSeverity =
                severityCount.Critical > 0 ? 'Critical' :
                    severityCount.High > 0 ? 'High' :
                        severityCount.Medium > 0 ? 'Medium' :
                            severityCount.Low > 0 ? 'Low' : '';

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
                <div class="image-card ${highestSeverity}">
                    <div class="image-card-header" onclick="toggleImageCard('${imageId}')">
                        <div class="image-card-title">
                            <span class="image-icon">🐳</span>
                            <span class="image-name">${escapeHtml(image)}</span>
                            <span class="expand-icon" id="${imageId}-icon">▶</span>
                        </div>
                        <div class="image-summary">
                            ${severityCount.Critical > 0 ? `<span class="severity-count critical-count">🔴 ${severityCount.Critical} Critical</span>` : ''}
                            ${severityCount.High > 0 ? `<span class="severity-count high-count">🟠 ${severityCount.High} High</span>` : ''}
                            ${severityCount.Medium > 0 ? `<span class="severity-count medium-count">🟡 ${severityCount.Medium} Medium</span>` : ''}
                            ${severityCount.Low > 0 ? `<span class="severity-count low-count">⚪ ${severityCount.Low} Low</span>` : ''}
                        </div>
                        <div class="image-meta">
                            <span>📦 ${packages.size} packages affected</span>
                            ${fixableCount > 0 ? `<span class="fixable-notice">⚠️ Fix available for ${fixableCount} ${fixableCount === 1 ? 'issue' : 'issues'}</span>` : ''}
                            ${notableEpssCount > 0 ? `<span class="epss-notice" title="EPSS (FIRST.org): probability of exploitation in the next 30 days">🎯 ${notableEpssCount} ${notableEpssCount === 1 ? 'CVE' : 'CVEs'} with EPSS ≥ 10%</span>` : ''}
                        </div>
                    </div>
                    <div class="image-card-content" id="${imageId}" style="display: none;">
                        ${Object.entries(bySeverity).map(([severity, vulns]) => {
                if (vulns.length === 0) return '';
                const severityIcon = { 'Critical': '🔴', 'High': '🟠', 'Medium': '🟡', 'Low': '⚪' };
                const severityGroupId = `severity-${imageId}-${severity}`;

                // Auto-expand the highest severity group with findings
                const isExpanded = severity === firstNonEmptySeverity;

                return `
                                <div class="severity-group">
                                    <div class="severity-group-header" onclick="toggleSeverityGroup('${severityGroupId}')">
                                        <span>${severityIcon[severity]} ${severity} (${vulns.length})</span>
                                        <span class="severity-expand-icon" id="${severityGroupId}-icon">${isExpanded ? '▼' : '▶'}</span>
                                    </div>
                                    <div class="cve-list" id="${severityGroupId}" style="display: ${isExpanded ? 'flex' : 'none'};">
                                        ${vulns.map((v, idx) => {
                    const cveId = `cve-${imageId}-${severity}-${idx}`;
                    return `
                                                <div class="cve-item">
                                                    <div class="cve-summary" onclick="toggleCVE('${cveId}')">
                                                        <span class="cve-id">${escapeHtml(v.rule_id)}</span>
                                                        ${renderEpssChip(v)}
                                                        <span class="cve-package">${escapeHtml(v.package)}@${escapeHtml(v.package_version)}${v.fix_version && v.fix_version !== 'N/A' && v.fix_version !== null ? ` → ${escapeHtml(v.fix_version)}` : ''}</span>
                                                        <span class="cve-short-desc">${v.description ? escapeHtml(v.description.substring(0, 60) + (v.description.length > 60 ? '...' : '')) : ''}</span>
                                                        <span class="cve-expand-icon" id="${cveId}-icon">▼</span>
                                                    </div>
                                                    <div class="cve-details" id="${cveId}" style="display: none;">
                                                        ${(v.full_description || v.description) ? `
                                                            <div class="cve-detail-section">
                                                                <strong>Description:</strong>
                                                                <div class="markdown-rendered" style="margin-top: 8px; font-size: 0.85rem; line-height: 1.5;">${(() => {
                        const raw = v.description || v.full_description;
                        if (!window.marked) return escapeHtml(raw);
                        const rendered = window.marked.parse(raw);
                        return window.DOMPurify ? window.DOMPurify.sanitize(rendered) : escapeHtml(raw);
                    })()}</div>
                                                            </div>
                                                        ` : ''}
                                                        ${renderEpssDetail(v)}
                                                        <div class="cve-detail-section">
                                                            <strong>Package:</strong> ${escapeHtml(v.package)}@${escapeHtml(v.package_version)}
                                                        </div>
                                                        ${v.remediation ? `
                                                            <div class="cve-detail-section">
                                                                <strong>${v.fix_version && v.fix_version !== 'N/A' && v.fix_version !== null ? 'Fix' : 'Status'}:</strong> <span>${linkifyUrls(v.remediation, 500)}</span>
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
                </div>
            `;
        }).join('');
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
            const parsed = new URL(url, window.location.origin);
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
            escaped = truncateText(str, maxLength);
        }

        return escaped;
    }

    // Feedback Logic
    if (openFeedbackBtn) {
        openFeedbackBtn.addEventListener('click', () => {
            openFeedbackModal();
        });
    }

    if (closeFeedbackBtn) {
        closeFeedbackBtn.addEventListener('click', (e) => {
            e.preventDefault();
            feedbackModal.classList.add('hidden');
        });
    }

    if (feedbackModal) {
        window.addEventListener('click', (e) => {
            if (e.target === feedbackModal) {
                feedbackModal.classList.add('hidden');
            }
        });

        // Global scroll listener for feedback and scroll-to-top button
        window.addEventListener('scroll', () => {
            // 1. Handle Scroll-to-Top Button visibility
            if (window.scrollY > 400) {
                scrollTopBtn.classList.remove('hidden');
            } else {
                scrollTopBtn.classList.add('hidden');
            }

            // 2. Handle Auto-open feedback on scroll
            if (hasAutoOpenedFeedback || !currentResults || resultsArea.classList.contains('hidden')) return;

            // Check if user scrolled near the bottom (80% of the page)
            const scrollPercent = (window.innerHeight + window.scrollY) / document.documentElement.scrollHeight;
            if (scrollPercent > 0.8) {
                hasAutoOpenedFeedback = true;
                setTimeout(openFeedbackModal, 1000); // Small delay for better feel
            }
        });

        // Scroll to top execution
        if (scrollTopBtn) {
            scrollTopBtn.addEventListener('click', () => {
                window.scrollTo({
                    top: 0,
                    behavior: 'smooth'
                });
            });
        }
    }

    stars.forEach(star => {
        star.addEventListener('mouseover', () => {
            const val = parseInt(star.dataset.value);
            highlightStars(val);
        });

        star.addEventListener('mouseout', () => {
            highlightStars(selectedRating);
        });

        star.addEventListener('click', () => {
            selectedRating = parseInt(star.dataset.value);
            highlightStars(selectedRating);
        });
    });

    function highlightStars(count) {
        stars.forEach(s => {
            if (parseInt(s.dataset.value) <= count) {
                s.classList.add('active');
            } else {
                s.classList.remove('active');
            }
        });
    }

    function renderSavingsCard(est, trafficProfile) {
        if (!est || (est.low_usd_month === 0 && est.high_usd_month === 0 && !est.total_infra_cost_usd_month)) return '';

        const low  = est.low_usd_month  || 0;
        const high = est.high_usd_month || 0;
        const total = est.total_infra_cost_usd_month;
        const pctLoTot = est.savings_pct_of_total_low;
        const pctHiTot = est.savings_pct_of_total_high;
        const pctLoDet = est.savings_pct_of_detectable_low;
        const pctHiDet = est.savings_pct_of_detectable_high;
        const provider = est.cost_provider || 'internal';
        const profile  = trafficProfile || 'small';

        const savingRange = low === high
            ? `$${low.toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2})}`
            : `$${low.toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2})} – $${high.toLocaleString('en-US', {minimumFractionDigits: 2, maximumFractionDigits: 2})}`;

        let pctLine = '';
        if (pctLoTot != null && total) {
            pctLine = `<span class="savings-pct">${pctLoTot}%–${pctHiTot}% of $${Math.round(total).toLocaleString()}/mo total infra cost</span>`;
        } else if (pctLoDet != null) {
            pctLine = `<span class="savings-pct">${pctLoDet}%–${pctHiDet}% of detectable resource cost</span>`;
        }

        // Top 3 findings by saving
        const topFindings = (est.per_finding || [])
            .filter(f => f.saving_high > 0)
            .sort((a, b) => b.saving_high - a.saving_high)
            .slice(0, 3);

        const topRows = topFindings.map(f => {
            const s = f.saving_low === f.saving_high
                ? `$${f.saving_low.toFixed(2)}`
                : `$${f.saving_low.toFixed(2)}–$${f.saving_high.toFixed(2)}`;
            const fname = (f.file || '').split('/').pop().split('\\\\').pop();
            const conf  = f.confidence === 'high' ? '🟢' : f.confidence === 'medium' ? '🟡' : '⚪';
            return `<tr>
                <td><code>${escapeHtml(f.rule_id || '')}</code></td>
                <td>${escapeHtml(fname)}${f.line ? ':' + f.line : ''}</td>
                <td style="color:var(--success);font-weight:600;">${s}/mo</td>
                <td title="${escapeHtml((f.assumptions||[]).join('; '))}">${conf}</td>
            </tr>`;
        }).join('');

        return `
        <div class="savings-card">
            <div class="savings-card-header">
                <span class="savings-icon">💰</span>
                <span class="savings-title">Estimated Monthly Savings</span>
                <span class="savings-badge">${escapeHtml(provider)} · ${escapeHtml(profile)} profile</span>
            </div>
            <div class="savings-amount">${savingRange}<span class="savings-unit">/month</span></div>
            ${pctLine ? `<div class="savings-pct-line">${pctLine}</div>` : ''}
            ${topRows ? `
            <table class="savings-table">
                <thead><tr><th>Rule</th><th>Resource</th><th>Saving</th><th title="Confidence">Confidence</th></tr></thead>
                <tbody>${topRows}</tbody>
            </table>` : ''}
        </div>`;
    }

    function renderGradeReport(gradeReport) {
        if (!gradeReport || !gradeReport.overall) return '';

        const getGradeColor = (letter) => {
            const colors = {
                'A': '#10b981', 'B': '#3b82f6', 'C': '#f59e0b',
                'D': '#ef4444', 'F': '#dc2626'
            };
            return colors[letter] || '#6b7280';
        };

        const getRiskIcon = (risk) => {
            const icons = {
                'Low': '✅', 'Medium': '⚠️', 'Medium-High': '⚠️',
                'High': '🔴', 'Critical': '🚨'
            };
            return icons[risk] || '●';
        };

        const getGradeExplanation = (title) => {
            const explanations = {
                'Overall Grade': 'Weighted average of applicable Cost, IaC Security, Container Security and Dependency Security categories. Categories with nothing to check are left out.\nSeverity caps: Critical → max C, High → max B.\nSeverity breakdown aggregates findings from all applicable categories.',
                'Cost Optimization': 'Formula: 100 - (Weighted Score / Max Score × 100)\nWeighted Score = Σ(severity × count)\nMax Score = (resources + rules) × 4\nSeverity weights: Critical=4, High=3, Medium=2, Low=1, Info=0.5',
                'IaC Security': 'Only most severe finding per resource scored.\nFormula: 100 - (Weighted Score / Max Score × 100)\nMax Score = resource_count × 4\nSeverity weights: Critical=4, High=3, Medium=2, Low=1, Info=0.5',
                'Container Security': 'Aggregated by container image - worst severity per image counted.\nFormula: 100 - (Σ severity_weight / scanned_images × 4 × 100)\nSeverity breakdown shows total vulnerability counts.\nSeverity weights: Critical=4, High=3, Medium=0.5, Low=0.1, Info=0\nCVEs with no fix available are graded one level lower.'
            };
            if (title === 'Dependency Security') {
                return 'Only the most severe finding per scanned Java manifest is scored. All detected vulnerabilities are included in the severity breakdown.';
            }

            return explanations[title] || '';
        };

        const renderGradeCard = (title, grade, icon, extra = '') => {
            if (!grade) return '';

            // Context-aware label for violations
            let violationsLabel = 'Violations:';
            if (
                title === 'Container Security' ||
                title === 'Dependency Security'
            ) {
                violationsLabel = 'Vulnerabilities:';
            } else if (title === 'Overall Grade') {
                violationsLabel = 'Total Issues:';
            }

            return `
                <div class="grade-card">
                    <div class="grade-card-header">
                        <span class="grade-card-icon">${icon}</span>
                        <span class="grade-card-title">${title}</span>
                        <span class="grade-help-icon" title="${getGradeExplanation(title)}">?</span>
                    </div>
                    <div class="grade-letter" style="background: ${getGradeColor(grade.letter)}">
                        ${escapeHtml(grade.letter)}
                    </div>
                    <div class="grade-percentage">${grade.percentage}%</div>
                    ${grade.cap_reason ? `<div class="grade-cap-reason" style="font-size:0.8em; color: var(--text-secondary);">${escapeHtml(grade.cap_reason)}</div>` : ''}
                    <div class="grade-details">
                        <div class="grade-detail-item">
                            <span class="grade-detail-label">${violationsLabel}</span>
                            <span class="grade-detail-value">${grade.violations}</span>
                        </div>
                        ${grade.severity_breakdown ? `
                        <div class="grade-severity-breakdown">
                            ${grade.severity_breakdown.critical > 0 ? `<span class="severity-tag critical-tag">${grade.severity_breakdown.critical} Critical</span>` : ''}
                            ${grade.severity_breakdown.high > 0 ? `<span class="severity-tag high-tag">${grade.severity_breakdown.high} High</span>` : ''}
                            ${grade.severity_breakdown.medium > 0 ? `<span class="severity-tag medium-tag">${grade.severity_breakdown.medium} Medium</span>` : ''}
                            ${grade.severity_breakdown.low > 0 ? `<span class="severity-tag low-tag">${grade.severity_breakdown.low} Low</span>` : ''}
                        </div>
                        ` : ''}
                        ${extra}
                    </div>
                </div>
            `;
        };
        const singleScannerMode = gradeReport.metrics?.single_scanner_mode;
        const recommendations = [...(gradeReport.analysis?.recommendations || [])];
        const est = gradeReport.metrics?.savings_estimate;

        // Build savings panel: per-resource savings via exact block_file/block_line join
        const savingsPanelHtml = (() => {
            if (!est || (est.low_usd_month === 0 && est.high_usd_month === 0 && !est.total_infra_cost_usd_month)) return '';
            const lo  = est.low_usd_month  || 0;
            const hi  = est.high_usd_month || 0;
            const tot = est.total_infra_cost_usd_month;
            const fmt = n => `$${Math.round(n).toLocaleString('en-US')}`;
            const savingStr = lo === hi ? fmt(lo) : `${fmt(lo)} – ${fmt(hi)}`;
            const pctLo = est.savings_pct_of_total_low;
            const pctHi = est.savings_pct_of_total_high;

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
                const confIcon  = confLevel === 'high' ? '🟢' : confLevel === 'medium' ? '🟡' : '⚪';
                const confLabels = { high: 'High — price read directly from config', medium: 'Medium — partially inferred (variable reference or missing field)', low: 'Low — inferred from variable defaults or fallback estimate' };
                const confTip = [confLabels[confLevel], ...(r.assumptions || [])].join('\n');
                const conf = `<span title="${escapeHtml(confTip)}" style="cursor:help;">${confIcon}</span>`;
                const fmtS = n => n < 1 ? `<$1` : `$${Math.round(n).toLocaleString('en-US')}`;
                const sStr = r.savings_high > 0
                    ? `<span style="color:var(--success);font-weight:600;">${
                        r.savings_low === r.savings_high
                          ? `${fmtS(r.savings_high)}/mo`
                          : `${fmtS(r.savings_low)}–${fmtS(r.savings_high)}/mo`
                      }</span>`
                    : `<span style="color:var(--text-secondary);">–</span>`;
                return `<tr>
                    <td>${escapeHtml(r.resource_type.replace('aws_', ''))}</td>
                    <td style="color:var(--text-secondary);">${escapeHtml(r.resource_name || (r.file||'').split('/').pop())}</td>
                    <td>${sStr}</td>
                    <td style="color:var(--text-secondary);">${fmt(r.total_usd_month)}/mo</td>
                    <td>${conf}</td>
                </tr>`;
            };

            // Columns: 20% type, 30% resource, 22% savings, 22% cost, 6% conf
            const colgroup = `<colgroup>
                <col style="width:20%"><col style="width:30%">
                <col style="width:22%"><col style="width:22%"><col style="width:6%">
            </colgroup>`;
            const thead = `<thead><tr><th>Type</th><th>Resource</th><th>Savings</th><th>Cost</th><th title="Confidence">Conf.</th></tr></thead>`;

            const top  = resources.slice(0, 3);
            // In expanded section only show resources that have savings to review
            const rest = resources.slice(3).filter(r => r.savings_high > 0);

            return `
            <div class="savings-panel">
                <h3 class="savings-panel-title">💰 Cost Savings Estimate</h3>
                <div class="savings-panel-amount">${savingStr}<span class="savings-panel-unit">/mo</span></div>
                ${(pctLo != null && tot && pctHi < 99)
                    ? `<div class="savings-panel-pct">${pctLo}%–${pctHi}% of ${fmt(tot)}/mo total infra cost</div>`
                    : (tot ? `<div class="savings-panel-pct">vs. ${fmt(tot)}/mo measured infra cost <span title="Savings may exceed measured cost; pricing model covers ${(est.covered_resource_types||[]).length} resource types" style="cursor:help;">ⓘ</span></div>` : '')
                }
                ${top.length ? `
                <table class="savings-table" style="margin-top:0.8rem;width:100%;">
                    ${colgroup}${thead}
                    <tbody>${top.map(makeRow).join('')}</tbody>
                </table>` : ''}
                ${rest.length ? `
                <details class="savings-expand">
                    <summary>${rest.length} more resource${rest.length !== 1 ? 's' : ''} with savings</summary>
                    <table class="savings-table" style="width:100%;">
                        ${colgroup}<tbody>${rest.map(makeRow).join('')}</tbody>
                    </table>
                </details>` : ''}
                ${(() => {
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
                    return `<div style="font-size:0.78rem;color:var(--text-secondary);margin-top:0.5rem;">Priced ${covered} of ${total} resources${unpriced.length ? ` · potentially unpriced: ${unpriced3}${more}` : ''}</div>`;
                })()}
            </div>`;
        })();

        const hasSavings = savingsPanelHtml !== '';

        // Only show recommendations panel when there are real actionable security alerts,
        // not the generic fallback "no significant issues" placeholder.
        const actionableRecs = recommendations.filter(r => !r.startsWith('✅'));

        return `
           <div class="grade-report-section">
               <h2 class="section-title">📊 Infrastructure Health Report</h2>

               <div class="grade-cards-container">
                   ${!singleScannerMode && gradeReport.overall
                       ? renderGradeCard('Overall Grade', gradeReport.overall, '🎯')
                       : ''}
                   ${renderGradeCard('Cost Optimization', gradeReport.cost, '💰')}
                   ${renderGradeCard('IaC Security', gradeReport.security, '🔒')}
                   ${renderGradeCard('Container Security', gradeReport.container, '🐳')}
                   ${renderGradeCard('Dependency Security', gradeReport.dependencies, '📦')}
               </div>

               ${(actionableRecs.length > 0 || hasSavings) ? `
               <div class="insights-row${actionableRecs.length > 0 && hasSavings ? ' has-savings' : ''}">
                   ${actionableRecs.length > 0 ? `
                   <div class="recommendations-section">
                       <h3 class="recommendations-title">💡 Recommendations</h3>
                       <ul class="recommendations-list">
                           ${actionableRecs.map(rec => `<li>${escapeHtml(rec)}</li>`).join('')}
                       </ul>
                   </div>` : ''}
                   ${hasSavings ? savingsPanelHtml : ''}
               </div>` : ''}
           </div>
`       ;
}

    submitFeedbackBtn.addEventListener('click', async () => {
        const review = feedbackReview.value.trim();
        const contact = feedbackContact.value.trim();

        if (selectedRating === 0) {
            alert('Please select a star rating');
            return;
        }

        if (!review) {
            alert('Please provide a review or suggestion');
            return;
        }

        submitFeedbackBtn.disabled = true;
        submitFeedbackBtn.textContent = 'Sending...';

        try {
            const response = await fetch('/api/feedback', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    rating: selectedRating,
                    review: review,
                    contact: contact
                })
            });

            let data = {};
            if (response.headers.get('content-type')?.includes('application/json')) {
                data = await response.json();
            }

            if (!response.ok) throw new Error(data.error || `Failed to send feedback (${response.status})`);

            showToast('Thank you for your feedback!', 'success');
            feedbackModal.classList.add('hidden');
            // Reset form
            selectedRating = 0;
            highlightStars(0);
            feedbackReview.value = '';
            feedbackContact.value = '';
        } catch (error) {
            alert('Error: ' + error.message);
        } finally {
            submitFeedbackBtn.disabled = false;
            submitFeedbackBtn.textContent = 'Submit Feedback';
        }
    });
    // Footer Copy Logic
    document.addEventListener('click', (e) => {
        const copyBtn = e.target.closest('.copy-btn, .copy-btn-premium');
        if (copyBtn) {
            const textToCopy = copyBtn.getAttribute('data-copy');
            if (textToCopy) {
                navigator.clipboard.writeText(textToCopy).then(() => {
                    const originalContent = copyBtn.innerHTML;
                    const isPremium = copyBtn.classList.contains('copy-btn-premium');

                    if (isPremium) {
                        copyBtn.innerHTML = '<span>Copied!</span>';
                    } else {
                        copyBtn.textContent = 'Copied!';
                    }

                    copyBtn.classList.add('success');
                    setTimeout(() => {
                        copyBtn.innerHTML = originalContent;
                        copyBtn.classList.remove('success');
                    }, 2000);
                }).catch(err => {
                    console.error('Failed to copy: ', err);
                });
            }
        }
    });

    function formatScannerName(name) {
        if (!name) return 'Unknown';
        if (name === 'regex') return 'Cost';
        if (name === 'checkov') return 'Security';
        if (name === 'containers') return 'Containers';
        if (name === 'dependencies') return 'Dependencies';
        if (name === 'comprehensive' || name === 'both') return 'Comprehensive';
        return name;
    }


    // Newsletter Event Listeners
    if (closeNewsletterBtn) {
        closeNewsletterBtn.onclick = () => {
            newsletterModal.classList.add('hidden');
            localStorage.setItem('newsletter_closed', 'true');
        };
    }

    if (subscribeBtn) {
        subscribeBtn.onclick = async () => {
            const email = newsletterEmail.value.trim();
            const consent = newsletterConsent.checked;

            if (!email || !email.includes('@')) {
                showToast('Please enter a valid email address');
                return;
            }

            if (!consent) {
                showToast('Please agree to the consent terms');
                return;
            }

            subscribeBtn.disabled = true;
            subscribeBtn.textContent = 'Subscribing...';

            try {
                const response = await fetch('/api/subscribe', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ email: email })
                });

                let data = {};
                if (response.headers.get('content-type')?.includes('application/json')) {
                    data = await response.json();
                }

                if (response.ok) {
                    showToast(data.message || 'Thank you for subscribing!', 'success');
                    newsletterModal.classList.add('hidden');
                    localStorage.setItem('newsletter_closed', 'true');
                } else {
                    throw new Error(data.error || `Subscription failed (${response.status})`);
                }
            } catch (e) {
                showToast(e.message || 'Subscription failed. Please try again.');
            } finally {
                subscribeBtn.disabled = false;
                subscribeBtn.innerHTML = '<span>✉️</span> Subscribe Now';
            }
        };
    }

    // Check for tab query parameter on page load
    const urlParams = new URLSearchParams(window.location.search);
    const tabParam = urlParams.get('tab');
    if (tabParam) {
        const targetTabBtn = document.querySelector(`.tab-btn[data-tab="${tabParam}"]`);
        if (targetTabBtn) {
            targetTabBtn.click();
        }
    }
}

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initApp);
} else {
    initApp();
}

function toggleImageCard(imageId) {
    const content = document.getElementById(imageId);
    const icon = document.getElementById(`${imageId}-icon`);

    if (content.style.display === 'none') {
        content.style.display = 'block';
        if (icon) icon.textContent = '▼';
    } else {
        content.style.display = 'none';
        if (icon) icon.textContent = '▶';
    }
}

function toggleSeverityGroup(severityGroupId) {
    const content = document.getElementById(severityGroupId);
    const icon = document.getElementById(`${severityGroupId}-icon`);

    if (content.style.display === 'none') {
        content.style.display = 'flex';
        if (icon) icon.textContent = '▼';
    } else {
        content.style.display = 'none';
        if (icon) icon.textContent = '▶';
    }
}

function toggleCVE(cveId) {
    const details = document.getElementById(cveId);
    const icon = document.getElementById(`${cveId}-icon`);

    if (details.style.display === 'none') {
        details.style.display = 'block';
        if (icon) icon.textContent = '▲';
    } else {
        details.style.display = 'none';
        if (icon) icon.textContent = '▼';
    }
}
