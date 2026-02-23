/**
 * Process Hardening Analyzer - Frontend Application
 */

(function () {
    // State
    let allProcesses = [];
    let processTree = [];
    let stats = {};
    let currentSort = { key: 'threatScore', dir: 'desc' };
    let filters = { threat: 'all', category: 'all', search: '' };
    let selectedProcess = null;
    let currentView = 'table';

    // DOM refs
    const els = {
        tableBody: document.getElementById('processTableBody'),
        treeContent: document.getElementById('treeContent'),
        tableView: document.getElementById('tableView'),
        treeView: document.getElementById('treeView'),
        detailSidebar: document.getElementById('detailSidebar'),
        detailName: document.getElementById('detailName'),
        detailBody: document.getElementById('detailBody'),
        loadingOverlay: document.getElementById('loadingOverlay'),
        searchInput: document.getElementById('searchInput'),
        toastContainer: document.getElementById('toastContainer'),
        statTotal: document.getElementById('statTotal'),
        statSafe: document.getElementById('statSafe'),
        statSuspicious: document.getElementById('statSuspicious'),
        statMalicious: document.getElementById('statMalicious'),
        statNative: document.getElementById('statNative'),
        statMs: document.getElementById('statMs'),
        statThird: document.getElementById('statThird'),
        statUnknown: document.getElementById('statUnknown'),
    };

    // ============================================================
    // Init
    // ============================================================

    function init() {
        bindEvents();
        fetchProcesses();
    }

    function bindEvents() {
        document.getElementById('btnRefresh').addEventListener('click', fetchProcesses);
        document.getElementById('btnExport').addEventListener('click', exportCSV);
        document.getElementById('btnCloseSidebar').addEventListener('click', closeSidebar);
        document.getElementById('btnTableView').addEventListener('click', () => switchView('table'));
        document.getElementById('btnTreeView').addEventListener('click', () => switchView('tree'));
        els.searchInput.addEventListener('input', debounce(applyFiltersAndRender, 200));

        // Filter chips
        document.querySelectorAll('.filter-chip').forEach(chip => {
            chip.addEventListener('click', () => {
                const group = chip.dataset.filter;
                const value = chip.dataset.value;
                document.querySelectorAll(`.filter-chip[data-filter="${group}"]`).forEach(c => c.classList.remove('active'));
                chip.classList.add('active');
                filters[group] = value;
                applyFiltersAndRender();
            });
        });

        // Sort headers
        document.querySelectorAll('.th-sortable').forEach(th => {
            th.addEventListener('click', () => {
                const key = th.dataset.sort;
                if (currentSort.key === key) {
                    currentSort.dir = currentSort.dir === 'asc' ? 'desc' : 'asc';
                } else {
                    currentSort.key = key;
                    currentSort.dir = 'asc';
                }
                updateSortIndicators();
                applyFiltersAndRender();
            });
        });
    }

    // ============================================================
    // Data Fetching
    // ============================================================

    async function fetchProcesses() {
        showLoading(true);
        try {
            const res = await fetch('/api/processes');
            const data = await res.json();
            allProcesses = data.processes || [];
            processTree = data.tree || [];
            stats = data.stats || {};
            updateStats();
            applyFiltersAndRender();
            showToast('Scan complete: ' + allProcesses.length + ' processes analyzed', 'success');
        } catch (err) {
            showToast('Failed to scan processes: ' + err.message, 'error');
        } finally {
            showLoading(false);
        }
    }

    // ============================================================
    // Filtering & Sorting
    // ============================================================

    function getFilteredProcesses() {
        let list = [...allProcesses];

        // Search filter
        if (filters.search) {
            const q = filters.search.toLowerCase();
            list = list.filter(p =>
                (p.name || '').toLowerCase().includes(q) ||
                String(p.pid).includes(q) ||
                (p.path || '').toLowerCase().includes(q) ||
                (p.publisher || '').toLowerCase().includes(q)
            );
        }

        // Threat filter
        if (filters.threat !== 'all') {
            list = list.filter(p => p.threatLevel === filters.threat);
        }

        // Category filter
        if (filters.category !== 'all') {
            list = list.filter(p => p.category === filters.category);
        }

        // Sort
        list.sort((a, b) => {
            let va = a[currentSort.key];
            let vb = b[currentSort.key];
            if (typeof va === 'string') va = va.toLowerCase();
            if (typeof vb === 'string') vb = vb.toLowerCase();
            if (va < vb) return currentSort.dir === 'asc' ? -1 : 1;
            if (va > vb) return currentSort.dir === 'asc' ? 1 : -1;
            return 0;
        });

        return list;
    }

    function applyFiltersAndRender() {
        filters.search = els.searchInput.value;
        const filtered = getFilteredProcesses();

        if (currentView === 'table') {
            renderTable(filtered);
        } else {
            renderTree();
        }
    }

    // ============================================================
    // Table View
    // ============================================================

    function renderTable(processes) {
        if (!processes || processes.length === 0) {
            els.tableBody.innerHTML = '<tr><td colspan="8" style="text-align:center;padding:40px;color:var(--text-muted);">No processes match the current filters.</td></tr>';
            return;
        }

        const html = processes.map(p => {
            const threatClass = p.threatLevel.toLowerCase();
            const rowClass = threatClass !== 'safe' ? ' row-' + threatClass : '';
            const categoryClass = getCategoryClass(p.category);

            return `<tr class="${rowClass}" data-pid="${p.pid}" onclick="app.selectProcess(${p.pid})">
        <td>
          <div class="process-name">
            <span class="process-icon ${threatClass}"></span>
            ${escHtml(p.name || 'Unknown')}
          </div>
        </td>
        <td><span style="font-family:'JetBrains Mono',monospace;color:var(--text-muted)">${p.pid}</span></td>
        <td><span style="color:var(--text-secondary)">${escHtml(p.publisher || '--')}</span></td>
        <td><span class="badge badge-category ${categoryClass}">${escHtml(p.category)}</span></td>
        <td><span class="badge badge-${threatClass}">${p.threatLevel}</span></td>
        <td><span class="threat-score ${threatClass}">${p.threatScore}</span></td>
        <td><span class="memory-val">${(p.memoryMB || 0).toFixed(1)} MB</span></td>
        <td>
          <div class="action-btns" onclick="event.stopPropagation()">
            <button class="action-btn ${p.category === 'Whitelisted' ? 'wl-active' : ''}" onclick="app.toggleWL('${escAttr(p.name)}','whitelist')" title="Whitelist">WL</button>
            <button class="action-btn ${p.category === 'Blacklisted' ? 'bl-active' : ''}" onclick="app.toggleWL('${escAttr(p.name)}','blacklist')" title="Blacklist">BL</button>
          </div>
        </td>
      </tr>`;
        }).join('');

        els.tableBody.innerHTML = html;
    }

    function getCategoryClass(cat) {
        const map = {
            'Native Windows': 'native',
            'Microsoft': 'microsoft',
            'Third-party': 'third-party',
            'Unknown': 'unknown',
            'Whitelisted': 'whitelisted',
            'Blacklisted': 'blacklisted'
        };
        return map[cat] || 'unknown';
    }

    function updateSortIndicators() {
        document.querySelectorAll('.th-sortable').forEach(th => {
            th.classList.remove('sorted-asc', 'sorted-desc');
            if (th.dataset.sort === currentSort.key) {
                th.classList.add(currentSort.dir === 'asc' ? 'sorted-asc' : 'sorted-desc');
            }
        });
    }

    // ============================================================
    // Tree View
    // ============================================================

    function renderTree() {
        if (!processTree || processTree.length === 0) {
            els.treeContent.innerHTML = '<p style="color:var(--text-muted);padding:20px;">No process tree data.</p>';
            return;
        }
        els.treeContent.innerHTML = processTree.map(node => renderTreeNode(node, 0)).join('');
    }

    function renderTreeNode(node, depth) {
        const hasChildren = node.children && node.children.length > 0;
        const threatClass = (node.threatLevel || 'safe').toLowerCase();
        const toggleClass = hasChildren ? '' : ' empty';

        let html = `<div class="tree-node" style="margin-left:${depth * 20}px">
      <div class="tree-node-header" onclick="app.toggleTreeNode(this, ${node.pid})">
        <span class="tree-toggle${toggleClass}" data-pid="${node.pid}">
          ${hasChildren ? '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="9 18 15 12 9 6"/></svg>' : ''}
        </span>
        <span class="process-icon ${threatClass}"></span>
        <span class="tree-node-name">${escHtml(node.name || 'Unknown')}</span>
        <span class="tree-node-pid">[${node.pid}]</span>
        <span class="badge badge-${threatClass}" style="margin-left:auto">${node.threatLevel || 'Safe'}</span>
      </div>`;

        if (hasChildren) {
            html += `<div class="tree-children collapsed" data-parent="${node.pid}">`;
            html += node.children.map(c => renderTreeNode(c, depth + 1)).join('');
            html += '</div>';
        }

        html += '</div>';
        return html;
    }

    // ============================================================
    // Detail Sidebar
    // ============================================================

    function showProcessDetail(proc) {
        selectedProcess = proc;
        els.detailSidebar.classList.remove('hidden');
        els.detailName.textContent = proc.name || 'Unknown';

        const threatClass = proc.threatLevel.toLowerCase();
        const threatIcon = threatClass === 'safe' ? 'check' : threatClass === 'suspicious' ? 'alert' : 'x';

        let html = `
      <div class="detail-section">
        <div class="detail-section-title">Process Information</div>
        <div class="detail-row"><span class="detail-key">PID</span><span class="detail-value">${proc.pid}</span></div>
        <div class="detail-row"><span class="detail-key">Name</span><span class="detail-value">${escHtml(proc.name)}</span></div>
        <div class="detail-row"><span class="detail-key">Path</span><span class="detail-value">${escHtml(proc.path || 'N/A')}</span></div>
        <div class="detail-row"><span class="detail-key">Publisher</span><span class="detail-value">${escHtml(proc.publisher || 'Unknown')}</span></div>
        <div class="detail-row"><span class="detail-key">Parent PID</span><span class="detail-value">${proc.parentPid || 'N/A'}</span></div>
        <div class="detail-row"><span class="detail-key">Memory</span><span class="detail-value">${(proc.memoryMB || 0).toFixed(2)} MB</span></div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Threat Assessment</div>
        <div class="detail-row"><span class="detail-key">Category</span><span class="detail-value"><span class="badge badge-category ${getCategoryClass(proc.category)}">${proc.category}</span></span></div>
        <div class="detail-row"><span class="detail-key">Threat Level</span><span class="detail-value"><span class="badge badge-${threatClass}">${proc.threatLevel}</span></span></div>
        <div class="detail-row"><span class="detail-key">Score</span><span class="detail-value"><span class="threat-score ${threatClass}">${proc.threatScore}/100</span></span></div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Analysis Reasons</div>
        <div class="detail-reasons">
          ${(proc.threatReasons || []).map(r => `
            <div class="detail-reason ${threatClass}">
              <span class="detail-reason-icon">${threatClass === 'safe' ? 'OK' : '!!'}</span>
              ${escHtml(r)}
            </div>
          `).join('')}
        </div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Actions</div>
        <div style="display:flex;gap:8px;margin-top:8px">
          <button class="btn btn-sm btn-outline" onclick="app.toggleWL('${escAttr(proc.name)}','whitelist')">Whitelist</button>
          <button class="btn btn-sm btn-outline" style="border-color:var(--malicious-border);color:var(--malicious)" onclick="app.toggleWL('${escAttr(proc.name)}','blacklist')">Blacklist</button>
          <button class="btn btn-sm btn-outline" onclick="app.toggleWL('${escAttr(proc.name)}','remove')">Reset</button>
        </div>
      </div>`;

        if (proc.commandLine) {
            html += `
      <div class="detail-section">
        <div class="detail-section-title">Command Line</div>
        <div style="font-family:'JetBrains Mono',monospace;font-size:0.72rem;color:var(--text-secondary);background:var(--bg-primary);padding:10px;border-radius:6px;word-break:break-all;line-height:1.5">
          ${escHtml(proc.commandLine)}
        </div>
      </div>`;
        }

        els.detailBody.innerHTML = html;
    }

    function closeSidebar() {
        els.detailSidebar.classList.add('hidden');
        selectedProcess = null;
    }

    // ============================================================
    // Stats
    // ============================================================

    function updateStats() {
        animateCounter(els.statTotal, stats.total || 0);
        animateCounter(els.statSafe, stats.safe || 0);
        animateCounter(els.statSuspicious, stats.suspicious || 0);
        animateCounter(els.statMalicious, stats.malicious || 0);
        animateCounter(els.statNative, stats.nativeWindows || 0);
        animateCounter(els.statMs, stats.microsoft || 0);
        animateCounter(els.statThird, stats.thirdParty || 0);
        animateCounter(els.statUnknown, stats.unknown || 0);
    }

    function animateCounter(el, target) {
        const duration = 600;
        const start = parseInt(el.textContent) || 0;
        const diff = target - start;
        if (diff === 0) { el.textContent = target; return; }
        const startTime = performance.now();

        function tick(now) {
            const elapsed = now - startTime;
            const progress = Math.min(elapsed / duration, 1);
            const ease = 1 - Math.pow(1 - progress, 3);
            el.textContent = Math.round(start + diff * ease);
            if (progress < 1) requestAnimationFrame(tick);
        }
        requestAnimationFrame(tick);
    }

    // ============================================================
    // View Switching
    // ============================================================

    function switchView(view) {
        currentView = view;
        if (view === 'table') {
            els.tableView.classList.remove('hidden');
            els.treeView.classList.add('hidden');
            document.getElementById('btnTableView').classList.add('active');
            document.getElementById('btnTreeView').classList.remove('active');
            applyFiltersAndRender();
        } else {
            els.tableView.classList.add('hidden');
            els.treeView.classList.remove('hidden');
            document.getElementById('btnTreeView').classList.add('active');
            document.getElementById('btnTableView').classList.remove('active');
            renderTree();
        }
    }

    // ============================================================
    // Whitelist / Blacklist
    // ============================================================

    async function toggleWL(processName, action) {
        try {
            await fetch('/api/whitelist', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ processName, action })
            });
            const label = action === 'remove' ? 'Reset' : action === 'whitelist' ? 'Whitelisted' : 'Blacklisted';
            showToast(processName + ' - ' + label, 'success');
            fetchProcesses();
        } catch (err) {
            showToast('Action failed: ' + err.message, 'error');
        }
    }

    // ============================================================
    // Export
    // ============================================================

    function exportCSV() {
        const processes = getFilteredProcesses();

        if (processes.length === 0) {
            showToast('No data to export', 'error');
            return;
        }

        showToast('Preparing CSV...', 'info');

        const headers = ['PID', 'Name', 'Path', 'Publisher', 'Category', 'Threat Level', 'Threat Score', 'Memory (MB)', 'Reasons'];
        const rows = processes.map(p => [
            p.pid,
            `"${(p.name || '').replace(/"/g, '""')}"`,
            `"${(p.path || '').replace(/"/g, '""')}"`,
            `"${(p.publisher || '').replace(/"/g, '""')}"`,
            p.category,
            p.threatLevel,
            p.threatScore,
            (p.memoryMB || 0).toFixed(2),
            `"${(p.threatReasons || []).join('; ').replace(/"/g, '""')}"`
        ]);

        const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');

        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.setAttribute('href', url);
        link.setAttribute('download', `process-analysis-${new Date().toISOString().slice(0, 10)}.csv`);
        link.style.visibility = 'hidden';
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(url);

        showToast('CSV export complete', 'success');
    }

    // ============================================================
    // Helpers
    // ============================================================

    function showLoading(show) {
        els.loadingOverlay.classList.toggle('hidden', !show);
    }

    function showToast(message, type) {
        const toast = document.createElement('div');
        toast.className = 'toast toast-' + (type || 'info');
        toast.textContent = message;
        els.toastContainer.appendChild(toast);
        setTimeout(() => {
            toast.style.opacity = '0';
            toast.style.transform = 'translateX(20px)';
            toast.style.transition = 'all 300ms ease';
            setTimeout(() => toast.remove(), 300);
        }, 3000);
    }

    function escHtml(str) {
        const div = document.createElement('div');
        div.textContent = str || '';
        return div.innerHTML;
    }

    function escAttr(str) {
        return (str || '').replace(/'/g, "\\'").replace(/"/g, '&quot;');
    }

    function debounce(fn, ms) {
        let timer;
        return function (...args) {
            clearTimeout(timer);
            timer = setTimeout(() => fn.apply(this, args), ms);
        };
    }

    // ============================================================
    // Public API (for onclick handlers)
    // ============================================================

    window.app = {
        selectProcess(pid) {
            const proc = allProcesses.find(p => p.pid === pid);
            if (proc) showProcessDetail(proc);
        },
        toggleTreeNode(el, pid) {
            const toggle = el.querySelector('.tree-toggle');
            const children = el.parentElement.querySelector('.tree-children');
            if (children) {
                children.classList.toggle('collapsed');
                toggle.classList.toggle('expanded');
            }
            const proc = allProcesses.find(p => p.pid === pid);
            if (proc) showProcessDetail(proc);
        },
        toggleWL,
    };

    // Boot
    document.addEventListener('DOMContentLoaded', init);
})();
