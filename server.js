const express = require('express');
const cors = require('cors');
const { exec } = require('child_process');
const path = require('path');
const { classifyProcess, toggleWhitelist, loadWhitelist } = require('./classifier');

const app = express();
const PORT = 3000;

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ============================================================
// PowerShell Process Enumeration
// ============================================================

function getProcesses() {
    return new Promise((resolve, reject) => {
        const psScript = `
      $processes = Get-CimInstance Win32_Process | Select-Object ProcessId, Name, ExecutablePath, ParentProcessId, WorkingSetSize, CommandLine
      $results = @()
      foreach ($proc in $processes) {
        $publisher = ''
        if ($proc.ExecutablePath) {
          try {
            $sig = Get-AuthenticodeSignature -FilePath $proc.ExecutablePath -ErrorAction SilentlyContinue
            if ($sig -and $sig.SignerCertificate) {
              $subject = $sig.SignerCertificate.Subject
              if ($subject -match 'O=([^,]+)') {
                $publisher = $Matches[1].Trim('"').Trim()
              }
            }
          } catch { }
        }
        $results += [PSCustomObject]@{
          pid = $proc.ProcessId
          name = $proc.Name
          path = if ($proc.ExecutablePath) { $proc.ExecutablePath } else { '' }
          parentPid = $proc.ParentProcessId
          memoryMB = [math]::Round($proc.WorkingSetSize / 1MB, 2)
          commandLine = if ($proc.CommandLine) { $proc.CommandLine } else { '' }
          publisher = $publisher
        }
      }
      $results | ConvertTo-Json -Depth 3
    `;

        exec(
            `powershell -NoProfile -ExecutionPolicy Bypass -Command "${psScript.replace(/"/g, '\\"').replace(/\n/g, ' ')}"`,
            { maxBuffer: 1024 * 1024 * 10 },
            (error, stdout, stderr) => {
                if (error) {
                    // Fallback: simpler enumeration without signature check
                    return getProcessesFallback().then(resolve).catch(reject);
                }
                try {
                    let data = JSON.parse(stdout);
                    if (!Array.isArray(data)) data = [data];
                    resolve(data);
                } catch (e) {
                    getProcessesFallback().then(resolve).catch(reject);
                }
            }
        );
    });
}

function getProcessesFallback() {
    return new Promise((resolve, reject) => {
        const psScript = `Get-CimInstance Win32_Process | Select-Object ProcessId, Name, ExecutablePath, ParentProcessId, WorkingSetSize | ForEach-Object { [PSCustomObject]@{ pid = $_.ProcessId; name = $_.Name; path = if ($_.ExecutablePath) { $_.ExecutablePath } else { '' }; parentPid = $_.ParentProcessId; memoryMB = [math]::Round($_.WorkingSetSize / 1MB, 2); commandLine = ''; publisher = '' } } | ConvertTo-Json -Depth 3`;

        exec(
            `powershell -NoProfile -ExecutionPolicy Bypass -Command "${psScript.replace(/"/g, '\\"')}"`,
            { maxBuffer: 1024 * 1024 * 10 },
            (error, stdout, stderr) => {
                if (error) return reject(error);
                try {
                    let data = JSON.parse(stdout);
                    if (!Array.isArray(data)) data = [data];
                    resolve(data);
                } catch (e) {
                    reject(e);
                }
            }
        );
    });
}

function buildProcessTree(processes) {
    const map = {};
    const roots = [];

    processes.forEach(p => {
        map[p.pid] = { ...p, children: [] };
    });

    processes.forEach(p => {
        if (p.parentPid && map[p.parentPid] && p.pid !== p.parentPid) {
            map[p.parentPid].children.push(map[p.pid]);
        } else {
            roots.push(map[p.pid]);
        }
    });

    return roots;
}

// ============================================================
// API Routes
// ============================================================

app.get('/api/processes', async (req, res) => {
    try {
        const rawProcesses = await getProcesses();
        const classified = rawProcesses.map(p => classifyProcess(p));
        const tree = buildProcessTree(classified);

        const stats = {
            total: classified.length,
            safe: classified.filter(p => p.threatLevel === 'Safe').length,
            suspicious: classified.filter(p => p.threatLevel === 'Suspicious').length,
            malicious: classified.filter(p => p.threatLevel === 'Malicious').length,
            nativeWindows: classified.filter(p => p.category === 'Native Windows').length,
            microsoft: classified.filter(p => p.category === 'Microsoft').length,
            thirdParty: classified.filter(p => p.category === 'Third-party').length,
            unknown: classified.filter(p => p.category === 'Unknown').length
        };

        res.json({
            processes: classified,
            tree,
            stats,
            timestamp: new Date().toISOString()
        });
    } catch (error) {
        console.error('Error fetching processes:', error);
        res.status(500).json({ error: 'Failed to enumerate processes' });
    }
});

app.post('/api/whitelist', (req, res) => {
    const { processName, action } = req.body;
    if (!processName || !['whitelist', 'blacklist', 'remove'].includes(action)) {
        return res.status(400).json({ error: 'Invalid request. Provide processName and action (whitelist/blacklist/remove)' });
    }
    const result = toggleWhitelist(processName, action);
    res.json({ success: true, whitelist: result });
});

app.get('/api/whitelist', (req, res) => {
    res.json(loadWhitelist());
});

app.get('/api/export', async (req, res) => {
    try {
        const rawProcesses = await getProcesses();
        const classified = rawProcesses.map(p => classifyProcess(p));

        const headers = ['PID', 'Name', 'Path', 'Publisher', 'Category', 'Threat Level', 'Threat Score', 'Memory (MB)', 'Reasons'];
        const rows = classified.map(p => [
            p.pid,
            `"${(p.name || '').replace(/"/g, '""')}"`,
            `"${(p.path || '').replace(/"/g, '""')}"`,
            `"${(p.publisher || '').replace(/"/g, '""')}"`,
            p.category,
            p.threatLevel,
            p.threatScore,
            p.memoryMB,
            `"${(p.threatReasons || []).join('; ').replace(/"/g, '""')}"`
        ]);

        const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');

        res.setHeader('Content-Type', 'text/csv');
        res.setHeader('Content-Disposition', `attachment; filename=process-analysis-${new Date().toISOString().slice(0, 10)}.csv`);
        res.send(csv);
    } catch (error) {
        res.status(500).json({ error: 'Export failed' });
    }
});

// Serve frontend
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
    console.log(`\n  Process Hardening Analyzer running at http://localhost:${PORT}\n`);
});
