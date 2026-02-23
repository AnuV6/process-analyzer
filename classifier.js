/**
 * Process Threat Classifier
 * Classifies Windows processes as Safe, Suspicious, or Malicious
 * using known-good databases, heuristic rules, and signature analysis.
 */

const path = require('path');
const fs = require('fs');

// When running as a compiled pkg executable, __dirname is the virtual snapshot.
// We must save data relative to the actual executable file on disk.
const basePath = process.pkg ? path.dirname(process.execPath) : __dirname;
const WHITELIST_PATH = path.join(basePath, 'data', 'whitelist.json');

// ============================================================
// Known-Good Process Databases
// ============================================================

const NATIVE_WINDOWS_PROCESSES = new Set([
    'system', 'system idle process', 'registry', 'smss.exe', 'csrss.exe',
    'wininit.exe', 'winlogon.exe', 'services.exe', 'lsass.exe', 'lsaiso.exe',
    'svchost.exe', 'fontdrvhost.exe', 'dwm.exe', 'sihost.exe', 'taskhostw.exe',
    'explorer.exe', 'shellexperiencehost.exe', 'startmenuexperiencehost.exe',
    'searchhost.exe', 'runtimebroker.exe', 'dllhost.exe', 'conhost.exe',
    'ctfmon.exe', 'dashost.exe', 'spoolsv.exe', 'wudfhost.exe',
    'audiodg.exe', 'searchindexer.exe', 'securityhealthservice.exe',
    'securityhealthsystray.exe', 'sgrmbroker.exe', 'smartscreen.exe',
    'searchprotocolhost.exe', 'searchfilterhost.exe', 'msdtc.exe',
    'wmiprvse.exe', 'taskmgr.exe', 'cmd.exe', 'powershell.exe', 'pwsh.exe',
    'notepad.exe', 'mspaint.exe', 'calc.exe', 'snippingtool.exe',
    'windowsterminal.exe', 'openssh.exe', 'wlanext.exe', 'ntoskrnl.exe',
    'memory compression', 'secure system', 'msmpeng.exe', 'nissrv.exe',
    'mpcmdrun.exe', 'msedgewebview2.exe', 'textinputhost.exe',
    'useroobebroker.exe', 'lockapp.exe', 'logonui.exe', 'consent.exe',
    'compattelrunner.exe', 'musnotification.exe', 'devicecensus.exe',
    'comppkgsrv.exe', 'backgroundtaskhost.exe', 'applicationframehost.exe',
    'gamebarpresencewriter.exe', 'gameinputsvc.exe', 'werfault.exe',
    'dism.exe', 'msiexec.exe', 'tiworker.exe', 'trustedinstaller.exe',
    'wermgr.exe', 'vssvc.exe', 'mobsync.exe', 'mousocoreworker.exe',
    'uhssvc.exe', 'systemsettings.exe', 'systemsettingsbroker.exe',
    'windows.immersivecontrolpanel', 'winstore.app.exe', 'wsreset.exe',
    'fsutil.exe', 'whoami.exe', 'hostname.exe', 'systeminfo.exe',
    'ipconfig.exe', 'netstat.exe', 'ping.exe', 'tracert.exe', 'nslookup.exe',
    'net.exe', 'net1.exe', 'sc.exe', 'reg.exe', 'regedit.exe', 'mmc.exe',
    'eventvwr.exe', 'perfmon.exe', 'resmon.exe', 'msinfo32.exe',
    'winver.exe', 'rundll32.exe', 'regsvr32.exe', 'wscript.exe', 'cscript.exe',
    // Microsoft Defender & security
    'mpdefendercoreservice.exe', 'mssense.exe', 'sensetvm.exe',
    'sensenir.exe', 'senseir.exe',
    // Hyper-V
    'vmms.exe', 'vmcompute.exe', 'vmwp.exe',
    // WSL
    'wslservice.exe', 'wsl.exe',
    // WMI
    'unsecapp.exe', 'wmiapsrv.exe',
    // Microsoft Intune / Management
    'microsoft.management.services.intunwindowsagent.exe',
    // Windows Update / Aggregator
    'aggregatorhost.exe', 'monotificationux.exe',
    // Data Exchange
    'dataexchangehost.exe', 'shellhost.exe', 'crossdeviceresume.exe',
    'appactions.exe'
]);

const MICROSOFT_APP_PROCESSES = new Set([
    'msedge.exe', 'teams.exe', 'msteams.exe', 'ms-teams.exe', 'outlook.exe',
    'olk.exe', 'winword.exe',
    'excel.exe', 'powerpnt.exe', 'onenote.exe', 'access.exe', 'publisher.exe',
    'lync.exe', 'skypeapp.exe', 'skypebridge.exe', 'onedrive.exe',
    'onedrivesetup.exe', 'onedrive.sync.service.exe', 'filecoauth.exe',
    'microsoftedge.exe', 'microsoftedgeupdate.exe',
    'microsoftedgecp.exe', 'code.exe', 'devenv.exe', 'vshub.exe',
    'servicehub.host.dotnet.exe', 'perfwatson2.exe', 'dotnet.exe',
    'msbuild.exe', 'vstest.console.exe', 'node.exe',
    'windowspackagemanagerserver.exe', 'winget.exe',
    'terminal.exe', 'windowsterminal.exe', 'wt.exe',
    'microsoft.photos.exe', 'video.ui.exe', 'music.ui.exe',
    'cortana.exe', 'searchapp.exe', 'yournphone.exe', 'phoneexperiencehost.exe',
    'gamebarftserver.exe', 'gamebar.exe', 'xbox.tcui.exe', 'xboxapp.exe',
    'xboxpcapp.exe', 'xboxgamebarsvc.exe', 'sdiagnhost.exe',
    'msedgewebview2.exe', 'identity_helper.exe',
    'officeclicktorun.exe', 'officec2rclient.exe', 'appvshnotify.exe',
    'sqlservr.exe', 'sqlwriter.exe', 'sqlceip.exe', 'sqlagent.exe',
    'azurite.exe', 'func.exe', 'azuredatastudio.exe',
    'widgets.exe', 'widgetservice.exe',
    'microsoft.management.services.intunewindowsagent.exe'
]);

// Known legitimate third-party services that often run as SYSTEM (no path accessible)
const KNOWN_SAFE_SERVICES = new Set([
    // Intel drivers & services
    'intelcphdcpsvc.exe', 'intelcphecisvc.exe', 'igfxcuiservice.exe',
    'igfxem.exe', 'oneapp.igcc.winservice.exe', 'jhi_service.exe',
    'xtuservice.exe',
    // NVIDIA
    'nvdisplay.container.exe',
    // HP / Synaptics / Conexant audio
    'syntpenhservice.exe', 'syntpenh.exe', 'syntphelper.exe',
    'cxaudiosvc.exe', 'cxutilsvc.exe', 'smartaudio3.exe',
    'micray64.exe', 'mictray64.exe', 'hpaudioanalytics.exe',
    'hotkeyserviceuwp.exe', 'lanwlanwwanswitchingserviceuwp.exe',
    'flow.exe',
    // Intel thermal / DPTF
    'esif_uf.exe',
    // Intel RST
    'rstmwservice.exe',
    // Fingerprint
    'fpcsevtsvc.exe', 'valwbfpolicyservice.exe',
    // Intel Bluetooth
    'ibtsiva.exe',
    // AnyDesk
    'anydesk.exe',
    // Apple services
    'applemobiledeviceservice.exe',
    // VPN
    'surfshark.service.exe',
    // HP DiagsCap / SysInfo / Network / AppHelper
    'diagscap.exe', 'sysinfocap.exe', 'networkcap.exe', 'apphelpercap.exe',
    // Take Control / N-able / SolarWinds RMM agents
    'basupsrvc.exe', 'basupsrvcupdater.exe', 'basupsrvcnfg.exe',
    'basupsysinf.exe', 'tclauncherhelper.exe',
    'requesthandleragent.exe', 'filecacheserviceagent.exe',
    'pme.agent.exe', 'networkmanagement.exe',
    'networkmanagementandcontrol.exe', 'fmplugin.exe',
    'generic-asset-interrogator.exe',
    // MSP / RMM
    'msp-agent-core.exe', 'winagent.exe',
]);

const KNOWN_SAFE_PUBLISHERS = [
    'microsoft corporation',
    'microsoft windows',
    'google llc',
    'google inc',
    'mozilla corporation',
    'apple inc.',
    'adobe inc.',
    'adobe systems',
    'oracle corporation',
    'vmware, inc.',
    'intel corporation',
    'nvidia corporation',
    'amd',
    'advanced micro devices',
    'realtek semiconductor',
    'logitech',
    'corsair',
    'razer inc',
    'valve corp.',
    'steam',
    'spotify ab',
    'slack technologies',
    'zoom video communications',
    'cisco systems',
    'symantec corporation',
    'norton',
    'malwarebytes',
    'kaspersky',
    'bitdefender',
    'avast software',
    'eset',
    'crowdstrike',
    'sentinelone',
    'sophos',
    'fortinet',
    'paloalto networks',
    'jetbrains',
    'github',
    'docker inc',
    'postman',
    'atlassian'
];

// Known suspicious process names (common malware names)
const KNOWN_MALICIOUS_NAMES = new Set([
    'mimikatz.exe', 'lazagne.exe', 'procdump.exe', 'psexec.exe',
    'cobaltstrike.exe', 'beacon.exe', 'meterpreter.exe',
    'keylogger.exe', 'trojan.exe', 'backdoor.exe', 'rootkit.exe',
    'cryptominer.exe', 'xmrig.exe', 'minergate.exe', 'nicehash.exe',
    'rat.exe', 'netcat.exe', 'nc.exe', 'ncat.exe',
    'sharphound.exe', 'bloodhound.exe', 'rubeus.exe',
    'seatbelt.exe', 'sharpup.exe', 'certutil.exe'
]);

// Suspicious path patterns
const SUSPICIOUS_PATHS = [
    '\\appdata\\local\\temp\\',
    '\\appdata\\roaming\\',
    '\\users\\public\\',
    '\\programdata\\',
    '\\windows\\temp\\',
    '\\temp\\',
    '\\downloads\\',
    '\\desktop\\'
];

const SYSTEM_SAFE_PATHS = [
    'c:\\windows\\system32\\',
    'c:\\windows\\syswow64\\',
    'c:\\windows\\',
    'c:\\program files\\',
    'c:\\program files (x86)\\',
    'c:\\windows\\winsxs\\'
];

// ============================================================
// Whitelist Management
// ============================================================

function loadWhitelist() {
    try {
        if (fs.existsSync(WHITELIST_PATH)) {
            return JSON.parse(fs.readFileSync(WHITELIST_PATH, 'utf-8'));
        }
    } catch (e) { }
    return { whitelisted: [], blacklisted: [] };
}

function saveWhitelist(data) {
    const dir = path.dirname(WHITELIST_PATH);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    fs.writeFileSync(WHITELIST_PATH, JSON.stringify(data, null, 2));
}

function toggleWhitelist(processName, action) {
    const data = loadWhitelist();
    const name = processName.toLowerCase();

    // Remove from both lists first
    data.whitelisted = data.whitelisted.filter(n => n !== name);
    data.blacklisted = data.blacklisted.filter(n => n !== name);

    if (action === 'whitelist') {
        data.whitelisted.push(name);
    } else if (action === 'blacklist') {
        data.blacklisted.push(name);
    }
    // action === 'remove' just removes from both

    saveWhitelist(data);
    return data;
}

// ============================================================
// Classification Engine
// ============================================================

// Normalize Windows paths: strip \\?\ prefix, normalize slashes
function normalizePath(p) {
    if (!p) return '';
    let normalized = p.toLowerCase().replace(/\//g, '\\');
    // Strip Windows extended-length path prefix (\\?\)
    if (normalized.startsWith('\\\\?\\')) {
        normalized = normalized.substring(4);
    }
    return normalized;
}

function getCategory(proc) {
    const name = (proc.name || '').toLowerCase();
    const publisher = (proc.publisher || '').toLowerCase();
    const procPath = normalizePath(proc.path);

    // Check user whitelist/blacklist first
    const wl = loadWhitelist();
    if (wl.blacklisted.includes(name)) return 'Blacklisted';
    if (wl.whitelisted.includes(name)) return 'Whitelisted';

    // Native Windows
    if (NATIVE_WINDOWS_PROCESSES.has(name)) return 'Native Windows';
    if (procPath.startsWith('c:\\windows\\system32\\') || procPath.startsWith('c:\\windows\\syswow64\\')) {
        if (publisher.includes('microsoft')) return 'Native Windows';
    }

    // Microsoft Apps (non-OS)
    if (MICROSOFT_APP_PROCESSES.has(name)) return 'Microsoft';
    if (publisher.includes('microsoft') && !procPath.startsWith('c:\\windows\\')) return 'Microsoft';

    // Known safe third-party services
    if (KNOWN_SAFE_SERVICES.has(name)) return 'Third-party';

    // Known third-party by publisher
    for (const pub of KNOWN_SAFE_PUBLISHERS) {
        if (publisher.includes(pub)) return 'Third-party';
    }

    if (procPath && (procPath.includes('program files') || procPath.includes('program files (x86)'))) {
        return 'Third-party';
    }

    return 'Unknown';
}

function calculateThreatScore(proc) {
    const name = (proc.name || '').toLowerCase();
    const procPath = normalizePath(proc.path);
    const publisher = (proc.publisher || '').toLowerCase();
    let score = 0;
    const reasons = [];

    // Check user lists
    const wl = loadWhitelist();
    if (wl.whitelisted.includes(name)) {
        return { score: 0, level: 'Safe', reasons: ['User whitelisted'] };
    }
    if (wl.blacklisted.includes(name)) {
        return { score: 100, level: 'Malicious', reasons: ['User blacklisted'] };
    }

    // Known malicious
    if (KNOWN_MALICIOUS_NAMES.has(name)) {
        return { score: 95, level: 'Malicious', reasons: ['Known malicious process name'] };
    }

    // Name masquerading check (e.g., svch0st.exe mimicking svchost.exe)
    const masqueradeTargets = ['svchost', 'csrss', 'lsass', 'services', 'explorer', 'smss', 'winlogon'];
    for (const target of masqueradeTargets) {
        const targetExe = target + '.exe';
        if (name !== targetExe && name.replace(/[0o]/gi, '').replace(/[1l]/gi, '') === targetExe.replace(/[0o]/gi, '').replace(/[1l]/gi, '')) {
            score += 60;
            reasons.push(`Name resembles system process "${targetExe}" (possible masquerading)`);
        }
    }

    // System process in wrong location
    if (NATIVE_WINDOWS_PROCESSES.has(name)) {
        const isSystemPath = SYSTEM_SAFE_PATHS.some(sp => procPath.startsWith(sp));
        if (procPath && !isSystemPath) {
            score += 50;
            reasons.push('System process name running from non-standard location');
        }
    }

    // Suspicious path
    if (procPath) {
        for (const sp of SUSPICIOUS_PATHS) {
            if (procPath.includes(sp)) {
                score += 20;
                reasons.push(`Running from suspicious path: ${sp.replace(/\\/g, '/')}`);
                break;
            }
        }
    }

    // No publisher / unsigned (skip for known safe services)
    if (!publisher || publisher === 'unknown' || publisher === '') {
        if (!NATIVE_WINDOWS_PROCESSES.has(name) && !KNOWN_SAFE_SERVICES.has(name)) {
            score += 15;
            reasons.push('No verified publisher / unsigned binary');
        }
    }

    // No path available (hidden process)
    if (!procPath || procPath === '') {
        if (name !== 'system' && name !== 'system idle process' && name !== 'secure system' && name !== 'registry' && name !== 'memory compression') {
            score += 10;
            reasons.push('Process path not accessible (may be protected or hidden)');
        }
    }

    // High memory usage anomaly (> 1GB for non-browser/non-system)
    if (proc.memoryMB > 1024 && !['chrome.exe', 'msedge.exe', 'firefox.exe', 'code.exe', 'devenv.exe'].includes(name)) {
        score += 10;
        reasons.push(`Unusually high memory usage: ${proc.memoryMB.toFixed(0)} MB`);
    }

    if (reasons.length === 0) {
        reasons.push('No suspicious indicators found');
    }

    // Determine level
    let level = 'Safe';
    if (score >= 60) level = 'Malicious';
    else if (score >= 20) level = 'Suspicious';

    return { score: Math.min(score, 100), level, reasons };
}

function classifyProcess(proc) {
    const category = getCategory(proc);
    const threat = calculateThreatScore(proc);

    return {
        ...proc,
        category,
        threatScore: threat.score,
        threatLevel: threat.level,
        threatReasons: threat.reasons
    };
}

module.exports = {
    classifyProcess,
    toggleWhitelist,
    loadWhitelist,
    getCategory,
    calculateThreatScore
};
