// Dashboard scanning
const scanBtn = document.getElementById('scanBtn');
if (scanBtn) {
    scanBtn.addEventListener('click', async () => {
        const target = document.getElementById('target').value.trim();
        if (!target) return alert('Enter target');
        const payload = {
            target,
            scan_type: document.getElementById('scanType').value,
            ports: document.getElementById('ports').value,
            detect_tech: document.getElementById('detectTech').checked
        };
        scanBtn.disabled = true;
        scanBtn.innerHTML = '<i class="fas fa-spinner fa-pulse"></i> Starting...';
        document.getElementById('scanStatus').innerHTML = 'Scan started – checking status...';
        try {
            const res = await fetch('/api/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const data = await res.json();
            if (data.error) throw new Error(data.error);
            pollResult(data.scan_id);
        } catch(err) {
            alert('Error: ' + err.message);
            scanBtn.disabled = false;
            scanBtn.innerHTML = '<i class="fas fa-play"></i> Start Scan';
        }
    });
}

let pollInterval = null;
function pollResult(scanId) {
    if (pollInterval) clearInterval(pollInterval);
    pollInterval = setInterval(async () => {
        const res = await fetch(`/api/result/${scanId}`);
        const data = await res.json();
        if (data.status === 'completed') {
            clearInterval(pollInterval);
            displayResult(data.result);
            document.getElementById('scanStatus').innerHTML = 'Completed ✓';
            scanBtn.disabled = false;
            scanBtn.innerHTML = '<i class="fas fa-play"></i> Start Scan';
            // Reload to update recent scans list after a short delay
            setTimeout(() => location.reload(), 2000);
        } else if (data.status === 'error') {
            clearInterval(pollInterval);
            document.getElementById('scanStatus').innerHTML = `Error: ${data.result?.error || 'Unknown'}`;
            scanBtn.disabled = false;
            scanBtn.innerHTML = '<i class="fas fa-play"></i> Start Scan';
        } else {
            document.getElementById('scanStatus').innerHTML = 'Scanning in background... (refresh history later)';
        }
    }, 3000);
}

function displayResult(result) {
    const liveResultDiv = document.getElementById('liveResult');
    const resultContent = document.getElementById('resultContent');
    liveResultDiv.classList.remove('d-none');
    
    // Host summary
    let html = `<div class="row mb-2">
        <div class="col-md-4"><strong>Target:</strong> ${result.target}</div>
        <div class="col-md-4"><strong>Status:</strong> ${result.status}</div>
        <div class="col-md-4"><strong>Scan time:</strong> ${result.scan_time || 'N/A'}</div>
    </div>`;
    
    // Port stats (open/filtered/closed)
    html += `<div class="stats-grid row mb-3">
        <div class="col-4"><div class="stat-card"><div class="stat-number">${result.summary.open}</div><div>Open</div></div></div>
        <div class="col-4"><div class="stat-card"><div class="stat-number">${result.summary.filtered}</div><div>Filtered</div></div></div>
        <div class="col-4"><div class="stat-card"><div class="stat-number">${result.summary.closed}</div><div>Closed</div></div></div>
    </div>`;
    
    // Technology detection output
    if (result.technologies) {
        const tech = result.technologies;
        html += `<div class="alert alert-info mt-2"><strong>📊 Detected Technologies</strong><br>`;
        if (tech.web_server) html += `✓ Web Server: ${tech.web_server}<br>`;
        if (tech.language) html += `✓ Language: ${tech.language}<br>`;
        if (tech.cms) html += `✓ CMS: ${tech.cms}<br>`;
        if (tech.frameworks && tech.frameworks.length > 0) html += `✓ Frameworks: ${tech.frameworks.join(', ')}<br>`;
        if (!tech.web_server && !tech.language && !tech.cms && (!tech.frameworks || tech.frameworks.length === 0)) {
            html += `No technologies detected (maybe not a web server)`;
        }
        html += `</div>`;
    }
    
    // Ports table with state badges
    if (result.ports.length === 0) {
        html += '<p class="text-muted">No ports found (host may be up but all ports are filtered/closed).</p>';
    } else {
        html += '<div class="table-responsive"><table class="table table-sm"><thead class="table-light">\
                    <tr><th>Port</th><th>State</th><th>Service</th><th>Explanation</th></tr>\
                 </thead><tbody>';
        result.ports.forEach(p => {
            const exp = result.explanations[`${p.port}/${p.protocol}`] || 'No explanation available.';
            let stateBadge = '';
            if (p.state === 'open') stateBadge = '<span class="badge bg-success">open</span>';
            else if (p.state === 'filtered') stateBadge = '<span class="badge bg-warning text-dark">filtered</span>';
            else stateBadge = '<span class="badge bg-secondary">closed</span>';
            html += `<tr>
                        <td>${p.port}/${p.protocol}</td>
                        <td>${stateBadge}</td>
                        <td>${p.service} ${p.product} ${p.version}</td>
                        <td>${exp}</td>
                     </tr>`;
        });
        html += '</tbody></table></div>';
    }
    resultContent.innerHTML = html;
}

// History modal handling (for history page)
document.querySelectorAll('.view-scan').forEach(btn => {
    btn.addEventListener('click', async () => {
        const scanId = btn.getAttribute('data-id');
        const res = await fetch(`/api/result/${scanId}`);
        const data = await res.json();
        if (data.result) {
            const modalBody = document.getElementById('modalJson');
            if (modalBody) modalBody.textContent = JSON.stringify(data.result, null, 2);
            new bootstrap.Modal(document.getElementById('scanModal')).show();
        }
    });
});

// Theme management
function initTheme() {
    const savedTheme = localStorage.getItem('cloudscan_theme') || 'light';
    document.documentElement.setAttribute('data-theme', savedTheme);
    document.querySelectorAll('.theme-btn').forEach(btn => {
        if (btn.getAttribute('data-theme') === savedTheme) {
            btn.classList.add('active');
        } else {
            btn.classList.remove('active');
        }
    });
}
function setTheme(theme) {
    localStorage.setItem('cloudscan_theme', theme);
    document.documentElement.setAttribute('data-theme', theme);
    initTheme();
}
document.querySelectorAll('.theme-btn').forEach(btn => {
    btn.addEventListener('click', () => setTheme(btn.getAttribute('data-theme')));
});
initTheme();