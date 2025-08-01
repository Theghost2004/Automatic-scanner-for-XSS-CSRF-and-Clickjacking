// JavaScript for XSS & CSRF Scanner Web Interface

let scanInterval;
let isScanning = false;

document.addEventListener('DOMContentLoaded', function() {
    // Initialize event listeners
    initializeEventListeners();
    
    // Check if there's an ongoing scan
    checkScanStatus();
});

function initializeEventListeners() {
    // Sample target buttons
    const sampleTargetButtons = document.querySelectorAll('.sample-target-btn');
    sampleTargetButtons.forEach(button => {
        button.addEventListener('click', function() {
            const targetUrl = this.getAttribute('data-url');
            document.getElementById('target_url').value = targetUrl;
            
            // Visual feedback
            this.classList.add('btn-primary');
            this.classList.remove('btn-outline-secondary');
            
            setTimeout(() => {
                this.classList.remove('btn-primary');
                this.classList.add('btn-outline-secondary');
            }, 1000);
        });
    });
    
    // Scan form submission
    const scanForm = document.getElementById('scanForm');
    if (scanForm) {
        scanForm.addEventListener('submit', function(e) {
            e.preventDefault();
            startScan();
        });
    }
    
    // URL input validation
    const targetUrlInput = document.getElementById('target_url');
    if (targetUrlInput) {
        targetUrlInput.addEventListener('input', function() {
            validateUrlInput(this);
        });
    }
}

function validateUrlInput(input) {
    const url = input.value.trim();
    const isValid = isValidUrl(url);
    
    if (url && !isValid) {
        input.classList.add('is-invalid');
        input.classList.remove('is-valid');
    } else if (url && isValid) {
        input.classList.add('is-valid');
        input.classList.remove('is-invalid');
    } else {
        input.classList.remove('is-valid', 'is-invalid');
    }
}

function isValidUrl(string) {
    try {
        // Add protocol if missing
        if (!string.startsWith('http://') && !string.startsWith('https://')) {
            string = 'http://' + string;
        }
        new URL(string);
        return true;
    } catch (_) {
        return false;
    }
}

function startScan() {
    if (isScanning) {
        showAlert('Scan already in progress', 'warning');
        return;
    }
    
    const form = document.getElementById('scanForm');
    const formData = new FormData(form);
    const targetUrl = formData.get('target_url').trim();
    
    if (!targetUrl) {
        showAlert('Please enter a target URL', 'danger');
        return;
    }
    
    if (!isValidUrl(targetUrl)) {
        showAlert('Please enter a valid URL', 'danger');
        return;
    }
    
    // Check if file is uploaded and validate
    const payloadFile = formData.get('payload_file');
    if (payloadFile && payloadFile.size > 1024 * 1024) { // 1MB limit
        showAlert('Payload file too large. Maximum size is 1MB.', 'danger');
        return;
    }
    
    // Disable form and show loading state
    setFormState(false);
    showScanningState();
    
    // Start the scan with file upload support
    fetch('/start_scan', {
        method: 'POST',
        body: formData
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            isScanning = true;
            startStatusPolling();
            showAlert('Vulnerability scan started successfully!', 'success');
        } else {
            setFormState(true);
            showIdleState();
            showAlert(data.error || 'Failed to start scan', 'danger');
        }
    })
    .catch(error => {
        console.error('Error starting scan:', error);
        setFormState(true);
        showIdleState();
        showAlert('Network error: Failed to start scan', 'danger');
    });
}

function setFormState(enabled) {
    const form = document.getElementById('scanForm');
    const inputs = form.querySelectorAll('input, select, button');
    
    inputs.forEach(input => {
        input.disabled = !enabled;
    });
    
    const startBtn = document.getElementById('startScanBtn');
    if (enabled) {
        startBtn.innerHTML = '<i class="fas fa-play"></i> Start Vulnerability Scan';
        startBtn.classList.remove('btn-secondary');
        startBtn.classList.add('btn-danger');
    } else {
        startBtn.innerHTML = '<span class="loading-spinner"></span> Scanning...';
        startBtn.classList.remove('btn-danger');
        startBtn.classList.add('btn-secondary');
    }
}

function showScanningState() {
    const scanStatus = document.getElementById('scanStatus');
    const progressContainer = document.getElementById('progressContainer');
    const resultsContainer = document.getElementById('resultsContainer');
    
    scanStatus.innerHTML = `
        <div class="text-center">
            <div class="loading-spinner mx-auto mb-3" style="width: 50px; height: 50px; border-width: 5px;"></div>
            <h5>Vulnerability Scan in Progress</h5>
            <p class="text-muted">Please wait while we analyze the target application...</p>
        </div>
    `;
    
    progressContainer.style.display = 'block';
    resultsContainer.style.display = 'none';
}

function showIdleState() {
    const scanStatus = document.getElementById('scanStatus');
    const progressContainer = document.getElementById('progressContainer');
    const resultsContainer = document.getElementById('resultsContainer');
    
    scanStatus.innerHTML = `
        <div class="status-idle">
            <i class="fas fa-clock fa-3x text-muted mb-3"></i>
            <h5>Ready to Scan</h5>
            <p class="text-muted">Configure your scan settings and click "Start Vulnerability Scan"</p>
        </div>
    `;
    
    progressContainer.style.display = 'none';
    resultsContainer.style.display = 'none';
}

function showCompletedState() {
    const scanStatus = document.getElementById('scanStatus');
    const progressContainer = document.getElementById('progressContainer');
    const resultsContainer = document.getElementById('resultsContainer');
    
    scanStatus.innerHTML = `
        <div class="text-center">
            <i class="fas fa-check-circle fa-3x text-success mb-3"></i>
            <h5>Scan Completed!</h5>
            <p class="text-muted">Vulnerability scan has finished. Check the results below.</p>
        </div>
    `;
    
    progressContainer.style.display = 'none';
    resultsContainer.style.display = 'block';
}

function showErrorState(error) {
    const scanStatus = document.getElementById('scanStatus');
    const progressContainer = document.getElementById('progressContainer');
    const resultsContainer = document.getElementById('resultsContainer');
    
    scanStatus.innerHTML = `
        <div class="text-center">
            <i class="fas fa-exclamation-triangle fa-3x text-danger mb-3"></i>
            <h5>Scan Failed</h5>
            <p class="text-danger">${escapeHtml(error)}</p>
            <button class="btn btn-outline-primary" onclick="showIdleState(); setFormState(true);">
                <i class="fas fa-redo"></i> Try Again
            </button>
        </div>
    `;
    
    progressContainer.style.display = 'none';
    resultsContainer.style.display = 'none';
}

function startStatusPolling() {
    scanInterval = setInterval(checkScanStatus, 2000); // Poll every 2 seconds
}

function stopStatusPolling() {
    if (scanInterval) {
        clearInterval(scanInterval);
        scanInterval = null;
    }
}

function checkScanStatus() {
    fetch('/scan_status')
    .then(response => response.json())
    .then(data => {
        updateProgress(data.progress, data.current_action);
        
        // Update live log if available
        if (data.live_log && data.live_log.length > 0) {
            updateLiveLog(data.live_log);
        }
        
        if (!data.running) {
            isScanning = false;
            stopStatusPolling();
            setFormState(true);
            
            if (data.error) {
                showErrorState(data.error);
                showAlert('Scan failed: ' + data.error, 'danger');
            } else if (data.results) {
                showCompletedState();
                showAlert('Scan completed successfully!', 'success');
            } else {
                showIdleState();
            }
        }
    })
    .catch(error => {
        console.error('Error checking scan status:', error);
        // Don't stop polling on network errors, just continue
    });
}

function updateLiveLog(logEntries) {
    // Create live log container if it doesn't exist
    let logContainer = document.getElementById('liveLogContainer');
    if (!logContainer) {
        // Add to progress container
        const progressContainer = document.getElementById('progressContainer');
        if (progressContainer) {
            const logHtml = `
                <div class="mt-3">
                    <div class="d-flex justify-content-between align-items-center">
                        <small class="text-muted">Live Progress</small>
                        <button class="btn btn-sm btn-outline-secondary" onclick="toggleLiveLog()" type="button">
                            <i class="fas fa-terminal"></i> Show Log
                        </button>
                    </div>
                    <div id="liveLogContainer" class="mt-2 p-2 bg-dark text-light rounded" style="height: 120px; overflow-y: auto; font-family: monospace; font-size: 0.8em; display: none;">
                        <div id="liveLogContent"><!-- Live log entries --></div>
                    </div>
                </div>
            `;
            progressContainer.insertAdjacentHTML('beforeend', logHtml);
            logContainer = document.getElementById('liveLogContainer');
        }
    }
    
    const logContent = document.getElementById('liveLogContent');
    if (logContent && logEntries.length > 0) {
        logContent.innerHTML = logEntries.map(entry => 
            `<div style="margin-bottom: 2px; color: #00ff00; font-size: 0.85em;">${escapeHtml(entry)}</div>`
        ).join('');
        
        // Auto-scroll to bottom if visible
        if (logContainer && logContainer.style.display !== 'none') {
            logContainer.scrollTop = logContainer.scrollHeight;
        }
    }
}

function toggleLiveLog() {
    const logContainer = document.getElementById('liveLogContainer');
    const button = event.target.closest('button');
    
    if (logContainer) {
        if (logContainer.style.display === 'none' || !logContainer.style.display) {
            logContainer.style.display = 'block';
            if (button) button.innerHTML = '<i class="fas fa-terminal"></i> Hide Log';
            // Scroll to bottom when showing
            logContainer.scrollTop = logContainer.scrollHeight;
        } else {
            logContainer.style.display = 'none';
            if (button) button.innerHTML = '<i class="fas fa-terminal"></i> Show Log';
        }
    }
}

function updateProgress(progress, action) {
    const progressBar = document.getElementById('progressBar');
    const currentAction = document.getElementById('currentAction');
    
    if (progressBar) {
        progressBar.style.width = progress + '%';
        progressBar.setAttribute('aria-valuenow', progress);
        progressBar.textContent = progress + '%';
    }
    
    if (currentAction && action) {
        currentAction.innerHTML = `<small class="text-muted">${escapeHtml(action)}</small>`;
    }
}

function showAlert(message, type) {
    // Remove existing alerts
    const existingAlerts = document.querySelectorAll('.alert-dynamic');
    existingAlerts.forEach(alert => alert.remove());
    
    // Create new alert
    const alertDiv = document.createElement('div');
    alertDiv.className = `alert alert-${type} alert-dismissible fade show alert-dynamic`;
    alertDiv.style.position = 'fixed';
    alertDiv.style.top = '20px';
    alertDiv.style.right = '20px';
    alertDiv.style.zIndex = '9999';
    alertDiv.style.maxWidth = '400px';
    
    alertDiv.innerHTML = `
        ${escapeHtml(message)}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    `;
    
    document.body.appendChild(alertDiv);
    
    // Auto-dismiss after 5 seconds
    setTimeout(() => {
        if (alertDiv.parentNode) {
            alertDiv.remove();
        }
    }, 5000);
}

function escapeHtml(text) {
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };
    return text.replace(/[&<>"']/g, function(m) { return map[m]; });
}

// Add some visual effects
function addVisualEffects() {
    // Add hover effects to cards
    const cards = document.querySelectorAll('.card');
    cards.forEach(card => {
        card.addEventListener('mouseenter', function() {
            this.style.transform = 'translateY(-5px)';
            this.style.transition = 'transform 0.3s ease';
        });
        
        card.addEventListener('mouseleave', function() {
            this.style.transform = 'translateY(0)';
        });
    });
}

// Initialize visual effects when DOM is loaded
document.addEventListener('DOMContentLoaded', addVisualEffects);

// Handle page visibility changes
document.addEventListener('visibilitychange', function() {
    if (document.hidden && isScanning) {
        // Page is hidden, reduce polling frequency
        stopStatusPolling();
        scanInterval = setInterval(checkScanStatus, 10000); // Poll every 10 seconds
    } else if (!document.hidden && isScanning) {
        // Page is visible again, resume normal polling
        stopStatusPolling();
        scanInterval = setInterval(checkScanStatus, 2000); // Poll every 2 seconds
    }
});

// Show default payloads
function showDefaultPayloads() {
    fetch('/view_payloads')
        .then(response => response.json())
        .then(data => {
            let payloadsText = 'Default XSS Payloads:\n\n';
            
            payloadsText += 'Reflected XSS Payloads:\n';
            data.reflected.forEach((payload, index) => {
                payloadsText += `${index + 1}. ${payload.payload}\n`;
            });
            
            payloadsText += '\nStored XSS Payloads:\n';
            data.stored.forEach((payload, index) => {
                payloadsText += `${index + 1}. ${payload.payload}\n`;
            });
            
            // Show in modal or alert
            if (confirm('Would you like to copy these payloads to the custom payload field?')) {
                const textarea = document.getElementById('custom_payloads');
                const allPayloads = [...data.reflected, ...data.stored];
                textarea.value = allPayloads.map(p => p.payload).join('\n');
            } else {
                alert(payloadsText);
            }
        })
        .catch(error => {
            console.error('Error fetching payloads:', error);
            alert('Failed to load default payloads');
        });
}
