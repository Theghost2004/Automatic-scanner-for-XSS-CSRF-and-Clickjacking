"""
Web UI for the Vulnerability Scanner
Flask-based web interface for easier interaction
"""

import json
import threading
from flask import Flask, render_template, request, jsonify, send_file
from werkzeug.utils import secure_filename
import os
from datetime import datetime
from scanner.xss_scanner import XSSScanner
from scanner.csrf_scanner import CSRFScanner
from scanner.form_discovery import FormDiscovery
from utils.browser_manager import BrowserManager
from utils.reporter import Reporter
from config.settings import ScannerConfig

app = Flask(__name__)
app.secret_key = os.urandom(24)

# Global variables for scan status
scan_status = {
    'running': False,
    'progress': 0,
    'current_action': '',
    'results': None,
    'error': None
}

@app.route('/')
def index():
    """Main page of the web interface"""
    config = ScannerConfig()
    sample_targets = config.get_sample_targets()
    return render_template('index.html', sample_targets=sample_targets)

@app.route('/start_scan', methods=['POST'])
def start_scan():
    """Start a vulnerability scan"""
    global scan_status
    
    if scan_status['running']:
        return jsonify({'error': 'Scan already in progress'}), 400
    
    # Get form data
    target_url = request.form.get('target_url')
    scan_type = request.form.get('scan_type', 'both')
    headless = request.form.get('headless') == 'on'
    screenshots = request.form.get('screenshots') == 'on'
    
    if not target_url:
        return jsonify({'error': 'Target URL is required'}), 400
    
    # Validate URL format
    if not target_url.startswith(('http://', 'https://')):
        target_url = 'http://' + target_url
    
    # Reset scan status
    scan_status = {
        'running': True,
        'progress': 0,
        'current_action': 'Initializing scan...',
        'results': None,
        'error': None
    }
    
    # Start scan in background thread
    scan_thread = threading.Thread(
        target=run_scan_thread,
        args=(target_url, scan_type, headless, screenshots)
    )
    scan_thread.daemon = True
    scan_thread.start()
    
    return jsonify({'success': True, 'message': 'Scan started'})

@app.route('/scan_status')
def get_scan_status():
    """Get current scan status"""
    return jsonify(scan_status)

@app.route('/results')
def results():
    """Display scan results"""
    if not scan_status.get('results'):
        return render_template('results.html', results=None)
    
    return render_template('results.html', results=scan_status['results'])

@app.route('/download_report/<format>')
def download_report(format):
    """Download scan report in specified format"""
    if not scan_status.get('results'):
        return jsonify({'error': 'No results available'}), 404
    
    # Create temporary file
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f"vulnerability_report_{timestamp}.{format}"
    filepath = os.path.join('reports', filename)
    
    # Generate report
    reporter = Reporter(filepath)
    reporter.results = scan_status['results']
    reporter.save_report()
    
    return send_file(filepath, as_attachment=True, download_name=filename)

def run_scan_thread(target_url, scan_type, headless, screenshots):
    """Run the vulnerability scan in a separate thread"""
    global scan_status
    
    try:
        # Update status
        scan_status['current_action'] = 'Setting up browser...'
        scan_status['progress'] = 10
        
        # Initialize configuration
        config = ScannerConfig()
        config.target_url = target_url
        config.headless = headless
        config.screenshots = screenshots
        
        # Initialize browser manager
        browser_manager = BrowserManager(config)
        driver = browser_manager.get_driver()
        
        # Update status
        scan_status['current_action'] = 'Discovering forms...'
        scan_status['progress'] = 20
        
        # Initialize form discovery
        form_discovery = FormDiscovery(driver)
        forms = form_discovery.discover_forms(target_url)
        
        if not forms:
            scan_status['error'] = 'No forms found on the target URL'
            scan_status['running'] = False
            return
        
        # Initialize reporter
        reporter = Reporter()
        
        # Run XSS scanner
        if scan_type in ['xss', 'both']:
            scan_status['current_action'] = 'Scanning for XSS vulnerabilities...'
            scan_status['progress'] = 40
            
            xss_scanner = XSSScanner(driver, config)
            xss_results = xss_scanner.scan_forms(forms)
            reporter.add_results('xss', xss_results)
        
        # Run CSRF scanner
        if scan_type in ['csrf', 'both']:
            scan_status['current_action'] = 'Scanning for CSRF vulnerabilities...'
            scan_status['progress'] = 70
            
            csrf_scanner = CSRFScanner(driver, config)
            csrf_results = csrf_scanner.scan_forms(forms)
            reporter.add_results('csrf', csrf_results)
        
        # Finalize results
        scan_status['current_action'] = 'Generating report...'
        scan_status['progress'] = 90
        
        scan_status['results'] = reporter.results
        scan_status['progress'] = 100
        scan_status['current_action'] = 'Scan completed!'
        scan_status['running'] = False
        
        # Cleanup
        browser_manager.quit()
        
    except Exception as e:
        scan_status['error'] = str(e)
        scan_status['running'] = False
        scan_status['progress'] = 0
        scan_status['current_action'] = 'Scan failed'

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
