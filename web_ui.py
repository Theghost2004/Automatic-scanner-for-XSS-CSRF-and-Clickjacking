"""
Web UI for the Vulnerability Scanner
Flask-based web interface for easier interaction
"""

import json
import threading
import time
from flask import Flask, render_template, request, jsonify, send_file
from werkzeug.utils import secure_filename
import os
from datetime import datetime
from scanner.scan_history import ScanHistory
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
    'error': None,
    'live_log': []
}

# Initialize scan history
scan_history = ScanHistory()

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
    custom_payloads = request.form.get('custom_payloads', '').strip()
    payload_file = request.files.get('payload_file')
    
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
    
    # Process file upload if provided
    file_payloads = ""
    if payload_file and payload_file.filename:
        try:
            file_content = payload_file.read().decode('utf-8')
            file_payloads = file_content.strip()
        except Exception as e:
            return jsonify({'error': f'Error reading payload file: {str(e)}'}), 400
    
    # Combine custom payloads and file payloads
    combined_payloads = ""
    if custom_payloads and file_payloads:
        combined_payloads = custom_payloads + "\n" + file_payloads
    elif custom_payloads:
        combined_payloads = custom_payloads
    elif file_payloads:
        combined_payloads = file_payloads

    # Start scan in background thread
    scan_thread = threading.Thread(
        target=run_scan_thread,
        args=(target_url, scan_type, headless, screenshots, combined_payloads)
    )
    scan_thread.daemon = True
    scan_thread.start()
    
    return jsonify({'success': True, 'message': 'Scan started'})

@app.route('/scan_status')
def get_scan_status():
    """Get current scan status with live log"""
    status_data = scan_status.copy()
    # Include recent log entries for real-time display
    status_data['live_log'] = scan_status.get('live_log', [])[-10:]  # Last 10 entries
    return jsonify(status_data)

@app.route('/results')
def results():
    """Display scan results"""
    if not scan_status.get('results'):
        return render_template('results.html', results=None)
    
    return render_template('results.html', results=scan_status['results'])

@app.route('/view_payloads')
def view_payloads():
    """View current XSS payloads"""
    from payloads.xss_payloads import XSSPayloads
    
    payloads_obj = XSSPayloads()
    
    payload_data = {
        'reflected': payloads_obj.get_reflected_payloads(),
        'stored': payloads_obj.get_stored_payloads()
    }
    
    return jsonify(payload_data)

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

@app.route('/history')
def history():
    """Show scan history page"""
    stats = scan_history.get_statistics()
    scans = scan_history.get_recent_scans(20)  # Get last 20 scans
    return render_template('history.html', stats=stats, scans=scans)

@app.route('/scan_details/<int:scan_id>')
def scan_details(scan_id):
    """Get detailed information about a specific scan"""
    scan = scan_history.get_scan_by_id(scan_id)
    if scan:
        return jsonify(scan)
    else:
        return jsonify({'error': 'Scan not found'}), 404

@app.route('/clear_history', methods=['POST'])
def clear_history():
    """Clear all scan history"""
    try:
        scan_history.clear_history()
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/live_log')
def live_log():
    """Get live log entries"""
    return jsonify({'log': scan_status.get('live_log', [])})

def add_to_live_log(message):
    """Add message to live log with timestamp"""
    global scan_status
    timestamp = datetime.now().strftime("%H:%M:%S")
    log_entry = f"[{timestamp}] {message}"
    scan_status['live_log'].append(log_entry)
    # Keep only last 50 log entries
    scan_status['live_log'] = scan_status['live_log'][-50:]
    print(log_entry)  # Also print to console

def run_scan_thread(target_url, scan_type, headless, screenshots, custom_payloads=""):
    """Run the vulnerability scan in a separate thread"""
    global scan_status
    
    scan_start_time = time.time()
    
    try:
        # Update status
        scan_status['current_action'] = 'Setting up browser...'
        scan_status['progress'] = 10
        scan_status['live_log'] = []
        
        add_to_live_log(f"Starting scan of {target_url}")
        add_to_live_log(f"Scan type: {scan_type.upper()}")
        
        # Initialize configuration
        config = ScannerConfig()
        config.target_url = target_url
        config.headless = headless
        config.screenshots = screenshots
        
        # Try browser-based scanning first, fall back to HTTP-based if needed
        browser_manager = None
        driver = None
        forms = []
        
        try:
            # Start with HTTP-based discovery for faster performance
            scan_status['current_action'] = 'Discovering forms with HTTP...'
            scan_status['progress'] = 15
            add_to_live_log("Starting form discovery with HTTP requests...")
            
            from scanner.http_form_discovery import HTTPFormDiscovery
            http_discovery = HTTPFormDiscovery()
            forms = http_discovery.discover_forms(target_url)
            
            # If forms found, optionally use browser for complex testing
            if forms and scan_type in ['xss', 'both']:
                try:
                    scan_status['current_action'] = 'Initializing browser for XSS testing...'
                    scan_status['progress'] = 25
                    browser_manager = BrowserManager(config)
                    driver = browser_manager.get_driver()
                except Exception as browser_error:
                    print(f"Browser initialization failed: {browser_error}")
                    driver = None
            else:
                driver = None
                
        except Exception as discovery_error:
            # Fallback to simple form discovery
            scan_status['current_action'] = 'Using fallback form discovery...'
            scan_status['progress'] = 20
            forms = create_simple_form_list(target_url)
            driver = None
        
        if not forms:
            scan_status['error'] = 'No forms found on the target URL'
            scan_status['running'] = False
            return
        
        # Initialize reporter
        reporter = Reporter()
        
        # Parse custom payloads if provided
        payload_config = {}
        if custom_payloads:
            try:
                custom_payload_list = [p.strip() for p in custom_payloads.split('\n') if p.strip()]
                payload_config['custom_payloads'] = custom_payload_list
            except:
                pass
        
        # Run XSS scanner (prioritize fast scanner for reliability)
        if scan_type in ['xss', 'both']:
            scan_status['current_action'] = 'Scanning for XSS vulnerabilities...'
            scan_status['progress'] = 40
            
            try:
                # Always use fast HTTP-based scanner for reliability
                from scanner.fast_scanner import FastXSSScanner
                xss_scanner = FastXSSScanner(config)
                if payload_config.get('custom_payloads'):
                    xss_scanner.set_custom_payloads(payload_config['custom_payloads'])
                
                add_to_live_log(f"Starting XSS scan on {len(forms)} forms...")
                xss_results = xss_scanner.scan_forms(forms)
                add_to_live_log(f"XSS scan completed with {len(xss_results)} results")
                
                reporter.add_results('xss', xss_results)
                
                # Update progress
                scan_status['progress'] = 60
                scan_status['current_action'] = 'XSS scan completed successfully'
                
            except Exception as xss_error:
                print(f"XSS scanner error: {xss_error}")
                scan_status['current_action'] = f'XSS scan error: {str(xss_error)}'
                # Continue to CSRF scanning even if XSS fails
        
        # Run CSRF scanner
        if scan_type in ['csrf', 'both']:
            scan_status['current_action'] = 'Scanning for CSRF vulnerabilities...'
            scan_status['progress'] = 70
            
            try:
                # Always use fast HTTP-based scanner for reliability
                from scanner.fast_scanner import FastCSRFScanner
                csrf_scanner = FastCSRFScanner(config)
                
                print(f"Starting CSRF scan on {len(forms)} forms...")
                csrf_results = csrf_scanner.scan_forms(forms)
                print(f"CSRF scan completed with {len(csrf_results)} results")
                
                reporter.add_results('csrf', csrf_results)
                
                # Update progress
                scan_status['progress'] = 85
                scan_status['current_action'] = 'CSRF scan completed successfully'
                
            except Exception as csrf_error:
                print(f"CSRF scanner error: {csrf_error}")
                scan_status['current_action'] = f'CSRF scan error: {str(csrf_error)}'
        
        # Run Clickjacking scanner
        scan_status['current_action'] = 'Scanning for clickjacking vulnerabilities...'
        scan_status['progress'] = 85
        
        try:
            from scanner.fast_scanner import FastClickjackingScanner
            clickjacking_scanner = FastClickjackingScanner(target_url, timeout=10)
            
            add_to_live_log("Starting clickjacking scan...")
            clickjacking_results = clickjacking_scanner.scan()
            add_to_live_log(f"Clickjacking scan completed with {len(clickjacking_results)} results")
            
            reporter.add_results('clickjacking', clickjacking_results)
            
            # Update progress
            scan_status['progress'] = 92
            scan_status['current_action'] = 'Clickjacking scan completed successfully'
            
        except Exception as clickjacking_error:
            print(f"Clickjacking scanner error: {clickjacking_error}")
            scan_status['current_action'] = f'Clickjacking scan error: {str(clickjacking_error)}'
        
        # Finalize results
        scan_status['current_action'] = 'Generating report...'
        scan_status['progress'] = 90
        add_to_live_log("Generating final report...")
        
        scan_status['results'] = reporter.results
        scan_status['progress'] = 100
        scan_status['current_action'] = 'Scan completed!'
        scan_status['running'] = False
        
        # Calculate scan duration and save to history
        scan_duration = time.time() - scan_start_time
        total_vulns = len(reporter.results.get('vulnerabilities', []))
        add_to_live_log(f"Scan completed in {scan_duration:.1f}s with {total_vulns} vulnerabilities found")
        
        # Save scan to history
        scan_data = {
            'target_url': target_url,
            'scan_type': scan_type,
            'duration': scan_duration,
            'status': 'completed',
            'results': reporter.results,
            'custom_payloads_used': bool(custom_payloads)
        }
        scan_history.add_scan(scan_data)
        
        # Cleanup
        if browser_manager:
            browser_manager.quit()
        
    except Exception as e:
        scan_status['error'] = str(e)
        scan_status['running'] = False
        scan_status['progress'] = 0
        scan_status['current_action'] = 'Scan failed'

def create_simple_form_list(target_url):
    """Create a simple form list for testing when browser fails"""
    return [{
        'url': target_url,
        'action': target_url,
        'method': 'POST',
        'id': 'test_form',
        'name': 'test_form',
        'index': 0,
        'fields': [
            {'tag': 'input', 'type': 'text', 'name': 'test_field', 'id': 'test_field'},
            {'tag': 'input', 'type': 'submit', 'name': 'submit', 'id': 'submit'}
        ],
        'type': 'test',
        'field_count': 2
    }]

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
