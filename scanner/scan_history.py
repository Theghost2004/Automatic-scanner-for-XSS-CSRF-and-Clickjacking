"""
Scan history management for tracking previous scans and results
"""

import json
import os
import time
from datetime import datetime
from pathlib import Path

class ScanHistory:
    """Manages scan history storage and retrieval"""
    
    def __init__(self, history_file="scan_history.json"):
        self.history_file = Path(history_file)
        self.ensure_history_file()
    
    def ensure_history_file(self):
        """Create history file if it doesn't exist"""
        if not self.history_file.exists():
            self.save_history([])
    
    def load_history(self):
        """Load scan history from file"""
        try:
            with open(self.history_file, 'r') as f:
                return json.load(f)
        except:
            return []
    
    def save_history(self, history):
        """Save scan history to file"""
        try:
            with open(self.history_file, 'w') as f:
                json.dump(history, f, indent=2, default=str)
        except Exception as e:
            print(f"Error saving history: {e}")
    
    def add_scan(self, scan_data):
        """Add a new scan to history"""
        history = self.load_history()
        
        # Create scan record
        scan_record = {
            'id': int(time.time()),
            'timestamp': datetime.now().isoformat(),
            'target_url': scan_data.get('target_url', 'Unknown'),
            'scan_type': scan_data.get('scan_type', 'both'),
            'duration': scan_data.get('duration', 0),
            'total_vulnerabilities': len(scan_data.get('results', {}).get('vulnerabilities', [])),
            'xss_count': len([v for v in scan_data.get('results', {}).get('vulnerabilities', []) if 'xss' in v.get('type', '').lower()]),
            'csrf_count': len([v for v in scan_data.get('results', {}).get('vulnerabilities', []) if 'csrf' in v.get('type', '').lower()]),
            'status': scan_data.get('status', 'completed'),
            'results': scan_data.get('results', {}),
            'custom_payloads_used': scan_data.get('custom_payloads_used', False)
        }
        
        # Add to beginning of history (most recent first)
        history.insert(0, scan_record)
        
        # Keep only last 50 scans
        history = history[:50]
        
        self.save_history(history)
        return scan_record['id']
    
    def get_recent_scans(self, limit=10):
        """Get recent scans for dashboard"""
        history = self.load_history()
        return history[:limit]
    
    def get_scan_by_id(self, scan_id):
        """Get specific scan by ID"""
        history = self.load_history()
        for scan in history:
            if scan.get('id') == scan_id:
                return scan
        return None
    
    def get_statistics(self):
        """Get scan statistics for dashboard"""
        history = self.load_history()
        
        if not history:
            return {
                'total_scans': 0,
                'total_vulnerabilities': 0,
                'avg_vulnerabilities': 0,
                'most_vulnerable_url': None,
                'recent_activity': []
            }
        
        total_scans = len(history)
        total_vulns = sum(scan.get('total_vulnerabilities', 0) for scan in history)
        avg_vulns = total_vulns / total_scans if total_scans > 0 else 0
        
        # Find most vulnerable URL
        url_vulns = {}
        for scan in history:
            url = scan.get('target_url', 'Unknown')
            vulns = scan.get('total_vulnerabilities', 0)
            if url in url_vulns:
                url_vulns[url] += vulns
            else:
                url_vulns[url] = vulns
        
        most_vulnerable = max(url_vulns.items(), key=lambda x: x[1]) if url_vulns else (None, 0)
        
        return {
            'total_scans': total_scans,
            'total_vulnerabilities': total_vulns,
            'avg_vulnerabilities': round(avg_vulns, 1),
            'most_vulnerable_url': most_vulnerable[0],
            'most_vulnerable_count': most_vulnerable[1],
            'recent_activity': self.get_recent_scans(5)
        }
    
    def clear_history(self):
        """Clear all scan history"""
        self.save_history([])