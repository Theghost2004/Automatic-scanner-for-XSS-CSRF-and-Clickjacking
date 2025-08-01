"""
Reporter Module
Generates and formats vulnerability reports
"""

import json
import csv
from datetime import datetime
from colorama import Fore, Style
try:
    import html
except ImportError:
    # Fallback for older Python versions
    html = None

def escape_html(text):
    """Escape HTML characters in text"""
    if html:
        return html.escape(text)
    else:
        # Manual escaping for fallback
        return text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;').replace("'", '&#39;')

class Reporter:
    def __init__(self, output_file=None):
        self.output_file = output_file
        self.results = {
            'xss': [],
            'csrf': [],
            'scan_info': {
                'timestamp': datetime.now().isoformat(),
                'scanner_version': '1.0.0'
            }
        }
    
    def add_results(self, scan_type, vulnerabilities):
        """Add scan results to the reporter"""
        if scan_type in self.results:
            self.results[scan_type].extend(vulnerabilities)
    
    def print_console_report(self):
        """Print a formatted console report"""
        print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}🔍 VULNERABILITY SCAN REPORT{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        
        # Scan summary
        total_vulns = len(self.results['xss']) + len(self.results['csrf'])
        print(f"\n{Fore.YELLOW}📊 SCAN SUMMARY{Style.RESET_ALL}")
        print(f"   Total Vulnerabilities Found: {Fore.RED}{total_vulns}{Style.RESET_ALL}")
        print(f"   XSS Vulnerabilities: {Fore.RED}{len(self.results['xss'])}{Style.RESET_ALL}")
        print(f"   CSRF Vulnerabilities: {Fore.RED}{len(self.results['csrf'])}{Style.RESET_ALL}")
        print(f"   Scan Time: {self.results['scan_info']['timestamp']}")
        
        # XSS Vulnerabilities
        if self.results['xss']:
            print(f"\n{Fore.RED}🚨 XSS VULNERABILITIES{Style.RESET_ALL}")
            print(f"{Fore.RED}{'-'*40}{Style.RESET_ALL}")
            
            for i, vuln in enumerate(self.results['xss'], 1):
                self._print_xss_vulnerability(i, vuln)
        
        # CSRF Vulnerabilities
        if self.results['csrf']:
            print(f"\n{Fore.RED}🔒 CSRF VULNERABILITIES{Style.RESET_ALL}")
            print(f"{Fore.RED}{'-'*40}{Style.RESET_ALL}")
            
            for i, vuln in enumerate(self.results['csrf'], 1):
                self._print_csrf_vulnerability(i, vuln)
        
        # Recommendations
        if total_vulns > 0:
            print(f"\n{Fore.YELLOW}💡 RECOMMENDATIONS{Style.RESET_ALL}")
            print(f"{Fore.YELLOW}{'-'*40}{Style.RESET_ALL}")
            self._print_recommendations()
        else:
            print(f"\n{Fore.GREEN}✅ No vulnerabilities found in the scanned forms.{Style.RESET_ALL}")
            print(f"{Fore.GREEN}   The application appears to have proper input validation and security measures.{Style.RESET_ALL}")
        
        print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
    
    def _print_xss_vulnerability(self, index, vuln):
        """Print details of an XSS vulnerability"""
        severity_color = self._get_severity_color(vuln.get('severity', 'Medium'))
        
        print(f"\n{Fore.WHITE}[{index}] {vuln['type']}{Style.RESET_ALL}")
        print(f"    URL: {vuln['url']}")
        print(f"    Form Action: {vuln['form_action']}")
        print(f"    Severity: {severity_color}{vuln.get('severity', 'Medium')}{Style.RESET_ALL}")
        print(f"    Payload: {vuln['payload']['name']}")
        print(f"    Description: {vuln['description']}")
        
        if vuln.get('fields'):
            print(f"    Affected Fields: {', '.join(vuln['fields'])}")
        
        payload_code = escape_html(vuln['payload']['payload'])
        print(f"    Payload Code: {Fore.CYAN}{payload_code}{Style.RESET_ALL}")
    
    def _print_csrf_vulnerability(self, index, vuln):
        """Print details of a CSRF vulnerability"""
        severity_color = self._get_severity_color(vuln.get('severity', 'Medium'))
        
        print(f"\n{Fore.WHITE}[{index}] {vuln['type']}{Style.RESET_ALL}")
        print(f"    URL: {vuln['url']}")
        print(f"    Form Action: {vuln['form_action']}")
        print(f"    Severity: {severity_color}{vuln.get('severity', 'Medium')}{Style.RESET_ALL}")
        print(f"    Description: {vuln['description']}")
        
        if vuln.get('csrf_issues'):
            print(f"    Issues Found:")
            for issue in vuln['csrf_issues']:
                print(f"      - {issue}")
    
    def _get_severity_color(self, severity):
        """Get color code for severity level"""
        colors = {
            'Critical': Fore.MAGENTA,
            'High': Fore.RED,
            'Medium': Fore.YELLOW,
            'Low': Fore.GREEN
        }
        return colors.get(severity, Fore.WHITE)
    
    def _print_recommendations(self):
        """Print security recommendations"""
        recommendations = [
            "🔐 Implement proper input validation and output encoding",
            "🛡️  Use Content Security Policy (CSP) headers",
            "🔒 Implement CSRF tokens for all state-changing operations",
            "✅ Validate and sanitize all user inputs",
            "🚫 Use HTTP-only and Secure flags for cookies",
            "🔄 Implement SameSite cookie attributes",
            "📝 Regular security testing and code reviews",
            "🎯 Use parameterized queries to prevent injection attacks"
        ]
        
        for rec in recommendations:
            print(f"   {rec}")
    
    def save_report(self):
        """Save report to file"""
        if not self.output_file:
            return
        
        try:
            # Determine file format based on extension
            if self.output_file.endswith('.json'):
                self._save_json_report()
            elif self.output_file.endswith('.csv'):
                self._save_csv_report()
            elif self.output_file.endswith('.html'):
                self._save_html_report()
            else:
                # Default to JSON
                self.output_file += '.json'
                self._save_json_report()
        except Exception as e:
            print(f"{Fore.RED}Error saving report: {str(e)}{Style.RESET_ALL}")
    
    def _save_json_report(self):
        """Save report in JSON format"""
        if self.output_file:
            with open(self.output_file, 'w', encoding='utf-8') as f:
                json.dump(self.results, f, indent=2, ensure_ascii=False)
    
    def _save_csv_report(self):
        """Save report in CSV format"""
        if self.output_file:
            with open(self.output_file, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
            
                # Write header
                writer.writerow(['Type', 'URL', 'Form Action', 'Severity', 'Description', 'Details'])
                
                # Write XSS vulnerabilities
                for vuln in self.results['xss']:
                    writer.writerow([
                        vuln['type'],
                        vuln['url'],
                        vuln['form_action'],
                        vuln.get('severity', 'Medium'),
                        vuln['description'],
                        f"Payload: {vuln['payload']['name']}, Fields: {', '.join(vuln.get('fields', []))}"
                    ])
                
                # Write CSRF vulnerabilities
                for vuln in self.results['csrf']:
                    writer.writerow([
                        vuln['type'],
                        vuln['url'],
                        vuln['form_action'],
                        vuln.get('severity', 'Medium'),
                        vuln['description'],
                        f"Issues: {'; '.join(vuln.get('csrf_issues', []))}"
                    ])
    
    def _save_html_report(self):
        """Save report in HTML format"""
        if self.output_file:
            html_content = self._generate_html_report()
            with open(self.output_file, 'w', encoding='utf-8') as f:
                f.write(html_content)
    
    def _generate_html_report(self):
        """Generate HTML report content"""
        total_vulns = len(self.results['xss']) + len(self.results['csrf'])
        
        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vulnerability Scan Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
        .header {{ text-align: center; border-bottom: 2px solid #007bff; padding-bottom: 20px; margin-bottom: 30px; }}
        .summary {{ background: #f8f9fa; padding: 15px; border-radius: 5px; margin-bottom: 30px; }}
        .vulnerability {{ border: 1px solid #ddd; margin-bottom: 20px; border-radius: 5px; overflow: hidden; }}
        .vuln-header {{ padding: 15px; font-weight: bold; }}
        .vuln-content {{ padding: 15px; background: #f9f9f9; }}
        .severity-critical {{ background-color: #dc3545; color: white; }}
        .severity-high {{ background-color: #fd7e14; color: white; }}
        .severity-medium {{ background-color: #ffc107; color: black; }}
        .severity-low {{ background-color: #28a745; color: white; }}
        .code {{ background: #f1f3f4; padding: 10px; border-radius: 3px; font-family: monospace; overflow-x: auto; }}
        .recommendations {{ background: #e7f3ff; padding: 15px; border-radius: 5px; border-left: 4px solid #007bff; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔍 Vulnerability Scan Report</h1>
            <p>Generated on: {self.results['scan_info']['timestamp']}</p>
        </div>
        
        <div class="summary">
            <h2>📊 Scan Summary</h2>
            <p><strong>Total Vulnerabilities Found:</strong> {total_vulns}</p>
            <p><strong>XSS Vulnerabilities:</strong> {len(self.results['xss'])}</p>
            <p><strong>CSRF Vulnerabilities:</strong> {len(self.results['csrf'])}</p>
        </div>
        """
        
        # Add XSS vulnerabilities
        if self.results['xss']:
            html += '<h2>🚨 XSS Vulnerabilities</h2>'
            for i, vuln in enumerate(self.results['xss'], 1):
                severity = vuln.get('severity', 'Medium').lower()
                html += f"""
                <div class="vulnerability">
                    <div class="vuln-header severity-{severity}">
                        [{i}] {escape_html(vuln['type'])}
                    </div>
                    <div class="vuln-content">
                        <p><strong>URL:</strong> {escape_html(vuln['url'])}</p>
                        <p><strong>Form Action:</strong> {escape_html(vuln['form_action'])}</p>
                        <p><strong>Severity:</strong> {escape_html(vuln.get('severity', 'Medium'))}</p>
                        <p><strong>Description:</strong> {escape_html(vuln['description'])}</p>
                        <p><strong>Payload:</strong> {escape_html(vuln['payload']['name'])}</p>
                        <div class="code">{escape_html(vuln['payload']['payload'])}</div>
                    </div>
                </div>
                """
        
        # Add CSRF vulnerabilities
        if self.results['csrf']:
            html += '<h2>🔒 CSRF Vulnerabilities</h2>'
            for i, vuln in enumerate(self.results['csrf'], 1):
                severity = vuln.get('severity', 'Medium').lower()
                html += f"""
                <div class="vulnerability">
                    <div class="vuln-header severity-{severity}">
                        [{i}] {escape_html(vuln['type'])}
                    </div>
                    <div class="vuln-content">
                        <p><strong>URL:</strong> {escape_html(vuln['url'])}</p>
                        <p><strong>Form Action:</strong> {escape_html(vuln['form_action'])}</p>
                        <p><strong>Severity:</strong> {escape_html(vuln.get('severity', 'Medium'))}</p>
                        <p><strong>Description:</strong> {escape_html(vuln['description'])}</p>
                        <p><strong>Issues Found:</strong></p>
                        <ul>
                """
                for issue in vuln.get('csrf_issues', []):
                    html += f"<li>{escape_html(issue)}</li>"
                html += "</ul></div></div>"
        
        # Add recommendations
        html += """
        <div class="recommendations">
            <h2>💡 Security Recommendations</h2>
            <ul>
                <li>🔐 Implement proper input validation and output encoding</li>
                <li>🛡️ Use Content Security Policy (CSP) headers</li>
                <li>🔒 Implement CSRF tokens for all state-changing operations</li>
                <li>✅ Validate and sanitize all user inputs</li>
                <li>🚫 Use HTTP-only and Secure flags for cookies</li>
                <li>🔄 Implement SameSite cookie attributes</li>
                <li>📝 Regular security testing and code reviews</li>
                <li>🎯 Use parameterized queries to prevent injection attacks</li>
            </ul>
        </div>
        """
        
        html += """
    </div>
</body>
</html>
        """
        
        return html
