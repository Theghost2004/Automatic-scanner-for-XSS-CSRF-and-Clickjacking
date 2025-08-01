"""
Clickjacking vulnerability scanner module.
Tests for missing X-Frame-Options and Content-Security-Policy frame protections.
"""

import requests
import logging
from urllib.parse import urljoin, urlparse
from colorama import Fore, Style

logger = logging.getLogger(__name__)

class ClickjackingScanner:
    def __init__(self, target_url, timeout=10):
        """Initialize the clickjacking scanner."""
        self.target_url = target_url
        self.timeout = timeout
        self.vulnerabilities = []
        
    def scan(self):
        """Main scanning method for clickjacking vulnerabilities."""
        print(f"{Fore.CYAN}🔍 Starting clickjacking vulnerability scan...{Style.RESET_ALL}")
        
        try:
            # Test main page
            self._test_page_protection(self.target_url)
            
            # Test common sensitive pages
            sensitive_paths = [
                '/login', '/admin', '/account', '/profile', '/settings',
                '/dashboard', '/panel', '/payment', '/checkout', '/transfer'
            ]
            
            for path in sensitive_paths:
                test_url = urljoin(self.target_url, path)
                if self._page_exists(test_url):
                    self._test_page_protection(test_url)
                    
        except Exception as e:
            print(f"{Fore.RED}Error during clickjacking scan: {e}{Style.RESET_ALL}")
            
        print(f"{Fore.CYAN}🔍 Clickjacking scan completed with {len(self.vulnerabilities)} results{Style.RESET_ALL}")
        return self.vulnerabilities
    
    def _test_page_protection(self, url):
        """Test a specific page for clickjacking protection."""
        try:
            print(f"{Fore.YELLOW}📝 Testing clickjacking protection: {url}{Style.RESET_ALL}")
            
            response = requests.get(url, timeout=self.timeout, allow_redirects=True)
            headers = response.headers
            
            # Check X-Frame-Options header
            x_frame_options = headers.get('X-Frame-Options', '').upper()
            
            # Check Content-Security-Policy frame-ancestors directive
            csp = headers.get('Content-Security-Policy', '')
            has_frame_ancestors = 'frame-ancestors' in csp.lower()
            
            # Determine vulnerability
            is_vulnerable = False
            missing_protections = []
            
            if not x_frame_options or x_frame_options not in ['DENY', 'SAMEORIGIN']:
                missing_protections.append('X-Frame-Options')
                is_vulnerable = True
                
            if not has_frame_ancestors:
                missing_protections.append('CSP frame-ancestors')
                is_vulnerable = True
            
            if is_vulnerable:
                print(f"{Fore.RED}🚨 CLICKJACKING VULNERABILITY FOUND!{Style.RESET_ALL}")
                print(f"{Fore.RED}   Missing: {', '.join(missing_protections)}{Style.RESET_ALL}")
                
                vulnerability = {
                    'type': 'Clickjacking Protection Missing',
                    'url': url,
                    'severity': 'Medium',
                    'description': f"Missing clickjacking protection headers: {', '.join(missing_protections)}",
                    'recommendation': self._get_recommendation(missing_protections),
                    'details': {
                        'x_frame_options': x_frame_options or 'Not Set',
                        'csp_frame_ancestors': 'Present' if has_frame_ancestors else 'Not Set',
                        'missing_protections': missing_protections
                    }
                }
                self.vulnerabilities.append(vulnerability)
            else:
                print(f"{Fore.GREEN}✅ Page properly protected against clickjacking{Style.RESET_ALL}")
                
        except requests.RequestException as e:
            print(f"{Fore.RED}Error testing {url}: {e}{Style.RESET_ALL}")
    
    def _page_exists(self, url):
        """Check if a page exists (returns 200-299 status)."""
        try:
            response = requests.head(url, timeout=self.timeout, allow_redirects=True)
            return 200 <= response.status_code < 400
        except:
            return False
    
    def _get_recommendation(self, missing_protections):
        """Get security recommendation based on missing protections."""
        recommendations = []
        
        if 'X-Frame-Options' in missing_protections:
            recommendations.append("Add X-Frame-Options: DENY or SAMEORIGIN header")
            
        if 'CSP frame-ancestors' in missing_protections:
            recommendations.append("Add Content-Security-Policy with frame-ancestors directive")
            
        return "; ".join(recommendations)

def scan_clickjacking(target_url, timeout=10):
    """Convenience function to perform clickjacking scan."""
    scanner = ClickjackingScanner(target_url, timeout)
    return scanner.scan()