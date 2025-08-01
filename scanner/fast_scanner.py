"""
Fast HTTP-based vulnerability scanner for improved performance
This module provides lightweight scanning without browser overhead
"""

import requests
import time
import logging
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from colorama import Fore, Style

class FastXSSScanner:
    """Lightweight XSS scanner using HTTP requests only"""
    
    def __init__(self, config=None):
        # Handle config properly
        if config is None:
            self.config = {'threads': 1, 'timeout': 10}
        elif hasattr(config, '__dict__'):
            self.config = config.__dict__
        else:
            self.config = config
        
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        })
        self.results = []
        self.custom_payloads = None
        
    def set_custom_payloads(self, custom_payload_list):
        """Set custom payloads for testing"""
        self.custom_payloads = []
        for i, payload in enumerate(custom_payload_list):
            self.custom_payloads.append({
                'name': f'Custom Payload {i+1}',
                'payload': payload,
                'description': f'User-defined payload: {payload[:50]}...' if len(payload) > 50 else f'User-defined payload: {payload}'
            })
    
    def scan_forms(self, forms):
        """Scan forms for XSS vulnerabilities using HTTP requests"""
        print(f"{Fore.CYAN}🚀 Fast XSS scanning {len(forms)} forms...{Style.RESET_ALL}")
        
        for i, form in enumerate(forms, 1):
            print(f"{Fore.YELLOW}📝 Testing Form {i}/{len(forms)}: {form['url']}{Style.RESET_ALL}")
            
            # Test reflected XSS
            reflected_vulns = self._test_reflected_xss_fast(form)
            self.results.extend(reflected_vulns)
        
        return self.results
    
    def _test_reflected_xss_fast(self, form):
        """Fast reflected XSS testing using HTTP requests"""
        vulnerabilities = []
        
        # Use custom payloads if available, otherwise use simple test payloads
        if self.custom_payloads:
            payloads = self.custom_payloads
            print(f"{Fore.CYAN}🎯 Using {len(payloads)} custom payloads{Style.RESET_ALL}")
        else:
            payloads = self._get_fast_test_payloads()
            print(f"{Fore.CYAN}🎯 Using {len(payloads)} fast test payloads{Style.RESET_ALL}")
        
        for payload in payloads:
            try:
                # Handle both dict and string payload formats
                if isinstance(payload, dict):
                    payload_text = payload.get('payload', str(payload))
                    payload_name = payload.get('name', 'Custom Payload')
                else:
                    payload_text = str(payload)
                    payload_name = 'Test Payload'
                
                # Prepare form data
                form_data = {}
                for field in form.get('fields', []):
                    if field.get('type') not in ['submit', 'button', 'hidden', 'reset']:
                        form_data[field.get('name', 'test_field')] = payload_text
                
                if not form_data:
                    continue
                
                # Submit form via HTTP
                action_url = form.get('action', form.get('url'))
                method = form.get('method', 'POST').upper()
                
                if method == 'POST':
                    response = self.session.post(action_url, data=form_data, timeout=10)
                else:
                    response = self.session.get(action_url, params=form_data, timeout=10)
                
                # Check if payload is reflected
                if self._check_reflection_fast(response.text, payload_text):
                    vulnerability = {
                        'type': 'Reflected XSS (Fast Scan)',
                        'url': form['url'],
                        'form_action': action_url,
                        'payload': payload,
                        'fields': list(form_data.keys()),
                        'severity': self._get_severity_fast(payload_text),
                        'description': f"XSS payload reflected in response: {payload_name}",
                        'method': method
                    }
                    vulnerabilities.append(vulnerability)
                    
                    print(f"{Fore.RED}🚨 POTENTIAL XSS FOUND!{Style.RESET_ALL}")
                    print(f"   Payload: {payload_name}")
                    print(f"   Fields: {', '.join(form_data.keys())}")
                
                # Small delay to avoid overwhelming the server
                time.sleep(0.5)
                
            except Exception as e:
                logging.error(f"Error in fast XSS testing: {str(e)}")
                continue
        
        return vulnerabilities
    
    def _get_fast_test_payloads(self):
        """Get lightweight payloads for fast testing"""
        return [
            {
                'name': 'Basic Script Alert',
                'payload': '<script>alert("XSS")</script>',
                'description': 'Basic JavaScript alert payload'
            },
            {
                'name': 'Image Error Handler',
                'payload': '<img src=x onerror=alert("XSS")>',
                'description': 'Image tag with error handler'
            },
            {
                'name': 'SVG Onload',
                'payload': '<svg onload=alert("XSS")>',
                'description': 'SVG tag with onload event'
            },
            {
                'name': 'JavaScript URL',
                'payload': 'javascript:alert("XSS")',
                'description': 'JavaScript protocol handler'
            },
            {
                'name': 'Event Handler Injection',
                'payload': '" onmouseover=alert("XSS") "',
                'description': 'Attribute injection with event handler'
            }
        ]
    
    def _check_reflection_fast(self, response_text, payload):
        """Fast reflection check"""
        try:
            response_lower = response_text.lower()
            payload_lower = payload.lower()
            
            # Direct reflection check
            if payload_lower in response_lower:
                return True
            
            # Check for partial reflection
            if 'script' in payload_lower and 'script' in response_lower:
                return True
            
            if 'alert' in payload_lower and 'alert' in response_lower:
                return True
            
            return False
        except:
            return False
    
    def _get_severity_fast(self, payload):
        """Fast severity assessment"""
        payload_lower = payload.lower()
        
        if 'document.cookie' in payload_lower or 'document.domain' in payload_lower:
            return 'Critical'
        elif 'alert' in payload_lower or 'script' in payload_lower:
            return 'High'
        else:
            return 'Medium'

class FastCSRFScanner:
    """Lightweight CSRF scanner using HTTP requests only"""
    
    def __init__(self, config=None):
        # Handle config properly
        if config is None:
            self.config = {'threads': 1, 'timeout': 10}
        elif hasattr(config, '__dict__'):
            self.config = config.__dict__
        else:
            self.config = config
        
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        })
        self.results = []
    
    def scan_forms(self, forms):
        """Scan forms for CSRF vulnerabilities"""
        print(f"{Fore.CYAN}🛡️ Fast CSRF scanning {len(forms)} forms...{Style.RESET_ALL}")
        
        for i, form in enumerate(forms, 1):
            print(f"{Fore.YELLOW}📝 Testing Form {i}/{len(forms)}: {form['url']}{Style.RESET_ALL}")
            
            csrf_vulns = self._test_csrf_fast(form)
            self.results.extend(csrf_vulns)
        
        return self.results
    
    def _test_csrf_fast(self, form):
        """Fast CSRF protection testing"""
        vulnerabilities = []
        
        try:
            # Get the form page
            response = self.session.get(form['url'], timeout=10)
            soup = BeautifulSoup(response.content, 'html.parser')
            
            # Check for CSRF tokens
            csrf_tokens = []
            
            # Common CSRF token patterns
            csrf_patterns = [
                'csrf_token', 'csrftoken', '_token', 'authenticity_token',
                'csrf', 'token', '_csrf', 'csrfmiddlewaretoken'
            ]
            
            for pattern in csrf_patterns:
                # Check hidden inputs
                hidden_inputs = soup.find_all('input', {'type': 'hidden', 'name': pattern})
                csrf_tokens.extend(hidden_inputs)
                
                # Check meta tags
                meta_tags = soup.find_all('meta', {'name': pattern})
                csrf_tokens.extend(meta_tags)
            
            if not csrf_tokens:
                vulnerability = {
                    'type': 'CSRF Protection Missing',
                    'url': form['url'],
                    'form_action': form.get('action', form['url']),
                    'severity': 'High',
                    'description': 'No CSRF protection tokens found in form',
                    'recommendation': 'Implement CSRF tokens for state-changing operations'
                }
                vulnerabilities.append(vulnerability)
                
                print(f"{Fore.RED}🚨 CSRF VULNERABILITY FOUND!{Style.RESET_ALL}")
                print(f"   Missing CSRF protection")
            else:
                print(f"{Fore.GREEN}✅ CSRF tokens found: {len(csrf_tokens)}{Style.RESET_ALL}")
        
        except Exception as e:
            logging.error(f"Error in fast CSRF testing: {str(e)}")
        
        return vulnerabilities

class FastClickjackingScanner:
    """Lightweight clickjacking scanner using HTTP requests only"""
    
    def __init__(self, target_url, timeout=10):
        self.target_url = target_url
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        })
        self.vulnerabilities = []
        
    def scan(self):
        """Main scanning method for clickjacking vulnerabilities."""
        print(f"{Fore.CYAN}🔍 Fast clickjacking scanning...{Style.RESET_ALL}")
        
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
            
            response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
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
            response = self.session.head(url, timeout=self.timeout, allow_redirects=True)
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