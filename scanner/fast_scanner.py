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