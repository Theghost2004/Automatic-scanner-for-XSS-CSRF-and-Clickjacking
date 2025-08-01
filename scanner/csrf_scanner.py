"""
CSRF Vulnerability Scanner Module
Detects CSRF token vulnerabilities and misconfigurations
"""

import time
import logging
import requests
from selenium.webdriver.common.by import By
from selenium.common.exceptions import TimeoutException, WebDriverException
from colorama import Fore, Style

class CSRFScanner:
    def __init__(self, driver, config):
        self.driver = driver
        self.config = config
        self.results = []
        
    def scan_forms(self, forms):
        """Scan all discovered forms for CSRF vulnerabilities"""
        print(f"{Fore.CYAN}🔒 Testing {len(forms)} forms for CSRF vulnerabilities...{Style.RESET_ALL}")
        
        for i, form in enumerate(forms, 1):
            print(f"\n{Fore.YELLOW}📝 Testing Form {i}/{len(forms)}: {form['action']}{Style.RESET_ALL}")
            
            # Check for CSRF token presence
            csrf_check = self._check_csrf_protection(form)
            
            if csrf_check:
                self.results.append(csrf_check)
        
        return self.results
    
    def _check_csrf_protection(self, form):
        """Check if form has proper CSRF protection"""
        try:
            # Navigate to the form page
            self.driver.get(form['url'])
            time.sleep(2)
            
            # Find the form element
            form_element = self._find_form_element(form)
            if not form_element:
                return None
            
            # Check for CSRF tokens
            csrf_analysis = self._analyze_csrf_tokens(form_element, form)
            
            # Check for additional CSRF protections
            additional_checks = self._check_additional_protections(form)
            
            # Combine results
            if csrf_analysis or additional_checks:
                vulnerability = {
                    'type': 'CSRF Vulnerability',
                    'url': form['url'],
                    'form_action': form['action'],
                    'csrf_issues': [],
                    'severity': 'Medium',
                    'description': 'CSRF protection issues detected'
                }
                
                if csrf_analysis:
                    vulnerability['csrf_issues'].extend(csrf_analysis)
                
                if additional_checks:
                    vulnerability['csrf_issues'].extend(additional_checks)
                
                # Determine severity
                vulnerability['severity'] = self._determine_csrf_severity(vulnerability['csrf_issues'])
                
                # Print findings
                if vulnerability['csrf_issues']:
                    print(f"{Fore.RED}🚨 CSRF VULNERABILITY FOUND!{Style.RESET_ALL}")
                    for issue in vulnerability['csrf_issues']:
                        print(f"   - {issue}")
                
                return vulnerability
            
            return None
            
        except Exception as e:
            logging.error(f"Error checking CSRF protection: {str(e)}")
            return None
    
    def _find_form_element(self, form):
        """Find the form element on the page"""
        try:
            if form.get('id'):
                return self.driver.find_element(By.ID, form['id'])
            elif form.get('action'):
                return self.driver.find_element(By.XPATH, f"//form[@action='{form['action']}']")
            else:
                return self.driver.find_element(By.TAG_NAME, "form")
        except:
            return None
    
    def _analyze_csrf_tokens(self, form_element, form_data):
        """Analyze CSRF token implementation"""
        issues = []
        
        try:
            # Check for hidden CSRF token fields
            csrf_fields = []
            
            # Common CSRF token field names
            csrf_field_names = [
                'csrf_token', 'csrf', '_token', 'authenticity_token',
                'csrfmiddlewaretoken', '_csrf', 'security_token',
                '__RequestVerificationToken', 'form_token'
            ]
            
            # Check for hidden input fields with CSRF-like names
            hidden_inputs = form_element.find_elements(By.XPATH, ".//input[@type='hidden']")
            
            for hidden_input in hidden_inputs:
                name = hidden_input.get_attribute('name')
                if name and name.lower() in [token.lower() for token in csrf_field_names]:
                    csrf_fields.append({
                        'name': name,
                        'value': hidden_input.get_attribute('value')
                    })
            
            # Check for meta CSRF tokens
            meta_csrf = self.driver.find_elements(By.XPATH, "//meta[@name='csrf-token' or @name='_token']")
            
            if not csrf_fields and not meta_csrf:
                issues.append("No CSRF token found in form")
            
            # Analyze found CSRF tokens
            for csrf_field in csrf_fields:
                token_value = csrf_field['value']
                
                if not token_value:
                    issues.append(f"Empty CSRF token: {csrf_field['name']}")
                elif len(token_value) < 16:
                    issues.append(f"Weak CSRF token (too short): {csrf_field['name']}")
                elif token_value.isdigit():
                    issues.append(f"Predictable CSRF token (numeric): {csrf_field['name']}")
                elif token_value in ['test', 'token', '1234', 'csrf']:
                    issues.append(f"Default/weak CSRF token: {csrf_field['name']}")
            
            # Test token reuse
            if csrf_fields:
                reuse_issues = self._test_token_reuse(form_element, form_data, csrf_fields)
                issues.extend(reuse_issues)
            
            return issues
            
        except Exception as e:
            logging.error(f"Error analyzing CSRF tokens: {str(e)}")
            return []
    
    def _test_token_reuse(self, form_element, form_data, csrf_fields):
        """Test if CSRF tokens can be reused"""
        issues = []
        
        try:
            # Store original token values
            original_tokens = {}
            for field in csrf_fields:
                original_tokens[field['name']] = field['value']
            
            # Refresh the page and check if tokens change
            self.driver.refresh()
            time.sleep(2)
            
            # Find form again after refresh
            refreshed_form = self._find_form_element(form_data)
            if refreshed_form:
                refreshed_hidden_inputs = refreshed_form.find_elements(By.XPATH, ".//input[@type='hidden']")
                
                for hidden_input in refreshed_hidden_inputs:
                    name = hidden_input.get_attribute('name')
                    value = hidden_input.get_attribute('value')
                    
                    if name in original_tokens:
                        if original_tokens[name] == value:
                            issues.append(f"CSRF token does not change on page refresh: {name}")
            
        except Exception as e:
            logging.error(f"Error testing token reuse: {str(e)}")
        
        return issues
    
    def _check_additional_protections(self, form):
        """Check for additional CSRF protections"""
        issues = []
        
        try:
            # Check HTTP method
            form_method = form.get('method', 'GET').upper()
            
            if form_method == 'GET':
                # GET requests should not perform state-changing operations
                action = form.get('action', '').lower()
                if any(keyword in action for keyword in ['delete', 'remove', 'update', 'create', 'edit', 'admin']):
                    issues.append("State-changing operation using GET method")
            
            # Check for SameSite cookie attribute (would need to inspect headers)
            # This is a limitation of client-side scanning
            
            # Check referrer policy
            try:
                referrer_policy = self.driver.find_element(By.XPATH, "//meta[@name='referrer']")
                if referrer_policy:
                    policy = referrer_policy.get_attribute('content')
                    if policy in ['no-referrer', 'no-referrer-when-downgrade']:
                        issues.append("Referrer policy may weaken CSRF protection")
            except:
                pass
            
            # Check for double-submit cookie pattern
            # This would require analyzing cookies and form data together
            
        except Exception as e:
            logging.error(f"Error checking additional protections: {str(e)}")
        
        return issues
    
    def _determine_csrf_severity(self, issues):
        """Determine the severity based on CSRF issues found"""
        high_severity_indicators = [
            "No CSRF token found",
            "State-changing operation using GET method",
            "Empty CSRF token"
        ]
        
        for issue in issues:
            if any(indicator in issue for indicator in high_severity_indicators):
                return 'High'
        
        if len(issues) > 2:
            return 'High'
        elif len(issues) > 0:
            return 'Medium'
        else:
            return 'Low'
    
    def _test_csrf_bypass(self, form):
        """Test for CSRF bypass techniques"""
        bypass_results = []
        
        try:
            # Test 1: Remove CSRF token and submit
            # Test 2: Use empty CSRF token
            # Test 3: Use wrong CSRF token
            # Test 4: Change request method
            
            # These tests would require actual form submission
            # and response analysis, which could be implemented
            # based on specific requirements
            
            pass
            
        except Exception as e:
            logging.error(f"Error testing CSRF bypass: {str(e)}")
        
        return bypass_results
