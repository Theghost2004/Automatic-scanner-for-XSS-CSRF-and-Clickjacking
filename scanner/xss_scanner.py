"""
XSS Vulnerability Scanner Module
Detects reflected and stored XSS vulnerabilities
"""

import time
import logging
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import TimeoutException, WebDriverException
from payloads.xss_payloads import XSSPayloads
from colorama import Fore, Style

class XSSScanner:
    def __init__(self, driver, config):
        self.driver = driver
        self.config = config
        self.payloads = XSSPayloads()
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
        """Scan all discovered forms for XSS vulnerabilities"""
        print(f"{Fore.CYAN}🔍 Testing {len(forms)} forms for XSS vulnerabilities...{Style.RESET_ALL}")
        
        for i, form in enumerate(forms, 1):
            print(f"\n{Fore.YELLOW}📝 Testing Form {i}/{len(forms)}: {form['action']}{Style.RESET_ALL}")
            
            # Test reflected XSS
            reflected_vulns = self._test_reflected_xss(form)
            
            # Test stored XSS (basic check)
            stored_vulns = self._test_stored_xss(form)
            
            self.results.extend(reflected_vulns)
            self.results.extend(stored_vulns)
        
        return self.results
    
    def _test_reflected_xss(self, form):
        """Test for reflected XSS vulnerabilities"""
        vulnerabilities = []
        
        # Use custom payloads if available, otherwise use default ones
        if self.custom_payloads:
            payloads = self.custom_payloads
            print(f"{Fore.CYAN}🎯 Using {len(payloads)} custom payloads{Style.RESET_ALL}")
        else:
            payloads = self.payloads.get_reflected_payloads()
            print(f"{Fore.CYAN}🎯 Using {len(payloads)} default XSS payloads{Style.RESET_ALL}")
        
        for payload in payloads:
            try:
                # Navigate to the form page
                self.driver.get(form['url'])
                time.sleep(2)
                
                # Find the form element
                form_element = self._find_form_element(form)
                if not form_element:
                    continue
                
                # Fill form with XSS payload
                filled_fields = self._fill_form_with_payload(form_element, form, payload)
                
                if not filled_fields:
                    continue
                
                # Submit the form
                original_url = self.driver.current_url
                self._submit_form(form_element)
                
                # Wait for page load
                time.sleep(3)
                
                # Check if payload is reflected in the response
                if self._check_xss_reflection(payload):
                    vulnerability = {
                        'type': 'Reflected XSS',
                        'url': form['url'],
                        'form_action': form['action'],
                        'payload': payload,
                        'fields': filled_fields,
                        'severity': self._get_severity(payload),
                        'description': f"XSS payload reflected in response: {payload.get('name', 'Custom Payload') if isinstance(payload, dict) else 'Custom Payload'}"
                    }
                    vulnerabilities.append(vulnerability)
                    
                    print(f"{Fore.RED}🚨 REFLECTED XSS FOUND!{Style.RESET_ALL}")
                    print(f"   Payload: {payload.get('name', 'Custom Payload') if isinstance(payload, dict) else 'Custom Payload'}")
                    print(f"   Fields: {', '.join(filled_fields)}")
                    
                    # Take screenshot if enabled
                    if self.config.screenshots:
                        self._take_screenshot(f"reflected_xss_{len(vulnerabilities)}")
                
            except Exception as e:
                logging.error(f"Error testing reflected XSS: {str(e)}")
                continue
        
        return vulnerabilities
    
    def _test_stored_xss(self, form):
        """Test for stored XSS vulnerabilities"""
        vulnerabilities = []
        
        # Use custom payloads if available, otherwise use default ones
        if self.custom_payloads:
            payloads = self.custom_payloads
        else:
            payloads = self.payloads.get_stored_payloads()
        
        for payload in payloads:
            try:
                # Navigate to the form page
                self.driver.get(form['url'])
                time.sleep(2)
                
                # Find the form element
                form_element = self._find_form_element(form)
                if not form_element:
                    continue
                
                # Fill form with XSS payload
                filled_fields = self._fill_form_with_payload(form_element, form, payload)
                
                if not filled_fields:
                    continue
                
                # Submit the form
                self._submit_form(form_element)
                time.sleep(3)
                
                # Navigate back to check if payload is stored
                self.driver.get(form['url'])
                time.sleep(3)
                
                # Check if payload is stored and executed
                if self._check_stored_xss(payload):
                    vulnerability = {
                        'type': 'Stored XSS',
                        'url': form['url'],
                        'form_action': form['action'],
                        'payload': payload,
                        'fields': filled_fields,
                        'severity': 'High',
                        'description': f"Stored XSS payload found: {payload.get('name', 'Custom Payload') if isinstance(payload, dict) else 'Custom Payload'}"
                    }
                    vulnerabilities.append(vulnerability)
                    
                    print(f"{Fore.RED}🚨 STORED XSS FOUND!{Style.RESET_ALL}")
                    print(f"   Payload: {payload.get('name', 'Custom Payload') if isinstance(payload, dict) else 'Custom Payload'}")
                    print(f"   Fields: {', '.join(filled_fields)}")
                    
                    # Take screenshot if enabled
                    if self.config.screenshots:
                        self._take_screenshot(f"stored_xss_{len(vulnerabilities)}")
                
            except Exception as e:
                logging.error(f"Error testing stored XSS: {str(e)}")
                continue
        
        return vulnerabilities
    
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
    
    def _fill_form_with_payload(self, form_element, form_data, payload):
        """Fill form fields with XSS payload"""
        filled_fields = []
        
        try:
            # Get all input fields in the form
            input_fields = form_element.find_elements(By.TAG_NAME, "input")
            textarea_fields = form_element.find_elements(By.TAG_NAME, "textarea")
            
            all_fields = input_fields + textarea_fields
            
            for field in all_fields:
                try:
                    field_type = field.get_attribute("type")
                    field_name = field.get_attribute("name") or field.get_attribute("id")
                    
                    # Skip hidden, submit, button fields
                    if field_type in ['hidden', 'submit', 'button', 'reset']:
                        continue
                    
                    # Handle both dict and string payload formats
                    if isinstance(payload, dict):
                        payload_text = payload.get('payload', str(payload))
                    else:
                        payload_text = str(payload)
                    
                    # Clear and fill the field
                    field.clear()
                    field.send_keys(payload_text)
                    filled_fields.append(field_name or f"field_{len(filled_fields)}")
                    
                except Exception as e:
                    continue
            
            return filled_fields
        except Exception as e:
            logging.error(f"Error filling form: {str(e)}")
            return []
    
    def _submit_form(self, form_element):
        """Submit the form"""
        try:
            # Try to find submit button
            submit_buttons = form_element.find_elements(By.XPATH, ".//input[@type='submit'] | .//button[@type='submit'] | .//button[not(@type)]")
            
            if submit_buttons:
                submit_buttons[0].click()
            else:
                # Submit the form directly
                form_element.submit()
        except Exception as e:
            logging.error(f"Error submitting form: {str(e)}")
    
    def _check_xss_reflection(self, payload):
        """Check if XSS payload is reflected in the page"""
        try:
            page_source = self.driver.page_source.lower()
            # Handle both dict and string payload formats
            if isinstance(payload, dict):
                payload_text = payload.get('payload', str(payload)).lower()
            else:
                payload_text = str(payload).lower()
            
            # Check for direct reflection
            if payload_text in page_source:
                return True
            
            # Check for partial reflection (without encoding)
            payload_content = payload_text.replace('<', '').replace('>', '').replace('"', '').lower()
            if payload_content in page_source and len(payload_content) > 5:
                return True
            
            # Check for JavaScript execution context
            if 'script' in payload_text and ('script' in page_source or 'javascript' in page_source):
                return True
            
            return False
        except Exception as e:
            logging.error(f"Error checking XSS reflection: {str(e)}")
            return False
    
    def _check_stored_xss(self, payload):
        """Check if XSS payload is stored and reflected"""
        try:
            # Wait a bit for any dynamic content to load
            time.sleep(2)
            
            # Check page source for stored payload
            return self._check_xss_reflection(payload)
        except Exception as e:
            logging.error(f"Error checking stored XSS: {str(e)}")
            return False
    
    def _get_severity(self, payload):
        """Determine severity based on payload type"""
        # Handle both dict and string payload formats
        if isinstance(payload, dict):
            payload_text = payload.get('payload', str(payload)).lower()
        else:
            payload_text = str(payload).lower()
        
        if 'document.cookie' in payload_text or 'document.domain' in payload_text:
            return 'Critical'
        elif 'alert' in payload_text or 'prompt' in payload_text:
            return 'High'
        elif 'script' in payload_text:
            return 'High'
        else:
            return 'Medium'
    
    def _take_screenshot(self, filename):
        """Take screenshot of the current page"""
        try:
            screenshot_path = f"screenshots/{filename}.png"
            self.driver.save_screenshot(screenshot_path)
            print(f"   📸 Screenshot saved: {screenshot_path}")
        except Exception as e:
            logging.error(f"Error taking screenshot: {str(e)}")
