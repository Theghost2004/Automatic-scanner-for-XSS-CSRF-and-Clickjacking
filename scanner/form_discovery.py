"""
Form Discovery Module
Automatically discovers and analyzes forms on web pages
"""

import time
import logging
from urllib.parse import urljoin, urlparse
from selenium.webdriver.common.by import By
from selenium.common.exceptions import TimeoutException, WebDriverException
from bs4 import BeautifulSoup
import requests
from colorama import Fore, Style

class FormDiscovery:
    def __init__(self, driver):
        self.driver = driver
        self.discovered_forms = []
        
    def discover_forms(self, base_url):
        """Discover all forms on the target website"""
        print(f"{Fore.CYAN}🔍 Discovering forms on: {base_url}{Style.RESET_ALL}")
        
        try:
            # Start with the base URL
            forms = self._scan_page_forms(base_url)
            
            # Try to discover additional pages with forms
            additional_pages = self._discover_additional_pages(base_url)
            
            for page_url in additional_pages:
                try:
                    page_forms = self._scan_page_forms(page_url)
                    forms.extend(page_forms)
                except Exception as e:
                    logging.error(f"Error scanning page {page_url}: {str(e)}")
                    continue
            
            # Remove duplicates
            unique_forms = self._remove_duplicate_forms(forms)
            
            print(f"{Fore.GREEN}✅ Discovered {len(unique_forms)} unique forms{Style.RESET_ALL}")
            
            return unique_forms
            
        except Exception as e:
            logging.error(f"Error during form discovery: {str(e)}")
            return []
    
    def _scan_page_forms(self, url):
        """Scan a single page for forms"""
        forms = []
        
        try:
            print(f"   📄 Scanning: {url}")
            
            # Navigate to the page
            self.driver.get(url)
            time.sleep(3)  # Wait for page to load
            
            # Find all forms using Selenium
            form_elements = self.driver.find_elements(By.TAG_NAME, "form")
            
            for i, form_element in enumerate(form_elements):
                try:
                    form_data = self._analyze_form(form_element, url, i)
                    if form_data:
                        forms.append(form_data)
                except Exception as e:
                    logging.error(f"Error analyzing form {i}: {str(e)}")
                    continue
            
            print(f"      Found {len(forms)} forms")
            
        except Exception as e:
            logging.error(f"Error scanning page {url}: {str(e)}")
        
        return forms
    
    def _analyze_form(self, form_element, page_url, form_index):
        """Analyze a single form element"""
        try:
            # Get form attributes
            action = form_element.get_attribute("action") or page_url
            method = form_element.get_attribute("method") or "GET"
            form_id = form_element.get_attribute("id")
            form_name = form_element.get_attribute("name")
            
            # Resolve relative URLs
            if action:
                action = urljoin(page_url, action)
            
            # Get form fields
            fields = self._get_form_fields(form_element)
            
            # Determine form type
            form_type = self._determine_form_type(fields, action)
            
            form_data = {
                'url': page_url,
                'action': action,
                'method': method.upper(),
                'id': form_id,
                'name': form_name,
                'index': form_index,
                'fields': fields,
                'type': form_type,
                'field_count': len(fields)
            }
            
            return form_data
            
        except Exception as e:
            logging.error(f"Error analyzing form: {str(e)}")
            return None
    
    def _get_form_fields(self, form_element):
        """Extract all fields from a form"""
        fields = []
        
        try:
            # Get input fields
            input_elements = form_element.find_elements(By.TAG_NAME, "input")
            for input_elem in input_elements:
                field_data = {
                    'tag': 'input',
                    'type': input_elem.get_attribute("type") or "text",
                    'name': input_elem.get_attribute("name"),
                    'id': input_elem.get_attribute("id"),
                    'placeholder': input_elem.get_attribute("placeholder"),
                    'value': input_elem.get_attribute("value"),
                    'required': input_elem.get_attribute("required") is not None
                }
                fields.append(field_data)
            
            # Get textarea fields
            textarea_elements = form_element.find_elements(By.TAG_NAME, "textarea")
            for textarea_elem in textarea_elements:
                field_data = {
                    'tag': 'textarea',
                    'type': 'textarea',
                    'name': textarea_elem.get_attribute("name"),
                    'id': textarea_elem.get_attribute("id"),
                    'placeholder': textarea_elem.get_attribute("placeholder"),
                    'value': textarea_elem.text,
                    'required': textarea_elem.get_attribute("required") is not None
                }
                fields.append(field_data)
            
            # Get select fields
            select_elements = form_element.find_elements(By.TAG_NAME, "select")
            for select_elem in select_elements:
                options = []
                option_elements = select_elem.find_elements(By.TAG_NAME, "option")
                for option in option_elements:
                    options.append({
                        'value': option.get_attribute("value"),
                        'text': option.text
                    })
                
                field_data = {
                    'tag': 'select',
                    'type': 'select',
                    'name': select_elem.get_attribute("name"),
                    'id': select_elem.get_attribute("id"),
                    'options': options,
                    'required': select_elem.get_attribute("required") is not None
                }
                fields.append(field_data)
            
        except Exception as e:
            logging.error(f"Error getting form fields: {str(e)}")
        
        return fields
    
    def _determine_form_type(self, fields, action):
        """Determine the type/purpose of the form"""
        field_names = [field.get('name', '').lower() for field in fields if field.get('name')]
        field_types = [field.get('type', '').lower() for field in fields]
        action_lower = action.lower() if action else ''
        
        # Login form
        if any(name in field_names for name in ['username', 'email', 'user', 'login']) and \
           any(name in field_names for name in ['password', 'pass', 'pwd']):
            return 'login'
        
        # Registration form
        if any(name in field_names for name in ['register', 'signup', 'create_account']) or \
           'register' in action_lower or 'signup' in action_lower:
            return 'registration'
        
        # Contact form
        if any(name in field_names for name in ['message', 'subject', 'contact']) or \
           any(name in field_names for name in ['name', 'email']) and len(field_names) >= 3:
            return 'contact'
        
        # Search form
        if any(name in field_names for name in ['search', 'query', 'q']) or \
           'search' in action_lower:
            return 'search'
        
        # Comment form
        if any(name in field_names for name in ['comment', 'reply', 'feedback']):
            return 'comment'
        
        # File upload form
        if 'file' in field_types:
            return 'upload'
        
        # Admin/management form
        if any(keyword in action_lower for keyword in ['admin', 'manage', 'edit', 'delete', 'update']):
            return 'admin'
        
        return 'unknown'
    
    def _discover_additional_pages(self, base_url):
        """Discover additional pages that might contain forms"""
        additional_pages = set()
        
        try:
            # Parse base URL
            parsed_url = urlparse(base_url)
            base_domain = f"{parsed_url.scheme}://{parsed_url.netloc}"
            
            # Common paths that often contain forms
            common_paths = [
                '/login', '/signin', '/auth', '/register', '/signup',
                '/contact', '/feedback', '/support', '/search',
                '/admin', '/dashboard', '/profile', '/settings',
                '/comment', '/reply', '/form', '/submit'
            ]
            
            for path in common_paths:
                full_url = base_domain + path
                if self._is_page_accessible(full_url):
                    additional_pages.add(full_url)
            
            # Try to find links to other pages with forms
            try:
                self.driver.get(base_url)
                time.sleep(2)
                
                # Find all links
                links = self.driver.find_elements(By.TAG_NAME, "a")
                
                for link in links[:20]:  # Limit to first 20 links
                    href = link.get_attribute("href")
                    if href and self._is_valid_form_page_url(href, base_domain):
                        additional_pages.add(href)
                        
            except Exception as e:
                logging.error(f"Error finding additional pages: {str(e)}")
            
        except Exception as e:
            logging.error(f"Error discovering additional pages: {str(e)}")
        
        return list(additional_pages)[:10]  # Limit to 10 additional pages
    
    def _is_page_accessible(self, url):
        """Check if a page is accessible"""
        try:
            response = requests.head(url, timeout=5)
            return response.status_code == 200
        except:
            return False
    
    def _is_valid_form_page_url(self, url, base_domain):
        """Check if URL is valid and likely to contain forms"""
        if not url or not url.startswith(('http://', 'https://')):
            return False
        
        if not url.startswith(base_domain):
            return False
        
        # Skip certain file types
        skip_extensions = ['.pdf', '.jpg', '.png', '.gif', '.css', '.js', '.zip']
        if any(url.lower().endswith(ext) for ext in skip_extensions):
            return False
        
        # Look for form-related keywords
        form_keywords = ['login', 'register', 'contact', 'search', 'form', 'admin', 'comment']
        url_lower = url.lower()
        
        return any(keyword in url_lower for keyword in form_keywords)
    
    def _remove_duplicate_forms(self, forms):
        """Remove duplicate forms based on action and field signatures"""
        unique_forms = []
        seen_signatures = set()
        
        for form in forms:
            # Create a signature based on action and field names
            field_names = sorted([field.get('name', '') for field in form['fields'] if field.get('name')])
            signature = f"{form['action']}|{form['method']}|{'|'.join(field_names)}"
            
            if signature not in seen_signatures:
                seen_signatures.add(signature)
                unique_forms.append(form)
        
        return unique_forms
