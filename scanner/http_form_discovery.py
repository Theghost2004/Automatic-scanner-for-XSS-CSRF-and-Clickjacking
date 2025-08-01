"""
HTTP-based form discovery as a fallback when browser automation fails.
This module provides a simple way to discover forms using HTTP requests and BeautifulSoup.
"""

import requests
from bs4 import BeautifulSoup
import logging
from urllib.parse import urljoin, urlparse

class HTTPFormDiscovery:
    def __init__(self, timeout=10):
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        })
    
    def discover_forms(self, base_url):
        """Discover forms on a webpage using HTTP requests"""
        forms = []
        
        try:
            # Get the webpage
            response = self.session.get(base_url, timeout=self.timeout)
            response.raise_for_status()
            
            # Parse HTML
            soup = BeautifulSoup(response.content, 'html.parser')
            form_elements = soup.find_all('form')
            
            for i, form_element in enumerate(form_elements):
                try:
                    form_data = self._parse_form(form_element, base_url, i)
                    if form_data:
                        forms.append(form_data)
                except Exception as e:
                    logging.error(f"Error parsing form {i}: {e}")
                    continue
            
            logging.info(f"Found {len(forms)} forms using HTTP discovery")
            return forms
            
        except Exception as e:
            logging.error(f"HTTP form discovery failed: {e}")
            return []
    
    def _parse_form(self, form_element, base_url, index):
        """Parse a form element into our standard format"""
        try:
            # Get form attributes
            action = form_element.get('action', '')
            method = form_element.get('method', 'GET').upper()
            form_id = form_element.get('id', f'form_{index}')
            form_name = form_element.get('name', f'form_{index}')
            
            # Resolve action URL
            if action:
                action_url = urljoin(base_url, action)
            else:
                action_url = base_url
            
            # Find all input fields
            fields = []
            input_elements = form_element.find_all(['input', 'textarea', 'select'])
            
            for input_elem in input_elements:
                field_data = {
                    'tag': input_elem.name,
                    'type': input_elem.get('type', 'text'),
                    'name': input_elem.get('name', ''),
                    'id': input_elem.get('id', ''),
                    'value': input_elem.get('value', ''),
                    'required': input_elem.has_attr('required')
                }
                
                # Skip buttons and hidden fields for vulnerability testing
                if field_data['type'] not in ['submit', 'button', 'reset', 'hidden']:
                    fields.append(field_data)
            
            # Only process forms with testable fields
            if not fields:
                return None
            
            return {
                'url': base_url,
                'action': action_url,
                'method': method,
                'id': form_id,
                'name': form_name,
                'index': index,
                'fields': fields,
                'type': 'http_discovered',
                'field_count': len(fields)
            }
            
        except Exception as e:
            logging.error(f"Error parsing form element: {e}")
            return None