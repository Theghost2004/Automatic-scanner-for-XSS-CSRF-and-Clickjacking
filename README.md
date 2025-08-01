# Advanced XSS & CSRF Vulnerability Scanner

A comprehensive security testing tool designed to automatically detect XSS (Cross-Site Scripting) and CSRF (Cross-Site Request Forgery) vulnerabilities in web applications.

## Features

- 🔍 **Automated Vulnerability Detection**: Detects reflected, stored, and DOM-based XSS vulnerabilities
- 🛡️ **CSRF Protection Testing**: Analyzes CSRF token validation and protection mechanisms
- 🎯 **Custom Payload Support**: Upload custom payload files or enter payloads manually
- 🌐 **Multiple Interface Options**: Command-line interface and web-based UI
- 📊 **Comprehensive Reporting**: Generate reports in JSON, CSV, and HTML formats
- 🔧 **Browser Automation**: Uses Selenium WebDriver for realistic testing scenarios
- ⚡ **HTTP Fallback**: Automatic fallback to HTTP-based scanning when browser fails

## Installation

### Requirements

- Python 3.8 or higher
- Chrome or Firefox browser (for browser-based scanning)

### Install Dependencies

```bash
pip install selenium beautifulsoup4 flask requests colorama webdriver-manager trafilatura werkzeug
```

### VS Code Setup

1. Clone or download this repository
2. Open the project folder in VS Code
3. Install Python extension for VS Code
4. Create a virtual environment (recommended):
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   pip install -r requirements.txt
   ```

## Usage

### Web Interface

1. **Fast Mode (Recommended for VS Code)**:
   ```bash
   python run_fast.py
   ```
   Uses HTTP-based scanning for faster performance without browser overhead.

2. **Full Mode (Browser-based)**:
   ```bash
   python run.py
   ```

3. Open your browser and navigate to `http://localhost:5000`

3. Configure your scan:
   - Enter target URL
   - Select scan type (XSS, CSRF, or both)
   - Optionally add custom payloads or upload a payload file
   - Configure additional options

4. Click "Start Vulnerability Scan" and monitor progress

### Command Line Interface

Run the scanner from command line:

```bash
python main.py --target https://example.com --scan-type both --headless
```

### Custom Payloads

You can customize payloads in several ways:

1. **Manual Entry**: Enter custom payloads in the textarea (one per line)
2. **File Upload**: Upload a text file containing payloads
3. **View Defaults**: Click "View Default Payloads" to see built-in payloads

Supported file formats: `.txt`, `.lst`, `.json`

## Project Structure

```
├── main.py                 # Command-line interface
├── web_ui.py              # Flask web interface
├── config/                # Configuration files
├── scanner/               # Core scanning modules
│   ├── xss_scanner.py     # XSS vulnerability detection
│   ├── csrf_scanner.py    # CSRF vulnerability detection
│   ├── form_discovery.py  # Form discovery engine
│   └── http_form_discovery.py  # HTTP-based fallback
├── payloads/              # Payload collections
├── utils/                 # Utility modules
│   ├── browser_manager.py # Browser automation
│   └── reporter.py        # Report generation
├── templates/             # Web UI templates
├── static/               # CSS, JS, and assets
└── reports/              # Generated scan reports
```

## Legal Notice

⚠️ **Important**: This tool is designed for educational purposes and authorized security testing only. Only use this scanner on web applications you own or have explicit permission to test. Unauthorized testing of web applications is illegal and unethical.

## Features Overview

### XSS Detection
- Reflected XSS vulnerabilities
- Stored XSS vulnerabilities
- DOM-based XSS detection
- Custom payload injection
- Context-aware severity assessment

### CSRF Detection
- CSRF token validation
- Protection mechanism analysis
- State-changing operation detection
- Request forgery simulation

### Reporting
- Detailed vulnerability descriptions
- Severity ratings
- Remediation suggestions
- Multiple export formats (JSON, CSV, HTML)
- Screenshot capture for evidence

## Configuration

The scanner automatically handles browser configuration with optimized settings for security testing. It includes:

- Headless browser support
- Automatic driver management
- Fallback HTTP-based scanning
- Error handling and retry logic

## Contributing

This is an educational project. Feel free to study the code and adapt it for your learning purposes.

## License

This project is for educational use only. Use responsibly and ethically.