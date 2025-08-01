# Advanced XSS, CSRF & Clickjacking Vulnerability Scanner

## Overview

This is a comprehensive security testing tool designed to automatically detect XSS (Cross-Site Scripting), CSRF (Cross-Site Request Forgery), and clickjacking vulnerabilities in web applications. The scanner uses headless browser automation to simulate real user interactions and discover security flaws through automated form discovery, payload injection, and vulnerability analysis. It features both a command-line interface and a Flask-based web UI for ease of use.

## Recent Changes

- **Added clickjacking detection**: Comprehensive clickjacking vulnerability scanner with X-Frame-Options and CSP frame-ancestors checks
- **Enhanced security coverage**: Now detects XSS, CSRF, and clickjacking vulnerabilities in a single comprehensive scan
- **Updated web interface**: All HTML templates now reflect clickjacking scanning capability with detailed results display
- **Real-time progress tracking**: Live log system shows clickjacking scan progress alongside XSS and CSRF detection
- **Fast HTTP-based scanning**: Clickjacking scanner uses lightweight HTTP requests for optimal performance
- **Complete vulnerability reporting**: Results include detailed clickjacking protection analysis and security recommendations
- **Enhanced VS Code compatibility**: Full integration with existing fast scanning infrastructure
- **Comprehensive scan history**: Clickjacking results integrated into scan history and analytics dashboard

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Core Architecture Pattern
The application follows a modular scanner architecture with clear separation of concerns:

- **Scanner Modules**: Separate specialized scanners for XSS and CSRF detection
- **Form Discovery Engine**: Automated web crawling and form identification system
- **Browser Automation Layer**: Selenium-based headless browser management
- **Payload System**: Modular payload library for different attack vectors
- **Reporting Engine**: Multi-format output generation (console, JSON, CSV, HTML)

### Frontend Architecture
- **Web Interface**: Flask-based web UI with Bootstrap styling
- **Interactive Dashboard**: Real-time scan progress monitoring with visual feedback
- **Responsive Design**: Mobile-friendly interface with modern CSS animations
- **Client-Side Logic**: JavaScript for form validation and AJAX communication

### Backend Architecture
- **Main Scanner Engine**: Orchestrates scanning operations and coordinates modules
- **Browser Manager**: Handles WebDriver initialization with fallback browser detection
- **Configuration System**: Centralized settings management with environment-based configs
- **Multi-threading Support**: Concurrent scanning capabilities for improved performance

### Security Testing Components
- **XSS Detection**: Supports reflected, stored, and DOM-based XSS vulnerability detection
- **CSRF Analysis**: Token validation, protection mechanism verification
- **Payload Library**: Extensible collection of security testing payloads
- **Form Analysis**: Intelligent form discovery and input field classification

### Data Processing
- **Result Aggregation**: Vulnerability data collection and deduplication
- **Report Generation**: Multiple output formats with detailed vulnerability descriptions
- **Screenshot Capture**: Visual evidence collection for discovered vulnerabilities
- **Progress Tracking**: Real-time scan status updates and progress monitoring

## External Dependencies

### Browser Automation
- **Selenium WebDriver**: Primary browser automation framework
- **WebDriver Manager**: Automatic browser driver management and updates
- **Chrome/Firefox Drivers**: Headless browser support with fallback detection

### Web Framework
- **Flask**: Lightweight web framework for the user interface
- **Werkzeug**: WSGI utilities for secure file handling

### HTTP Libraries
- **Requests**: HTTP client for CSRF token validation and API calls
- **BeautifulSoup**: HTML parsing and form discovery

### UI/UX Libraries
- **Bootstrap 5**: Frontend CSS framework for responsive design
- **Font Awesome**: Icon library for enhanced visual interface
- **Colorama**: Terminal color output for better CLI experience

### Data Processing
- **JSON**: Built-in JSON handling for configuration and results
- **CSV**: Report export functionality
- **HTML**: Template rendering and report generation

### Development Tools
- **Logging**: Built-in Python logging for debugging and monitoring
- **Threading**: Concurrent execution support for parallel scanning
- **ArgParse**: Command-line argument parsing and validation