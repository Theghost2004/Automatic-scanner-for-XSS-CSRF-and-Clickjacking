# Advanced XSS & CSRF Vulnerability Scanner

## Overview

This is a comprehensive security testing tool designed to automatically detect XSS (Cross-Site Scripting) and CSRF (Cross-Site Request Forgery) vulnerabilities in web applications. The scanner uses headless browser automation to simulate real user interactions and discover security flaws through automated form discovery, payload injection, and vulnerability analysis. It features both a command-line interface and a Flask-based web UI for ease of use.

## Recent Changes

- **Fixed payload format compatibility issues**: Resolved errors with custom payload handling in XSS scanner
- **Added file upload functionality**: Users can now upload payload files (.txt, .lst, .json) for custom testing
- **Enhanced VS Code compatibility**: Added complete VS Code workspace configuration with launch settings
- **Improved error handling**: Better fallback mechanisms when browser automation fails
- **Added HTTP-based scanning**: Fallback to HTTP requests when Selenium WebDriver fails
- **Created fast scanning mode**: New HTTP-only scanner for 5-10x faster performance in VS Code
- **Added performance optimization**: Fast runner script (`run_fast.py`) for development environments
- **Enhanced VS Code integration**: Optimized launch configurations and debugging settings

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