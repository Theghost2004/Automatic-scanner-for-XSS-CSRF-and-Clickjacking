# Installation Guide

## Quick Start

### Option 1: Automated Setup
Run the setup script to automatically install dependencies and configure the environment:

```bash
python setup.py
```

### Option 2: Manual Installation

1. **Install Python Dependencies**
   ```bash
   pip install selenium beautifulsoup4 flask requests colorama webdriver-manager trafilatura werkzeug
   ```

2. **Create Required Directories**
   ```bash
   mkdir logs reports screenshots payloads
   ```

3. **Run the Application**
   ```bash
   python run.py
   ```

## VS Code Setup

1. **Open Project in VS Code**
   - File → Open Folder → Select this project directory

2. **Install Python Extension**
   - Install the official Python extension for VS Code

3. **Run the Application**
   - Press `F5` or use `Ctrl+F5` to start debugging
   - Or open integrated terminal and run `python run.py`

## Environment Configuration

Copy `.env.example` to `.env` and modify settings as needed:

```bash
cp .env.example .env
```

## Usage

### Web Interface
```bash
python run.py
# Navigate to http://localhost:5000
```

### Command Line
```bash
python main.py --target https://example.com --scan-type both --headless
```

## File Upload Feature

The scanner now supports uploading custom payload files:

1. **Supported Formats**: `.txt`, `.lst`, `.json`
2. **File Format**: One payload per line
3. **Size Limit**: 1MB maximum
4. **Sample File**: Check `payloads/sample_xss_payloads.txt` for examples

## Troubleshooting

### Common Issues

**Browser Driver Issues:**
- The application automatically downloads browser drivers
- If issues persist, try manually installing ChromeDriver or GeckoDriver

**Permission Errors:**
- Ensure you have write permissions in the project directory
- On Linux/Mac, you may need to run `chmod +x setup.py`

**Import Errors:**
- Verify all dependencies are installed: `pip list`
- Try reinstalling: `pip install --force-reinstall [package-name]`

### System Requirements

- **Python**: 3.8 or higher
- **Browser**: Chrome or Firefox (for browser-based scanning)
- **OS**: Windows, macOS, or Linux
- **Memory**: 2GB RAM minimum
- **Storage**: 500MB for dependencies and reports

## Legal Notice

This tool is for educational and authorized testing purposes only. Only use on applications you own or have explicit permission to test.