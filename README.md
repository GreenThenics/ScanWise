# 🔒 ScanWise - Web Application Penetration Testing Platform

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-2.0+-green.svg)](https://flask.palletsprojects.com/)
[![MongoDB](https://img.shields.io/badge/MongoDB-Atlas-brightgreen.svg)](https://www.mongodb.com/cloud/atlas)
[![Bootstrap](https://img.shields.io/badge/Bootstrap-5-purple.svg)](https://getbootstrap.com/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**ScanWise** is a comprehensive web-based platform designed to simplify and streamline the penetration testing workflow for web applications. It provides security professionals with an intuitive interface to manage targets, perform reconnaissance, scan for vulnerabilities, document findings, and generate professional reports.

---

## 📋 Table of Contents

- [Features](#-features)
- [Module Overview](#-module-overview)
- [Technology Stack](#-technology-stack)
- [Project Structure](#-project-structure)
- [Installation](#-installation)
- [Configuration](#-configuration)
- [Usage](#-usage)
- [Security Considerations](#-security-considerations)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [License](#-license)

---

## ✨ Features

### Core Capabilities
- 🎯 **Target Management** - Add, edit, delete, and organize web application targets
- 🔍 **Reconnaissance & Enumeration** - Perform subdomain enumeration, DNS analysis, and technology detection
- 🛡️ **Vulnerability Scanning** - Automated detection for XSS, SQL Injection, and Clickjacking vulnerabilities
- 📝 **Manual Pentest Notes** - Document findings with rich text editor and screenshot uploads
- 📊 **Report Generation** - Export HTML/PDF reports
- 🔐 **Authentication & Authorization** - Secure user login with session management
- 📜 **Activity Logging** - Track scan history and user activities

---

## 🧩 Module Overview

### 1️⃣ Target Management (`webapp/`)
Centralized target management system for organizing penetration testing engagements.

**Features:**
- Add web application targets with URL, IP, and port information
- Edit or delete existing targets
- Input validation (URL format, IP address, port)
- Display all targets in a structured, responsive table
- Per-user target isolation

**Key Files:**
- `webapp/routes.py` - Target CRUD operations and scan integration
- `webapp/templates/home.html` - Target management interface

---

### 2️⃣ Reconnaissance & Scanning (`recons/`)
Comprehensive reconnaissance module for information gathering and enumeration.

**Features:**
- **Subdomain Enumeration** - Upload custom wordlists for threaded subdomain discovery
- **DNS Record Analysis** - Query 17+ DNS record types (A, AAAA, MX, TXT, CNAME, etc.)
- **Technology Detection** - Identify web technologies, frameworks, and server information
- **HTTP Header Analysis** - Capture and analyze HTTP response headers
- **Threaded Port Scanning** - Fast TCP port scanning (ports 1-1024) with banner grabbing
- **Service Detection** - Identify services (FTP, SSH, HTTP, SMTP) and known vulnerabilities

**Key Files:**
- `recons/routes.py` - Recon logic with multithreading support
- `recons/templates/enum.html` - Recon results display

**Technical Details:**
- Uses `dns.resolver` for DNS enumeration
- `builtwith` library for technology stack detection
- ThreadPoolExecutor for concurrent subdomain/port scanning
- Real-time scan cancellation support

---

### 3️⃣ Vulnerability Scanning (`vulnerability/`)
Automated vulnerability detection for common web application security flaws.

**Supported Scans:**
- **XSS Detection** - Cross-Site Scripting vulnerability testing with payload injection
- **SQL Injection** - Multi-payload SQLi testing (error-based, blind, time-based)
- **Clickjacking** - X-Frame-Options and CSP frame-ancestors validation

**Key Files:**
- `vulnerability/vuln.py` - Main vulnerability scanning logic
- `vulnerability/xss.py` - XSS detection module
- `vulnerability/templates/vulnerability_scan.html` - Scan results interface

**SQL Injection Payloads:**
- Error-based injection
- Boolean-based blind SQLi
- Time-based blind SQLi
- Union-based extraction
- Database-specific payloads (MySQL, PostgreSQL, Oracle, SQL Server)

---

### 4️⃣ Manual Pentest Notes (`manual/`)
Documentation module for capturing manual testing findings and observations.

**Features:**
- Create, edit, and delete penetration testing notes
- Rich text editor powered by CKEditor
- Screenshot upload support (PNG, JPG, JPEG, GIF, WebP)
- Per-target note organization
- Timestamp tracking (created/updated)

**Key Files:**
- `manual/manual.py` - Note management logic
- `manual/templates/notes.html` - Notes listing
- `manual/templates/notes_new.html` - Note editor

---

### 5️⃣ Report Generator (`report/`)
*(Planned - Module structure exists)*

Generate comprehensive penetration testing reports in multiple formats.

**Planned Features:**
- HTML and PDF export
- Include target information, scan results, and manual notes
- Executive summary and technical details

**Key Files:**
- `report/routes.py` - Report generation logic

---

### 6️⃣ Authentication & User Management (`auth/`)
Secure authentication system with user registration and login functionality.

**Features:**
- User registration with trusted email domain validation (Gmail, Outlook, ProtonMail)
- Secure password hashing with Werkzeug
- Session-based authentication using Flask-Login
- Last login timestamp tracking

**Key Files:**
- `auth/auth.py` - Authentication logic
- `auth/templates/login.html` - Login interface
- `auth/templates/register.html` - Registration interface

**Security Measures:**
- Password hashing before storage
- Email domain whitelist
- Session timeout management
- Login required decorators for protected routes

---

## 🛠️ Technology Stack

### Backend
| Technology | Purpose |
|------------|---------|
| **Python 3.8+** | Core programming language |
| **Flask 2.0+** | Lightweight web framework |
| **Flask-Login** | User session management |
| **Flask-PyMongo** | MongoDB integration |
| **Jinja2** | Template engine |
| **Werkzeug** | Password hashing and security utilities |

### Frontend
| Technology | Purpose |
|------------|---------|
| **HTML5/CSS3** | Structure and styling |
| **Bootstrap 5** | Responsive UI framework |
| **JavaScript** | Client-side interactivity |
| **CKEditor** | Rich text note editor |

### Database
| Technology | Purpose |
|------------|---------|
| **MongoDB Atlas** | Cloud-hosted NoSQL database |

### Security & Scanning Libraries
| Library | Purpose |
|----------|---------|
| **dnspython** | DNS enumeration |
| **builtwith** | Technology detection |
| **requests** | HTTP client for scanning |
| **BeautifulSoup4** | HTML parsing |
| **validators** | Input validation |
| **WeasyPrint** | PDF report generation |

---

## 📁 Project Structure

```
ScanWise/
├── main.py                     # Application entry point
├── requirements.txt            # Python dependencies
├── .gitignore                 # Git ignore rules
│
├── webapp/                    # Module 1: Target Management
│   ├── __init__.py           # Flask app factory
│   ├── routes.py             # Target CRUD & scan integration
│   ├── templates/            # HTML templates
│   │   ├── base.html        # Base layout
│   │   ├── home.html        # Target dashboard
│   │   ├── update.html      # Edit target
│   │   ├── history.html     # Scan history
│   │   └── offline.html     # MongoDB error page
│   └── static/              # CSS/JS assets
│
├── auth/                     # Module 6: Authentication
│   ├── __init__.py
│   ├── auth.py              # Login/register logic
│   ├── templates/
│   │   ├── login.html
│   │   └── register.html
│   └── static/
│
├── recons/                   # Module 2: Reconnaissance
│   ├── __init__.py
│   ├── routes.py            # Subdomain/DNS/Tech scan logic
│   ├── templates/
│   │   └── enum.html        # Recon results display
│   └── static/
│
├── vulnerability/            # Module 3: Vulnerability Scanning
│   ├── __init__.py
│   ├── vuln.py              # Main scan logic
│   ├── xss.py               # XSS detection module
│   ├── templates/
│   │   └── vulnerability_scan.html
│   └── static/
│
├── manual/                   # Module 4: Manual Notes
│   ├── __init__.py
│   ├── manual.py            # Note CRUD operations
│   ├── templates/
│   │   ├── notes.html
│   │   └── notes_new.html
│   └── static/
│
├── report/                   # Module 5: Report Generator
│   ├── __init__.py
│   ├── routes.py            # Report generation
│   └── templates/
│
└── uploads/                  # User-uploaded files (screenshots, wordlists)
```

---

## 🚀 Installation

### Prerequisites
- **Python 3.8 or higher**
- **MongoDB Atlas account** (or local MongoDB instance)
- **Git** (for cloning the repository)

### Step 1: Clone the Repository
```bash
git clone https://github.com/GreenThenics/ScanWise.git
cd ScanWise
```

### Step 2: Create Virtual Environment
```bash
# Windows
python -m venv env
env\Scripts\activate

# Linux/MacOS
python3 -m venv env
source env/bin/activate
```

### Step 3: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 4: Set Up MongoDB Atlas
1. Create a free MongoDB Atlas account at [mongodb.com/cloud/atlas](https://www.mongodb.com/cloud/atlas)
2. Create a new cluster
3. Configure network access (add your IP or allow from anywhere for testing)
4. Create a database user with read/write permissions
5. Copy your connection string

---

## ⚙️ Configuration

### 1. Update MongoDB Connection String
Edit `webapp/__init__.py` and replace the MongoDB URI:

```python
app.config['MONGO_URI'] = "mongodb+srv://<username>:<password>@cluster0.xxxxx.mongodb.net/form_db?retryWrites=true&w=majority"
```

### 2. Configure Secret Key
Change the secret key in `webapp/__init__.py`:

```python
app.config['SECRET_KEY'] = "your-secure-random-secret-key-here"
```

**⚠️ Security Warning:** Never commit credentials to version control. Use environment variables in production:

```python
import os
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'fallback-dev-key')
app.config['MONGO_URI'] = os.environ.get('MONGO_URI')
```

### 3. Create Upload Directory
```bash
mkdir uploads
```

---

## 💻 Usage

### Starting the Application
```bash
python main.py
```

The application will start on `http://127.0.0.1:5000` by default.

### First-Time Setup
1. **Register an account** - Navigate to `/auth/register`
   - The first registered user automatically becomes an admin
2. **Login** - Use your credentials at `/auth/login`
3. **Add targets** - Click "Add Target" on the dashboard

### Workflow

#### 1. Target Management
- Add web application targets with URL, IP, and port
- Edit or delete existing targets
- View all targets in a centralized dashboard

#### 2. Reconnaissance
Navigate to `/recon` or click "Recon" in the navigation:
- **Subdomain Scan**: Upload a wordlist (e.g., `subdomains.txt`) and enumerate subdomains
- **DNS Enumeration**: Query all DNS record types for a domain
- **Technology Detection**: Identify web technologies, frameworks, and server information

#### 3. Vulnerability Scanning
Navigate to `/vuln_scan`:
- **XSS Scan**: Test for Cross-Site Scripting vulnerabilities
- **SQLi Scan**: Test for SQL Injection with multiple payloads
- **Clickjacking**: Check for missing X-Frame-Options headers

#### 4. Manual Notes
Navigate to `/manual`:
- Create detailed notes for each target
- Upload screenshots as evidence
- Use rich text formatting with CKEditor
- Edit or delete notes as needed

#### 5. View Scan History
- Click "History" for any target to view all saved scan results
- Results include timestamps and detailed findings

---

## 🔒 Security Considerations

### ⚠️ Important Security Warnings

**This tool is designed for authorized penetration testing only.**

1. **Legal Authorization Required**
   - Only test applications you own or have explicit written permission to test
   - Unauthorized scanning may be illegal in your jurisdiction

2. **Current Security Limitations**
   - MongoDB URI is hardcoded (use environment variables in production)
   - Secret key should be randomized and stored securely
   - No rate limiting implemented (vulnerable to brute force)
   - Debug mode enabled (disable in production)
   - No HTTPS enforcement (add SSL/TLS in production)

3. **Production Recommendations**
   - Use environment variables for all secrets
   - Implement HTTPS with valid SSL certificates
   - Add rate limiting and CAPTCHA for login
   - Enable MongoDB IP whitelisting
   - Implement comprehensive logging and monitoring
   - Add CSRF protection for all forms
   - Sanitize all user inputs rigorously

4. **Data Privacy**
   - Scan results may contain sensitive information
   - Implement proper access controls
   - Consider data retention policies

---

## 🗺️ Roadmap

### ✅ Completed (Modules 1-4, 6)
- [x] Target management with CRUD operations
- [x] User authentication and authorization
- [x] Subdomain enumeration with multithreading
- [x] DNS record analysis
- [x] Technology and server detection
- [x] Port scanning with service identification
- [x] XSS, SQLi, and Clickjacking detection
- [x] Manual note-taking with rich text editor
- [x] Screenshot upload functionality
- [x] Scan history tracking

### 🚧 In Progress
- [ ] **Module 5: Report Generator**
  - [ ] Improving PDF export functionality
  - [ ] CVSS rating integration
  - [ ] Remediation recommendations

### 🔮 Future Enhancements
- [ ] **Database Refactoring**
  - [ ] Consolidate to single MongoDB collection
  - [ ] Implement proper document schema design
  - [ ] Add data migration script
- [ ] **Advanced Scanning**
  - [ ] Integration with Nikto, SQLMap, Nmap
  - [ ] OWASP Top 10 coverage
  - [ ] API endpoint testing
  - [ ] WebSocket security testing
- [ ] **UI/UX Improvements**
  - [ ] Real-time scan progress indicators
  - [ ] Dashboard with summary statistics
  - [ ] Dark mode support
  - [ ] Mobile-responsive design enhancements
- [ ] **Collaboration Features**
  - [ ] Team workspaces
  - [ ] Shared targets and findings
  - [ ] Comment threads on findings
- [ ] **Export & Integration**
  - [ ] JSON/XML export
  - [ ] Jira/GitHub issue integration
  - [ ] REST API for automation
- [ ] **Security Enhancements**
  - [ ] 2FA authentication
  - [ ] API key management
  - [ ] Encrypted storage for sensitive findings

---

## 🤝 Contributing

Contributions are welcome! Please follow these guidelines:

1. **Fork the repository**
2. **Create a feature branch** (`git checkout -b feature/amazing-feature`)
3. **Commit your changes** (`git commit -m 'Add amazing feature'`)
4. **Push to the branch** (`git push origin feature/amazing-feature`)
5. **Open a Pull Request**

---

## 🙏 Acknowledgments

- **Flask** - Lightweight and powerful web framework
- **MongoDB** - Flexible NoSQL database
- **Bootstrap** - Responsive UI framework
- **OWASP** - Security testing methodologies and best practices
- **Open Source Community** - For the amazing tools and libraries

---

## ⚖️ Disclaimer

ScanWise is intended for **authorized security testing and educational purposes only**. The developers assume no liability and are not responsible for any misuse or damage caused by this tool. Users are responsible for complying with all applicable laws and regulations.

---

**Developed with ❤️ for the security community**
