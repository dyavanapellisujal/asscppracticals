# SQL Injection Demonstration

This project contains two Flask applications demonstrating SQL injection vulnerabilities and secure coding practices.

## Files

- `vulnerable_app.py` - Flask app with SQL injection vulnerabilities
- `secure_app.py` - Flask app with secure coding practices
- `templates/login.html` - Login page for both applications
- `requirements.txt` - Python dependencies

## Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

## Running the Applications

### Vulnerable Application (Port 5000)
```bash
python vulnerable_app.py
```
Visit: http://localhost:5000

### Secure Application (Port 5001)
```bash
python secure_app.py
```
Visit: http://localhost:5001

## Testing

### Valid Credentials
- admin / admin123
- user1 / password1
- user2 / password2
- john / secret123
- alice / mypassword

### SQL Injection Examples (Vulnerable App Only)

#### Bypass Authentication
- Username: `admin' --`
- Username: `' OR '1'='1' --`
- Password: (anything)

#### Extract Data
- Username: `' UNION SELECT 1,2,3,4,5 --`
- Username: `admin'; DROP TABLE users; --` (destructive - be careful!)

### Test Endpoints

#### View Users
- `/users` - List all users
- `/users?id=1` - View specific user

#### SQL Injection on Users Endpoint (Vulnerable App)
- `/users?id=1 OR 1=1` - Extract all users
- `/users?id=1 UNION SELECT 1,2,3,4` - Union-based injection

## Key Differences

### Vulnerable App (`vulnerable_app.py`)
- ❌ Direct string concatenation in SQL queries
- ❌ No input validation
- ❌ Plain text passwords
- ❌ Detailed error messages expose database structure
- ❌ No protection against SQL injection

### Secure App (`secure_app.py`)
- ✅ Parameterized queries with placeholders
- ✅ Input validation and sanitization
- ✅ Password hashing with salt
- ✅ Generic error messages
- ✅ Protection against SQL injection
- ✅ User registration with secure practices

## Educational Purpose

This code is for educational purposes only to demonstrate:
1. How SQL injection vulnerabilities occur
2. How to prevent SQL injection attacks
3. Secure coding practices in web applications

**Never use the vulnerable code in production environments!**