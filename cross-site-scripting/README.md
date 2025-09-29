# Cross-Site Scripting (XSS) Demonstration

This project contains two Flask applications demonstrating XSS vulnerabilities and secure coding practices.

## Files

- `vulnerable_xss_app.py` - Flask app with XSS vulnerabilities
- `secure_xss_app.py` - Flask app with XSS protection
- `templates/` - HTML templates for both applications
- `requirements.txt` - Python dependencies

## Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

## Running the Applications

### Vulnerable Application (Port 5002)
```bash
python vulnerable_xss_app.py
```
Visit: http://localhost:5002

### Secure Application (Port 5003)
```bash
python secure_xss_app.py
```
Visit: http://localhost:5003

## Testing XSS Vulnerabilities

### Available Test Pages

1. **Search Page** (`/search`) - Reflected XSS via search parameter
2. **Comment Page** (`/comment`) - Stored XSS via comment form
3. **Profile Page** (`/profile`) - Reflected XSS via URL parameter
4. **Feedback Page** (`/feedback`) - Reflected XSS via form submission

### XSS Test Payloads

#### Basic Script Injection
```html
<script>alert('XSS')</script>
```

#### Image with Error Handler
```html
<img src=x onerror=alert('XSS')>
```

#### SVG with Onload Event
```html
<svg onload=alert('XSS')>
```

#### Event Handler Injection
```html
<div onmouseover=alert('XSS')>Hover me</div>
```

#### Cookie Stealing
```html
<script>alert(document.cookie)</script>
```

#### JavaScript URL
```html
<a href="javascript:alert('XSS')">Click me</a>
```

#### Iframe Injection
```html
<iframe src="javascript:alert('XSS')"></iframe>
```

### Testing Instructions

1. **Reflected XSS Testing:**
   - Go to `/search` and enter XSS payloads in the search box
   - Go to `/profile?user=<script>alert('XSS')</script>` to test URL parameter injection
   - Use `/feedback` to test form-based reflected XSS

2. **Stored XSS Testing:**
   - Go to `/comment` and submit XSS payloads in the comment form
   - The payload will be stored and executed for all future visitors

3. **Compare Behavior:**
   - Test the same payloads on both vulnerable (port 5002) and secure (port 5003) versions
   - Vulnerable app will execute the scripts
   - Secure app will sanitize/escape the input

## Key Differences

### Vulnerable App (`vulnerable_xss_app.py`)
- ❌ Direct insertion of user input into HTML
- ❌ No input validation or sanitization
- ❌ Uses `|safe` filter without escaping
- ❌ No protection against script injection
- ❌ Stores unsanitized user input

### Secure App (`secure_xss_app.py`)
- ✅ Input validation and sanitization using `bleach`
- ✅ HTML escaping using Flask's `escape()` function
- ✅ Content filtering to remove dangerous tags
- ✅ Input length limitations
- ✅ Pattern matching to detect malicious input
- ✅ Proper error handling and user feedback

## Security Features in Secure App

1. **Input Sanitization:** Uses `bleach` library to clean HTML input
2. **HTML Escaping:** Uses Flask's built-in `escape()` function
3. **Input Validation:** Regex patterns to detect dangerous content
4. **Content Filtering:** Only allows safe HTML tags
5. **Length Limitations:** Prevents overly long inputs
6. **Error Messages:** Provides feedback for invalid input

## Educational Purpose

This code is for educational purposes only to demonstrate:
1. How XSS vulnerabilities occur
2. Different types of XSS (Reflected, Stored)
3. How to prevent XSS attacks
4. Secure coding practices for web applications

**Never use the vulnerable code in production environments!**

## Common XSS Prevention Techniques

1. **Input Validation:** Validate all user input
2. **Output Encoding:** Encode data before displaying
3. **Content Security Policy (CSP):** Implement CSP headers
4. **HTML Sanitization:** Use libraries like `bleach`
5. **Template Auto-escaping:** Use frameworks with automatic escaping
6. **Input Length Limits:** Restrict input length
7. **Whitelist Approach:** Only allow known-safe content