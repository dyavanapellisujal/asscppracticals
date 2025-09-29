# Cross-Site Request Forgery (CSRF) Demonstration

This project contains two Flask applications demonstrating CSRF vulnerabilities and secure coding practices for preventing CSRF attacks.

## Files

- `vulnerable_csrf_app.py` - Flask app vulnerable to CSRF attacks
- `secure_csrf_app.py` - Flask app with CSRF protection
- `templates/` - HTML templates for both applications
- `requirements.txt` - Python dependencies

## Setup

1. Install dependencies:
```bash
pip install -r requirements.txt
```

## Running the Applications

### Vulnerable Application (Port 5004)
```bash
python vulnerable_csrf_app.py
```
Visit: http://localhost:5004

### Secure Application (Port 5005)
```bash
python secure_csrf_app.py
```
Visit: http://localhost:5005

## Test Credentials

- **alice:password123** (Balance: $1000)
- **bob:password456** (Balance: $500)
- **charlie:password789** (Balance: $750)

## Understanding CSRF Attacks

### What is CSRF?
Cross-Site Request Forgery (CSRF) is an attack that forces an end user to execute unwanted actions on a web application in which they're currently authenticated.

### How CSRF Attacks Work
1. User logs into the vulnerable banking application
2. User visits attacker's malicious website (while still logged in)
3. Malicious website contains hidden forms that submit to the banking app
4. Browser automatically includes authentication cookies
5. Banking app processes the request as if it came from the user
6. Money is transferred or password is changed without user's knowledge

## Testing CSRF Vulnerabilities

### Vulnerable Endpoints (Port 5004)
- `POST /transfer` - Money transfer without CSRF protection
- `POST /change_password` - Password change without CSRF protection

### Testing Steps

1. **Login to Vulnerable App:**
   - Go to http://localhost:5004
   - Login with alice:password123

2. **Test CSRF Attack:**
   - Visit http://localhost:5004/attack_demo
   - Click on the attack buttons to see CSRF in action
   - Notice how forms from the demo page can transfer money

3. **Compare with Secure App:**
   - Go to http://localhost:5005
   - Login with the same credentials
   - Try the same attack methods - they will fail

### Example CSRF Attack Payloads

#### Money Transfer Attack
```html
<form method="POST" action="http://localhost:5004/transfer">
    <input type="hidden" name="recipient" value="charlie">
    <input type="hidden" name="amount" value="100">
    <input type="submit" value="Click here for free gift!">
</form>
```

#### Password Change Attack
```html
<form method="POST" action="http://localhost:5004/change_password">
    <input type="hidden" name="current_password" value="password123">
    <input type="hidden" name="new_password" value="hacked123">
    <input type="submit" value="Download Free Software">
</form>
```

#### Automatic JavaScript Attack
```javascript
function autoAttack() {
    var form = document.createElement('form');
    form.method = 'POST';
    form.action = 'http://localhost:5004/transfer';
    
    var recipient = document.createElement('input');
    recipient.type = 'hidden';
    recipient.name = 'recipient';
    recipient.value = 'bob';
    
    var amount = document.createElement('input');
    amount.type = 'hidden';
    amount.name = 'amount';
    amount.value = '50';
    
    form.appendChild(recipient);
    form.appendChild(amount);
    document.body.appendChild(form);
    form.submit();
}
```

## Key Differences

### Vulnerable App (`vulnerable_csrf_app.py`)
- ❌ No CSRF token validation
- ❌ Accepts requests from any origin
- ❌ No protection against forged requests
- ❌ Basic session management
- ❌ Minimal input validation

### Secure App (`secure_csrf_app.py`)
- ✅ CSRF tokens for all state-changing operations
- ✅ Flask-WTF integration with built-in CSRF protection
- ✅ Rate limiting for sensitive operations
- ✅ Session regeneration on login
- ✅ Comprehensive input validation
- ✅ Secure session management
- ✅ Proper error handling for CSRF failures

## CSRF Protection Mechanisms

### 1. CSRF Tokens
- Unique, unpredictable tokens for each form
- Tokens tied to user sessions
- Server-side validation required
- Cryptographically secure generation

### 2. Flask-WTF Integration
```python
from flask_wtf.csrf import CSRFProtect
from flask_wtf import FlaskForm

csrf = CSRFProtect(app)

class TransferForm(FlaskForm):
    recipient = StringField('Recipient', validators=[DataRequired()])
    amount = FloatField('Amount', validators=[DataRequired()])
    submit = SubmitField('Transfer Money')
```

### 3. Template Integration
```html
<form method="POST" action="/transfer">
    {{ form.hidden_tag() }}  <!-- Includes CSRF token -->
    {{ form.recipient.label }}
    {{ form.recipient() }}
    {{ form.amount.label }}
    {{ form.amount() }}
    {{ form.submit() }}
</form>
```

### 4. Server-Side Validation
```python
@app.route('/transfer', methods=['POST'])
def transfer_money():
    form = TransferForm()
    if not form.validate_on_submit():
        flash('Invalid form submission or CSRF token!', 'error')
        return redirect(url_for('index'))
    # Process transfer...
```

## Additional Security Features

### Rate Limiting
```python
def rate_limit_check(action, limit=5, window=300):
    # Limit number of requests per time window
    # Prevents brute force attacks
```

### Session Security
- Session regeneration on login
- Secure session configuration
- Proper session cleanup
- Session timeout handling

### Input Validation
- Server-side validation for all inputs
- Type checking and range validation
- Length limits and format validation
- Sanitization of user inputs

## CSRF Prevention Best Practices

1. **Always use CSRF tokens** for state-changing operations
2. **Validate tokens server-side** for every protected endpoint
3. **Use secure random token generation** with sufficient entropy
4. **Tie tokens to user sessions** to prevent token reuse
5. **Implement proper error handling** for CSRF failures
6. **Use HTTPS** to protect tokens in transit
7. **Set appropriate token expiration** times
8. **Combine with other security measures** like rate limiting

## Additional Security Headers (Production)

For production applications, consider implementing:

```python
@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return response
```

## Common CSRF Attack Vectors

1. **HTML Forms** - Hidden forms on malicious websites
2. **Image Tags** - GET requests via image src attributes
3. **JavaScript** - Automatic form submission
4. **AJAX Requests** - Cross-origin requests (limited by CORS)
5. **Link Manipulation** - Crafted URLs for GET-based actions

## Educational Purpose

This code is for educational purposes only to demonstrate:
1. How CSRF vulnerabilities occur
2. Real-world attack scenarios
3. How to prevent CSRF attacks
4. Secure coding practices for web applications

**Never use the vulnerable code in production environments!**

## Testing Checklist

- [ ] Login to vulnerable app (port 5004)
- [ ] Test money transfer functionality
- [ ] Visit attack demo page
- [ ] Execute CSRF attacks from demo page
- [ ] Verify attacks succeed in vulnerable app
- [ ] Login to secure app (port 5005)
- [ ] Attempt same attacks on secure app
- [ ] Verify attacks fail in secure app
- [ ] Review security information page
- [ ] Test rate limiting features
- [ ] Test form validation

## Troubleshooting

### Common Issues

1. **Port already in use:**
   ```bash
   netstat -ano | findstr :5004
   taskkill /PID <PID> /F
   ```

2. **CSRF token errors:**
   - Ensure Flask-WTF is installed
   - Check secret key configuration
   - Verify form template includes `{{ form.hidden_tag() }}`

3. **Session issues:**
   - Clear browser cookies
   - Restart the application
   - Check session configuration

## Learning Resources

- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [Flask-WTF Documentation](https://flask-wtf.readthedocs.io/)
- [CSRF Attack Examples](https://portswigger.net/web-security/csrf)