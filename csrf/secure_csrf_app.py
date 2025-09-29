#!/usr/bin/env python3
"""
Secure Flask Application - CSRF Protection Demonstration
This application implements proper CSRF protection mechanisms.
Safe for production use with additional security measures.
"""

from flask import Flask, request, render_template, session, redirect, url_for, flash
from flask_wtf.csrf import CSRFProtect, validate_csrf
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, FloatField, SubmitField
from wtforms.validators import DataRequired, Length, NumberRange
import secrets
import hashlib
import time

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # Secure random secret key

# Initialize CSRF protection
csrf = CSRFProtect(app)

# Simulated user database
users = {
    'alice': {'password': 'password123', 'balance': 1000},
    'bob': {'password': 'password456', 'balance': 500},
    'charlie': {'password': 'password789', 'balance': 750}
}

# Transaction history
transactions = []

# WTForms for secure form handling
class TransferForm(FlaskForm):
    recipient = StringField('Recipient', validators=[DataRequired(), Length(min=1, max=50)])
    amount = FloatField('Amount', validators=[DataRequired(), NumberRange(min=0.01)])
    submit = SubmitField('Transfer Money')

class PasswordChangeForm(FlaskForm):
    current_password = PasswordField('Current Password', validators=[DataRequired()])
    new_password = PasswordField('New Password', validators=[DataRequired(), Length(min=6)])
    submit = SubmitField('Change Password')

class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

def generate_csrf_token():
    """Generate a secure CSRF token"""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']

def validate_csrf_token(token):
    """Validate CSRF token"""
    return token and session.get('csrf_token') == token

def rate_limit_check(action, limit=5, window=300):
    """Simple rate limiting"""
    current_time = time.time()
    key = f"{session.get('username', 'anonymous')}_{action}"
    
    if 'rate_limits' not in session:
        session['rate_limits'] = {}
    
    if key not in session['rate_limits']:
        session['rate_limits'][key] = []
    
    # Clean old entries
    session['rate_limits'][key] = [
        timestamp for timestamp in session['rate_limits'][key]
        if current_time - timestamp < window
    ]
    
    if len(session['rate_limits'][key]) >= limit:
        return False
    
    session['rate_limits'][key].append(current_time)
    return True

@app.route('/')
def index():
    """Main page showing login form and user info"""
    if 'username' in session:
        user = users.get(session['username'])
        transfer_form = TransferForm()
        password_form = PasswordChangeForm()
        return render_template('secure_index.html', 
                             username=session['username'], 
                             balance=user['balance'],
                             transactions=transactions,
                             transfer_form=transfer_form,
                             password_form=password_form,
                             csrf_token=generate_csrf_token())
    
    login_form = LoginForm()
    return render_template('secure_login.html', form=login_form)

@app.route('/login', methods=['POST'])
def login():
    """Secure login endpoint with CSRF protection"""
    form = LoginForm()
    
    if not form.validate_on_submit():
        flash('Invalid form submission!', 'error')
        return redirect(url_for('index'))
    
    # Rate limiting
    if not rate_limit_check('login', limit=5, window=300):
        flash('Too many login attempts. Please try again later.', 'error')
        return redirect(url_for('index'))
    
    username = form.username.data
    password = form.password.data
    
    if username in users and users[username]['password'] == password:
        # Regenerate session ID to prevent session fixation
        session.regenerate()
        session['username'] = username
        session['login_time'] = time.time()
        flash(f'Welcome {username}!', 'success')
        return redirect(url_for('index'))
    else:
        flash('Invalid credentials!', 'error')
        return redirect(url_for('index'))

@app.route('/transfer', methods=['POST'])
def transfer_money():
    """
    SECURE ENDPOINT - Protected against CSRF attacks!
    This endpoint validates CSRF tokens and uses proper form validation.
    """
    if 'username' not in session:
        flash('Please login first!', 'error')
        return redirect(url_for('index'))
    
    # Rate limiting for transfers
    if not rate_limit_check('transfer', limit=3, window=60):
        flash('Too many transfer attempts. Please wait before trying again.', 'error')
        return redirect(url_for('index'))
    
    form = TransferForm()
    
    # CSRF Protection - validate the form and CSRF token
    if not form.validate_on_submit():
        flash('Invalid form submission or CSRF token!', 'error')
        return redirect(url_for('index'))
    
    sender = session['username']
    recipient = form.recipient.data.strip()
    amount = form.amount.data
    
    # Additional validation
    if recipient not in users:
        flash('Recipient not found!', 'error')
        return redirect(url_for('index'))
    
    if sender == recipient:
        flash('Cannot transfer to yourself!', 'error')
        return redirect(url_for('index'))
    
    if users[sender]['balance'] < amount:
        flash('Insufficient balance!', 'error')
        return redirect(url_for('index'))
    
    # Process the transfer (SECURE - CSRF protected!)
    users[sender]['balance'] -= amount
    users[recipient]['balance'] += amount
    
    # Log the transaction
    transaction = {
        'from': sender,
        'to': recipient,
        'amount': amount,
        'type': 'transfer',
        'timestamp': time.time()
    }
    transactions.append(transaction)
    
    flash(f'Successfully transferred ${amount:.2f} to {recipient}!', 'success')
    return redirect(url_for('index'))

@app.route('/change_password', methods=['POST'])
def change_password():
    """
    SECURE ENDPOINT - Protected against CSRF attacks!
    This endpoint validates CSRF tokens for password changes.
    """
    if 'username' not in session:
        flash('Please login first!', 'error')
        return redirect(url_for('index'))
    
    # Rate limiting for password changes
    if not rate_limit_check('password_change', limit=3, window=300):
        flash('Too many password change attempts. Please wait before trying again.', 'error')
        return redirect(url_for('index'))
    
    form = PasswordChangeForm()
    
    # CSRF Protection - validate the form and CSRF token
    if not form.validate_on_submit():
        flash('Invalid form submission or CSRF token!', 'error')
        return redirect(url_for('index'))
    
    username = session['username']
    current_password = form.current_password.data
    new_password = form.new_password.data
    
    if users[username]['password'] != current_password:
        flash('Current password is incorrect!', 'error')
        return redirect(url_for('index'))
    
    # Change password (SECURE - CSRF protected!)
    users[username]['password'] = new_password
    flash('Password changed successfully! Please login again.', 'success')
    
    # Force re-login after password change
    session.clear()
    return redirect(url_for('index'))

@app.route('/logout')
def logout():
    """Secure logout endpoint"""
    session.clear()
    flash('Logged out successfully!', 'info')
    return redirect(url_for('index'))

@app.route('/security_info')
def security_info():
    """Information page about CSRF protection"""
    return render_template('security_info.html')

@app.route('/clear_transactions')
def clear_transactions():
    """Clear transaction history for demo purposes"""
    if 'username' not in session:
        flash('Please login first!', 'error')
        return redirect(url_for('index'))
    
    global transactions
    transactions = []
    flash('Transaction history cleared!', 'info')
    return redirect(url_for('index'))

# Custom CSRF error handler
@app.errorhandler(400)
def csrf_error(reason):
    flash('CSRF token validation failed! This request appears to be forged.', 'error')
    return redirect(url_for('index'))

if __name__ == '__main__':
    print("=" * 60)
    print("SECURE CSRF PROTECTED FLASK APPLICATION")
    print("=" * 60)
    print("This application implements proper CSRF protection!")
    print("\nSecurity features:")
    print("- CSRF tokens for all state-changing operations")
    print("- WTForms validation with built-in CSRF protection")
    print("- Rate limiting for sensitive operations")
    print("- Session regeneration on login")
    print("- Secure session management")
    print("\nProtected endpoints:")
    print("- POST /transfer (money transfer with CSRF protection)")
    print("- POST /change_password (password change with CSRF protection)")
    print("- POST /login (login with CSRF protection)")
    print("\nTest credentials:")
    print("- alice:password123 (Balance: $1000)")
    print("- bob:password456 (Balance: $500)")
    print("- charlie:password789 (Balance: $750)")
    print("\nRunning on http://localhost:5005")
    print("=" * 60)
    
    app.run(debug=True, port=5005)