#!/usr/bin/env python3
"""
Vulnerable Flask Application - CSRF Demonstration
This application is intentionally vulnerable to CSRF attacks for educational purposes.
DO NOT USE IN PRODUCTION!
"""

from flask import Flask, request, render_template, session, redirect, url_for, flash
import os

app = Flask(__name__)
app.secret_key = 'vulnerable_secret_key_123'  # Weak secret key for demo

# Simulated user database
users = {
    'alice': {'password': 'password123', 'balance': 1000},
    'bob': {'password': 'password456', 'balance': 500},
    'charlie': {'password': 'password789', 'balance': 750}
}

# Transaction history
transactions = []

@app.route('/')
def index():
    """Main page showing login form and user info"""
    if 'username' in session:
        user = users.get(session['username'])
        return render_template('index.html', 
                             username=session['username'], 
                             balance=user['balance'],
                             transactions=transactions)
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    """Login endpoint - vulnerable to session fixation"""
    username = request.form.get('username')
    password = request.form.get('password')
    
    if username in users and users[username]['password'] == password:
        session['username'] = username
        flash(f'Welcome {username}!', 'success')
        return redirect(url_for('index'))
    else:
        flash('Invalid credentials!', 'error')
        return redirect(url_for('index'))

@app.route('/transfer', methods=['POST'])
def transfer_money():
    """
    VULNERABLE ENDPOINT - No CSRF protection!
    This endpoint processes money transfers without any CSRF tokens or validation.
    An attacker can create a malicious form on their website that submits to this endpoint.
    """
    if 'username' not in session:
        flash('Please login first!', 'error')
        return redirect(url_for('index'))
    
    sender = session['username']
    recipient = request.form.get('recipient')
    amount = request.form.get('amount')
    
    # Basic validation (but no CSRF protection!)
    try:
        amount = float(amount)
        if amount <= 0:
            flash('Amount must be positive!', 'error')
            return redirect(url_for('index'))
    except (ValueError, TypeError):
        flash('Invalid amount!', 'error')
        return redirect(url_for('index'))
    
    if recipient not in users:
        flash('Recipient not found!', 'error')
        return redirect(url_for('index'))
    
    if sender == recipient:
        flash('Cannot transfer to yourself!', 'error')
        return redirect(url_for('index'))
    
    if users[sender]['balance'] < amount:
        flash('Insufficient balance!', 'error')
        return redirect(url_for('index'))
    
    # Process the transfer (VULNERABLE - no CSRF check!)
    users[sender]['balance'] -= amount
    users[recipient]['balance'] += amount
    
    # Log the transaction
    transaction = {
        'from': sender,
        'to': recipient,
        'amount': amount,
        'type': 'transfer'
    }
    transactions.append(transaction)
    
    flash(f'Successfully transferred ${amount} to {recipient}!', 'success')
    return redirect(url_for('index'))

@app.route('/change_password', methods=['POST'])
def change_password():
    """
    VULNERABLE ENDPOINT - No CSRF protection!
    This endpoint allows password changes without CSRF tokens.
    """
    if 'username' not in session:
        flash('Please login first!', 'error')
        return redirect(url_for('index'))
    
    username = session['username']
    current_password = request.form.get('current_password')
    new_password = request.form.get('new_password')
    
    if users[username]['password'] != current_password:
        flash('Current password is incorrect!', 'error')
        return redirect(url_for('index'))
    
    if len(new_password) < 6:
        flash('New password must be at least 6 characters!', 'error')
        return redirect(url_for('index'))
    
    # Change password (VULNERABLE - no CSRF check!)
    users[username]['password'] = new_password
    flash('Password changed successfully!', 'success')
    return redirect(url_for('index'))

@app.route('/logout')
def logout():
    """Logout endpoint"""
    session.pop('username', None)
    flash('Logged out successfully!', 'info')
    return redirect(url_for('index'))

@app.route('/attack_demo')
def attack_demo():
    """Demo page showing how CSRF attacks work"""
    return render_template('attack_demo.html')

@app.route('/clear_transactions')
def clear_transactions():
    """Clear transaction history for demo purposes"""
    global transactions
    transactions = []
    flash('Transaction history cleared!', 'info')
    return redirect(url_for('index'))

if __name__ == '__main__':
    print("=" * 60)
    print("VULNERABLE CSRF FLASK APPLICATION")
    print("=" * 60)
    print("This application is intentionally vulnerable to CSRF attacks!")
    print("\nVulnerable endpoints:")
    print("- POST /transfer (money transfer without CSRF protection)")
    print("- POST /change_password (password change without CSRF protection)")
    print("\nTest credentials:")
    print("- alice:password123 (Balance: $1000)")
    print("- bob:password456 (Balance: $500)")
    print("- charlie:password789 (Balance: $750)")
    print("\nCSRF Attack Examples:")
    print("1. Create a malicious HTML form on attacker's website")
    print("2. Form submits to http://localhost:5004/transfer")
    print("3. If victim is logged in, transfer executes automatically")
    print("\nRunning on http://localhost:5004")
    print("=" * 60)
    
    app.run(debug=True, port=5004)