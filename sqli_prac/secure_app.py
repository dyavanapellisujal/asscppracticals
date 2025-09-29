from flask import Flask, request, render_template, jsonify
import sqlite3
import hashlib
import secrets
import re

app = Flask(__name__)

# Initialize database
def init_db():
    conn = sqlite3.connect('secure_users.db')
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            email TEXT,
            role TEXT DEFAULT 'user',
            salt TEXT NOT NULL
        )
    ''')
    
    # Insert some sample users with hashed passwords
    cursor.execute("DELETE FROM users")  # Clear existing data
    
    sample_users = [
        ('admin', 'admin123', 'admin@example.com', 'admin'),
        ('user1', 'password1', 'user1@example.com', 'user'),
        ('user2', 'password2', 'user2@example.com', 'user'),
        ('john', 'secret123', 'john@example.com', 'user'),
        ('alice', 'mypassword', 'alice@example.com', 'user')
    ]
    
    for username, password, email, role in sample_users:
        salt = secrets.token_hex(16)
        password_hash = hashlib.sha256((password + salt).encode()).hexdigest()
        cursor.execute(
            "INSERT INTO users (username, password_hash, email, role, salt) VALUES (?, ?, ?, ?, ?)",
            (username, password_hash, email, role, salt)
        )
    
    conn.commit()
    conn.close()

def hash_password(password, salt):
    """Securely hash a password with salt"""
    return hashlib.sha256((password + salt).encode()).hexdigest()

def validate_input(input_string, max_length=50):
    """Basic input validation"""
    if not input_string or len(input_string) > max_length:
        return False
    # Allow only alphanumeric characters, underscores, and basic symbols
    if not re.match(r'^[a-zA-Z0-9_@.-]+$', input_string):
        return False
    return True

@app.route('/')
def home():
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    """
    SECURE LOGIN ENDPOINT - PROTECTED AGAINST SQL INJECTION
    Uses parameterized queries and input validation
    """
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    
    # Input validation
    if not validate_input(username) or not validate_input(password):
        return jsonify({
            'success': False,
            'message': 'Invalid input format'
        })
    
    conn = sqlite3.connect('secure_users.db')
    cursor = conn.cursor()
    
    try:
        # SECURE: Using parameterized queries with placeholders
        cursor.execute(
            "SELECT id, username, password_hash, email, role, salt FROM users WHERE username = ?",
            (username,)
        )
        user = cursor.fetchone()
        conn.close()
        
        if user:
            # Verify password with salt
            stored_hash = user[2]
            salt = user[5]
            input_hash = hash_password(password, salt)
            
            if stored_hash == input_hash:
                return jsonify({
                    'success': True,
                    'message': 'Login successful!',
                    'user': {
                        'id': user[0],
                        'username': user[1],
                        'email': user[3],
                        'role': user[4]
                    }
                })
        
        # Generic error message to prevent username enumeration
        return jsonify({
            'success': False,
            'message': 'Invalid credentials'
        })
        
    except Exception as e:
        conn.close()
        # Don't expose internal errors to users
        print(f"Database error: {str(e)}")  # Log for debugging
        return jsonify({
            'success': False,
            'message': 'Authentication failed'
        })

@app.route('/users')
def get_users():
    """
    Secure endpoint with proper input validation and parameterized queries
    """
    user_id = request.args.get('id', '').strip()
    
    # Input validation for user_id
    if user_id and not user_id.isdigit():
        return jsonify({
            'success': False,
            'message': 'Invalid user ID format'
        })
    
    conn = sqlite3.connect('secure_users.db')
    cursor = conn.cursor()
    
    try:
        if user_id:
            # SECURE: Using parameterized query
            cursor.execute(
                "SELECT id, username, email, role FROM users WHERE id = ?",
                (int(user_id),)
            )
            users = cursor.fetchall()
        else:
            cursor.execute("SELECT id, username, email, role FROM users")
            users = cursor.fetchall()
        
        conn.close()
        
        user_list = []
        for user in users:
            user_list.append({
                'id': user[0],
                'username': user[1],
                'email': user[2],
                'role': user[3]
            })
        
        return jsonify({
            'success': True,
            'users': user_list
        })
        
    except Exception as e:
        conn.close()
        print(f"Database error: {str(e)}")  # Log for debugging
        return jsonify({
            'success': False,
            'message': 'Failed to retrieve users'
        })

@app.route('/register', methods=['POST'])
def register():
    """
    Secure user registration endpoint
    """
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    email = request.form.get('email', '').strip()
    
    # Input validation
    if not validate_input(username) or not validate_input(password) or not validate_input(email, 100):
        return jsonify({
            'success': False,
            'message': 'Invalid input format'
        })
    
    # Password strength check
    if len(password) < 6:
        return jsonify({
            'success': False,
            'message': 'Password must be at least 6 characters long'
        })
    
    conn = sqlite3.connect('secure_users.db')
    cursor = conn.cursor()
    
    try:
        # Check if username already exists
        cursor.execute("SELECT id FROM users WHERE username = ?", (username,))
        if cursor.fetchone():
            conn.close()
            return jsonify({
                'success': False,
                'message': 'Username already exists'
            })
        
        # Create new user with hashed password
        salt = secrets.token_hex(16)
        password_hash = hash_password(password, salt)
        
        cursor.execute(
            "INSERT INTO users (username, password_hash, email, role, salt) VALUES (?, ?, ?, ?, ?)",
            (username, password_hash, email, 'user', salt)
        )
        
        conn.commit()
        conn.close()
        
        return jsonify({
            'success': True,
            'message': 'User registered successfully'
        })
        
    except Exception as e:
        conn.close()
        print(f"Registration error: {str(e)}")
        return jsonify({
            'success': False,
            'message': 'Registration failed'
        })

if __name__ == '__main__':
    init_db()
    print("=== SECURE APPLICATION ===")
    print("This application uses secure coding practices:")
    print("- Parameterized queries")
    print("- Input validation")
    print("- Password hashing with salt")
    print("- Error handling")
    print("==========================")
    app.run(debug=True, port=5001)