from flask import Flask, request, render_template, jsonify
import sqlite3
import os

app = Flask(__name__)

# Initialize database
def init_db():
    conn = sqlite3.connect('vulnerable_users.db')
    cursor = conn.cursor()
    
    # Create users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            role TEXT DEFAULT 'user'
        )
    ''')
    
    # Insert some sample users
    cursor.execute("DELETE FROM users")  # Clear existing data
    sample_users = [
        ('admin', 'admin123', 'admin@example.com', 'admin'),
        ('user1', 'password1', 'user1@example.com', 'user'),
        ('user2', 'password2', 'user2@example.com', 'user'),
        ('john', 'secret123', 'john@example.com', 'user'),
        ('alice', 'mypassword', 'alice@example.com', 'user')
    ]
    
    cursor.executemany(
        "INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
        sample_users
    )
    
    conn.commit()
    conn.close()

@app.route('/')
def home():
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    """
    VULNERABLE LOGIN ENDPOINT - SUSCEPTIBLE TO SQL INJECTION
    This endpoint is intentionally vulnerable for educational purposes
    """
    username = request.form.get('username', '')
    password = request.form.get('password', '')
    
    # VULNERABLE: Direct string concatenation in SQL query
    # This allows SQL injection attacks
    conn = sqlite3.connect('vulnerable_users.db')
    cursor = conn.cursor()
    
    # DANGEROUS: Never do this in production!
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    
    print(f"Executing query: {query}")  # For debugging/demonstration
    
    try:
        cursor.execute(query)
        user = cursor.fetchone()
        conn.close()
        
        if user:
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
        else:
            return jsonify({
                'success': False,
                'message': 'Invalid username or password'
            })
    except Exception as e:
        conn.close()
        return jsonify({
            'success': False,
            'message': f'Database error: {str(e)}'
        })

@app.route('/users')
def get_users():
    """
    Another vulnerable endpoint for demonstration
    """
    user_id = request.args.get('id', '')
    
    conn = sqlite3.connect('vulnerable_users.db')
    cursor = conn.cursor()
    
    if user_id:
        # VULNERABLE: Direct parameter insertion
        query = f"SELECT id, username, email, role FROM users WHERE id = {user_id}"
    else:
        query = "SELECT id, username, email, role FROM users"
    
    print(f"Executing query: {query}")
    
    try:
        cursor.execute(query)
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
        return jsonify({
            'success': False,
            'message': f'Database error: {str(e)}'
        })

if __name__ == '__main__':
    init_db()
    print("=== VULNERABLE APPLICATION ===")
    print("This application is intentionally vulnerable to SQL injection!")
    print("Example SQL injection payloads:")
    print("Username: admin' --")
    print("Username: ' OR '1'='1' --")
    print("Username: ' UNION SELECT 1,2,3,4,5 --")
    print("================================")
    app.run(debug=True, port=5000)