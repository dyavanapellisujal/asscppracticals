#!/usr/bin/env python3
"""
Flask Application with JWT Authentication
Simple token-based authentication system using JSON Web Tokens
"""

from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
import jwt
import datetime
from functools import wraps
import secrets

app = Flask(__name__)

# Secret key for JWT encoding/decoding - In production, use environment variable
app.config['SECRET_KEY'] = secrets.token_hex(32)

# In-memory user database (In production, use a real database)
users = {}

# In-memory blacklisted tokens (In production, use Redis or database)
blacklisted_tokens = set()

def token_required(f):
    """Decorator to require JWT token for protected routes"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        
        # Check for token in Authorization header
        if 'Authorization' in request.headers:
            auth_header = request.headers['Authorization']
            try:
                token = auth_header.split(" ")[1]  # Bearer <token>
            except IndexError:
                return jsonify({'message': 'Token format invalid! Use: Bearer <token>'}), 401
        
        # Check for token in request args (alternative method)
        if not token and 'token' in request.args:
            token = request.args.get('token')
        
        if not token:
            return jsonify({'message': 'Token is missing!'}), 401
        
        # Check if token is blacklisted
        if token in blacklisted_tokens:
            return jsonify({'message': 'Token has been revoked!'}), 401
        
        try:
            # Decode the token
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            current_user_id = data['user_id']
            
            # Check if user still exists
            if current_user_id not in users:
                return jsonify({'message': 'User no longer exists!'}), 401
            
            current_user = users[current_user_id]
            
        except jwt.ExpiredSignatureError:
            return jsonify({'message': 'Token has expired!'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'message': 'Token is invalid!'}), 401
        
        return f(current_user, *args, **kwargs)
    
    return decorated

def generate_token(user_id, expires_in_hours=24):
    """Generate JWT token for user"""
    payload = {
        'user_id': user_id,
        'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=expires_in_hours),
        'iat': datetime.datetime.utcnow()
    }
    
    token = jwt.encode(payload, app.config['SECRET_KEY'], algorithm='HS256')
    return token

@app.route('/')
def home():
    """Home endpoint with API information"""
    return jsonify({
        'message': 'JWT Authentication API',
        'version': '1.0',
        'endpoints': {
            'POST /register': 'Register a new user',
            'POST /login': 'Login and get JWT token',
            'GET /profile': 'Get user profile (requires token)',
            'GET /protected': 'Protected route (requires token)',
            'POST /logout': 'Logout and blacklist token',
            'GET /users': 'List all users (admin only)',
            'DELETE /users/<user_id>': 'Delete user (admin only)'
        },
        'authentication': 'Bearer <token> in Authorization header or ?token=<token> in URL'
    })

@app.route('/register', methods=['POST'])
def register():
    """Register a new user"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'message': 'No data provided!'}), 400
        
        username = data.get('username')
        password = data.get('password')
        email = data.get('email')
        role = data.get('role', 'user')  # Default role is 'user'
        
        # Validation
        if not username or not password:
            return jsonify({'message': 'Username and password are required!'}), 400
        
        if len(username) < 3:
            return jsonify({'message': 'Username must be at least 3 characters long!'}), 400
        
        if len(password) < 6:
            return jsonify({'message': 'Password must be at least 6 characters long!'}), 400
        
        # Check if user already exists
        for user_id, user_data in users.items():
            if user_data['username'] == username:
                return jsonify({'message': 'Username already exists!'}), 409
            if email and user_data.get('email') == email:
                return jsonify({'message': 'Email already exists!'}), 409
        
        # Create new user
        user_id = str(len(users) + 1)
        users[user_id] = {
            'username': username,
            'password': generate_password_hash(password),
            'email': email,
            'role': role,
            'created_at': datetime.datetime.utcnow().isoformat(),
            'active': True
        }
        
        return jsonify({
            'message': 'User registered successfully!',
            'user_id': user_id,
            'username': username
        }), 201
        
    except Exception as e:
        return jsonify({'message': f'Registration failed: {str(e)}'}), 500

@app.route('/login', methods=['POST'])
def login():
    """Login user and return JWT token"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'message': 'No data provided!'}), 400
        
        username = data.get('username')
        password = data.get('password')
        
        if not username or not password:
            return jsonify({'message': 'Username and password are required!'}), 400
        
        # Find user by username
        user_id = None
        user_data = None
        for uid, udata in users.items():
            if udata['username'] == username:
                user_id = uid
                user_data = udata
                break
        
        if not user_data:
            return jsonify({'message': 'Invalid credentials!'}), 401
        
        if not user_data.get('active', True):
            return jsonify({'message': 'Account is deactivated!'}), 401
        
        # Check password
        if not check_password_hash(user_data['password'], password):
            return jsonify({'message': 'Invalid credentials!'}), 401
        
        # Generate token
        token = generate_token(user_id)
        
        return jsonify({
            'message': 'Login successful!',
            'token': token,
            'user': {
                'user_id': user_id,
                'username': user_data['username'],
                'email': user_data.get('email'),
                'role': user_data.get('role', 'user')
            },
            'expires_in': '24 hours'
        }), 200
        
    except Exception as e:
        return jsonify({'message': f'Login failed: {str(e)}'}), 500

@app.route('/profile', methods=['GET'])
@token_required
def get_profile(current_user):
    """Get current user profile (protected route)"""
    # Find user ID
    user_id = None
    for uid, udata in users.items():
        if udata == current_user:
            user_id = uid
            break
    
    return jsonify({
        'user_id': user_id,
        'username': current_user['username'],
        'email': current_user.get('email'),
        'role': current_user.get('role', 'user'),
        'created_at': current_user.get('created_at'),
        'active': current_user.get('active', True)
    }), 200

@app.route('/protected', methods=['GET'])
@token_required
def protected_route(current_user):
    """Example protected route"""
    return jsonify({
        'message': f'Hello {current_user["username"]}! This is a protected route.',
        'timestamp': datetime.datetime.utcnow().isoformat(),
        'your_role': current_user.get('role', 'user')
    }), 200

@app.route('/logout', methods=['POST'])
@token_required
def logout(current_user):
    """Logout user and blacklist token"""
    token = None
    
    # Get token from Authorization header
    if 'Authorization' in request.headers:
        auth_header = request.headers['Authorization']
        try:
            token = auth_header.split(" ")[1]
        except IndexError:
            pass
    
    # Get token from request args
    if not token and 'token' in request.args:
        token = request.args.get('token')
    
    if token:
        blacklisted_tokens.add(token)
    
    return jsonify({
        'message': f'Goodbye {current_user["username"]}! You have been logged out.',
        'token_blacklisted': bool(token)
    }), 200

@app.route('/users', methods=['GET'])
@token_required
def list_users(current_user):
    """List all users (admin only)"""
    if current_user.get('role') != 'admin':
        return jsonify({'message': 'Admin access required!'}), 403
    
    user_list = []
    for user_id, user_data in users.items():
        user_list.append({
            'user_id': user_id,
            'username': user_data['username'],
            'email': user_data.get('email'),
            'role': user_data.get('role', 'user'),
            'created_at': user_data.get('created_at'),
            'active': user_data.get('active', True)
        })
    
    return jsonify({
        'users': user_list,
        'total_users': len(user_list)
    }), 200

@app.route('/users/<user_id>', methods=['DELETE'])
@token_required
def delete_user(current_user, user_id):
    """Delete user (admin only)"""
    if current_user.get('role') != 'admin':
        return jsonify({'message': 'Admin access required!'}), 403
    
    if user_id not in users:
        return jsonify({'message': 'User not found!'}), 404
    
    # Find current user ID to prevent self-deletion
    current_user_id = None
    for uid, udata in users.items():
        if udata == current_user:
            current_user_id = uid
            break
    
    if user_id == current_user_id:
        return jsonify({'message': 'Cannot delete your own account!'}), 400
    
    deleted_user = users.pop(user_id)
    
    return jsonify({
        'message': f'User {deleted_user["username"]} deleted successfully!',
        'deleted_user_id': user_id
    }), 200

@app.route('/change_password', methods=['POST'])
@token_required
def change_password(current_user):
    """Change user password"""
    try:
        data = request.get_json()
        
        if not data:
            return jsonify({'message': 'No data provided!'}), 400
        
        current_password = data.get('current_password')
        new_password = data.get('new_password')
        
        if not current_password or not new_password:
            return jsonify({'message': 'Current password and new password are required!'}), 400
        
        if len(new_password) < 6:
            return jsonify({'message': 'New password must be at least 6 characters long!'}), 400
        
        # Check current password
        if not check_password_hash(current_user['password'], current_password):
            return jsonify({'message': 'Current password is incorrect!'}), 401
        
        # Update password
        current_user['password'] = generate_password_hash(new_password)
        
        return jsonify({
            'message': 'Password changed successfully!',
            'username': current_user['username']
        }), 200
        
    except Exception as e:
        return jsonify({'message': f'Password change failed: {str(e)}'}), 500

@app.route('/token/verify', methods=['POST'])
def verify_token():
    """Verify if a token is valid"""
    try:
        data = request.get_json()
        token = data.get('token') if data else None
        
        if not token:
            return jsonify({'valid': False, 'message': 'No token provided!'}), 400
        
        if token in blacklisted_tokens:
            return jsonify({'valid': False, 'message': 'Token has been revoked!'}), 401
        
        # Decode the token
        decoded_data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        user_id = decoded_data['user_id']
        
        if user_id not in users:
            return jsonify({'valid': False, 'message': 'User no longer exists!'}), 401
        
        return jsonify({
            'valid': True,
            'user_id': user_id,
            'username': users[user_id]['username'],
            'expires_at': datetime.datetime.fromtimestamp(decoded_data['exp']).isoformat()
        }), 200
        
    except jwt.ExpiredSignatureError:
        return jsonify({'valid': False, 'message': 'Token has expired!'}), 401
    except jwt.InvalidTokenError:
        return jsonify({'valid': False, 'message': 'Token is invalid!'}), 401
    except Exception as e:
        return jsonify({'valid': False, 'message': f'Verification failed: {str(e)}'}), 500

# Error handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({'message': 'Endpoint not found!'}), 404

@app.errorhandler(405)
def method_not_allowed(error):
    return jsonify({'message': 'Method not allowed!'}), 405

@app.errorhandler(500)
def internal_error(error):
    return jsonify({'message': 'Internal server error!'}), 500

if __name__ == '__main__':
    # Create default admin user
    admin_id = "1"
    users[admin_id] = {
        'username': 'admin',
        'password': generate_password_hash('admin123'),
        'email': 'admin@example.com',
        'role': 'admin',
        'created_at': datetime.datetime.utcnow().isoformat(),
        'active': True
    }
    
    # Create default regular user
    user_id = "2"
    users[user_id] = {
        'username': 'user',
        'password': generate_password_hash('user123'),
        'email': 'user@example.com',
        'role': 'user',
        'created_at': datetime.datetime.utcnow().isoformat(),
        'active': True
    }
    
    print("=" * 60)
    print("JWT AUTHENTICATION FLASK API")
    print("=" * 60)
    print("API Endpoints:")
    print("- POST /register - Register new user")
    print("- POST /login - Login and get JWT token")
    print("- GET /profile - Get user profile (requires token)")
    print("- GET /protected - Protected route (requires token)")
    print("- POST /logout - Logout and blacklist token")
    print("- GET /users - List all users (admin only)")
    print("- DELETE /users/<id> - Delete user (admin only)")
    print("- POST /change_password - Change password")
    print("- POST /token/verify - Verify token validity")
    print("\nDefault Users:")
    print("- admin:admin123 (role: admin)")
    print("- user:user123 (role: user)")
    print("\nAuthentication:")
    print("- Use 'Authorization: Bearer <token>' header")
    print("- Or add '?token=<token>' to URL")
    print("\nRunning on http://localhost:5006")
    print("=" * 60)
    
    app.run(debug=True, port=5006)