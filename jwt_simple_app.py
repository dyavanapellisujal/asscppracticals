from flask import Flask, request, jsonify
import jwt
import datetime
from functools import wraps
import hashlib

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-change-this'

# Simple in-memory user storage
users = {
    'admin': {
        'password': hashlib.sha256('admin123'.encode()).hexdigest(),
        'role': 'admin'
    },
    'user': {
        'password': hashlib.sha256('user123'.encode()).hexdigest(),
        'role': 'user'
    }
}

def token_required(f):
    """Decorator to require JWT token for protected routes"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization')
        
        if not token:
            return jsonify({'error': 'Token is missing'}), 401
        
        try:
            # Remove 'Bearer ' prefix if present
            if token.startswith('Bearer '):
                token = token[7:]
            
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            current_user = data['username']
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token has expired'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Token is invalid'}), 401
        
        return f(current_user, *args, **kwargs)
    
    return decorated

@app.route('/')
def home():
    """Home page with API information"""
    return jsonify({
        'message': 'Simple JWT Authentication API',
        'endpoints': {
            'POST /login': 'Login with username/password to get JWT token',
            'GET /protected': 'Protected route (requires JWT token)',
            'GET /profile': 'Get user profile (requires JWT token)',
            'POST /refresh': 'Refresh JWT token'
        },
        'usage': {
            'login': 'POST /login with {"username": "admin", "password": "admin123"}',
            'protected_access': 'Add header: Authorization: Bearer <your-jwt-token>'
        },
        'test_users': {
            'admin': 'admin123',
            'user': 'user123'
        }
    })

@app.route('/login', methods=['POST'])
def login():
    """Login endpoint - returns JWT token"""
    data = request.get_json()
    
    if not data or not data.get('username') or not data.get('password'):
        return jsonify({'error': 'Username and password required'}), 400
    
    username = data['username']
    password = hashlib.sha256(data['password'].encode()).hexdigest()
    
    if username in users and users[username]['password'] == password:
        # Generate JWT token
        token = jwt.encode({
            'username': username,
            'role': users[username]['role'],
            'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)
        }, app.config['SECRET_KEY'], algorithm='HS256')
        
        return jsonify({
            'message': 'Login successful',
            'token': token,
            'expires_in': '24 hours',
            'user': {
                'username': username,
                'role': users[username]['role']
            }
        })
    
    return jsonify({'error': 'Invalid credentials'}), 401

@app.route('/protected')
@token_required
def protected(current_user):
    """Protected route that requires JWT token"""
    return jsonify({
        'message': f'Hello {current_user}! This is a protected route.',
        'user': current_user,
        'timestamp': datetime.datetime.utcnow().isoformat()
    })

@app.route('/profile')
@token_required
def profile(current_user):
    """Get user profile information"""
    user_info = users.get(current_user, {})
    return jsonify({
        'username': current_user,
        'role': user_info.get('role', 'unknown'),
        'message': 'User profile retrieved successfully'
    })

@app.route('/refresh', methods=['POST'])
@token_required
def refresh_token(current_user):
    """Refresh JWT token"""
    user_info = users.get(current_user, {})
    
    # Generate new token
    new_token = jwt.encode({
        'username': current_user,
        'role': user_info.get('role', 'user'),
        'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    }, app.config['SECRET_KEY'], algorithm='HS256')
    
    return jsonify({
        'message': 'Token refreshed successfully',
        'token': new_token,
        'expires_in': '24 hours'
    })

@app.route('/verify', methods=['POST'])
def verify_token():
    """Verify if a JWT token is valid"""
    data = request.get_json()
    token = data.get('token') if data else None
    
    if not token:
        return jsonify({'error': 'Token required'}), 400
    
    try:
        decoded = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
        return jsonify({
            'valid': True,
            'user': decoded['username'],
            'role': decoded['role'],
            'expires': decoded['exp']
        })
    except jwt.ExpiredSignatureError:
        return jsonify({'valid': False, 'error': 'Token expired'}), 401
    except jwt.InvalidTokenError:
        return jsonify({'valid': False, 'error': 'Invalid token'}), 401

if __name__ == '__main__':
    print("=" * 60)
    print("SIMPLE JWT AUTHENTICATION FLASK APP")
    print("=" * 60)
    print("Test Users:")
    print("- Username: admin, Password: admin123 (role: admin)")
    print("- Username: user, Password: user123 (role: user)")
    print()
    print("API Endpoints:")
    print("- POST /login     - Login to get JWT token")
    print("- GET /protected  - Protected route (requires token)")
    print("- GET /profile    - User profile (requires token)")
    print("- POST /refresh   - Refresh token (requires token)")
    print("- POST /verify    - Verify token validity")
    print()
    print("Usage Example:")
    print("1. Login: POST /login with {'username': 'admin', 'password': 'admin123'}")
    print("2. Use token: Add header 'Authorization: Bearer <token>'")
    print()
    print("Running on: http://localhost:5008")
    print("=" * 60)
    
    app.run(debug=True, port=5008)