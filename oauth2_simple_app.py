from flask import Flask, redirect, url_for, session, request, jsonify
from authlib.integrations.flask_client import OAuth
import os

app = Flask(__name__)
app.secret_key = 'your-secret-key-change-this'

# OAuth 2.0 Configuration
oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id='your-google-client-id',  # Replace with your Google Client ID
    client_secret='your-google-client-secret',  # Replace with your Google Client Secret
    server_metadata_url='https://accounts.google.com/.well-known/openid_configuration',
    client_kwargs={
        'scope': 'openid email profile'
    }
)

@app.route('/')
def home():
    """Home page - shows login status"""
    if 'user' in session:
        return jsonify({
            'message': 'Welcome! You are logged in.',
            'user': session['user'],
            'logout_url': url_for('logout')
        })
    else:
        return jsonify({
            'message': 'You are not logged in.',
            'login_url': url_for('login')
        })

@app.route('/login')
def login():
    """Initiate OAuth 2.0 login with Google"""
    redirect_uri = url_for('callback', _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route('/callback')
def callback():
    """OAuth 2.0 callback handler"""
    try:
        token = google.authorize_access_token()
        user_info = token.get('userinfo')
        
        if user_info:
            session['user'] = {
                'id': user_info['sub'],
                'email': user_info['email'],
                'name': user_info['name'],
                'picture': user_info.get('picture', '')
            }
            return jsonify({
                'message': 'Login successful!',
                'user': session['user']
            })
        else:
            return jsonify({'error': 'Failed to get user info'}), 400
            
    except Exception as e:
        return jsonify({'error': f'Authentication failed: {str(e)}'}), 400

@app.route('/profile')
def profile():
    """Protected route - requires authentication"""
    if 'user' not in session:
        return jsonify({'error': 'Authentication required'}), 401
    
    return jsonify({
        'message': 'This is a protected route',
        'user_profile': session['user']
    })

@app.route('/logout')
def logout():
    """Logout user"""
    session.pop('user', None)
    return jsonify({'message': 'Logged out successfully'})

if __name__ == '__main__':
    print("=" * 60)
    print("SIMPLE OAUTH 2.0 FLASK APP")
    print("=" * 60)
    print("Setup Instructions:")
    print("1. Go to Google Cloud Console: https://console.cloud.google.com/")
    print("2. Create a new project or select existing one")
    print("3. Enable Google+ API")
    print("4. Create OAuth 2.0 credentials")
    print("5. Add http://localhost:5007/callback to authorized redirect URIs")
    print("6. Replace 'your-google-client-id' and 'your-google-client-secret' in this file")
    print()
    print("Endpoints:")
    print("- GET /          - Home page (shows login status)")
    print("- GET /login     - Initiate OAuth login")
    print("- GET /callback  - OAuth callback (automatic)")
    print("- GET /profile   - Protected route (requires login)")
    print("- GET /logout    - Logout")
    print()
    print("Running on: http://localhost:5007")
    print("=" * 60)
    
    app.run(debug=True, port=5007)