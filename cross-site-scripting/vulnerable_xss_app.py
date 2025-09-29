from flask import Flask, request, render_template_string, render_template
import os

app = Flask(__name__)

# Simple in-memory storage for messages
messages = []

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/search')
def search():
    """
    VULNERABLE SEARCH ENDPOINT - SUSCEPTIBLE TO REFLECTED XSS
    This endpoint is intentionally vulnerable for educational purposes
    """
    query = request.args.get('q', '')
    
    # VULNERABLE: Direct insertion of user input into HTML without escaping
    # This allows XSS attacks through the search query parameter
    if query:
        # DANGEROUS: Never do this in production!
        result_html = f"""
        <h2>Search Results for: {query}</h2>
        <p>You searched for: <strong>{query}</strong></p>
        <p>No results found for your search.</p>
        """
    else:
        result_html = "<p>Please enter a search term.</p>"
    
    return render_template('search.html', result_html=result_html, query=query)

@app.route('/comment', methods=['GET', 'POST'])
def comment():
    """
    VULNERABLE COMMENT ENDPOINT - SUSCEPTIBLE TO STORED XSS
    """
    if request.method == 'POST':
        name = request.form.get('name', 'Anonymous')
        comment_text = request.form.get('comment', '')
        
        # VULNERABLE: Storing user input without sanitization
        if comment_text:
            messages.append({
                'name': name,
                'comment': comment_text
            })
    
    return render_template('comment.html', messages=messages)

@app.route('/profile')
def profile():
    """
    VULNERABLE PROFILE ENDPOINT - SUSCEPTIBLE TO REFLECTED XSS
    """
    username = request.args.get('user', 'Guest')
    
    # VULNERABLE: Direct insertion without escaping
    profile_html = f"""
    <h2>User Profile</h2>
    <p>Welcome, {username}!</p>
    <p>This is your profile page.</p>
    """
    
    return render_template('profile.html', profile_html=profile_html, username=username)

@app.route('/feedback', methods=['GET', 'POST'])
def feedback():
    """
    VULNERABLE FEEDBACK ENDPOINT - SUSCEPTIBLE TO REFLECTED XSS
    """
    feedback_message = ""
    
    if request.method == 'POST':
        user_feedback = request.form.get('feedback', '')
        
        # VULNERABLE: Reflecting user input directly
        if user_feedback:
            feedback_message = f"Thank you for your feedback: {user_feedback}"
        else:
            feedback_message = "Please provide some feedback."
    
    return render_template('feedback.html', feedback_message=feedback_message)

@app.route('/clear')
def clear_messages():
    """Clear all stored messages"""
    global messages
    messages = []
    return "All messages cleared! <a href='/comment'>Go back to comments</a>"

if __name__ == '__main__':
    print("=== VULNERABLE XSS APPLICATION ===")
    print("This application is intentionally vulnerable to XSS attacks!")
    print("Example XSS payloads:")
    print("Search: <script>alert('XSS')</script>")
    print("Search: <img src=x onerror=alert('XSS')>")
    print("Comment: <script>alert(document.cookie)</script>")
    print("Profile: ?user=<script>alert('XSS')</script>")
    print("===================================")
    app.run(debug=True, port=5002)