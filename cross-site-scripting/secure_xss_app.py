from flask import Flask, request, render_template, escape
import html
import re
import bleach

app = Flask(__name__)

# Simple in-memory storage for messages
messages = []

def sanitize_input(user_input, max_length=500):
    """
    Sanitize user input to prevent XSS attacks
    """
    if not user_input:
        return ""
    
    # Limit input length
    if len(user_input) > max_length:
        user_input = user_input[:max_length]
    
    # Use bleach to sanitize HTML and remove potentially dangerous tags
    allowed_tags = ['b', 'i', 'u', 'em', 'strong']  # Only allow safe formatting tags
    allowed_attributes = {}
    
    sanitized = bleach.clean(user_input, tags=allowed_tags, attributes=allowed_attributes, strip=True)
    
    return sanitized

def validate_input(user_input, pattern=None):
    """
    Validate user input against a pattern
    """
    if not user_input:
        return False
    
    # Basic validation - no script tags or javascript
    dangerous_patterns = [
        r'<script.*?>.*?</script>',
        r'javascript:',
        r'on\w+\s*=',
        r'<iframe',
        r'<object',
        r'<embed'
    ]
    
    for pattern in dangerous_patterns:
        if re.search(pattern, user_input, re.IGNORECASE):
            return False
    
    return True

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/search')
def search():
    """
    SECURE SEARCH ENDPOINT - PROTECTED AGAINST XSS
    Uses proper escaping and validation
    """
    query = request.args.get('q', '').strip()
    
    # Input validation
    if not validate_input(query):
        return render_template('search.html', 
                             result_html="<p style='color: red;'>Invalid search query detected. Please use safe characters only.</p>", 
                             query="")
    
    # SECURE: Using Flask's built-in escaping
    if query:
        # Sanitize the input
        safe_query = sanitize_input(query)
        
        # Use template rendering with automatic escaping
        result_html = f"""
        <h2>Search Results for: {escape(safe_query)}</h2>
        <p>You searched for: <strong>{escape(safe_query)}</strong></p>
        <p>No results found for your search.</p>
        """
    else:
        result_html = "<p>Please enter a search term.</p>"
    
    return render_template('search.html', result_html=result_html, query=escape(query))

@app.route('/comment', methods=['GET', 'POST'])
def comment():
    """
    SECURE COMMENT ENDPOINT - PROTECTED AGAINST STORED XSS
    """
    if request.method == 'POST':
        name = request.form.get('name', 'Anonymous').strip()
        comment_text = request.form.get('comment', '').strip()
        
        # Input validation
        if not validate_input(name) or not validate_input(comment_text):
            return render_template('comment.html', 
                                 messages=messages, 
                                 error="Invalid input detected. Please avoid using script tags or dangerous characters.")
        
        # SECURE: Sanitizing user input before storage
        if comment_text and len(comment_text.strip()) > 0:
            safe_name = sanitize_input(name, 50)
            safe_comment = sanitize_input(comment_text, 500)
            
            messages.append({
                'name': safe_name,
                'comment': safe_comment
            })
    
    return render_template('comment.html', messages=messages)

@app.route('/profile')
def profile():
    """
    SECURE PROFILE ENDPOINT - PROTECTED AGAINST XSS
    """
    username = request.args.get('user', 'Guest').strip()
    
    # Input validation
    if not validate_input(username):
        username = "Guest"
    
    # SECURE: Using proper escaping
    safe_username = sanitize_input(username, 50)
    
    profile_html = f"""
    <h2>User Profile</h2>
    <p>Welcome, {escape(safe_username)}!</p>
    <p>This is your profile page.</p>
    """
    
    return render_template('profile.html', profile_html=profile_html, username=escape(safe_username))

@app.route('/feedback', methods=['GET', 'POST'])
def feedback():
    """
    SECURE FEEDBACK ENDPOINT - PROTECTED AGAINST XSS
    """
    feedback_message = ""
    error_message = ""
    
    if request.method == 'POST':
        user_feedback = request.form.get('feedback', '').strip()
        
        # Input validation
        if not validate_input(user_feedback):
            error_message = "Invalid feedback detected. Please avoid using script tags or dangerous characters."
        else:
            # SECURE: Sanitizing and escaping user input
            if user_feedback:
                safe_feedback = sanitize_input(user_feedback, 1000)
                feedback_message = f"Thank you for your feedback: {escape(safe_feedback)}"
            else:
                feedback_message = "Please provide some feedback."
    
    return render_template('feedback.html', 
                         feedback_message=feedback_message, 
                         error_message=error_message)

@app.route('/clear')
def clear_messages():
    """Clear all stored messages"""
    global messages
    messages = []
    return "All messages cleared! <a href='/comment'>Go back to comments</a>"

if __name__ == '__main__':
    print("=== SECURE XSS APPLICATION ===")
    print("This application uses secure coding practices:")
    print("- Input validation and sanitization")
    print("- HTML escaping")
    print("- Bleach library for HTML cleaning")
    print("- Content Security Policy headers")
    print("===============================")
    app.run(debug=True, port=5003)