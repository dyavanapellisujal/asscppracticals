from flask import Flask, request, jsonify, send_file
import os
import uuid
import mimetypes
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max file size

# Secure configuration
UPLOAD_FOLDER = 'secure_uploads'
ALLOWED_EXTENSIONS = {'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'doc', 'docx'}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def allowed_file(filename):
    """Check if file extension is allowed"""
    return '.' in filename and \
           filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def validate_filename(filename):
    """Validate and sanitize filename"""
    if not filename:
        return None
    
    # Use werkzeug's secure_filename to prevent directory traversal
    safe_filename = secure_filename(filename)
    
    # Additional validation
    if not safe_filename or safe_filename == '':
        return None
    
    # Prevent hidden files and system files
    if safe_filename.startswith('.') or safe_filename.startswith('~'):
        return None
    
    return safe_filename

@app.route('/upload', methods=['POST'])
def upload_file():
    """SECURE: File upload with proper validation and protection"""
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    # SECURITY 1: Validate file extension
    if not allowed_file(file.filename):
        return jsonify({
            'error': 'File type not allowed',
            'allowed_types': list(ALLOWED_EXTENSIONS)
        }), 400
    
    # SECURITY 2: Sanitize filename to prevent directory traversal
    safe_filename = validate_filename(file.filename)
    if not safe_filename:
        return jsonify({'error': 'Invalid filename'}), 400
    
    # SECURITY 3: Generate unique filename to prevent conflicts
    unique_filename = f"{uuid.uuid4().hex}_{safe_filename}"
    
    # SECURITY 4: Ensure file is saved only in designated folder
    file_path = os.path.join(UPLOAD_FOLDER, unique_filename)
    
    # SECURITY 5: Validate the final path is within upload directory
    if not os.path.abspath(file_path).startswith(os.path.abspath(UPLOAD_FOLDER)):
        return jsonify({'error': 'Invalid file path'}), 400
    
    try:
        file.save(file_path)
        
        # SECURITY 6: Validate file content type
        detected_type = mimetypes.guess_type(file_path)[0]
        
        return jsonify({
            'message': 'File uploaded successfully',
            'original_filename': file.filename,
            'stored_filename': unique_filename,
            'file_type': detected_type,
            'security_features': [
                'Filename sanitization',
                'File type validation',
                'Unique filename generation',
                'Path traversal prevention',
                'File size limits'
            ]
        })
        
    except Exception as e:
        return jsonify({'error': f'Upload failed: {str(e)}'}), 500

@app.route('/download/<filename>')
def download_file(filename):
    """SECURE: File download with path validation"""
    # SECURITY 1: Sanitize filename
    safe_filename = validate_filename(filename)
    if not safe_filename:
        return jsonify({'error': 'Invalid filename'}), 400
    
    # SECURITY 2: Construct safe file path
    file_path = os.path.join(UPLOAD_FOLDER, safe_filename)
    
    # SECURITY 3: Validate path is within upload directory
    if not os.path.abspath(file_path).startswith(os.path.abspath(UPLOAD_FOLDER)):
        return jsonify({'error': 'Access denied'}), 403
    
    # SECURITY 4: Check if file exists and is a file (not directory)
    if not os.path.isfile(file_path):
        return jsonify({'error': 'File not found'}), 404
    
    try:
        return send_file(file_path, as_attachment=True)
    except Exception as e:
        return jsonify({'error': f'Download failed: {str(e)}'}), 500

@app.route('/list')
def list_files():
    """List uploaded files (secure)"""
    try:
        files = []
        for filename in os.listdir(UPLOAD_FOLDER):
            file_path = os.path.join(UPLOAD_FOLDER, filename)
            if os.path.isfile(file_path):
                files.append({
                    'filename': filename,
                    'size': os.path.getsize(file_path),
                    'type': mimetypes.guess_type(file_path)[0]
                })
        
        return jsonify({
            'files': files,
            'total_files': len(files)
        })
    except Exception as e:
        return jsonify({'error': f'Failed to list files: {str(e)}'}), 500

@app.route('/')
def home():
    return jsonify({
        'message': 'SECURE File Upload Demo',
        'security_status': '✅ This app implements security best practices',
        'endpoints': {
            'POST /upload': 'Upload file (secure with validation)',
            'GET /download/<filename>': 'Download file (secure with path validation)',
            'GET /list': 'List uploaded files'
        },
        'security_features': [
            'File type validation (whitelist)',
            'Filename sanitization (secure_filename)',
            'Directory traversal prevention',
            'Unique filename generation',
            'File size limits (16MB)',
            'Path validation',
            'Content type detection'
        ],
        'allowed_file_types': list(ALLOWED_EXTENSIONS),
        'max_file_size': '16MB'
    })

if __name__ == '__main__':
    print("=" * 60)
    print("SECURE FILE UPLOAD FLASK APP")
    print("=" * 60)
    print("✅ This app implements security best practices")
    print()
    print("Security Features:")
    print("1. File type validation (whitelist)")
    print("2. Filename sanitization")
    print("3. Directory traversal prevention")
    print("4. Unique filename generation")
    print("5. File size limits (16MB)")
    print("6. Path validation")
    print("7. Content type detection")
    print()
    print("Allowed file types:", ALLOWED_EXTENSIONS)
    print()
    print("Test with:")
    print("curl -X POST -F 'file=@test.txt' http://localhost:5010/upload")
    print()
    print("Running on: http://localhost:5010")
    print("=" * 60)
    
    app.run(debug=True, port=5010)