from flask import Flask, request, jsonify, send_file
import os

app = Flask(__name__)

# Vulnerable: No upload folder validation
UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

@app.route('/upload', methods=['POST'])
def upload_file():
    """VULNERABLE: File upload with directory traversal and no validation"""
    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400
    
    file = request.files['file']
    filename = request.form.get('filename', file.filename)
    
    if not filename:
        return jsonify({'error': 'No filename'}), 400
    
    # VULNERABILITY 1: No path sanitization - allows directory traversal
    # VULNERABILITY 2: No file type validation - allows any file type
    # VULNERABILITY 3: Uses user-provided filename directly
    file_path = os.path.join(UPLOAD_FOLDER, filename)
    
    # Create directories if they don't exist (dangerous!)
    os.makedirs(os.path.dirname(file_path), exist_ok=True)
    
    file.save(file_path)
    
    return jsonify({
        'message': 'File uploaded successfully',
        'filename': filename,
        'path': file_path,
        'warning': 'This app is VULNERABLE to directory traversal!'
    })

@app.route('/download/<path:filename>')
def download_file(filename):
    """VULNERABLE: Directory traversal in file download"""
    # VULNERABILITY: No path validation - allows reading any file
    file_path = os.path.join(UPLOAD_FOLDER, filename)
    
    try:
        return send_file(file_path)
    except FileNotFoundError:
        return jsonify({'error': 'File not found'}), 404

@app.route('/')
def home():
    return jsonify({
        'message': 'VULNERABLE File Upload Demo',
        'warning': '⚠️  This app is intentionally vulnerable!',
        'endpoints': {
            'POST /upload': 'Upload file (vulnerable to directory traversal)',
            'GET /download/<filename>': 'Download file (vulnerable to path traversal)'
        },
        'vulnerabilities': [
            'Directory traversal in upload (use ../../../filename)',
            'No file type validation',
            'No file size limits',
            'Path traversal in download',
            'No authentication required'
        ],
        'test_payloads': [
            'filename: ../../../malicious.txt',
            'filename: ../../windows/system32/test.txt',
            'filename: ../app.py (try to overwrite source)'
        ]
    })

if __name__ == '__main__':
    print("=" * 60)
    print("VULNERABLE FILE UPLOAD FLASK APP")
    print("=" * 60)
    print("⚠️  WARNING: This app is intentionally VULNERABLE!")
    print("Do NOT use in production!")
    print()
    print("Vulnerabilities:")
    print("1. Directory traversal in file upload")
    print("2. No file type validation")
    print("3. No file size limits")
    print("4. Path traversal in file download")
    print("5. No authentication")
    print()
    print("Test with:")
    print("curl -X POST -F 'file=@test.txt' -F 'filename=../../../evil.txt' http://localhost:5009/upload")
    print()
    print("Running on: http://localhost:5009")
    print("=" * 60)
    
    app.run(debug=True, port=5009)