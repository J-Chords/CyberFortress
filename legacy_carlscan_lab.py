USERS = {
    'admin': 'admin123',
    'user': 'password123',
    'test': 'test123'
}
# target_app.py
# CarlScan Security Lab — intentionally vulnerable training application.
# This app exists ONLY as an authorized scan target for CarlScan. Do not "fix"
# the vulnerabilities below — they must stay reachable so CarlScan can detect them.
from flask import Flask, request, render_template
import json
import os
target = Flask(__name__, template_folder='lab_templates', static_folder='lab_static')

# Home page


@target.route('/')
def home():
    return render_template('home.html')

# Login page — deliberately weak authentication check


@target.route('/login', methods=['GET', 'POST'])
def login():
    message = ''
    status = ''
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if username in USERS and USERS[username] == password:
            message = f'Login SUCCESS! Welcome {username}'
            status = 'success'
        else:
            message = 'Login FAILED! Invalid credentials'
            status = 'failed'

    return render_template('login.html', message=message, status=status)

# Search page — reflects raw query input


@target.route('/search')
def search():
    query = request.args.get('q', '')
    return render_template('search.html', query=query)

# Comment page — reflects raw comment input


@target.route('/comment', methods=['GET', 'POST'])
def comment():
    comment_text = ''
    if request.method == 'POST':
        comment_text = request.form.get('comment', '')

    return render_template('comment.html', comment_text=comment_text)

# API endpoint - get all users
@target.route('/api/users')
def api_users():
    return json.dumps({
        'users': ['admin', 'user', 'test'],
        'total': 3
    })

# API endpoint - get user info
@target.route('/api/user/<username>')
def api_user(username):
    if username in USERS:
        return json.dumps({
            'username': username,
            'role': 'admin' if username == 'admin' else 'user',
            'status': 'active'
        })
    return json.dumps({'error': 'User not found'}), 404

# API endpoint - get scan status
@target.route('/api/status')
def api_status():
    return json.dumps({
        'app': 'CarlScan Security Lab',
        'version': '1.0',
        'status': 'running',
        'endpoints': [
            '/login',
            '/search',
            '/comment',
            '/api/users',
            '/api/user/<username>',
            '/api/status'
        ]
    })


from cyberfortress_lab import target as target

if __name__ == '__main__':
    target.run(host='127.0.0.1', debug=os.environ.get('FLASK_DEBUG') == '1', port=5001)
