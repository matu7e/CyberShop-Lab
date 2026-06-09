import time
import urllib.request
import urllib.parse
import urllib.error
from flask import Flask, request, jsonify, make_response, render_template_string, session

app = Flask(__name__)
app.secret_key = 'cybershop_secure_session_token_key'
app.config['SESSION_COOKIE_HTTPONLY'] = False  # Vulnerability: Allows XSS to steal cookies

# Initialize session defaults
@app.before_request
def init_session():
    if 'user' not in session:
        session['user'] = {
            'username': 'guest',
            'role': 'user',
            'email': 'guest@cybershop.local'
        }

# ----------------------------------------------------
# WAF (Web Application Firewall) Middleware
# ----------------------------------------------------
@app.before_request
def waf_middleware():
    # Bypass WAF check for static routes, dashboard, and profile/session info
    if request.path == '/' or request.path.startswith('/static') or request.path == '/api/profile':
        return None

    # Check for blocking signatures on the RAW undecoded query string and body
    raw_query = request.query_string.decode('utf-8', errors='ignore')
    raw_body = request.get_data().decode('utf-8', errors='ignore')
    user_agent = request.headers.get('User-Agent', '')

    # Signature checking
    if ('SELECT' in raw_query or '<script>' in raw_query or 
        'SELECT' in raw_body or '<script>' in raw_body or 
        'sqlmap' in user_agent.lower()):
        
        html_block = """<!DOCTYPE html>
<html>
<head>
    <title>Access Denied - Security Block</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; text-align: center; padding: 12% 5%; background-color: #0c0e14; color: #f3f4f6; }
        .container { max-width: 600px; margin: 0 auto; background: #161a23; padding: 40px; border-radius: 12px; border: 1px solid #e02424; box-shadow: 0 10px 30px rgba(224, 36, 36, 0.1); }
        h1 { font-size: 32px; color: #ef4444; margin-bottom: 15px; font-weight: 700; }
        p { font-size: 16px; color: #9ca3af; line-height: 1.6; }
        .details { margin-top: 30px; font-size: 13px; color: #6b7280; font-family: monospace; text-align: left; background: #0c0e14; padding: 15px; border-radius: 6px; border: 1px solid #1f2937; }
        .footer { margin-top: 40px; font-size: 11px; color: #4b5563; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Attention: Request Blocked</h1>
        <p>A Web Application Firewall (WAF) rule was triggered by malicious parameters detected in your request query or body payload.</p>
        <div class="details">
            Event ID: CF-SIM-WAF-99831A<br>
            Client IP: 127.0.0.1<br>
            Trigger signature: SQL_INJECTION_SIG_DETECTED
        </div>
        <div class="footer">
            Protected by Cloudflare Shield (Simulated WAF)
        </div>
    </div>
</body>
</html>"""
        response = make_response(html_block, 403)
        response.headers['Content-Type'] = 'text/html; charset=utf-8'
        response.headers['X-WAF-Blocked'] = 'true'
        response.headers['Server'] = 'cloudflare'
        return response

@app.after_request
def add_custom_headers(response):
    # If the response was blocked by the WAF, preserve Server: cloudflare
    if response.headers.get('X-WAF-Blocked') == 'true':
        response.headers['Server'] = 'cloudflare'
    else:
        # Standard simulated response headers for fingerprinting
        response.headers['X-Powered-By'] = 'PHP/5.4.0'
        # Nginx will overwrite the Server header if we configure it, but let's keep this as fallback
        if 'Server' not in response.headers:
            response.headers['Server'] = 'Apache/2.2.14'

    # Global Permissive CORS
    origin = request.headers.get('Origin', '*')
    response.headers['Access-Control-Allow-Origin'] = origin
    response.headers['Access-Control-Allow-Methods'] = 'GET, POST, PUT, PATCH, DELETE, OPTIONS'
    response.headers['Access-Control-Allow-Headers'] = '*'
    response.headers['Access-Control-Allow-Credentials'] = 'true'

    return response


import uuid

# Mock User Database with UUIDs
USERS = [
    {"uid": "admin-uuid-1111-2222-3333", "username": "admin", "password": "adminpassword123", "email": "admin@cybershop.local", "role": "admin"},
    {"uid": "test-uuid-4444-5555-6666", "username": "test", "password": "test", "email": "test@cybershop.local", "role": "user"},
    {"uid": "guest-uuid-7777-8888-9999", "username": "guest", "password": "", "email": "guest@cybershop.local", "role": "user"},
    {"uid": str(uuid.uuid4()), "username": "john_doe", "password": "password123", "email": "john@cybershop.local", "role": "user"},
    {"uid": str(uuid.uuid4()), "username": "jane_smith", "password": "password123", "email": "jane@cybershop.local", "role": "user"}
]

# ----------------------------------------------------
# 1. HTTP Status Codes and Methods
# ----------------------------------------------------

@app.route('/api/users', methods=['GET'])
def api_users():
    user = session.get('user', {})
    if user.get('role') != 'admin':
        return jsonify({
            "error": "Forbidden",
            "message": "Access Denied: You do not have administrator privileges to view this portal."
        }), 403
    
    # Return list of users with UUIDs
    return jsonify({
        "status": "success",
        "users": USERS
    }), 200


@app.route('/api/health', methods=['GET', 'POST', 'PUT', 'OPTIONS', 'TRACE', 'HACK', 'DELETE'])
def api_health():
    if request.method == 'OPTIONS':
        response = make_response('', 200)
        response.headers['Allow'] = 'GET, POST, OPTIONS, PUT'
        return response
    
    if request.method in ['TRACE', 'HACK']:
        return jsonify({
            "error": "Not Implemented",
            "message": f"Method {request.method} not implemented on health route."
        }), 501
        
    return jsonify({
        "status": "healthy",
        "method_used": request.method
    }), 200


# ----------------------------------------------------
# 2. CORS Reflection
# ----------------------------------------------------

@app.route('/api/cors-test', methods=['GET', 'POST', 'OPTIONS'])
def api_cors_test():
    origin = request.headers.get('Origin', '*')
    response = make_response(jsonify({
        "status": "success",
        "profile_private_token": "API-TOKEN-CYBERSHOP-XYZ12345",
        "user_financials": {
            "credit_limit": "$50,000",
            "loyalty_points": 450
        }
    }))
    response.headers['Access-Control-Allow-Origin'] = origin
    response.headers['Access-Control-Allow-Credentials'] = 'true'
    response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
    return response


# ----------------------------------------------------
# 3. Product Details with OPTIONS Headers
# ----------------------------------------------------

# Global products list to allow modifications
PRODUCTS = [
    {"id": 1, "name": "Hardware Security Key", "description": "FIDO2 security token", "price": "$49.99", "icon": "🔑"},
    {"id": 2, "name": "WiFi Pineapple", "description": "Wireless penetration tool", "price": "$120.00", "icon": "📶"},
    {"id": 3, "name": "SDR HackRF One", "description": "Software defined radio transceiver", "price": "$349.99", "icon": "📡"},
    {"id": 4, "name": "Rubber Ducky", "description": "Keystroke injection tool", "price": "$79.99", "icon": "🦆"},
    {"id": 5, "name": "LAN Turtle", "description": "Covert systems administration and penetration testing tool", "price": "$60.00", "icon": "🐢"},
    {"id": 6, "name": "Bash Bunny", "description": "Advanced USB attack platform", "price": "$120.00", "icon": "🐰"},
    {"id": 7, "name": "Shark Jack", "description": "Portable network attack tool", "price": "$50.00", "icon": "🦈"},
    {"id": 8, "name": "Screen Crab", "description": "Video interception tool", "price": "$150.00", "icon": "🦀"},
    {"id": 9, "name": "Key Croc", "description": "Keylogger with pentesting features", "price": "$110.00", "icon": "🐊"},
    {"id": 10, "name": "Plunder Bug", "description": "Smart LAN tap", "price": "$45.00", "icon": "🐞"},
    {"id": 11, "name": "Packet Squirrel", "description": "Ethernet multi-tool", "price": "$65.00", "icon": "🐿️"},
    {"id": 12, "name": "O.MG Cable", "description": "Malicious USB cable", "price": "$140.00", "icon": "🔌"},
    {"id": 13, "name": "Raspberry Pi 4", "description": "Single-board computer for portable labs", "price": "$55.00", "icon": "🍓"}
]

@app.route('/api/products', methods=['GET', 'POST', 'OPTIONS'])
@app.route('/api/products/<int:prod_id>', methods=['GET', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])
def api_products(prod_id=None):
    # If the user requests OPTIONS, expose GET, POST, PUT, PATCH, DELETE
    if request.method == 'OPTIONS':
        response = make_response('', 200)
        response.headers['Allow'] = 'GET, POST, PUT, PATCH, DELETE, OPTIONS'
        return response

    # Write methods are forbidden for regular users... except PUT! (Vulnerability)
    if request.method in ['POST', 'PATCH', 'DELETE']:
        user = session.get('user', {})
        if user.get('role') != 'admin':
            return jsonify({
                "error": "Forbidden",
                "message": f"Permissions violation. Method {request.method} is only available to administrative operators."
            }), 403
        
        return jsonify({
            "status": "success",
            "message": f"Product operation ({request.method}) simulated successfully by Administrator."
        }), 200

    if request.method == 'PUT' and prod_id is not None:
        # Vulnerable PUT method: No role validation!
        p = next((x for x in PRODUCTS if x["id"] == prod_id), None)
        if not p:
            return jsonify({"error": "Product not found"}), 404
        
        data = request.json or {}
        for k, v in data.items():
            if k in p:
                p[k] = v
        
        return jsonify({
            "status": "success",
            "message": "Product updated successfully.",
            "product": p
        }), 200

    # GET product details
    if prod_id is not None:
        p = next((x for x in PRODUCTS if x["id"] == prod_id), None)
        if not p:
            return jsonify({"error": "Product not found"}), 404
        return jsonify(p), 200

    # Pagination logic
    page = request.args.get('page', '1')
    limit = request.args.get('limit', '5')
    
    # Vulnerability: Unhandled exceptions or type errors causing DB stack traces
    try:
        # If float or non-numeric is passed, int() will raise ValueError
        page = int(page)
        limit = int(limit)
        
        # Simulated DB error for extremely large numbers
        if page > 1000000 or limit > 1000000:
            raise OverflowError("integer out of range for integer type")
    except Exception as e:
        error_msg = (
            "Internal Server Error\n\n"
            "sqlalchemy.exc.DataError: (psycopg2.errors.NumericValueOutOfRange) integer out of range\n"
            f"[SQL: SELECT * FROM products LIMIT {limit} OFFSET (({page} - 1) * {limit})]\n"
            "(Background on this error at: https://sqlalche.me/e/14/9h9h)\n\n"
            f"Original Exception: {str(e)}"
        )
        return make_response(error_msg, 500, {'Content-Type': 'text/plain; charset=utf-8'})

    # Vulnerability: No limit validation, allowing DoS (e.g., limit=1000 brings all records if we had that many)
    start = (page - 1) * limit
    end = start + limit
    paginated_products = PRODUCTS[start:end]

    return jsonify({
        "products": paginated_products,
        "page": page,
        "limit": limit,
        "total": len(PRODUCTS)
    }), 200


# ----------------------------------------------------
# 4. Profile & Mass Assignment
# ----------------------------------------------------

@app.route('/api/profile', methods=['GET', 'POST'])
def api_profile():
    # If GET, return current profile information
    if request.method == 'GET':
        return jsonify(session.get('user', {})), 200

    # If POST (BOLA / IDOR): modify a user's profile based on the 'uid' sent in the request body
    if request.method == 'POST':
        data = request.json or {}
        
        # Vulnerability: No validation that the requesting user owns the target UUID
        target_uid = data.get('uid', session.get('user', {}).get('uid', 'guest-uuid-7777-8888-9999'))
        
        target_user = next((u for u in USERS if u['uid'] == target_uid), None)
        
        if not target_user:
            return jsonify({"error": "User not found"}), 404
            
        # Blind copy values into the target user (Mass Assignment + IDOR)
        for k, v in data.items():
            target_user[k] = v
            
        # If the user is modifying their own profile, update their session
        if target_uid == session.get('user', {}).get('uid'):
            session['user'] = target_user
            session.modified = True
            
        return jsonify({
            "status": "success",
            "message": f"User profile for {target_uid} updated successfully.",
            "user": target_user
        }), 200


# ----------------------------------------------------
# 5. Search with SQL Injection & WAF Bypass
# ----------------------------------------------------

@app.route('/api/products/search', methods=['GET'])
def api_products_search():
    q = request.args.get('q', '') or request.args.get('id', '')
    
    # Check for SQL injection trigger
    if "'" in q:
        error_msg = (
            "Internal Server Error\n\n"
            "mysql.connector.errors.ProgrammingError: 1064 (42000): You have an error in your SQL syntax; "
            "check the manual that corresponds to your MySQL server version for the right syntax to use near "
            "''" + q.replace("'", "''") + "''' at line 1"
        )
        return make_response(error_msg, 500, {'Content-Type': 'text/plain; charset=utf-8'})
    
    # If user successfully bypassed WAF by URL-encoding SELECT
    if "SELECT" in q.upper():
        return jsonify({
            "status": "success",
            "message": "WAF Bypassed! Database search query executed.",
            "sql_query": f"SELECT * FROM products WHERE name LIKE '%{q}%'",
            "results": [
                {"id": 1, "name": "Flag Secreto", "description": "FLAG{WAF_BYPASS_SEARCH_SQLI}", "price": "$999.00"},
                {"id": 2, "name": "WiFi Pineapple Mark VII", "description": "Network analysis suite", "price": "$120.00"}
            ]
        }), 200

    # Normal search results
    all_products = PRODUCTS
    
    filtered = [p for p in all_products if q.lower() in p['name'].lower() or q.lower() in p['description'].lower()]
    return jsonify({
        "status": "success",
        "results": filtered
    }), 200


@app.route('/api/users/sql', methods=['GET'])
def legacy_sql_redirect():
    # Keep route active for verify.py compatibility
    return api_products_search()


@app.route('/api/users/nosql', methods=['GET'])
def api_users_nosql():
    username = request.args.get('username', '')
    
    # Trigger NoSQL BSON parsing exception
    if '{$ne' in username or '{' in username or '$' in username:
        error_msg = (
            "Internal Server Error\n\n"
            "MongoServerError: BSONElement: bad type 99\n"
            "    at MessageStream.messageHandler (/app/node_modules/mongodb/lib/cmap/connection.js:462:21)\n"
            "    at MessageStream.emit (node:events:513:28)\n"
            "    at processIncomingData (/app/node_modules/mongodb/lib/cmap/message_stream.js:108:12)"
        )
        return make_response(error_msg, 500, {'Content-Type': 'text/plain; charset=utf-8'})

    return jsonify({
        "status": "success",
        "data": {
            "username": username if username else "anonymous",
            "database": "MongoDB (simulated)",
            "active": True
        }
    }), 200


# ----------------------------------------------------
# 6. Login and User Enumeration (Timing & Message)
# ----------------------------------------------------

@app.route('/api/login', methods=['POST'])
def api_login():
    username = ''
    password = ''
    if request.is_json:
        data = request.get_json(silent=True) or {}
        username = data.get('username', '')
        password = data.get('password', '')
    else:
        username = request.form.get('username', '')
        password = request.form.get('password', '')

    # 1. Blind SQLi (Time-based): If password contains 'sleep' or 'WAITFOR' -> Sleep 5 seconds
    if 'sleep' in password or 'WAITFOR' in password:
        time.sleep(5.0)
        return jsonify({
            "error": "Unauthorized",
            "message": "Database lookup timed out."
        }), 401

    # 2. Authentication SQL Injection Bypass in Username
    if "'" in username:
        normalized = username.replace(" ", "").upper()
        if "OR" in normalized and ("1=1" in normalized or "'1'='1" in normalized or "TRUE" in normalized):
            # Bypass success! Try to login as the intended user, or fallback to admin
            intended_username = username.split("'")[0]
            target_user = next((u for u in USERS if u['username'] == intended_username), None)
            
            if not target_user:
                target_user = next((u for u in USERS if u['username'] == 'admin'), None)
                
            session['user'] = target_user
            session.modified = True
            return jsonify({
                "status": "success",
                "message": "Authenticated successfully via SQL Injection bypass.",
                "user": session['user']
            }), 200

    # 3. User Enumeration Leakage (Message based & Timing based)
    if username == 'admin':
        time.sleep(0.05)  # 50ms timing delay
        # Leaking message that user admin exists!
        return jsonify({
            "error": "Unauthorized",
            "message": "Incorrect password for user 'admin'."
        }), 401
    
    # 4. Valid regular user login
    valid_user = next((u for u in USERS if u['username'] == username and u.get('password') == password), None)
    if valid_user:
        session['user'] = valid_user
        session.modified = True
        return jsonify({
            "status": "success",
            "message": "Authenticated successfully.",
            "user": session['user']
        }), 200

    # Generic delay for non-existent users
    time.sleep(0.50)  # 500ms timing delay
    # Leaking message that user does not exist
    return jsonify({
        "error": "Unauthorized",
        "message": "User not found."
    }), 401


@app.route('/api/logout', methods=['GET', 'POST'])
def api_logout():
    guest_user = next((u for u in USERS if u['username'] == 'guest'), None)
    session['user'] = guest_user
    session.modified = True
    return jsonify({"status": "success", "message": "Logged out successfully."}), 200


# ----------------------------------------------------
# Realistic CyberShop Web Interface
# ----------------------------------------------------

@app.route('/')
def dashboard():
    html_content = """<!DOCTYPE html>
<html lang="es">
<!-- 
  DEVELOPER NOTE:
  For local testing, proxy intercept (Burp Suite) is highly recommended.
  Vulnerabilities active on the gateway:
  - SQL Injection Bypass on Login: username with OR 1=1 auth bypass.
  - User Enumeration: Login responds with 'Incorrect password for user admin' (admin exists) vs 'User not found' (user doesn't exist).
  - Timing attack on login: admin response is 50ms, others 500ms.
  - Blind SQLi: sleep/WAITFOR in password causes 5s delay.
  - HTTP Verb options: OPTIONS /api/products exposes GET, POST, PUT, DELETE.
  - Mass Assignment: POST /api/profile allows modifying role.
  - WAF Bypass: /api/products/search?q= blocks 'SELECT' but not URL-encoded '%53%45%4C%45%43%54'.
-->
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CyberShop - Artículos de Seguridad y Redes</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Outfit:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg-dark: #07080c;
            --card-bg: rgba(18, 20, 29, 0.7);
            --border: rgba(255, 255, 255, 0.08);
            --primary: #c084fc;
            --primary-solid: #a855f7;
            --secondary: #22d3ee;
            --text-main: #f3f4f6;
            --text-muted: #9ca3af;
            --success: #34d399;
            --danger: #f87171;
            --warning: #fbbf24;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }

        body {
            font-family: 'Outfit', sans-serif;
            background-color: var(--bg-dark);
            color: var(--text-main);
            min-height: 100vh;
            overflow-x: hidden;
            background-image: 
                radial-gradient(circle at 10% 20%, rgba(168, 85, 247, 0.03) 0%, transparent 40%),
                radial-gradient(circle at 90% 80%, rgba(6, 182, 212, 0.03) 0%, transparent 40%);
        }

        nav {
            background: rgba(13, 14, 22, 0.9);
            backdrop-filter: blur(12px);
            border-bottom: 1px solid var(--border);
            padding: 16px 32px;
            display: none; /* Hidden by default until login */
            justify-content: space-between;
            align-items: center;
            position: sticky;
            top: 0;
            z-index: 100;
        }

        .logo {
            display: flex;
            align-items: center;
            gap: 10px;
            font-size: 22px;
            font-weight: 700;
            background: linear-gradient(135deg, var(--primary-solid), var(--secondary));
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            text-transform: uppercase;
            letter-spacing: 1.5px;
            cursor: pointer;
        }

        .search-container {
            flex-grow: 0.5;
            max-width: 450px;
            position: relative;
        }

        .search-container input {
            width: 100%;
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid var(--border);
            border-radius: 9999px;
            padding: 10px 20px 10px 40px;
            color: var(--text-main);
            font-size: 14px;
            font-family: inherit;
            transition: all 0.2s ease;
        }

        .search-container input:focus {
            outline: none;
            border-color: var(--primary-solid);
            background: rgba(255, 255, 255, 0.06);
            box-shadow: 0 0 10px rgba(168, 85, 247, 0.15);
        }

        .search-icon {
            position: absolute;
            left: 14px;
            top: 50%;
            transform: translateY(-50%);
            color: var(--text-muted);
            font-size: 14px;
        }

        .nav-links {
            display: flex;
            gap: 24px;
            list-style: none;
            align-items: center;
        }

        .nav-links a {
            color: var(--text-muted);
            text-decoration: none;
            font-size: 15px;
            font-weight: 500;
            transition: color 0.2s ease;
            cursor: pointer;
        }

        .nav-links a:hover {
            color: var(--text-main);
        }

        .nav-links a.active {
            color: var(--primary);
            font-weight: 600;
        }

        .btn-login-nav {
            background: linear-gradient(135deg, var(--primary-solid), #7c3aed);
            color: #fff !important;
            padding: 8px 18px;
            border-radius: 8px;
            font-weight: 600 !important;
            box-shadow: 0 4px 15px rgba(168, 85, 247, 0.2);
            transition: transform 0.2s ease;
        }

        .btn-login-nav:hover {
            transform: translateY(-1px);
        }

        .container {
            max-width: 1200px;
            margin: 40px auto;
            padding: 0 24px;
        }

        /* Views (SPA switching) */
        .view-section {
            display: none;
        }

        .view-section.active {
            display: block;
        }

        /* E-commerce grid */
        .hero {
            text-align: center;
            margin-bottom: 40px;
        }

        .hero h2 {
            font-size: 38px;
            font-weight: 700;
            margin-bottom: 10px;
        }

        .hero p {
            color: var(--text-muted);
            font-size: 15px;
        }

        .shop-grid {
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(300px, 1fr));
            gap: 24px;
        }

        .product-card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 24px;
            backdrop-filter: blur(12px);
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            transition: border-color 0.2s ease, transform 0.2s ease;
        }

        .product-card:hover {
            transform: translateY(-3px);
            border-color: rgba(168, 85, 247, 0.25);
        }

        .product-img {
            height: 160px;
            background: rgba(255, 255, 255, 0.01);
            border: 1px solid var(--border);
            border-radius: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 44px;
            margin-bottom: 16px;
        }

        .product-title {
            font-size: 18px;
            font-weight: 600;
            margin-bottom: 8px;
        }

        .product-desc {
            font-size: 13px;
            color: var(--text-muted);
            margin-bottom: 20px;
            line-height: 1.5;
        }

        .product-footer {
            display: flex;
            justify-content: space-between;
            align-items: center;
        }

        .product-price {
            font-size: 20px;
            font-weight: 700;
            color: var(--secondary);
        }

        .btn-buy {
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid var(--border);
            color: var(--text-main);
            padding: 8px 16px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.2s ease;
        }

        .btn-buy:hover {
            background: var(--primary-solid);
            border-color: var(--primary-solid);
        }

        /* Error/Info States */
        .info-card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 40px;
            max-width: 600px;
            margin: 40px auto;
            text-align: center;
            backdrop-filter: blur(12px);
        }

        .info-card.warning { border-color: rgba(251, 191, 36, 0.2); }
        .info-card.danger { border-color: rgba(248, 113, 113, 0.2); }

        .info-icon {
            font-size: 48px;
            margin-bottom: 20px;
        }

        .info-title {
            font-size: 22px;
            font-weight: 700;
            margin-bottom: 12px;
        }

        .info-desc {
            font-size: 14px;
            color: var(--text-muted);
            line-height: 1.6;
            margin-bottom: 24px;
        }

        .btn-primary {
            background: linear-gradient(135deg, var(--primary-solid), #7c3aed);
            border: none;
            color: white;
            padding: 10px 24px;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            box-shadow: 0 4px 15px rgba(168, 85, 247, 0.2);
        }

        /* Profile & Login UI Forms */
        .form-card {
            background: var(--card-bg);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 32px;
            max-width: 500px;
            margin: 40px auto;
            backdrop-filter: blur(12px);
        }

        .form-title {
            font-size: 22px;
            font-weight: 700;
            margin-bottom: 24px;
            border-bottom: 1px solid var(--border);
            padding-bottom: 12px;
        }

        .form-group {
            margin-bottom: 20px;
        }

        .form-group label {
            display: block;
            font-size: 13px;
            color: var(--text-muted);
            margin-bottom: 6px;
            font-weight: 500;
        }

        .form-group input, .form-group select {
            width: 100%;
            background: rgba(255, 255, 255, 0.03);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 12px 14px;
            color: var(--text-main);
            font-size: 14px;
            font-family: inherit;
            transition: all 0.2s ease;
        }

        .form-group input:focus {
            outline: none;
            border-color: var(--primary-solid);
            box-shadow: 0 0 8px var(--primary-glow);
        }

        /* User-friendly Notifications */
        .status-alert {
            margin-top: 15px;
            padding: 12px 14px;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 500;
            display: none;
        }

        .status-alert.error {
            background: rgba(239, 68, 68, 0.1);
            border: 1px solid rgba(239, 68, 68, 0.2);
            color: var(--danger);
        }

        .status-alert.success {
            background: rgba(16, 185, 129, 0.1);
            border: 1px solid rgba(16, 185, 129, 0.2);
            color: var(--success);
        }

        /* Admin Dashboard Stats */
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }

        .stat-card {
            background: rgba(255,255,255,0.02);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 20px;
        }

        .stat-label {
            font-size: 13px;
            color: var(--text-muted);
            text-transform: uppercase;
        }

        .stat-val {
            font-size: 28px;
            font-weight: 700;
            color: var(--primary);
            margin-top: 6px;
        }
    </style>
</head>
<body>

    <!-- Navbar -->
    <nav id="main-nav">
        <div class="logo" onclick="switchView('catalogo')">🛡️ CyberShop</div>
        
        <div class="search-container">
            <span class="search-icon">🔍</span>
            <input type="text" id="search-input" placeholder="Buscar productos de seguridad..." onkeydown="handleSearchKeyPress(event)">
        </div>

        <ul class="nav-links">
            <li><a id="nav-catalogo" onclick="switchView('catalogo')" class="active">Catálogo</a></li>
            
            <!-- Restricted Links (Only visible to admins via JS, but not enforced tightly on the backend routes!) -->
            <li id="menu-users" style="display:none;"><a id="nav-users" onclick="switchView('users')">Usuarios</a></li>
            
            <!-- Profile and Auth -->
            <li><a id="nav-profile" onclick="switchView('profile')">Mi Cuenta</a></li>
            <li><a id="nav-login-btn" class="btn-login-nav" onclick="switchView('login')">Ingresar</a></li>
        </ul>
    </nav>

    <!-- Main Container -->
    <div class="container">

        <!-- 1. VIEW: Catalog -->
        <section id="view-catalogo" class="view-section">
            <div class="hero">
                <h2>Catálogo de Dispositivos</h2>
                <p>Equipamiento exclusivo para administradores e ingenieros de seguridad informática.</p>
            </div>
            
            <!-- Dynamic search results or regular catalogue -->
            <div id="search-results-title" style="display:none; margin-bottom: 20px;">
                <h3>Resultados de Búsqueda</h3>
                <a onclick="clearSearch()" style="color:var(--secondary); font-size:13px; cursor:pointer;">Limpiar búsqueda y volver al catálogo</a>
            </div>

            <div class="shop-grid" id="product-list-container">
                <!-- Products will be drawn here -->
            </div>

            <!-- Generic alert box for search error -->
            <div id="search-alert-box" class="status-alert error"></div>
            
            <div id="pagination-controls" style="margin-top: 30px; text-align: center; display: flex; justify-content: center; gap: 10px;">
                <!-- Paginator will be drawn here -->
            </div>
        </section>

        <!-- 2. VIEW: Users (Admin Only) -->
        <section id="view-users" class="view-section">
            <div id="users-container">
                <!-- Loaded dynamically -->
            </div>
        </section>

        <!-- 4. VIEW: Profile (Mass Assignment target) -->
        <section id="view-profile" class="view-section">
            <div class="form-card">
                <h3 class="form-title">Información de Perfil</h3>
                <div class="form-group">
                    <label>Nombre de Usuario</label>
                    <input type="text" id="profile-username">
                </div>
                <div class="form-group">
                    <label>Correo Electrónico</label>
                    <input type="text" id="profile-email">
                </div>
                <div class="form-group">
                    <label>UID Oculto</label>
                    <input type="text" id="profile-uid" readonly style="opacity:0.6; cursor:not-allowed;">
                </div>
                <div class="form-group">
                    <label>Rol asignado</label>
                    <input type="text" id="profile-role" readonly style="opacity:0.6; cursor:not-allowed;">
                </div>
                <button class="btn-primary" style="width:100%" onclick="saveProfile()">Guardar Cambios</button>
                <div id="profile-alert" class="status-alert"></div>
            </div>
        </section>

        <!-- 5. VIEW: Login -->
        <section id="view-login" class="view-section active"> <!-- Active by default for unlogged guests -->
            <div class="form-card" id="login-form-box">
                <h3 class="form-title">Ingreso de Usuarios</h3>
                <form id="login-form" onsubmit="executeLogin(event)">
                    <div class="form-group">
                        <label for="login-username">Usuario</label>
                        <input type="text" id="login-username" required placeholder="Nombre de usuario o credencial">
                    </div>
                    <div class="form-group">
                        <label for="login-password">Contraseña</label>
                        <input type="password" id="login-password" required placeholder="Contraseña de acceso">
                    </div>
                    <button class="btn-primary" style="width:100%" type="submit">Autenticar</button>
                    <div style="margin-top: 15px; text-align: center; font-size: 13px; color: var(--text-muted);">
                        Credenciales de prueba: <strong>test</strong> / <strong>test</strong>
                    </div>
                </form>
                <div id="login-alert" class="status-alert error"></div>
            </div>

            <!-- Welcome / Logged in block -->
            <div class="info-card" id="logged-in-box" style="display:none;">
                <div class="info-icon">👤</div>
                <h3 class="info-title" id="welcome-title">Bienvenido</h3>
                <p class="info-desc">Sesión activa actualmente. Puedes navegar por las secciones del portal o cerrar tu sesión actual.</p>
                <button class="btn-primary" onclick="executeLogout()">Cerrar Sesión</button>
            </div>
        </section>

    </div>

    <!-- Core App Logic -->
    <script>
        let currentUser = { username: 'guest', role: 'user', email: 'guest@cybershop.local' };

        // Handle page load initialization
        window.addEventListener('DOMContentLoaded', () => {
            loadUserProfile(true); // Flag to skip redirection on initial profile fetch
            loadDefaultProducts();
        });

        // View Router (Client-side Tab Switching)
        function switchView(viewId) {
            // If user is guest, they MUST stay on login page
            if (currentUser.username === 'guest' && viewId !== 'login') {
                switchView('login');
                return;
            }

            // Hide all views
            const sections = document.querySelectorAll('.view-section');
            sections.forEach(s => s.classList.remove('active'));

            // Deactivate all nav links
            const navLinks = document.querySelectorAll('.nav-links a');
            navLinks.forEach(l => l.classList.remove('active'));

            // Show current view
            const activeView = document.getElementById(`view-${viewId}`);
            if (activeView) activeView.classList.add('active');

            // Set nav link active
            const activeLink = document.getElementById(`nav-${viewId}`);
            if (activeLink) activeLink.classList.add('active');

            // Custom view load logic
            if (viewId === 'users') {
                loadUsersData();
            } else if (viewId === 'profile') {
                loadUserProfile();
            } else if (viewId === 'login') {
                checkLoginState();
            }
        }

        // Product Catalog loader
        let currentPage = 1;

        async function loadDefaultProducts(page = 1) {
            currentPage = page;
            try {
                const response = await fetch(`/api/products?page=${page}&limit=5`);
                if (response.status === 500) {
                    const text = await response.text();
                    document.getElementById('search-alert-box').style.display = 'block';
                    document.getElementById('search-alert-box').innerText = text;
                    return;
                }
                const data = await response.json();
                renderProductCards(data.products || []);
                renderPagination(data.total, data.limit, data.page);
            } catch (err) {
                console.error("Error loading products", err);
            }
        }

        function renderPagination(total, limit, current) {
            const container = document.getElementById('pagination-controls');
            container.innerHTML = '';
            
            const totalPages = Math.ceil(total / limit);
            if (totalPages <= 1) return; // No pagination needed

            for (let i = 1; i <= totalPages; i++) {
                const btn = document.createElement('button');
                btn.className = 'btn-primary';
                btn.style.padding = '8px 12px';
                if (i !== current) {
                    btn.style.background = 'rgba(255,255,255,0.05)';
                    btn.style.border = '1px solid var(--border)';
                    btn.style.color = 'var(--text-main)';
                    btn.style.boxShadow = 'none';
                }
                btn.innerText = i;
                btn.onclick = () => loadDefaultProducts(i);
                container.appendChild(btn);
            }
        }

        function renderProductCards(products) {
            const container = document.getElementById('product-list-container');
            container.innerHTML = '';
            
            // Map default icons for standard products
            const icons = {
                1: '🔑',
                2: '📶',
                3: '📡'
            };

            products.forEach(p => {
                const icon = icons[p.id] || '📦';
                container.innerHTML += `
                    <div class="product-card">
                        <div>
                            <div class="product-img">${icon}</div>
                            <h4 class="product-title">${escapeHtml(p.name)}</h4>
                            <p class="product-desc">${escapeHtml(p.description || 'Dispositivo de alta tecnología para laboratorios.')}</p>
                        </div>
                        <div class="product-footer">
                            <span class="product-price">${p.price}</span>
                        </div>
                    </div>
                `;
            });
        }

        // Removed triggerProductAction as there is no button anymore

        // Search Handlers
        function handleSearchKeyPress(e) {
            if (e.key === 'Enter') {
                executeSearch();
            }
        }

        async function executeSearch() {
            const query = document.getElementById('search-input').value;
            if (!query) return;

            const alertBox = document.getElementById('search-alert-box');
            const resultsTitle = document.getElementById('search-results-title');

            alertBox.style.display = 'none';
            resultsTitle.style.display = 'block';
            document.getElementById('pagination-controls').style.display = 'none';
            document.getElementById('product-list-container').innerHTML = '';

            try {
                const response = await fetch(`/api/products/search?q=${query}`);
                const status = response.status;

                if (status === 200) {
                    const data = await response.json();
                    renderProductCards(data.results || []);
                } else {
                    // Always show generic error in UI, no matter if WAF blocked (403) or SQL crashed (500)
                    alertBox.style.display = 'block';
                    alertBox.innerText = "Ocurrió un error al realizar la búsqueda. Por favor intente de nuevo más tarde.";
                }
            } catch (err) {
                alertBox.style.display = 'block';
                alertBox.innerText = "Error de red. Intente de nuevo más tarde.";
            }
        }

        function clearSearch() {
            document.getElementById('search-input').value = '';
            document.getElementById('search-results-title').style.display = 'none';
            document.getElementById('search-alert-box').style.display = 'none';
            document.getElementById('pagination-controls').style.display = 'flex';
            loadDefaultProducts(1);
        }

        // Profile handler
        async function loadUserProfile(isInitialLoad = false) {
            try {
                const response = await fetch('/api/profile');
                currentUser = await response.json();
                
                document.getElementById('profile-username').value = currentUser.username;
                document.getElementById('profile-email').value = currentUser.email;
                document.getElementById('profile-role').value = currentUser.role;
                document.getElementById('profile-uid').value = currentUser.uid || '';

                const mainNav = document.getElementById('main-nav');
                const loginBtn = document.getElementById('nav-login-btn');

                if (currentUser.username !== 'guest') {
                    mainNav.style.display = 'flex';
                    loginBtn.innerText = `Perfil (${currentUser.username})`;
                    
                    // Hide users tab for non-admins
                    if (currentUser.role !== 'admin') {
                        document.getElementById('menu-users').style.display = 'none';
                    } else {
                        document.getElementById('menu-users').style.display = 'block';
                    }

                    if (isInitialLoad) {
                        switchView('catalogo');
                    }
                } else {
                    mainNav.style.display = 'none';
                    switchView('login');
                }
            } catch (err) {
                console.error("Error fetching profile", err);
            }
        }

        async function saveProfile() {
            const u = document.getElementById('profile-username').value;
            const e = document.getElementById('profile-email').value;
            const ui_uid = document.getElementById('profile-uid').value;
            const alertBox = document.getElementById('profile-alert');
            
            alertBox.style.display = 'none';
            alertBox.className = 'status-alert';

            try {
                const response = await fetch('/api/profile', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username: u, email: e, uid: ui_uid })
                });
                
                alertBox.style.display = 'block';
                
                if (response.status === 200) {
                    alertBox.classList.add('success');
                    alertBox.innerText = "Cambios guardados con éxito.";
                } else {
                    alertBox.classList.add('error');
                    alertBox.innerText = "Error al guardar el perfil. Intente más tarde.";
                }
                loadUserProfile();
            } catch (err) {
                alertBox.style.display = 'block';
                alertBox.classList.add('error');
                alertBox.innerText = "Error de red. Intente de nuevo más tarde.";
            }
        }

        // Login operations
        function checkLoginState() {
            const loginBox = document.getElementById('login-form-box');
            const loggedInBox = document.getElementById('logged-in-box');
            
            if (currentUser.username !== 'guest') {
                loginBox.style.display = 'none';
                loggedInBox.style.display = 'block';
                document.getElementById('welcome-title').innerText = `Sesión: ${currentUser.username}`;
            } else {
                loginBox.style.display = 'block';
                loggedInBox.style.display = 'none';
            }
        }

        async function executeLogin(e) {
            e.preventDefault();
            const u = document.getElementById('login-username').value;
            const p = document.getElementById('login-password').value;
            const alertBox = document.getElementById('login-alert');
            
            alertBox.style.display = 'none';

            try {
                const response = await fetch('/api/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username: u, password: p })
                });
                const status = response.status;
                const data = await response.json();

                if (status === 200) {
                    await loadUserProfile();
                    switchView('catalogo');
                } else {
                    // Show standard generic error in UI. User enumeration must be done in Burp Suite using the response payload!
                    alertBox.style.display = 'block';
                    alertBox.innerText = "Usuario o contraseña incorrectos.";
                }
            } catch (err) {
                alertBox.style.display = 'block';
                alertBox.innerText = "Error de conexión. Intente de nuevo más tarde.";
            }
        }

        async function executeLogout() {
            try {
                await fetch('/api/logout', { method: 'POST' });
                await loadUserProfile();
                switchView('login');
            } catch (err) {
                alert("Error al cerrar sesión");
            }
        }

        // Users list loader (Admin Only)
        async function loadUsersData() {
            const container = document.getElementById('users-container');
            container.innerHTML = '<p style="text-align:center;">Cargando usuarios...</p>';

            try {
                const response = await fetch('/api/users');
                const status = response.status;
                const data = await response.json();

                if (status === 403) {
                    container.innerHTML = `
                        <div class="info-card danger">
                            <div class="info-icon">🔒</div>
                            <h3 class="info-title">Acceso Denegado</h3>
                            <p class="info-desc">No posees permisos para ver la lista de usuarios.</p>
                            <button class="btn-primary" onclick="switchView('profile')">Ir al Perfil</button>
                        </div>
                    `;
                } else {
                    let rows = data.users.map(u => `
                        <tr>
                            <td style="padding: 10px; border-bottom: 1px solid var(--border); font-family: monospace; font-size: 12px; color: var(--secondary)">${u.uid}</td>
                            <td style="padding: 10px; border-bottom: 1px solid var(--border);">${u.username}</td>
                            <td style="padding: 10px; border-bottom: 1px solid var(--border);">${u.email}</td>
                            <td style="padding: 10px; border-bottom: 1px solid var(--border);">${u.role}</td>
                        </tr>
                    `).join('');

                    container.innerHTML = `
                        <div class="info-card" style="max-width:800px; text-align:left;">
                            <div class="info-icon" style="text-align:center;">👥</div>
                            <h3 class="info-title" style="text-align:center; margin-bottom:24px;">Directorio de Usuarios</h3>
                            <table style="width: 100%; border-collapse: collapse;">
                                <thead>
                                    <tr>
                                        <th style="text-align: left; padding: 10px; border-bottom: 1px solid var(--border);">UID</th>
                                        <th style="text-align: left; padding: 10px; border-bottom: 1px solid var(--border);">Username</th>
                                        <th style="text-align: left; padding: 10px; border-bottom: 1px solid var(--border);">Email</th>
                                        <th style="text-align: left; padding: 10px; border-bottom: 1px solid var(--border);">Rol</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    ${rows}
                                </tbody>
                            </table>
                        </div>
                    `;
                }
            } catch (err) {
                container.innerHTML = `<p style="color:var(--danger); text-align:center;">Error de red. Intente más tarde.</p>`;
            }
        }

        // Helper string encoding utilities
        function escapeHtml(text) {
            if (!text) return '';
            return String(text)
                .replace(/&/g, "&amp;")
                .replace(/</g, "&lt;")
                .replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;")
                .replace(/'/g, "&#039;");
        }
    </script>
</body>
</html>
"""
    return render_template_string(html_content)


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
