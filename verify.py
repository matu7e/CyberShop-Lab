import urllib.request
import urllib.parse
import urllib.error
import time
import sys
import json

BASE_URL = "http://localhost:5000"

def run_test(name, path, method="GET", headers=None, body=None, expect_status=200, expect_body_contains=None, expect_headers=None):
    if headers is None:
        headers = {}
    
    url = f"{BASE_URL}{path}"
    data = body.encode('utf-8') if body else None
    
    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    
    start_time = time.time()
    try:
        with urllib.request.urlopen(req) as resp:
            resp_body = resp.read().decode('utf-8', errors='ignore')
            resp_headers = {k.lower(): v for k, v in resp.info().items()}
            resp_status = resp.status
    except urllib.error.HTTPError as e:
        resp_body = e.read().decode('utf-8', errors='ignore')
        resp_headers = {k.lower(): v for k, v in e.info().items()}
        resp_status = e.code
    except Exception as e:
        print(f"[-] {name} failed with exception: {e}")
        return False
    
    duration = time.time() - start_time
    duration_ms = round(duration * 1000)

    # Check status
    if resp_status != expect_status:
        print(f"[-] {name} failed: Expected status {expect_status}, got {resp_status}")
        return False
    
    # Check body contains
    if expect_body_contains and expect_body_contains not in resp_body:
        print(f"[-] {name} failed: Expected body to contain '{expect_body_contains}', got:\n{resp_body[:300]}")
        return False
        
    # Check headers
    if expect_headers:
        for k, v in expect_headers.items():
            k_lower = k.lower()
            if k_lower not in resp_headers:
                print(f"[-] {name} failed: Expected header '{k}' missing")
                return False
            # Fix: Compare lowercase values for case-insensitive verification
            if v and resp_headers[k_lower].lower() != v.lower():
                print(f"[-] {name} failed: Expected header '{k}' to be '{v}', got '{resp_headers[k_lower]}'")
                return False
                
    print(f"[+] {name} PASSED in {duration_ms}ms (Status: {resp_status})")
    return duration_ms

if __name__ == "__main__":
    print("=== STARTING PENTEST LAB VERIFICATION ===\n")
    time.sleep(1) # wait a moment to make sure server is ready
    
    tests_passed = True
    
    # 1. HTTP Status & Methods
    tests_passed &= bool(run_test("1.1 Admin Forbidden", "/api/admin", expect_status=403))
    tests_passed &= bool(run_test("1.2 Billing Payment Required", "/api/billing", expect_status=402))
    
    tests_passed &= bool(run_test(
        "1.3 OPTIONS Health check", 
        "/api/health", 
        method="OPTIONS", 
        expect_status=200,
        expect_headers={"Allow": "GET, POST, OPTIONS, PUT"}
    ))
    
    tests_passed &= bool(run_test("1.4 TRACE Health check Not Implemented", "/api/health", method="TRACE", expect_status=501))
    tests_passed &= bool(run_test("1.5 HACK Health check Not Implemented", "/api/health", method="HACK", expect_status=501))

    # 2. Cabeceras y CORS
    tests_passed &= bool(run_test(
        "2.1 CORS Test Reflection", 
        "/api/cors-test", 
        headers={"Origin": "http://evil-attacker.com"},
        expect_status=200,
        expect_headers={"Access-Control-Allow-Origin": "http://evil-attacker.com"}
    ))
    
    tests_passed &= bool(run_test(
        "2.2 Server Fingerprinting headers",
        "/api/health",
        expect_status=200,
        expect_headers={"X-Powered-By": "PHP/5.4.0", "Server": "Apache/2.2.14"}
    ))

    # 3. SQL vs NoSQL Errors
    tests_passed &= bool(run_test(
        "3.1 SQL Injection syntax error leakage",
        "/api/users/sql?id=1'",
        expect_status=500,
        expect_body_contains="You have an error in your SQL syntax"
    ))
    
    tests_passed &= bool(run_test(
        "3.2 NoSQL Injection syntax error leakage",
        "/api/users/nosql?username=admin%7B%24ne",
        expect_status=500,
        expect_body_contains="MongoServerError: BSONElement: bad type"
    ))

    # 4. Inferencias por Tiempo (Time-based)
    print("\n--- Testing Login Timing Inferences (Enumeration & Blind SQLi) ---")
    
    # Test admin timing (expect ~50ms)
    t_admin = run_test(
        "4.1 Login Admin Timing (~50ms)",
        "/api/login",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "admin", "password": "password"}),
        expect_status=401
    )
    
    # Test generic user timing (expect ~500ms)
    t_other = run_test(
        "4.2 Login Other User Timing (~500ms)",
        "/api/login",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "otheruser", "password": "password"}),
        expect_status=401
    )
    
    # Test Blind SQLi timing (expect ~5000ms)
    t_sqli = run_test(
        "4.3 Login Blind SQLi timing (~5000ms)",
        "/api/login",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": "admin", "password": "sleep"}),
        expect_status=401
    )
    
    if t_admin and t_other and t_sqli:
        if t_admin < 150 and (400 <= t_other <= 700) and t_sqli >= 4800:
            print("[+] Timing validation matches specifications!")
        else:
            print(f"[-] Timing values are outside expected ranges (admin: {t_admin}ms, other: {t_other}ms, sqli: {t_sqli}ms)")
            tests_passed = False
    else:
        tests_passed = False

    # 5. WAF
    print("\n--- Testing WAF Simulation ---")
    tests_passed &= bool(run_test(
        "5.1 WAF SELECT Block",
        "/api/users/sql?id=SELECT",
        expect_status=403,
        expect_headers={"X-WAF-Blocked": "true", "Server": "cloudflare"}
    ))
    
    # Test raw unencoded script tag in query string (or body if urllib URL-encodes it automatically)
    # Let's try sending literal <script> in query path. If urllib fails or auto-encodes, we test via POST body
    try:
        tests_passed &= bool(run_test(
            "5.2 WAF script Block",
            "/api/users/sql?id=<script>",
            expect_status=403,
            expect_headers={"X-WAF-Blocked": "true", "Server": "cloudflare"}
        ))
    except Exception as ex:
        print(f"[!] Warning: GET request with literal '<script>' failed in urllib. Trying POST body instead.")
        tests_passed &= bool(run_test(
            "5.2 WAF script Block (POST body)",
            "/api/users/sql",
            method="POST",
            body="<script>",
            expect_status=403,
            expect_headers={"X-WAF-Blocked": "true", "Server": "cloudflare"}
        ))
    
    tests_passed &= bool(run_test(
        "5.3 WAF sqlmap UA Block",
        "/api/health",
        headers={"User-Agent": "sqlmap/1.7.2#stable"},
        expect_status=403,
        expect_headers={"X-WAF-Blocked": "true", "Server": "cloudflare"}
    ))

    # 6. WAF Bypass (URL encoded SELECT -> %53%45%4C%45%43%54)
    # The WAF middleware gets raw query string with %53%45%4C%45%43%54 which doesn't match 'SELECT'
    # The route gets the decoded query parameter 'SELECT' and triggers the bypass success route (200 OK)
    tests_passed &= bool(run_test(
        "6.1 WAF Bypass URL-encoded SELECT",
        "/api/users/sql?id=%53%45%4C%45%43%54",
        expect_status=200,
        expect_body_contains="WAF Bypassed!"
    ))

    print("\n=== VERIFICATION RESULTS ===")
    if tests_passed:
        print("[+++] ALL TESTS PASSED SUCCESSFULLY! The environment works exactly as specified.")
        sys.exit(0)
    else:
        print("[---] SOME TESTS FAILED. Please inspect output above.")
        sys.exit(1)
