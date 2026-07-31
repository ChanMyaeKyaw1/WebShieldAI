import requests
from mitmproxy import http

# URL of your local Django engine
DJANGO_CHECK_URL = "http://127.0.0.1:8000/check-url/"

def request(flow: http.HTTPFlow) -> None:
    target_url = flow.request.pretty_url

    # Ignore local traffic to prevent infinite loops with Django
    if "127.0.0.1" in target_url or "localhost" in target_url:
        return

    try:
        # Query Django's check_url endpoint
        res = requests.get(DJANGO_CHECK_URL, params={'url': target_url}, timeout=0.5)
        data = res.json()

        # If Django returns BLOCK, hijack the request and return a blocked HTML page
        if data.get("status") == "BLOCK":
            blocked_html = f"""
            <!DOCTYPE html>
            <html>
            <head>
                <title>Access Blocked - WebShield AI</title>
                <style>
                    body {{ font-family: -apple-system, sans-serif; text-align: center; padding: 100px; background: #f8d7da; color: #721c24; }}
                    h1 {{ font-size: 48px; margin-bottom: 10px; }}
                    p {{ font-size: 20px; }}
                    .box {{ background: white; padding: 30px; border-radius: 12px; display: inline-block; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }}
                </style>
            </head>
            <body>
                <div class="box">
                    <h1>🛡️ WebShield AI Protection</h1>
                    <h2>Access to this website was blocked!</h2>
                    <p><strong>URL:</strong> {target_url}</p>
                    <p>{data.get('message', 'This URL was flagged as malicious.')}</p>
                </div>
            </body>
            </html>
            """
            flow.response = http.Response.make(
                403,  # Forbidden status code
                blocked_html.encode('utf-8'),
                {"Content-Type": "text/html"}
            )
    except Exception as e:
        # Fallback: keep browsing active if local server is busy
        pass
