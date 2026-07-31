import os
import joblib
from urllib.parse import urlparse

from django.http import JsonResponse
from django.shortcuts import render, redirect
from django.views.decorators.csrf import csrf_exempt

from .models import BlacklistedURL, WhitelistURL, ScanLog, ProtectionSetting
from .utils import extract_url_features

from django.http import JsonResponse


# Allow the Admin or User to export their security logs as a CSV or JSON file directly from the dashboard for auditing.

import csv
from django.http import HttpResponse
from .models import ScanLog

# -------------------------------------------------------------------
# AI Model Initialization
# -------------------------------------------------------------------
MODEL_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'malicious_url_model.pkl')

try:
    ai_model = joblib.load(MODEL_PATH)
    print("✅ AI Model loaded successfully!")
except Exception as e:
    print(f"⚠️ Error loading AI model: {e}")
    ai_model = None


# -------------------------------------------------------------------
# 1. Protection Toggle (Extension & Popup API)
# -------------------------------------------------------------------
@csrf_exempt
def toggle_protection(request):
    """API endpoint to toggle shield protection ON or OFF per device."""
    if request.method == "POST":
        device_id = request.GET.get('device_id') or request.POST.get('device_id', 'global')

        setting, _ = ProtectionSetting.objects.get_or_create(device_id=device_id)
        setting.is_active = not setting.is_active
        setting.save()

        # If toggling global setting, synchronize all device rows
        if device_id == "global":
            ProtectionSetting.objects.all().update(is_active=setting.is_active)

        return JsonResponse({
            "status": "SUCCESS",
            "is_active": setting.is_active,
            "device_id": device_id,
            "message": "Protection Enabled" if setting.is_active else "Protection Disabled"
        })
    return JsonResponse({"status": "ERROR", "message": "Invalid request method"}, status=400)


# -------------------------------------------------------------------
# 2. Main Inspection Endpoint (Extension background.js)
# -------------------------------------------------------------------
def check_url(request):
    target_url = request.GET.get('url', '').strip()
    device_id = request.GET.get('device_id', 'default_device').strip()

    if not target_url:
        return JsonResponse({"status": "ERROR", "message": "No URL provided"}, status=400)

    try:
        # TIER 0: CHECK PROTECTION TOGGLE (Device & Global)
        device_setting, _ = ProtectionSetting.objects.get_or_create(device_id=device_id)
        global_setting, _ = ProtectionSetting.objects.get_or_create(device_id="global")

        if not device_setting.is_active or not global_setting.is_active:
            ScanLog.objects.create(
                url=target_url,
                is_blocked=False,
                scan_method="Shield Disabled (Bypassed)",
                device_id=device_id
            )
            return JsonResponse({
                "status": "SAFE",
                "message": "Protection is toggled OFF."
            })

        # Clean URL & extract domain host safely
        parsed_url = urlparse(target_url if target_url.startswith(('http://', 'https://')) else f'http://{target_url}')
        hostname = parsed_url.netloc or parsed_url.path.split('/')[0]
        clean_url = target_url.replace('https://', '').replace('http://', '').strip('/')

        # TIER 0.5: WHITELIST CHECK (Overrides Blacklist & AI)
        is_whitelisted = (
            WhitelistURL.objects.filter(url__icontains=clean_url).exists() or
            WhitelistURL.objects.filter(url__icontains=hostname).exists()
        )

        if is_whitelisted:
            ScanLog.objects.create(
                url=target_url,
                is_blocked=False,
                scan_method="Whitelisted by User",
                device_id=device_id
            )
            return JsonResponse({
                "status": "SAFE",
                "message": "URL is whitelisted by user."
            })

        # TIER 1: DATABASE BLACKLIST LOOKUP
        is_blocked_by_db = (
            BlacklistedURL.objects.filter(url__icontains=clean_url).exists() or
            BlacklistedURL.objects.filter(url__icontains=hostname).exists()
        )

        if is_blocked_by_db:
            ScanLog.objects.create(
                url=target_url,
                is_blocked=True,
                scan_method="Database Blacklist",
                device_id=device_id
            )
            return JsonResponse({
                "status": "BLOCK",
                "message": "This website is flagged as dangerous in our WebShield database!"
            })

        # TIER 2: ML PREDICTIVE ANALYSIS (If model is available)
        if ai_model is not None:
            try:
                features = extract_url_features(target_url)
                prediction = ai_model.predict([features])[0]

                if prediction == 1:  # Assuming 1 == Malicious
                    ScanLog.objects.create(
                        url=target_url,
                        is_blocked=True,
                        scan_method="AI Malicious Detection",
                        device_id=device_id
                    )
                    return JsonResponse({
                        "status": "BLOCK",
                        "message": "AI model detected potential malicious patterns on this domain!"
                    })
            except Exception as ml_err:
                print(f"⚠️ AI Feature Extraction/Inference Error: {ml_err}")

        # Fallback Safe Log
        ScanLog.objects.create(
            url=target_url,
            is_blocked=False,
            scan_method="System Passed",
            device_id=device_id
        )
        return JsonResponse({"status": "SAFE"})

    except Exception as e:
        print(f"❌ Unhandled Server Error in check_url: {e}")
        return JsonResponse({"status": "ERROR", "message": str(e)}, status=500)


# -------------------------------------------------------------------
# 3. Dashboard UI Render
# -------------------------------------------------------------------
def dashboard(request):
    # Lock Check: Ensure user entered correct PIN
    if not request.session.get('dashboard_unlocked', False):
        return redirect('pin_login')

    # --- Existing Dashboard Logic Below ---
    device_id = request.GET.get('device_id', None)
    if device_id:
        logs = ScanLog.objects.filter(device_id=device_id).order_by('-timestamp')
        setting, _ = ProtectionSetting.objects.get_or_create(device_id=device_id)
    else:
        logs = ScanLog.objects.all().order_by('-timestamp')
        setting, _ = ProtectionSetting.objects.get_or_create(device_id="global")

    total_scans = logs.count()
    total_blocked = logs.filter(is_blocked=True).count()
    safe_scans = total_scans - total_blocked

    context = {
        'logs': logs[:15],
        'total_scans': total_scans,
        'total_blocked': total_blocked,
        'safe_scans': safe_scans,
        'protection_active': setting.is_active,
        'device_id': device_id or 'Global Overview',
        'whitelisted_urls': WhitelistURL.objects.all(),
        'blacklisted_urls': BlacklistedURL.objects.all(),
    }
    return render(request, 'core/dashboard.html', context)


# -------------------------------------------------------------------
# 4. Live Sync API Endpoint for Dashboard Auto-Refresh
# -------------------------------------------------------------------
def dashboard_stats_api(request):
    device_id = request.GET.get('device_id', None)

    if device_id:
        logs = ScanLog.objects.filter(device_id=device_id).order_by('-timestamp')
    else:
        logs = ScanLog.objects.all().order_by('-timestamp')

    total_scans = logs.count()
    threats_blocked = logs.filter(is_blocked=True).count()
    safe_scans = total_scans - threats_blocked
    recent = logs[:15]

    logs_data = []
    for log in recent:
        logs_data.append({
            'timestamp': log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            'url': log.url,
            'is_blocked': log.is_blocked,
            'scan_method': log.scan_method,
            'device_id': log.device_id,
        })

    return JsonResponse({
        'total_scans': total_scans,
        'threats_blocked': threats_blocked,  # 👈 Fixed key name here
        'safe_scans': safe_scans,
        'recent_logs': logs_data
    })

# -------------------------------------------------------------------
# 5. Management Actions (Add/Remove Rules & Temporary Bypass)
# -------------------------------------------------------------------
def add_custom_url(request):
    if request.method == "POST":
        url = request.POST.get("url", "").strip()
        list_type = request.POST.get("type", "whitelist")  # 'whitelist' or 'blacklist'

        if url:
            clean_url = url.replace('https://', '').replace('http://', '').strip('/')
            if list_type == "whitelist":
                WhitelistURL.objects.get_or_create(url=clean_url)
            elif list_type == "blacklist":
                BlacklistedURL.objects.get_or_create(url=clean_url)

    return redirect('dashboard')


def delete_rule(request, rule_type, rule_id):
    if rule_type == "whitelist":
        WhitelistURL.objects.filter(id=rule_id).delete()
    elif rule_type == "blacklist":
        BlacklistedURL.objects.filter(id=rule_id).delete()

    return redirect('dashboard')


def allow_once(request):
    if request.method == "POST":
        url = request.POST.get("url", "").strip()
        if url:
            clean_url = url.replace('https://', '').replace('http://', '').strip('/')
            WhitelistURL.objects.get_or_create(url=clean_url)
            redirect_target = url if url.startswith(('http://', 'https://')) else f'http://{url}'
            return redirect(redirect_target)

    return redirect('dashboard')


# -------------------------------------------------------------------
# 6. Interception Warning Page
# -------------------------------------------------------------------
def blocked_page(request):
    target_url = request.GET.get('url', 'Unknown Website')

    # Retrieve the latest blocked log entry for this URL
    last_log = ScanLog.objects.filter(url=target_url, is_blocked=True).last()

    detection_method = last_log.scan_method if last_log else "Database Blacklist"

    # Default risk scoring based on detection tier
    if "Database" in detection_method:
        risk_score = 98
        risk_level = "CRITICAL THREAT"
        badge_color = "danger"
    elif "AI" in detection_method:
        risk_score = 85
        risk_level = "HIGH RISK (AI DETECTED)"
        badge_color = "warning"
    else:
        risk_score = 75
        risk_level = "SUSPICIOUS DOMAIN"
        badge_color = "secondary"

    context = {
        'url': target_url,
        'reason': detection_method,
        'risk_score': risk_score,
        'risk_level': risk_level,
        'badge_color': badge_color,
    }
    return render(request, 'core/blocked.html', context)


# -------------------------------------------------------------------
# Define your secret PIN (In production, keep this in settings.py or .env)
# -------------------------------------------------------------------

DASHBOARD_PIN = "1234"

def pin_login(request):
    """Render PIN entry form and validate submission."""
    error = None
    if request.method == "POST":
        entered_pin = request.POST.get("pin", "").strip()
        if entered_pin == DASHBOARD_PIN:
            # Set session variable to keep dashboard unlocked
            request.session['dashboard_unlocked'] = True
            return redirect('dashboard')
        else:
            error = "Incorrect PIN. Please try again."

    return render(request, 'core/pin_login.html', {'error': error})

def pin_logout(request):
    """Lock the dashboard by clearing the session."""
    request.session['dashboard_unlocked'] = False
    return redirect('pin_login')


# -------------------------------------------------------------------
# Allow the Admin or User to export their security logs as a CSV or JSON file directly from the dashboard for auditing.
# -------------------------------------------------------------------

def export_scan_logs(request):
    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = 'attachment; filename="webshield_scan_logs.csv"'

    writer = csv.writer(response)
    writer.writerow(['Timestamp', 'Target URL', 'Status', 'Scan Method', 'Device ID'])

    for log in ScanLog.objects.all().order_by('-timestamp'):
        writer.writerow([
            log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            log.url,
            "BLOCKED" if log.is_blocked else "PASSED",
            log.scan_method,
            log.device_id
        ])

    return response
