import os
import joblib
from django.http import JsonResponse
from django.shortcuts import render
from .models import BlacklistedURL, ScanLog
from .utils import extract_url_features  # Import our feature extractor tool

# Get the path to your saved AI model file
MODEL_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'malicious_url_model.pkl')

# Load the AI model into memory once when the server boots up
try:
    ai_model = joblib.load(MODEL_PATH)
except Exception as e:
    print(f"⚠️ Error loading AI model: {e}")
    ai_model = None

def check_url(request):
    target_url = request.GET.get('url', '').strip()

    if not target_url:
        return JsonResponse({"status": "ERROR", "message": "No URL provided"}, status=400)

    # ----------------------------------------------------
    # TIER 1: EXACT MATCH DATABASE LOOKUP
    # ----------------------------------------------------
    is_blocked_by_db = BlacklistedURL.objects.filter(url=target_url).exists()

    if is_blocked_by_db:
        # Log the incident as caught by the database
        ScanLog.objects.create(url=target_url, is_blocked=True, scan_method="Database Blacklist")
        return JsonResponse({
            "status": "BLOCK",
            "message": "This website is flagged as dangerous in our WebShield database!"
        })

    # ----------------------------------------------------
    # TIER 2: MACHINE LEARNING PREDICTIVE ANALYSIS
    # ----------------------------------------------------
# ----------------------------------------------------
# TIER 2: MACHINE LEARNING PREDICTIVE ANALYSIS
# ----------------------------------------------------
    if ai_model:
        numerical_features = extract_url_features(target_url)
        prediction = ai_model.predict([numerical_features])[0]

    if prediction == 1:
        ScanLog.objects.create(url=target_url, is_blocked=True, scan_method="AI Predictive Analysis")
        return JsonResponse({
            "status": "BLOCK",
            "message": "Our real-time AI engine flagged this URL as highly suspicious!"
        })
    else:
        # ONLY log it as safe if the AI model explicitly evaluated it and returned 0!
        ScanLog.objects.create(url=target_url, is_blocked=False, scan_method="AI Checked - Safe")
        return JsonResponse({"status": "SAFE"})

    # Fallback if the AI model failed to load completely
    return JsonResponse({"status": "SAFE"})

def dashboard(request):
    logs = ScanLog.objects.all().order_by('-timestamp')
    total_scans = logs.count()
    total_blocked = logs.filter(is_blocked=True).count()

    context = {
        'logs': logs,
        'total_scans': total_scans,
        'total_blocked': total_blocked,
    }
    return render(request, 'core/dashboard.html', context)

def blocked_page(request):
    url_attempted = request.GET.get('url', 'Unknown Website')
    return render(request, 'core/blocked.html', {'url': url_attempted})
