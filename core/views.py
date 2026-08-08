import csv
import json
from django.shortcuts import render, redirect, get_object_or_404
from django.http import JsonResponse, HttpResponse
from django.contrib.auth.decorators import login_required, user_passes_test
from django.views.decorators.csrf import csrf_exempt
from django.contrib import messages

from .models import BlacklistedURL, WhitelistURL, ScanLog, ProtectionSetting

from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.forms import PasswordChangeForm
from django.contrib.auth.models import User
from django.contrib.admin.views.decorators import staff_member_required


def home(request):
    return render(request, 'core/home.html')

@login_required(login_url='login')
def custom_dashboard_redirect(request):
    if request.user.is_staff or request.user.is_superuser:
        return redirect('custom_admin_dashboard')
    return render(request, 'dashboard.html')


@login_required
def dashboard(request):
    if request.user.is_superuser:
        scan_logs = ScanLog.objects.all().order_by('-timestamp')
    else:
        scan_logs = ScanLog.objects.filter(user=request.user).order_by('-timestamp')

    # Fetch global protection status
    setting, _ = ProtectionSetting.objects.get_or_create(device_id="global")

    context = {
        'scan_logs': scan_logs,
        'total_scans': scan_logs.count(),
        'blocked_scans': scan_logs.filter(is_blocked=True).count(),
        'safe_scans': scan_logs.filter(is_blocked=False).count(),
        'is_protected': setting.is_active,
    }
    return render(request, 'core/dashboard.html', context)


@login_required
def add_custom_url(request):
    if request.method == "POST":
        url = request.POST.get("url", "").strip()
        list_type = request.POST.get("rule_type", "whitelist")

        if url:
            clean_url = url.replace('https://', '').replace('http://', '').strip('/').split('/')[0]

            if list_type == "whitelist":
                # WhitelistURL.objects.get_or_create(user=request.user, url=clean_url)
                WhitelistURL.objects.get_or_create(url=clean_url)

                # Remove from Blacklist if present to avoid conflicts

                # BlacklistedURL.objects.filter(user=request.user, url=clean_url).delete()
                BlacklistedURL.objects.filter(url=clean_url).delete()

                messages.success(request, f"Added '{clean_url}' to Whitelist.")

            elif list_type == "blacklist":
                # BlacklistedURL.objects.get_or_create(user=request.user, url=clean_url)
                BlacklistedURL.objects.get_or_create(url=clean_url)

                # Remove from Whitelist if present to avoid conflicts

                # WhitelistURL.objects.filter(user=request.user, url=clean_url).delete()
                WhitelistURL.objects.filter(url=clean_url).delete()
                messages.warning(request, f"Added '{clean_url}' to Blacklist.")

        return redirect('add_custom_url')

    # GET request logic: Fetch and render rules
    whitelisted_urls = WhitelistURL.objects.filter(user=request.user)
    blacklisted_urls = BlacklistedURL.objects.filter(user=request.user)

    context = {
        'whitelisted_urls': whitelisted_urls,
        'blacklisted_urls': blacklisted_urls,
    }
    return render(request, 'core/add_custom_url.html', context)


@login_required
def delete_rule(request, rule_id, rule_type):
    if request.method == "POST":
        if rule_type == "whitelist":
            WhitelistURL.objects.filter(id=rule_id, user=request.user).delete()
            messages.info(request, "Removed domain from Whitelist.")
        elif rule_type == "blacklist":
            BlacklistedURL.objects.filter(id=rule_id, user=request.user).delete()
            messages.info(request, "Removed domain from Blacklist.")

    return redirect('add_custom_url')


@login_required
def clear_scan_logs(request):
    if request.method == "POST":
        if request.user.is_superuser:
            ScanLog.objects.all().delete()
        else:
            ScanLog.objects.filter(user=request.user).delete()
        messages.success(request, "Scan logs cleared successfully.")
    return redirect('dashboard')


@login_required
def export_scan_logs(request):
    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = 'attachment; filename="webshield_scan_logs.csv"'

    writer = csv.writer(response)
    writer.writerow(['Timestamp', 'Target URL', 'Status', 'Scan Method', 'Device ID'])

    logs = ScanLog.objects.all() if request.user.is_superuser else ScanLog.objects.filter(user=request.user)

    for log in logs.order_by('-timestamp'):
        writer.writerow([
            log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            log.url,
            "BLOCKED" if log.is_blocked else "PASSED",
            log.scan_method,
            log.device_id
        ])

    return response


@csrf_exempt
def check_url(request):
    url_to_check = request.GET.get("url", "").strip()
    device_id = request.GET.get("device_id", "Chrome-Extension")

    if not url_to_check:
        return JsonResponse({"status": "ALLOW", "reason": "No URL provided"})

    # Check global protection status
    setting, _ = ProtectionSetting.objects.get_or_create(device_id="global")
    if not setting.is_active:
        return JsonResponse({"status": "ALLOW", "reason": "Protection Disabled"})

    clean_url = url_to_check.replace('https://', '').replace('http://', '').strip('/').split('/')[0]

    # 1. Whitelist Check (Priority)
    is_whitelisted = WhitelistURL.objects.filter(url__icontains=clean_url).exists()

    if is_whitelisted:
        ScanLog.objects.create(
            url=url_to_check,
            is_blocked=False,
            scan_method="Whitelist Override",
            device_id=device_id,
            user=request.user if request.user.is_authenticated else None
        )
        return JsonResponse({"status": "ALLOW", "reason": "Whitelisted Domain"})

    # 2. Blacklist Check
    is_blacklisted = BlacklistedURL.objects.filter(url__icontains=clean_url).exists()

    ScanLog.objects.create(
        url=url_to_check,
        is_blocked=is_blacklisted,
        scan_method="Blacklist" if is_blacklisted else "AI Scanner",
        device_id=device_id,
        user=request.user if request.user.is_authenticated else None
    )

    if is_blacklisted:
        return JsonResponse({"status": "BLOCK", "reason": "Blacklisted Malicious URL"})

    return JsonResponse({"status": "ALLOW", "reason": "Clean URL"})


def dashboard_stats_api(request):
    """API endpoint returning live dashboard statistics."""
    device_id = request.GET.get('device_id', None)

    if device_id:
        logs = ScanLog.objects.filter(device_id=device_id)
        setting, _ = ProtectionSetting.objects.get_or_create(device_id=device_id)
    else:
        logs = ScanLog.objects.all()
        setting, _ = ProtectionSetting.objects.get_or_create(device_id="global")

    total_scans = logs.count()
    total_blocked = logs.filter(is_blocked=True).count()
    safe_scans = total_scans - total_blocked

    return JsonResponse({
        'total_scans': total_scans,
        'total_blocked': total_blocked,
        'safe_scans': safe_scans,
        'protection_active': setting.is_active,
    })


@login_required
def toggle_protection(request):
    if request.method == "POST":
        setting, _ = ProtectionSetting.objects.get_or_create(device_id="global")
        setting.is_active = not setting.is_active
        setting.save()

        status_text = "Active" if setting.is_active else "Disabled"
        messages.success(request, f"Protection status changed to {status_text}.")

    return redirect('dashboard')


def blocked_page(request):
    blocked_url = request.GET.get('url', 'https://example.com')

    context = {
        'blocked_url': blocked_url,
        'risk_score': 95,
        'detection_engine': 'WebShield Blacklist Engine',
    }
    return render(request, 'core/blocked.html', context)


def allow_once(request):
    return redirect('dashboard')



# ==============================================================================
# CUSTOM ADMIN PANEL
# ==============================================================================

@staff_member_required
def custom_admin_dashboard(request):
    users = User.objects.all()
    scan_logs = ScanLog.objects.all().order_by('-scanned_at')[:10]
    total_scans = ScanLog.objects.count()

    context = {
        'users': users,
        'scan_logs': scan_logs,
        'total_scans': total_scans,
    }
    return render(request, 'custom_admin/dashboard.html', context)


@staff_member_required
def admin_edit_user(request, user_id):
    user_obj = get_object_or_404(User, id=user_id)
    if request.method == 'POST':
        user_obj.username = request.POST.get('username', user_obj.username)
        user_obj.email = request.POST.get('email', user_obj.email)
        user_obj.is_staff = 'is_staff' in request.POST
        user_obj.save()
        messages.success(request, f"User {user_obj.username} updated successfully!")
        return redirect('custom_admin_dashboard')

    return render(request, 'custom_admin/edit_user.html', {'target_user': user_obj})


@staff_member_required
def admin_delete_user(request, user_id):
    user_obj = get_object_or_404(User, id=user_id)
    if request.method == 'POST':
        username = user_obj.username
        user_obj.delete()
        messages.success(request, f"User {username} deleted successfully.")
        return redirect('custom_admin_dashboard')

    return render(request, 'custom_admin/delete_user.html', {'target_user': user_obj})


@staff_member_required
def admin_view_profile(request):
    return render(request, 'custom_admin/admin_profile.html')


@staff_member_required
def admin_update_profile(request):
    if request.method == 'POST':
        request.user.first_name = request.POST.get('first_name', request.user.first_name)
        request.user.last_name = request.POST.get('last_name', request.user.last_name)
        request.user.email = request.POST.get('email', request.user.email)
        request.user.save()
        messages.success(request, "Admin profile updated successfully.")
        return redirect('admin_view_profile')

    return render(request, 'custom_admin/update_profile.html')


@staff_member_required
def admin_change_password(request):
    if request.method == 'POST':
        form = PasswordChangeForm(request.user, request.POST)
        if form.is_valid():
            user = form.save()
            update_session_auth_hash(request, user)
            messages.success(request, 'Password updated successfully!')
            return redirect('admin_view_profile')
        else:
            messages.error(request, 'Please correct the errors below.')
    else:
        form = PasswordChangeForm(request.user)

    return render(request, 'custom_admin/change_password.html', {'form': form})


# ==============================================================================
# USER PROFILE
# ==============================================================================

@login_required(login_url='login')
def edit_profile(request):
    if request.method == 'POST':
        request.user.email = request.POST.get('email', request.user.email)
        request.user.save()
        messages.success(request, "Profile updated!")
        return redirect('dashboard')

    return render(request, 'edit_profile.html')


@login_required(login_url='login')
def change_password(request):
    if request.method == 'POST':
        form = PasswordChangeForm(request.user, request.POST)
        if form.is_valid():
            user = form.save()
            update_session_auth_hash(request, user)
            messages.success(request, 'Your password was successfully updated!')
            return redirect('dashboard')
    else:
        form = PasswordChangeForm(request.user)

    return render(request, 'change_password.html', {'form': form})
