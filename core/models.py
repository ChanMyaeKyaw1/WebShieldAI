from django.db import models
from django.contrib.auth.models import User
from django.conf import settings

class WhitelistURL(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, null=True, blank=True)
    url = models.CharField(max_length=255)
    date_added = models.DateTimeField(auto_now_add=True)

class BlacklistedURL(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, null=True, blank=True)
    url = models.CharField(max_length=255)
    threat_type = models.CharField(max_length=100, default="Malicious")
    date_added = models.DateTimeField(auto_now_add=True)


class ScanLog(models.Model):
    url = models.CharField(max_length=2000)
    is_blocked = models.BooleanField()
    scan_method = models.CharField(max_length=100)
    device_id = models.CharField(max_length=100, default="default_device", db_index=True)
    user = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"[{self.device_id}] {self.url} - {'Blocked' if self.is_blocked else 'Passed'}"


class ProtectionSetting(models.Model):
    device_id = models.CharField(max_length=100, default="global", db_index=True)  # <--- Added device_id field
    is_active = models.BooleanField(default=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"[{self.device_id}] Active: {self.is_active}"

class WhitelistURL(models.Model):
    url = models.CharField(max_length=500, db_index=True, unique=True)
    date_added = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Whitelisted: {self.url}"
