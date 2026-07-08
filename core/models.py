from django.db import models

class BlacklistedURL(models.Model):
    # db_index=True tells MySQL to create a super-fast lookup tree for this column.
    # unique=True prevents you from accidentally adding the same URL twice.
    url = models.CharField(max_length=500, db_index=True, unique=True)
    threat_type = models.CharField(max_length=100, default="Malicious") # e.g., Phishing, Malware, Scam
    date_added = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.threat_type} - {self.url}"


class ScanLog(models.Model):
    # Everything inside the class MUST be indented by 4 spaces
    url = models.CharField(max_length=500)
    # True if blocked, False if it was clean/safe
    is_blocked = models.BooleanField(default=False)
    scan_method = models.CharField(max_length=100, default="Database Blacklist")
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        # Everything inside a function MUST be indented an extra 4 spaces
        status = "BLOCKED" if self.is_blocked else "SAFE"
        return f"[{status}] {self.url} at {self.timestamp}"
