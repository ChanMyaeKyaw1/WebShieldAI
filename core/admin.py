from django.contrib import admin
from .models import BlacklistedURL, WhitelistURL, ScanLog, ProtectionSetting

# Register simple models
admin.site.register(BlacklistedURL)
admin.site.register(WhitelistURL)
admin.site.register(ProtectionSetting)

# Custom Admin View for ScanLog
@admin.register(ScanLog)
class ScanLogAdmin(admin.ModelAdmin):
    list_display = ('url', 'is_blocked', 'scan_method', 'device_id', 'timestamp')
    list_filter = ('is_blocked', 'scan_method', 'timestamp')
    search_fields = ('url', 'device_id')
    ordering = ('-timestamp',)
