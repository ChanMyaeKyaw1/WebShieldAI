from django.contrib import admin
from .models import BlacklistedURL

from .models import ScanLog  # Import your model

admin.site.register(BlacklistedURL)
@admin.register(ScanLog)
class ScanLogAdmin(admin.ModelAdmin):
    # Customize the table columns shown in Django Admin
    list_display = ('url', 'is_blocked', 'scan_method', 'device_id', 'timestamp')
    list_filter = ('is_blocked', 'scan_method', 'timestamp')
    search_fields = ('url', 'device_id')
    ordering = ('-timestamp',)
