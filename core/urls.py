from django.urls import path
from . import views

urlpatterns = [
    path('', views.dashboard, name='dashboard'),

    path('unlock/', views.pin_login, name='pin_login'),
    path('lock/', views.pin_logout, name='pin_logout'),

    path('api/check-url/', views.check_url, name='check_url'),
    path('api/dashboard-stats/', views.dashboard_stats_api, name='dashboard_stats_api'),
    path('blocked/', views.blocked_page, name='blocked_page'),
    path('allow-once/', views.allow_once, name='allow_once'),
    path('toggle-protection/', views.toggle_protection, name='toggle_protection'),
    path('add-custom-url/', views.add_custom_url, name='add_custom_url'),
    path('delete-rule/<str:rule_type>/<int:rule_id>/', views.delete_rule, name='delete_rule'),

    path('export-logs/', views.export_scan_logs, name='export_scan_logs'),
]
