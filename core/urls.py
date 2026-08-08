from django.urls import path, include
from allauth.account import views as allauth_views
from . import views

urlpatterns = [
    path('', views.home, name='home'),

    # path('dashboard/', views.dashboard, name='dashboard'),
    path('dashboard/', views.custom_dashboard_redirect, name='dashboard'),

    # django-allauth routes (handles /accounts/login/, /accounts/signup/, google, github)
    path('accounts/', include('allauth.urls')),

    # Direct aliases for standard template tags
    path('login/', allauth_views.LoginView.as_view(), name='login'),
    path('register/', allauth_views.SignupView.as_view(), name='register'),
    path('logout/', allauth_views.LogoutView.as_view(), name='logout'),

    # Core Security APIs
    path('api/check-url/', views.check_url, name='check_url'),
    path('api/dashboard-stats/', views.dashboard_stats_api, name='dashboard_stats_api'),
    path('toggle-protection/', views.toggle_protection, name='toggle_protection'),

    # Interception Views & Rules Management
    path('blocked/', views.blocked_page, name='blocked_page'),
    path('allow-once/', views.allow_once, name='allow_once'),
    path('add-custom-url/', views.add_custom_url, name='add_custom_url'),
    path('delete-rule/<str:rule_type>/<int:rule_id>/', views.delete_rule, name='delete_rule'),
    path('export-logs/', views.export_scan_logs, name='export_scan_logs'),
    path('clear-logs/', views.clear_scan_logs, name='clear_scan_logs'),

    path('custom-admin/', views.custom_admin_dashboard, name='custom_admin_dashboard'),
    path('custom-admin/user/<int:user_id>/edit/', views.admin_edit_user, name='admin_edit_user'),
    path('custom-admin/user/<int:user_id>/delete/', views.admin_delete_user, name='admin_delete_user'),
    path('custom-admin/profile/', views.admin_view_profile, name='admin_view_profile'),
    path('custom-admin/profile/update/', views.admin_update_profile, name='admin_update_profile'),
    path('custom-admin/password/change/', views.admin_change_password, name='admin_change_password'),

    # Standard User Profile Routes
    path('profile/edit/', views.edit_profile, name='edit_profile'),
    path('profile/change-password/', views.change_password, name='change_password'),

]
