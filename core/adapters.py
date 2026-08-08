# core/adapters.py
from allauth.account.adapter import DefaultAccountAdapter
from django.urls import reverse

class CustomAccountAdapter(DefaultAccountAdapter):
    def get_login_redirect_url(self, request):
        if request.user.is_superuser or request.user.is_staff:
            return reverse('admin:index')  # Redirects admin account directly to /admin/
        return reverse('dashboard')       # Redirects standard users to main dashboard
