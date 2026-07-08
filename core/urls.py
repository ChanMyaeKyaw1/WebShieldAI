from django.urls import path
from . import views

urlpatterns = [
    path('', views.dashboard, name='dashboard'), # Our new dashboard home UI
    path('api/check-url/', views.check_url, name='check_url'),
    path('blocked/', views.blocked_page, name='blocked_page'), # New path!
]
