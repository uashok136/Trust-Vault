from django.urls import path
from . import views

urlpatterns = [
    path('register/', views.register_view, name='register'),
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    path('dashboard/', views.dashboard_view, name='dashboard'),
    path('mfa/verify/', views.mfa_verify_view, name='mfa_verify'),
    path('mfa/setup/', views.mfa_setup_view, name='mfa_setup'),
    path('verify-email/sent/', views.verify_email_sent_view, name='verify_email_sent'),
    path('verify-email/resend/', views.resend_verification_view, name='resend_verification'),
    path('verify-email/code/', views.verify_email_code_view, name='verify_email_code'),
    path('verify-email/<uidb64>/<token>/', views.verify_email_confirm_view, name='verify_email_confirm'),
    path('email-code/', views.email_otp_request_view, name='email_otp_request'),
    path('email-code/verify/', views.email_otp_verify_view, name='email_otp_verify'),
    path('password-reset/', views.PasswordResetRequestView.as_view(), name='password_reset'),
    path('password-reset/done/', views.PasswordResetDoneView.as_view(), name='password_reset_done'),
    path('reset/<uidb64>/<token>/', views.PasswordResetConfirmView.as_view(), name='password_reset_confirm'),
    path('reset/done/', views.PasswordResetCompleteView.as_view(), name='password_reset_complete'),
]
