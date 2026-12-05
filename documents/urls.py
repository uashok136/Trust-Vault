from django.urls import path
from . import views

urlpatterns = [
    path('', views.document_list_view, name='document_list'),
    path('upload/', views.document_upload_view, name='document_upload'),
    path('<uuid:doc_id>/', views.document_detail_view, name='document_detail'),
    path('<uuid:doc_id>/view/', views.document_view_file, name='document_view_file'),
    path('<uuid:doc_id>/download/', views.document_download_file, name='document_download_file'),
    path('<uuid:doc_id>/share/', views.document_share_view, name='document_share'),
    path('<uuid:doc_id>/revoke/<int:user_id>/', views.document_revoke_view, name='document_revoke'),
    path('<uuid:doc_id>/delete/', views.document_delete_view, name='document_delete'),
]
