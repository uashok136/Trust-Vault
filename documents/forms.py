from django import forms

from .models import DocumentShare

ACCEPTED_FILE_EXTENSIONS = (
    '.pdf,.png,.jpg,.jpeg,.webp,.txt,.md,.csv,.docx,.xlsx'
)


class DocumentUploadForm(forms.Form):
    title = forms.CharField(
        max_length=255,
        label='Document title',
        widget=forms.TextInput(attrs={
            'placeholder': 'e.g. Q4 Financials',
            'autofocus': True,
        }),
    )
    file = forms.FileField(
        label='File',
        widget=forms.ClearableFileInput(attrs={'accept': ACCEPTED_FILE_EXTENSIONS}),
    )


class DocumentShareForm(forms.Form):
    username = forms.CharField(
        max_length=150,
        label='Colleague username',
        widget=forms.TextInput(attrs={'placeholder': 'Exact username'}),
    )
    permission = forms.ChoiceField(
        choices=DocumentShare.Permission.choices,
        label='Permission level',
    )
