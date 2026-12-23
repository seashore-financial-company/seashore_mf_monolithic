from django import forms
from core.models import ApplicationLock


class ApplicationLockForm(forms.ModelForm):
    class Meta:
        model = ApplicationLock
        fields = ['is_locked', 'message']
        widgets = {
            'is_locked': forms.CheckboxInput(
                attrs={
                    'class': 'sr-only peer',
                }
            ),
            'message': forms.Textarea(
                attrs={
                    'rows': 3,
                    'class': 'w-full px-3 py-2 border border-gray-300 dark:border-gray-600 rounded-lg '
                             'bg-white dark:bg-gray-700 text-gray-900 dark:text-white '
                             'focus:outline-none focus:ring-2 focus:ring-primary-500',
                    'placeholder': 'Message shown to blocked users',
                }
            ),
        }
