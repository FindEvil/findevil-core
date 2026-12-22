from django import forms

from .models import CompressedFile, System


class CompressedFileForm(forms.ModelForm):
    class Meta:
        model = CompressedFile
        fields = ["file"]


class SystemForm(forms.ModelForm):
    class Meta:
        model = System
        fields = ["name"]
