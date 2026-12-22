import magic
from django import forms

from .models import CompressedFile, Organization, System


class OrganizationForm(forms.ModelForm):
    class Meta:
        model = Organization
        fields = ["name", "description"]


class CompressedFileForm(forms.ModelForm):
    system_name = forms.CharField(max_length=200, required=False)

    class Meta:
        model = CompressedFile
        fields = ["file", "system_name"]

    def clean_file(self):
        file = self.cleaned_data.get("file")
        if file:
            file_type = magic.from_buffer(file.read(1024), mime=True)
            file.seek(0)  # Reset file pointer
            if not file_type.startswith("application/") and not file_type.endswith("compressed"):
                raise forms.ValidationError("Only compressed file types are allowed.")
        return file


class SystemForm(forms.ModelForm):
    class Meta:
        model = System
        fields = ["name"]
