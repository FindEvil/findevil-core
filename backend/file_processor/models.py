from django.db import models

class CompressedFile(models.Model):
    case = models.ForeignKey(Case, on_delete=models.CASCADE, related_name='evidence')
    file = models.FileField(upload_to='compressed_files/')
    uploaded_at = models.DateTimeField(auto_now_add=True)
    extracted_path = models.CharField(max_length=255, blank=True)
    status = models.CharField(max_length=50, default='Pending')
    extracted_file_count = models.IntegerField(default=0)  # This is the new field

    def __str__(self):
        return f"{self.file.name} - {self.case.name}"
