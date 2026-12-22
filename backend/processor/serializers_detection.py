"""Serializers for detection autorun APIs."""

from rest_framework import serializers

from processor.models import DetectionGroup, DetectionRun


class DetectionGroupSerializer(serializers.ModelSerializer):
    detection_count = serializers.SerializerMethodField()

    class Meta:
        model = DetectionGroup
        fields = [
            "id",
            "name",
            "description",
            "autorun_enabled",
            "detection_count",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "created_at", "updated_at", "detection_count"]

    def get_detection_count(self, obj: DetectionGroup) -> int:
        return obj.detections.filter(is_enabled=True, type="sigma").count()


class DetectionRunSerializer(serializers.ModelSerializer):
    class Meta:
        model = DetectionRun
        fields = [
            "id",
            "organization_id",
            "system_id",
            "processed_file_id",
            "status",
            "rules_total",
            "rules_completed",
            "findings_emitted",
            "error",
            "idempotency_key",
            "started_at",
            "completed_at",
            "created_at",
        ]
        read_only_fields = fields
