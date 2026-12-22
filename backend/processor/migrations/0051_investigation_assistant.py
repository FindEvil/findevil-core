import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ("processor", "0050_detection_autorun_lease"),
    ]

    operations = [
        migrations.AddField(
            model_name="organization",
            name="investigation_ai_enabled",
            field=models.BooleanField(default=False),
        ),
        migrations.CreateModel(
            name="InvestigationConversation",
            fields=[
                ("id", models.CharField(max_length=36, primary_key=True, serialize=False)),
                ("title", models.CharField(blank=True, max_length=200, null=True)),
                (
                    "status",
                    models.CharField(
                        choices=[("active", "Active"), ("archived", "Archived")],
                        default="active",
                        max_length=16,
                    ),
                ),
                ("context", models.JSONField(blank=True, default=dict)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                (
                    "created_by",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="investigation_conversations",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    "organization",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="investigation_conversations",
                        to="processor.organization",
                    ),
                ),
            ],
            options={
                "ordering": ["-updated_at"],
            },
        ),
        migrations.CreateModel(
            name="InvestigationMessage",
            fields=[
                ("id", models.CharField(max_length=36, primary_key=True, serialize=False)),
                (
                    "role",
                    models.CharField(
                        choices=[
                            ("user", "User"),
                            ("assistant", "Assistant"),
                            ("system", "System"),
                        ],
                        max_length=16,
                    ),
                ),
                ("content", models.TextField()),
                ("citations", models.JSONField(blank=True, default=list)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "conversation",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="messages",
                        to="processor.investigationconversation",
                    ),
                ),
            ],
            options={
                "ordering": ["created_at"],
            },
        ),
        migrations.CreateModel(
            name="InvestigationTraceEvent",
            fields=[
                ("id", models.CharField(max_length=36, primary_key=True, serialize=False)),
                (
                    "kind",
                    models.CharField(
                        choices=[
                            ("model_turn", "Model turn"),
                            ("tool_call", "Tool call"),
                            ("tool_result", "Tool result"),
                            ("policy_reject", "Policy reject"),
                            ("error", "Error"),
                        ],
                        max_length=32,
                    ),
                ),
                ("tool_name", models.CharField(blank=True, default="", max_length=128)),
                ("arguments", models.JSONField(blank=True, default=dict)),
                ("result_meta", models.JSONField(blank=True, default=dict)),
                ("model_role", models.CharField(blank=True, default="", max_length=32)),
                ("content_preview", models.CharField(blank=True, default="", max_length=500)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "conversation",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="trace_events",
                        to="processor.investigationconversation",
                    ),
                ),
            ],
            options={
                "ordering": ["created_at"],
            },
        ),
        migrations.CreateModel(
            name="InvestigationIdempotencyRecord",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("key", models.CharField(max_length=128)),
                ("response_body", models.JSONField(default=dict)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "conversation",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name="idempotency_records",
                        to="processor.investigationconversation",
                    ),
                ),
            ],
        ),
        migrations.AddIndex(
            model_name="investigationconversation",
            index=models.Index(
                fields=["organization", "created_by", "-updated_at"],
                name="invconv_org_user_updated",
            ),
        ),
        migrations.AddIndex(
            model_name="investigationmessage",
            index=models.Index(
                fields=["conversation", "created_at"],
                name="invmsg_conv_created",
            ),
        ),
        migrations.AddIndex(
            model_name="investigationtraceevent",
            index=models.Index(
                fields=["conversation", "created_at"],
                name="invtrace_conv_created",
            ),
        ),
        migrations.AddIndex(
            model_name="investigationidempotencyrecord",
            index=models.Index(fields=["created_at"], name="inv_idem_created"),
        ),
        migrations.AddConstraint(
            model_name="investigationidempotencyrecord",
            constraint=models.UniqueConstraint(
                fields=("conversation", "key"),
                name="uniq_inv_idempotency_conv_key",
            ),
        ),
    ]
