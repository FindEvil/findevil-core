import json
from urllib.parse import parse_qs

from channels.db import database_sync_to_async
from channels.generic.websocket import AsyncWebsocketConsumer
from django.contrib.auth import get_user_model
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import AccessToken

from .tenant_permissions import progress_group_for_system, user_can_access_system


@database_sync_to_async
def _get_user_by_id(user_id):
    User = get_user_model()
    try:
        return User.objects.get(pk=user_id)
    except User.DoesNotExist:
        return None


@database_sync_to_async
def _user_can_access_system(user, system_id: int) -> bool:
    return user_can_access_system(user, system_id)


class ProgressConsumer(AsyncWebsocketConsumer):
    async def connect(self):
        query_string = self.scope.get("query_string", b"").decode()
        params = parse_qs(query_string)
        raw_token = (params.get("token") or [None])[0]
        raw_system_id = (params.get("system_id") or [None])[0]
        if not raw_token or not raw_system_id:
            await self.close(code=4001)
            return
        try:
            system_id = int(raw_system_id)
        except (TypeError, ValueError):
            await self.close(code=4001)
            return
        try:
            access = AccessToken(raw_token)
            user_id = access["user_id"]
        except TokenError:
            await self.close(code=4001)
            return
        user = await _get_user_by_id(user_id)
        if user is None or not user.is_active:
            await self.close(code=4001)
            return
        if not await _user_can_access_system(user, system_id):
            await self.close(code=4003)
            return
        self.scope["user"] = user
        self.system_id = system_id
        self.progress_group = progress_group_for_system(system_id)
        await self.channel_layer.group_add(self.progress_group, self.channel_name)
        await self.accept()

    async def disconnect(self, close_code):
        progress_group = getattr(self, "progress_group", None)
        if progress_group:
            await self.channel_layer.group_discard(progress_group, self.channel_name)

    async def progress_message(self, event):
        message = event["message"]
        # Parse the message to add the type field if it's a parsing progress update
        try:
            data = json.loads(message)
            if "system_id" in data and "progress" in data:
                data["type"] = "parsing_progress"
                message = json.dumps(data)
        except json.JSONDecodeError:
            pass

        await self.send(text_data=message)
