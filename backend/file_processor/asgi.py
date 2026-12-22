# file_processor/asgi.py
import os

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "file_processor.settings")

# Initialize Django before importing routing/consumers — those import JWT/auth and
# must run after the app registry is ready (AppRegistryNotReady otherwise).
from django.core.asgi import get_asgi_application

django_asgi_app = get_asgi_application()

from channels.auth import AuthMiddlewareStack
from channels.routing import ProtocolTypeRouter, URLRouter

from processor.routing import websocket_urlpatterns

application = ProtocolTypeRouter(
    {
        "http": django_asgi_app,
        "websocket": AuthMiddlewareStack(
            URLRouter(
                websocket_urlpatterns,
            )
        ),
    }
)
