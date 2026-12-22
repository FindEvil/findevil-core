"""Normalize API paths so Django urlpatterns with trailing slashes match.

Next.js (or some clients) may call /api/cases/15 or /api/detections without a final slash.
With APPEND_SLASH = False, those requests 404. We rewrite path_info before URL resolution.
JWT token URLs are excluded — both /api/token and /api/token/ are registered.

Django's WSGIRequest copies PATH_INFO into request.path_info / request.path at init, so
mutating META alone does not change URL resolution — update the attributes too.
"""


class AppendSlashMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = getattr(request, "path_info", None) or request.META.get("PATH_INFO", "")
        if path.startswith("/api") and not path.endswith("/"):
            # Registered explicitly without requiring a trailing slash
            if path in ("/api/token", "/api/token/refresh"):
                return self.get_response(request)
            new_path = path + "/"
            request.META["PATH_INFO"] = new_path
            request.path_info = new_path
            script_name = request.META.get("SCRIPT_NAME", "") or ""
            request.path = f"{script_name.rstrip('/')}/{new_path.lstrip('/')}"
        return self.get_response(request)
