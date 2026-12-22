"""AppendSlashMiddleware must update request.path_info (not only META)."""

from django.test import RequestFactory, SimpleTestCase, override_settings

from processor.middleware import AppendSlashMiddleware


@override_settings(ALLOWED_HOSTS=["testserver"])
class AppendSlashMiddlewareTests(SimpleTestCase):
    def test_rewrites_path_info_and_path_for_api_routes(self) -> None:
        seen: dict[str, str] = {}

        def view(request):
            seen["path_info"] = request.path_info
            seen["path"] = request.path
            seen["meta"] = request.META["PATH_INFO"]
            from django.http import HttpResponse

            return HttpResponse("ok")

        mw = AppendSlashMiddleware(view)
        req = RequestFactory().get("/api/enterprise/sso/config")
        resp = mw(req)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(seen["path_info"], "/api/enterprise/sso/config/")
        self.assertEqual(seen["meta"], "/api/enterprise/sso/config/")
        self.assertTrue(seen["path"].endswith("/api/enterprise/sso/config/"))

    def test_leaves_token_paths_without_forced_slash(self) -> None:
        seen: dict[str, str] = {}

        def view(request):
            seen["path_info"] = request.path_info
            from django.http import HttpResponse

            return HttpResponse("ok")

        mw = AppendSlashMiddleware(view)
        req = RequestFactory().get("/api/token")
        mw(req)
        self.assertEqual(seen["path_info"], "/api/token")
