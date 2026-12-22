"""Tests for the shared Elasticsearch client factory (#665)."""

from __future__ import annotations

import base64
from unittest.mock import MagicMock, patch

from django.test import SimpleTestCase, override_settings
from elasticsearch import Elasticsearch

from processor.elasticsearch_client import (
    create_elasticsearch_client,
    elasticsearch_client_from_settings,
    elasticsearch_dsl_connection_kwargs,
    ensure_elasticsearch_dsl_connection,
    reset_elasticsearch_client_cache,
)


def _transport_authorization_header(client: Elasticsearch) -> str | None:
    """Return the Authorization header wired on the live transport connection."""
    pool = client.transport.connection_pool
    for conn in pool.connections:
        headers = getattr(conn, "headers", None) or {}
        return headers.get("authorization") or headers.get("Authorization")
    return None


class ElasticsearchClientFactoryTests(SimpleTestCase):
    def setUp(self) -> None:
        reset_elasticsearch_client_cache()

    def tearDown(self) -> None:
        reset_elasticsearch_client_cache()

    @override_settings(
        ELASTICSEARCH_HOSTS=["https://es.example:9200"],
        ELASTICSEARCH_USERNAME="app",
        ELASTICSEARCH_PASSWORD="secret",
        ELASTICSEARCH_CA_CERTS="/tmp/ca.pem",
    )
    @patch("processor.elasticsearch_client.Elasticsearch")
    def test_create_client_passes_tls_and_http_auth(self, es_cls: MagicMock) -> None:
        create_elasticsearch_client()
        _, kwargs = es_cls.call_args
        self.assertEqual(kwargs["http_auth"], ("app", "secret"))
        self.assertEqual(kwargs["ca_certs"], "/tmp/ca.pem")
        self.assertTrue(kwargs["verify_certs"])

    @override_settings(
        ELASTICSEARCH_HOSTS=["https://es.example:9200"],
        ELASTICSEARCH_USERNAME="app",
        ELASTICSEARCH_PASSWORD="secret",
    )
    def test_username_password_attaches_authorization_on_transport(self) -> None:
        client = create_elasticsearch_client()
        auth = _transport_authorization_header(client)
        self.assertIsNotNone(auth)
        self.assertTrue(auth.lower().startswith("basic "))
        encoded = auth.split(" ", 1)[1].strip()
        self.assertEqual(base64.b64decode(encoded).decode("utf-8"), "app:secret")

    @override_settings(
        ELASTICSEARCH_HOSTS=["http://localhost:9200"],
        ELASTICSEARCH_USERNAME="",
        ELASTICSEARCH_PASSWORD="",
        ELASTICSEARCH_API_KEY="",
        ELASTICSEARCH_CA_CERTS="",
    )
    @patch("processor.elasticsearch_client.Elasticsearch")
    def test_local_defaults_no_auth(self, es_cls: MagicMock) -> None:
        create_elasticsearch_client()
        _, kwargs = es_cls.call_args
        self.assertNotIn("http_auth", kwargs)
        self.assertNotIn("basic_auth", kwargs)
        self.assertNotIn("api_key", kwargs)

    @override_settings(
        ELASTICSEARCH_HOSTS=["http://localhost:9200"],
        ELASTICSEARCH_USERNAME="",
        ELASTICSEARCH_PASSWORD="",
        ELASTICSEARCH_API_KEY="",
    )
    def test_local_defaults_no_authorization_header_on_transport(self) -> None:
        client = create_elasticsearch_client()
        self.assertIsNone(_transport_authorization_header(client))

    @override_settings(
        ELASTICSEARCH_HOSTS=["http://localhost:9200"],
        ELASTICSEARCH_USERNAME="dsl_user",
        ELASTICSEARCH_PASSWORD="dsl_pass",
    )
    def test_elasticsearch_dsl_connection_sends_http_auth(self) -> None:
        from elasticsearch_dsl.connections import connections

        def _drop_default() -> None:
            try:
                connections.remove_connection("default")
            except KeyError:
                pass

        _drop_default()
        self.addCleanup(_drop_default)
        ensure_elasticsearch_dsl_connection()
        client = connections.get_connection()
        auth = _transport_authorization_header(client)
        self.assertIsNotNone(auth)
        self.assertEqual(
            base64.b64decode(auth.split(" ", 1)[1].strip()).decode("utf-8"),
            "dsl_user:dsl_pass",
        )

    @override_settings(
        ELASTICSEARCH_HOSTS=["http://localhost:9200"],
        ELASTICSEARCH_USERNAME="u",
        ELASTICSEARCH_PASSWORD="p",
    )
    def test_elasticsearch_dsl_connection_kwargs_use_http_auth(self) -> None:
        kwargs = elasticsearch_dsl_connection_kwargs()
        self.assertEqual(kwargs["http_auth"], ("u", "p"))
        self.assertNotIn("basic_auth", kwargs)

    @patch("processor.elasticsearch_client.create_elasticsearch_client")
    def test_pooled_client_per_pid(self, create_client: MagicMock) -> None:
        first = MagicMock(name="es-client-1")
        second = MagicMock(name="es-client-2")
        create_client.side_effect = [first, second]
        with patch("processor.elasticsearch_client.os.getpid", return_value=11):
            c1 = elasticsearch_client_from_settings()
            c2 = elasticsearch_client_from_settings()
            self.assertIs(c1, c2)
            create_client.assert_called_once()
        with patch("processor.elasticsearch_client.os.getpid", return_value=12):
            c3 = elasticsearch_client_from_settings()
            self.assertIs(c3, second)
            self.assertEqual(create_client.call_count, 2)
