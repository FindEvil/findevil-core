"""bootstrap-secrets.sh must generate valid Fernet keys for integration credentials."""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / "scripts" / "prod" / "bootstrap-secrets.sh"


class BootstrapSecretsFernetTests(unittest.TestCase):
    def test_integration_key_uses_fernet_generator(self) -> None:
        text = BOOTSTRAP.read_text(encoding="utf-8")
        self.assertIn("put_fernet_if_empty django/integration_credentials_key", text)
        self.assertIn("Fernet.generate_key()", text)
        self.assertNotIn("put_random_if_empty django/integration_credentials_key", text)


if __name__ == "__main__":
    unittest.main()