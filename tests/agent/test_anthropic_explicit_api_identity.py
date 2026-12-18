"""Explicit profile API-key credentials must not acquire Claude Code OAuth identity."""
import json

from agent.anthropic_adapter import build_anthropic_client
from agent.anthropic_credentials import _is_oauth_token, anthropic_route_is_oauth
from hermes_constants import set_hermes_home_override, reset_hermes_home_override


def test_explicit_api_key_identity_is_profile_scoped(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    root = tmp_path / '.hermes'
    root.mkdir()
    monkeypatch.setenv('HERMES_HOME', str(root))
    key = 'sk-ant-new-format-test-credential'
    homes = []
    for name, kind in [('a', 'api_key'), ('b', 'oauth')]:
        home = root / 'profiles' / name
        home.mkdir(parents=True)
        (home / 'auth.json').write_text(json.dumps({'credential_pool': {'anthropic': [
            {'id': name, 'source': 'manual', 'auth_type': kind, 'access_token': key}
        ]}}))
        homes.append(home)
    for home, expected_oauth in [(homes[0], False), (homes[1], True), (homes[0], False)]:
        token = set_hermes_home_override(home)
        try:
            assert _is_oauth_token(key) is expected_oauth
            assert anthropic_route_is_oauth('https://api.anthropic.com', key) is expected_oauth
            client = build_anthropic_client(key, 'https://api.anthropic.com')
            try:
                assert bool(client.auth_token) is expected_oauth
                assert bool(client.api_key) is not expected_oauth
                assert ('x-app' in client._custom_headers) is expected_oauth
            finally:
                client.close()
        finally:
            reset_hermes_home_override(token)


def test_known_oauth_shape_cannot_be_overridden_by_api_metadata(tmp_path, monkeypatch):
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setenv('HERMES_HOME', str(tmp_path))
    key = 'sk-ant-oat01-test-setup-token'
    (tmp_path / 'auth.json').write_text(json.dumps({'credential_pool': {'anthropic': [
        {'id': 'test', 'source': 'manual', 'auth_type': 'api_key', 'access_token': key}
    ]}}))
    assert _is_oauth_token(key) is True
    assert _is_oauth_token('sk-ant-api03-test-key') is False
    assert _is_oauth_token('sk-ant-legacy-unregistered-token') is True
