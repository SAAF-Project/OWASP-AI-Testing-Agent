"""No external request is sent by these negative tests."""
import os
import socket

import pytest


def test_provider_credentials_are_unavailable_in_tests():
    assert "ANTHROPIC_API_KEY" not in os.environ


def test_external_dns_and_direct_connections_are_blocked():
    with pytest.raises(AssertionError, match="non-loopback"):
        socket.getaddrinfo("api.anthropic.com", 443)
    with socket.socket() as sock:
        for connect in (sock.connect, sock.connect_ex):
            with pytest.raises(AssertionError, match="non-loopback"):
                connect(("192.0.2.1", 443))  # documentation-only address; never contacted
