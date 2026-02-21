"""
TLS integration tests for weaver.

These tests verify:
- Basic HTTPS connections
- Certificate verification
- mTLS (mutual TLS) with client certificates
- Password-protected private keys
- Concurrent TLS connections
"""

import asyncio
import ssl
import pytest
import httpx
from pathlib import Path

# Certificate directory
CERT_DIR = Path(__file__).parent / "certs"

# Endpoints
TLS_ENDPOINT = "https://localhost:18990"
MTLS_ENDPOINT = "https://localhost:18991"
ENCRYPTED_KEY_ENDPOINT = "https://localhost:18992"
HTTP_ENDPOINT = "http://localhost:18989"


def get_ssl_context(verify: bool = True, client_cert: bool = False) -> ssl.SSLContext:
    """Create SSL context for testing."""
    ctx = ssl.create_default_context()

    if verify:
        ctx.load_verify_locations(CERT_DIR / "ca.crt")
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    if client_cert:
        ctx.load_cert_chain(
            certfile=CERT_DIR / "client.crt", keyfile=CERT_DIR / "client.key"
        )

    return ctx


# =============================================================================
# Basic TLS Tests
# =============================================================================


@pytest.mark.asyncio
async def test_tls_connection_success():
    """Test basic HTTPS connection with valid certificate."""
    ssl_ctx = get_ssl_context(verify=True)

    async with httpx.AsyncClient(verify=ssl_ctx) as client:
        response = await client.get(f"{TLS_ENDPOINT}/tls/echo")
        assert response.status_code == 200
        assert response.text == "TLS connection successful"


@pytest.mark.asyncio
async def test_tls_json_endpoint():
    """Test JSON over TLS."""
    ssl_ctx = get_ssl_context(verify=True)

    async with httpx.AsyncClient(verify=ssl_ctx) as client:
        payload = {"hello": "secure world"}
        response = await client.post(f"{TLS_ENDPOINT}/tls/json", json=payload)

        assert response.status_code == 200
        data = response.json()
        assert data["received"] == payload
        assert data["tls"] is True


@pytest.mark.asyncio
async def test_tls_info_endpoint():
    """Test TLS info endpoint."""
    ssl_ctx = get_ssl_context(verify=True)

    async with httpx.AsyncClient(verify=ssl_ctx) as client:
        response = await client.get(f"{TLS_ENDPOINT}/tls/info")

        assert response.status_code == 200
        data = response.json()
        assert data["protocol"] == "https"
        assert data["server"] == "weaver"


# =============================================================================
# Certificate Verification Tests
# =============================================================================


@pytest.mark.asyncio
async def test_tls_rejects_without_ca():
    """Test that connection fails without CA certificate."""
    # Default context doesn't have our CA
    async with httpx.AsyncClient() as client:
        with pytest.raises((httpx.ConnectError, ssl.SSLCertVerificationError)):
            await client.get(f"{TLS_ENDPOINT}/tls/echo")


@pytest.mark.asyncio
async def test_tls_with_verify_disabled():
    """Test connection with certificate verification disabled."""
    ssl_ctx = get_ssl_context(verify=False)

    async with httpx.AsyncClient(verify=ssl_ctx) as client:
        response = await client.get(f"{TLS_ENDPOINT}/tls/echo")
        assert response.status_code == 200


@pytest.mark.asyncio
async def test_http_to_tls_server_fails():
    """Test that plain HTTP to TLS server fails."""
    # TLS server should not accept plain HTTP
    async with httpx.AsyncClient() as client:
        with pytest.raises((httpx.ConnectError, httpx.RemoteProtocolError)):
            await client.get("http://localhost:18990/tls/echo", timeout=2.0)


# =============================================================================
# mTLS (Mutual TLS) Tests
# =============================================================================


@pytest.mark.asyncio
async def test_mtls_with_client_cert():
    """Test mTLS connection with valid client certificate."""
    ssl_ctx = get_ssl_context(verify=True, client_cert=True)

    async with httpx.AsyncClient(verify=ssl_ctx) as client:
        response = await client.get(f"{MTLS_ENDPOINT}/mtls/whoami")

        assert response.status_code == 200
        data = response.json()
        assert data["authenticated"] is True
        assert data["method"] == "mtls"


@pytest.mark.asyncio
async def test_mtls_without_client_cert_fails():
    """Test that mTLS server rejects connections without client certificate."""
    ssl_ctx = get_ssl_context(verify=True, client_cert=False)

    async with httpx.AsyncClient(verify=ssl_ctx) as client:
        with pytest.raises((httpx.ConnectError, ssl.SSLError)):
            await client.get(f"{MTLS_ENDPOINT}/mtls/whoami", timeout=5.0)


@pytest.mark.asyncio
async def test_mtls_with_self_signed_client_cert_fails():
    """Test that mTLS server rejects unknown client certificates."""
    ctx = ssl.create_default_context()
    ctx.load_verify_locations(CERT_DIR / "ca.crt")
    ctx.load_cert_chain(
        certfile=CERT_DIR / "self-signed.crt", keyfile=CERT_DIR / "self-signed.key"
    )

    async with httpx.AsyncClient(verify=ctx) as client:
        with pytest.raises((httpx.ConnectError, ssl.SSLError)):
            await client.get(f"{MTLS_ENDPOINT}/mtls/whoami", timeout=5.0)


# =============================================================================
# Password-Protected Key Tests
# =============================================================================


@pytest.mark.asyncio
async def test_tls_with_encrypted_key():
    """Test TLS server with password-protected private key."""
    ssl_ctx = get_ssl_context(verify=True)

    async with httpx.AsyncClient(verify=ssl_ctx) as client:
        response = await client.get(f"{ENCRYPTED_KEY_ENDPOINT}/encrypted/ping")

        assert response.status_code == 200
        assert response.text == "pong"


# =============================================================================
# Concurrent TLS Connections
# =============================================================================


@pytest.mark.asyncio
async def test_concurrent_tls_requests():
    """Test multiple concurrent TLS connections."""
    ssl_ctx = get_ssl_context(verify=True)

    async def make_request(client: httpx.AsyncClient, idx: int):
        response = await client.post(
            f"{TLS_ENDPOINT}/tls/json", json={"request_id": idx}
        )
        assert response.status_code == 200
        data = response.json()
        assert data["received"]["request_id"] == idx
        return data

    async with httpx.AsyncClient(verify=ssl_ctx) as client:
        results = await asyncio.gather(*[make_request(client, i) for i in range(20)])

        assert len(results) == 20
        for result in results:
            assert result["tls"] is True


@pytest.mark.asyncio
async def test_tls_connection_reuse():
    """Test that TLS connections are properly reused."""
    ssl_ctx = get_ssl_context(verify=True)

    async with httpx.AsyncClient(verify=ssl_ctx) as client:
        # Make multiple sequential requests on same connection
        for i in range(10):
            response = await client.get(f"{TLS_ENDPOINT}/tls/echo")
            assert response.status_code == 200


# =============================================================================
# Mixed HTTP/HTTPS Tests
# =============================================================================


@pytest.mark.asyncio
async def test_http_and_https_coexist():
    """Test that HTTP and HTTPS servers can run simultaneously."""
    ssl_ctx = get_ssl_context(verify=True)

    async with httpx.AsyncClient() as http_client:
        async with httpx.AsyncClient(verify=ssl_ctx) as https_client:
            # HTTP request
            http_response = await http_client.get(f"{HTTP_ENDPOINT}/echo")
            assert http_response.status_code == 200

            # HTTPS request
            https_response = await https_client.get(f"{TLS_ENDPOINT}/tls/echo")
            assert https_response.status_code == 200


# =============================================================================
# Error Handling Tests
# =============================================================================


@pytest.mark.asyncio
async def test_tls_handles_client_disconnect():
    """Test graceful handling of client disconnect during TLS."""
    ssl_ctx = get_ssl_context(verify=True)

    async with httpx.AsyncClient(verify=ssl_ctx, timeout=0.001) as client:
        # Very short timeout should cause client-side disconnect
        try:
            await client.get(f"{TLS_ENDPOINT}/tls/echo")
        except httpx.TimeoutException:
            pass  # Expected

    # Server should still work after client disconnect
    async with httpx.AsyncClient(verify=ssl_ctx) as client:
        response = await client.get(f"{TLS_ENDPOINT}/tls/echo")
        assert response.status_code == 200
