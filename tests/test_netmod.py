#!/usr/bin/env python3
import sys
import unittest
import socket
import ssl
import paramiko
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from netmod.app import (
    verify_peer_certificate_hostname,
    wrap_tls_stream,
    DEFAULT_CONFIG,
    load_config,
    ssh_key_fingerprint,
    verify_ssh_host_key
)

class TestNetMod(unittest.TestCase):

    def test_default_config_profiles(self):
        cfg = load_config()
        self.assertIn('server_profiles', cfg)
        profiles = cfg['server_profiles']
        self.assertGreater(len(profiles), 0)
        p = profiles[0]
        self.assertEqual(p['ssh_host'], 'uk3.taskflowhub.org')
        self.assertEqual(p['ssh_port'], 443)
        self.assertEqual(p['ssh_user'], 'listvpn.net-mbuvi1')
        self.assertTrue(p['tls_to_ssh'])

    def test_hostname_matching_logic(self):
        cert = {
            'subjectAltName': (('DNS', 'uk3.taskflowhub.org'), ('DNS', '*.taskflowhub.org')),
            'subject': ((('commonName', 'uk3.taskflowhub.org'),),)
        }
        # Exact match
        verify_peer_certificate_hostname(cert, 'uk3.taskflowhub.org')
        # Wildcard match
        verify_peer_certificate_hostname(cert, 'test.taskflowhub.org')

        # Mismatch must raise SSLCertVerificationError
        with self.assertRaises(ssl.SSLCertVerificationError):
            verify_peer_certificate_hostname(cert, 'mobilemaps-pa-gz.googleapis.com')

    def test_ssh_host_key_pin(self):
        key = paramiko.RSAKey.generate(1024)
        fingerprint = ssh_key_fingerprint(key)
        self.assertTrue(fingerprint.startswith("SHA256:"))
        self.assertEqual(verify_ssh_host_key(
            {"ssh_host_key_fingerprint": fingerprint}, key
        ), fingerprint)
        with self.assertRaises(paramiko.SSHException):
            verify_ssh_host_key(
                {"ssh_host_key_fingerprint": "SHA256:incorrect"}, key
            )

    def test_ssh_host_key_unpinned_is_reported(self):
        key = paramiko.RSAKey.generate(1024)
        messages = []
        fingerprint = verify_ssh_host_key({}, key, messages.append)
        self.assertTrue(fingerprint.startswith("SHA256:"))
        self.assertTrue(any("NOT pinned" in message for message in messages))

    def test_live_tls_decoupled_handshake(self):
        """Verify that SNI fronting works while validating server identity against uk3.taskflowhub.org."""
        try:
            s = socket.create_connection(('uk3.taskflowhub.org', 443), timeout=5)
        except Exception as e:
            self.skipTest(f"Live network endpoint unreachable: {e}")

        # Test with decoupled SNI
        wrapped, info = wrap_tls_stream(
            s,
            sni_hostname='mobilemaps-pa-gz.googleapis.com',
            verify_tls=True,
            cert_verify_host='uk3.taskflowhub.org'
        )
        self.assertTrue(info['ca_verified'])
        self.assertTrue(info['hostname_verified'])
        self.assertIn(wrapped.version(), ('TLSv1.2', 'TLSv1.3'))
        wrapped.close()

if __name__ == '__main__':
    unittest.main()

