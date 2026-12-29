"""Obtain local runtime material via the authenticated management API."""
import os
from pathlib import Path
import ssl
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'prelaunch'))
from acceptance import Client, require


def management(root, authenticated=True):
    context = ssl.create_default_context(cafile=root / 'server-ca.crt')
    if authenticated:
        context.load_cert_chain(root / 'client.crt', root / 'client.key')
    return Client('https://localhost:8443', context)


def issue(root):
    destination = root / 'runtime'
    require(not destination.exists())
    status, _, response = management(root).session().json(
        '/admin/api/pki/runtime-server-certificate', 'POST',
        {'advertised_host': 'secrethub-core', 'subject_alt_names': ['secrethub-core', 'localhost']})
    require(status == 201)
    with tempfile.TemporaryDirectory(dir=root) as temporary:
        for name, field in [('server.key', 'private_key_pem'), ('server.crt', 'certificate_pem'),
                            ('ca.crt', 'ca_certificate_pem')]:
            path = Path(temporary) / name
            path.write_text(response['data'][field])
            path.chmod(0o440)
        Path(temporary).rename(destination)


if __name__ == '__main__':
    try:
        issue(Path(os.environ['SH_DIR']))
    except Exception:
        sys.exit('Issuance failed. Check management mTLS, unseal, active CA and existing runtime directory.')
