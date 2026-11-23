#!/usr/bin/env python3
"""Provision one IP's gateway certificate. Linux + OpenSSL. Never stores the CA signing key."""
import ipaddress
import os
import pathlib
import subprocess
import sys
import tempfile


def main():
    if len(sys.argv) != 3:
        sys.exit('Usage: issue-mobile-cert.py PRIVATE_BIND_IP EXISTING_STATE_DIRECTORY')
    ip = ipaddress.ip_address(sys.argv[1])
    if not any(ip in net for net in map(ipaddress.ip_network, ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7'))):
        sys.exit('Expected the private IP used by the phone')
    os.umask(0o077)
    state = pathlib.Path(sys.argv[2]).resolve(strict=True)
    if not state.is_dir() or state.stat().st_uid != os.getuid() or state.stat().st_mode & 0o077:
        sys.exit('Expected a private state directory owned by the current user')
    target = state / 'https'
    if os.path.lexists(target):
        sys.exit('Refusing to replace existing https directory')
    with tempfile.TemporaryDirectory(dir=state) as temp, os.fdopen(os.memfd_create('dsh-mobile-ca'), 'wb') as fd:
        work = pathlib.Path(temp)
        deploy = work/'https'
        deploy.mkdir(mode=0o700)
        cakey = f'/proc/self/fd/{fd.fileno()}'
        def ssl(*args):
            subprocess.run(['openssl', *map(str,args)], cwd=work, pass_fds=(fd.fileno(),), check=True)
        ssl('genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256','-out',cakey)
        ca = deploy/'mobile-ca.crt'
        ssl('req','-new','-x509','-key',cakey,'-sha256','-days','400','-subj',f'/CN=DSH Mobile CA {ip}', '-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign','-out', ca)
        ssl('genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256','-out',deploy/'key.pem')
        ssl('req','-new','-key',deploy/'key.pem','-subj',f'/CN={ip}','-out','leaf.csr')
        (work/'extensions').write_text(f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:{ip}\n')
        ssl('x509','-req','-in','leaf.csr','-CA',ca,'-CAkey',cakey,'-set_serial','0x'+os.urandom(16).hex(),'-extfile','extensions','-days','365','-sha256','-out',deploy/'cert.pem')
        ssl('verify','-purpose','sslserver','-verify_ip',ip,'-CAfile',ca,deploy/'cert.pem')
        deploy.rename(target)
        print('Gateway TLS files:', target)
        ssl('x509','-in',target/'mobile-ca.crt','-noout','-sha256','-fingerprint')


if __name__ == '__main__':
    main()
