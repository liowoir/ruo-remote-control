"""Configure a freshly built unsigned IPA locally. OAuth values never leave this PC via a build service."""
import argparse
import hashlib
import json
from pathlib import Path
import plistlib
import re
import zipfile


def package(source_ipa, output_ipa, config):
    text = config.read_text(encoding='utf-8-sig')
    values = {}
    for macro, key in [('RRC_GOOGLE_CLIENT_ID', 'RRCGoogleClientID'),
                       ('RRC_GOOGLE_CLIENT_SECRET', 'RRCGoogleClientSecret'),
                       ('RRC_TRUST_ROOT', 'RRCTrustRoot'), ('RRC_TRUST_OWNER', 'RRCTrustOwner')]:
        match = re.search(r'^\s*#define\s+' + macro + r'\s+("(?:[^"\\]|\\.)*")', text, re.M)
        if not match:
            raise ValueError('Existing app OAuth setting is missing: ' + macro)
        values[key] = json.loads(match.group(1))
        if not values[key]:
            raise ValueError('Existing app OAuth setting is empty: ' + macro)
        if macro.startswith('RRC_TRUST') and not re.fullmatch(r'[0-9a-f]{64}', values[key]):
            raise ValueError('Not a 64-digit key: ' + macro)
    if source_ipa.resolve() == output_ipa.resolve():
        raise ValueError('Source and output paths must be different')
    temporary = output_ipa.with_suffix('.ipa.partial')
    output_ipa.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(source_ipa) as source, zipfile.ZipFile(temporary, 'w') as target:
        plist_paths = [n for n in source.namelist() if re.fullmatch(r'Payload/[^/]+\.app/Info\.plist', n)]
        if len(plist_paths) != 1:
            raise ValueError('Expected exactly one app in IPA')
        for member in source.infolist():
            data = source.read(member)
            if member.filename == plist_paths[0]:
                plist = plistlib.loads(data)
                plist.update(values)
                data = plistlib.dumps(plist, fmt=plistlib.FMT_BINARY)
            target.writestr(member, data)
    with zipfile.ZipFile(temporary) as check:
        if check.testzip() is not None:
            raise ValueError('Output IPA failed CRC verification')
        app = plistlib.loads(check.read(plist_paths[0]))
        if any(app.get(k) != v for k, v in values.items()):
            raise ValueError('Output IPA configuration verification failed')
    temporary.replace(output_ipa)
    digest = hashlib.sha256(output_ipa.read_bytes()).hexdigest()
    print('Created locally configured IPA: ' + str(output_ipa))
    print('SHA256: ' + digest)
    print('Google app and account root configuration: present (values hidden)')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args()
    package(args.source, args.output, args.config)
