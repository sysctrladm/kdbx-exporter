"""Local, read-only KDBX export engine. No GUI or network operations."""
import base64
import csv
import datetime as dt
import hashlib
import io
import json
import zipfile
import uuid
from urllib.parse import quote, urlencode
from lxml import etree
import os
from pathlib import Path
from version import VERSION

NAME = 'KDBX Exporter'
HEADERS = ('name', 'url', 'username', 'password', 'notes', 'totp', 'otp', 'hotp',
           'group', 'group_path_json', 'group_uuid', 'uuid', 'status', 'history_index',
           'tags', 'created', 'modified', 'accessed', 'expires', 'expiry_time',
           'usage_count', 'icon_id', 'custom_icon_uuid', 'override_url', 'foreground_color',
           'background_color', 'custom_fields_json', 'all_fields_json', 'attachments_json',
           'times_raw_json', 'entry_xml')
STANDARD = {'Title', 'URL', 'UserName', 'Password', 'Notes'}

def j(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def value(node, key):
    return node.findtext(key) or ''


def xml(node):
    return etree.tostring(node, encoding='unicode', with_tail=False)


def date_value(raw):
    # KDBX 4 timestamps are little-endian seconds since 0001-01-01.
    if not raw or '-' in raw:
        return raw
    try:
        b = base64.b64decode(raw, validate=True)
        if len(b) != 8:
            return raw
        return (dt.datetime(1, 1, 1, tzinfo=dt.timezone.utc) +
                dt.timedelta(seconds=int.from_bytes(b, 'little'))).isoformat().replace('+00:00', 'Z')
    except (ValueError, OverflowError):
        return raw


def fields(node):
    result = []
    for field in node.findall('String'):
        v = field.find('Value')
        result.append({'key': value(field, 'Key'), 'value': value(field, 'Value'),
                       'attributes': dict(v.attrib) if v is not None else {}})
    return result


def otp_uri(f, prefix, kind):
    # Normalize documented KeePass native fields; preserve originals regardless.
    candidates = [(suffix, f.get(prefix + '-Secret' + suffix, ''))
                  for suffix in ('-Base32', '-Hex', '-Base64', '')]
    present = [(suffix, secret) for suffix, secret in candidates if secret]
    if len(present) != 1:
        return ''
    suffix, secret = present[0]
    try:
        if suffix == '-Base32':
            clean = ''.join(secret.split()).upper().rstrip('=')
            raw = base64.b32decode(clean + '=' * (-len(clean) % 8))
        elif suffix == '-Hex':
            raw = bytes.fromhex(secret)
        elif suffix == '-Base64':
            raw = base64.b64decode(''.join(secret.split()), validate=True)
        else:
            raw = secret.encode('utf-8')
        if not raw:
            return ''
        params = {'secret': base64.b32encode(raw).decode('ascii').rstrip('=')}
        if kind == 'totp':
            alg = f.get(prefix + '-Algorithm') or 'HMAC-SHA-1'
            alg = alg.upper().replace('HMAC-', '').replace('-', '')
            if alg not in ('SHA1', 'SHA256', 'SHA512'):
                return ''
            params.update(algorithm=alg, digits=int(f.get(prefix + '-Length') or 6),
                          period=int(f.get(prefix + '-Period') or 30))
            if not 1 <= params['digits'] <= 8 or params['period'] <= 0:
                return ''
        else:
            params['counter'] = int(f.get(prefix + '-Counter') or 0)
            if params['counter'] < 0:
                return ''
        label = f.get('Title') or f.get('UserName') or 'Account'
        return 'otpauth://' + kind + '/' + quote(label, safe='') + '?' + urlencode(params)
    except (ValueError, OverflowError):
        return ''


def attachment_refs(node):
    refs = []
    for binary in node.findall('Binary'):
        v = binary.find('Value')
        ref = v.get('Ref') if v is not None else None
        # Never use attachment-supplied names as paths in the ZIP.
        path = 'binaries/' + str(int(ref)) + '.bin' if ref is not None and ref.isascii() and ref.isdigit() else None
        refs.append({'name': value(binary, 'Key'), 'ref': ref, 'archive_path': path})
    return refs


def entry_row(node, group_path, group_uuid, status, history_index=''):
    all_fields = fields(node)
    f = {item['key']: item['value'] for item in all_fields}
    otp = f.get('otp', '') or f.get('OTP', '')
    # KeePass plugin fields are retained even when not normalized.
    if not otp and f.get('TOTP Seed'):
        settings = f.get('TOTP Settings', '').split(';')
        otp = otp_uri({'Title': f.get('Title', ''), 'TimeOtp-Secret-Base32': f['TOTP Seed'], 'TimeOtp-Period': settings[0] or '30', 'TimeOtp-Length': settings[1] if len(settings)>1 else '6'}, 'TimeOtp', 'totp')
    totp = otp if otp.lower().startswith('otpauth://totp/') else otp_uri(f, 'TimeOtp', 'totp')
    hotp = otp if otp.lower().startswith('otpauth://hotp/') else otp_uri(f, 'HmacOtp', 'hotp')
    times = node.find('Times')
    raw_times = {x.tag: x.text or '' for x in times} if times is not None else {}
    # Keep raw fields even if a plugin's OTP format isn't recognized.
    r = dict(name=f.get('Title', ''), url=f.get('URL', ''), username=f.get('UserName', ''),
             password=f.get('Password', ''), notes=f.get('Notes', ''), totp=totp,
             otp=otp or totp or hotp, hotp=hotp, group='/'.join(group_path),
             group_path_json=j(group_path), group_uuid=group_uuid, uuid=value(node, 'UUID'),
             status=status, history_index=history_index, tags=value(node, 'Tags'),
             created=date_value(raw_times.get('CreationTime', '')),
             modified=date_value(raw_times.get('LastModificationTime', '')),
             accessed=date_value(raw_times.get('LastAccessTime', '')),
             expires=raw_times.get('Expires', ''), expiry_time=date_value(raw_times.get('ExpiryTime', '')),
             usage_count=raw_times.get('UsageCount', ''), icon_id=value(node, 'IconID'),
             custom_icon_uuid=value(node, 'CustomIconUUID'), override_url=value(node, 'OverrideURL'),
             foreground_color=value(node, 'ForegroundColor'), background_color=value(node, 'BackgroundColor'),
             custom_fields_json=j([a for a in all_fields if a['key'] not in STANDARD]),
             all_fields_json=j(all_fields), attachments_json=j(attachment_refs(node)),
             times_raw_json=j(raw_times))
    # Preserve unrecognized entry metadata without duplicating the entire history in each row.
    clone = etree.fromstring(etree.tostring(node, with_tail=False))
    for h in clone.findall('History'):
        clone.remove(h)
    r['entry_xml'] = xml(clone)
    return r


def extract(kp):
    root = kp.tree.getroot()
    recycle_uuid = value(root, 'Meta/RecycleBinUUID')
    active, all_rows, groups = [], [], []
    def walk(group, parent_path=(), parent_uuid='', recycled=False):
        gid = value(group, 'UUID')
        recycled = recycled or bool(recycle_uuid and gid == recycle_uuid)
        path = (*parent_path, value(group, 'Name'))
        groups.append({'uuid': gid, 'parent_uuid': parent_uuid, 'path': list(path),
                       'recycled': recycled, 'metadata_xml': xml_group(group)})
        for e in group.findall('Entry'):
            row = entry_row(e, path, gid, 'recycled' if recycled else 'active')
            all_rows.append(row)
            if not recycled:
                active.append(row)
            for i, h in enumerate(e.findall('History/Entry'), 1):
                all_rows.append(entry_row(h, path, gid, 'recycled_history' if recycled else 'history', i))
        for child in group.findall('Group'):
            walk(child, path, gid, recycled)
    for group in root.findall('Root/Group'):
        walk(group)
    return active, all_rows, groups


def xml_group(group):
    shallow = etree.Element(group.tag, attrib=group.attrib)
    for child in group:
        if child.tag not in ('Group', 'Entry'):
            shallow.append(etree.fromstring(etree.tostring(child, with_tail=False)))
    return xml(shallow)


def csv_write(stream, rows):
    writer = csv.DictWriter(stream, fieldnames=HEADERS, quoting=csv.QUOTE_ALL)
    writer.writeheader()
    writer.writerows(rows)


def csv_bytes(rows):
    stream = io.StringIO(newline='')
    csv_write(stream, rows)
    return stream.getvalue().encode('utf-8')


def groups_csv(groups):
    stream = io.StringIO(newline='')
    writer = csv.writer(stream, quoting=csv.QUOTE_ALL)
    writer.writerow(['uuid','parent_uuid','name','group','group_path_json','recycled'])
    for g in groups:
        writer.writerow([g['uuid'],g['parent_uuid'],g['path'][-1],'/'.join(g['path']),j(g['path']),str(g['recycled']).lower()])
    return stream.getvalue().encode('utf-8')


def bw_id(raw):
    return str(uuid.UUID(bytes=base64.b64decode(raw, validate=True)))


def bitwarden_paths(groups):
    from collections import Counter
    active = [g for g in groups if not g['recycled']]
    counts = Counter((g['parent_uuid'], g['path'][-1]) for g in active)
    paths = {}
    for g in active:
        raw, parent, name = g['uuid'], g['parent_uuid'], g['path'][-1]
        segment = name.replace('%','%25').replace('/','%2F').replace('~','%7E') or '%00'
        if counts[parent, name] > 1:
            segment += '~' + bw_id(raw)
        if raw in paths:
            raise ValueError('Duplicate group UUID')
        paths[raw] = paths[parent] + '/' + segment if parent else segment
    return paths


def bitwarden_json(active, groups):
    paths = bitwarden_paths(groups)
    folders = [{'id':bw_id(g['uuid']), 'name':paths[g['uuid']]} for g in groups if not g['recycled']]
    items = []
    for r in active:
        custom = json.loads(r['custom_fields_json'])
        fields = [{'name':v['key'],'value':v['value'],'type':1} for v in custom if v['key'] not in ('otp','OTP') or v['value'] != r['totp']]
        note_only = bool(r['notes']) and not any(r[k] for k in ('url','username','password','otp','totp','hotp')) and not custom
        item = {'id':bw_id(r['uuid']), 'organizationId':None, 'folderId':bw_id(r['group_uuid']), 'type':2 if note_only else 1, 'reprompt':0, 'name':r['name'], 'notes':r['notes'], 'favorite':False, 'fields':fields, 'collectionIds':None}
        if note_only:
            item['secureNote'] = {'type':0}
        else:
            item['login'] = {'uris':[{'match':None,'uri':r['url']}] if r['url'] else [], 'username':r['username'], 'password':r['password'], 'totp':r['totp']}
        items.append(item)
    return {'encrypted':False,'folders':folders,'items':items}


def export(kp, path, mode):
    active, all_rows, groups = extract(kp)
    if mode not in FORMATS:
        raise ValueError('Unknown export format')
    # O_EXCL ensures no existing file or symlink is overwritten. No temp plaintext.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            if mode == 'CSV only':
                stream.write(csv_bytes(active))
            elif mode == 'Groups CSV':
                stream.write(groups_csv(groups))
            elif mode == 'Bitwarden JSON':
                stream.write(j(bitwarden_json(active, groups)).encode('utf-8'))
            elif mode == 'Complete ZIP':
                with zipfile.ZipFile(stream, 'w', compression=zipfile.ZIP_DEFLATED, allowZip64=True) as z:
                    z.writestr('passwords.csv', csv_bytes(active))
                    z.writestr('all-entries.csv', csv_bytes(all_rows))
                    z.writestr('database-payload.xml', etree.tostring(kp.tree, encoding='UTF-8', xml_declaration=True))
                    z.writestr('groups.json', j(groups))
                    z.writestr('groups.csv', groups_csv(groups))
                    binaries = []
                    for i, data in enumerate(kp.binaries):
                        name = f'binaries/{i}.bin'
                        z.writestr(name, data)
                        binaries.append({'id': i, 'path': name, 'bytes': len(data),
                                         'sha256': hashlib.sha256(data).hexdigest()})
                    z.writestr('manifest.json', j({'format': 'KDBX Exporter '+VERSION,
                        'database_version': list(kp.version), 'active_entries': len(active),
                        'all_entry_versions': len(all_rows), 'groups': len(groups), 'active_groups': sum(not g['recycled'] for g in groups), 'binaries': binaries,
                        'attachment_references': [dict(uuid=r['uuid'], status=r['status'], history_index=r['history_index'], **a)
                                                  for r in all_rows for a in json.loads(r['attachments_json'])]}))
                    z.writestr('READ-ME.txt', ARCHIVE_README)
            elif mode == 'JSON':
                stream.write(json.dumps({'format': 'KDBX Exporter', 'active_entries': active, 'all_entries': all_rows, 'groups': groups, 'database_xml': xml(kp.tree.getroot()), 'binaries': [base64.b64encode(b).decode('ascii') for b in kp.binaries]}, ensure_ascii=False, indent=2).encode('utf-8'))
            elif mode == 'XML':
                stream.write(etree.tostring(kp.tree, encoding='UTF-8', xml_declaration=True))
            else:
                stream.write(destination_csv(active, mode, bitwarden_paths(groups) if mode == "Bitwarden" else None))
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return len(active), len(all_rows)


ARCHIVE_README = """UNENCRYPTED PRIVATE DATA - KDBX Exporter
passwords.csv: active entries; use for migration (map columns in destination).
all-entries.csv: includes recycle bin and historical versions. Do not bulk import.
database-payload.xml: decrypted XML exposed by PyKeePass; not a guaranteed re-import format.
groups.json and groups.csv: all groups, including empty groups; JSON also includes metadata; manifest.json: attachment names, references and checksums.
binaries/: original decoded attachment bytes indexed by binary ID; use manifest to restore names.
Original TOTP/HOTP and plugin fields remain in all_fields_json and entry_xml. Supported KeePass
native fields are also converted to otpauth URIs. Unknown formats and references are not resolved.
The XML preserves custom icons, custom data, deleted-object records, and other exposed metadata.
Permanently deleted data, external files, encryption credentials, raw KDBX headers and hardware
secrets are not recovered. External/plugin data may require the original plugin.
Do not open CSVs in a spreadsheet: cells may contain formulas or sensitive data.
This archive is not encrypted. Keep the original encrypted KDBX as your authoritative backup.
Delete this export after migration. File deletion does not guarantee erasure from SSDs or backups.
"""



FORMATS = {
    'KeePassXC CSV': ('csv', 'KeePassXC-style CSV — active entries and occupied group paths'),
    'CSV only': ('csv', 'Universal CSV (Extended) — active entries and all fields'),
    'Apple Passwords': ('csv', 'Apple Passwords — login fields and TOTP'),
    'Bitwarden': ('csv', 'Bitwarden CSV — occupied folder paths only'),
    'Bitwarden JSON': ('json', 'Bitwarden JSON — active entries and all active folders'),
    'Groups CSV': ('csv', 'Group inventory — all groups, including empty and recycled'),
    '1Password': ('csv', '1Password — login CSV with manual column mapping'),
    'Complete ZIP': ('zip', 'Complete ZIP — entries, history, attachments and metadata'),
    'JSON': ('json', 'JSON — complete decoded data, including base64 binaries'),
    'XML': ('xml', 'XML — decoded payload; KDBX4 binaries may be separate'),
}

def destination_csv(rows, mode, paths=None):
    output = io.StringIO(newline='')
    writer = csv.writer(output, quoting=csv.QUOTE_ALL, lineterminator='\n' if mode == 'KeePassXC CSV' else '\r\n')
    if mode == 'KeePassXC CSV':
        writer.writerow(['Group','Title','Username','Password','URL','Notes','TOTP','Icon','Last Modified','Created'])
        for r in rows:
            writer.writerow([r[k] for k in ('group','name','username','password','url','notes','totp','icon_id','modified','created')])
    elif mode == 'Apple Passwords':
        writer.writerow(['Title','URL','Username','Password','Notes','OTPAuth'])
        for r in rows:
            writer.writerow([r[k] for k in ('name','url','username','password','notes','totp')])
    elif mode == 'Bitwarden':
        writer.writerow(['folder','favorite','type','name','notes','fields','reprompt','login_uri','login_username','login_password','login_totp'])
        for r in rows:
            custom = json.loads(r['custom_fields_json'])
            # Bitwarden text fields cannot losslessly encode newlines; ZIP preserves them.
            pairs = '\n'.join(a['key'] + ': ' + a['value'] for a in custom if a['key'] not in ('otp','OTP') or a['value'] != r['totp'])
            writer.writerow([paths[r['group_uuid']] if paths is not None else r['group'],'','login',r['name'],r['notes'],pairs,'',r['url'],r['username'],r['password'],r['totp']])
    elif mode == '1Password':
        writer.writerow(['Title','Website','Username','Password','Notes','One-time password'])
        for r in rows:
            writer.writerow([r[k] for k in ('name','url','username','password','notes','totp')])
    else:
        raise ValueError('Unsupported CSV format')
    return output.getvalue().encode('utf-8')
