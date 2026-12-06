"""CI only: synthetic fixtures and parity with the former Python exporter.
Never use a real database in GitHub Actions. Python is not shipped in the DMG.
"""
import base64, csv, io, json, pathlib, subprocess, sys, tempfile, zipfile, os, hashlib
from pykeepass import create_database, PyKeePass
from reference_exporter import export, extract, FORMATS

exe = str(pathlib.Path(sys.argv[1]).resolve())

def run(source, target, mode, password, keyfile=None, ok=True):
    req = dict(source=str(source),output=str(target),mode=mode,password=password,keyfile=str(keyfile) if keyfile else None)
    p = subprocess.run([exe,'--export-json'],input=json.dumps(req),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=180)
    result=json.loads(p.stdout)
    assert result['ok'] is ok, 'Unexpected export status: '+mode+' '+str(result)
    if ok: assert target.stat().st_mode & 0o777 == 0o600
    return result

def rows(data): return list(csv.DictReader(io.StringIO(data.decode('utf-8'))))
def compare_csv(a, b, mode):
    a, b = rows(a), rows(b)
    assert len(a) == len(b), f'{mode}: row count mismatch (reference={len(a)}, rust={len(b)})'
    issues = []
    # This test creates its own dummy database. Never print field values,
    # so even a future fixture change cannot leak credentials into CI logs.
    def compare_value(row_number, field, expected, actual):
        if expected == actual:
            return
        if isinstance(expected, str) and isinstance(actual, str):
            pos = next((i for i, (x, y) in enumerate(zip(expected, actual)) if x != y), min(len(expected), len(actual)))
            detail = f'lengths reference={len(expected)}, rust={len(actual)}; first differing offset={pos}'
        else:
            detail = 'missing field or different value type'
        issues.append(f'{mode}: row {row_number}, field {field!r}: {detail}')
    for i, (l, r) in enumerate(zip(a, b), 1):
        if mode == 'CSV only':
            keys = ['name','url','username','password','notes','totp','hotp','group','uuid','status','history_index','tags']
            for k in keys:
                compare_value(i, k, l[k], r.get(k))
            for k in ['custom_fields_json','all_fields_json']:
                left = {x['key']:x['value'] for x in json.loads(l[k])}
                right = {x['key']:x['value'] for x in json.loads(r[k])}
                for field in sorted(left.keys() | right.keys()):
                    compare_value(i, f'{k}.{field}', left.get(field), right.get(field))
        else:
            for k in sorted(l.keys() | r.keys()):
                compare_value(i, k, l.get(k), r.get(k))
    if issues:
        raise AssertionError('CSV parity failed:\n' + '\n'.join(issues))

with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d); source=root/'dummy.kdbx'; keyfile=root/'key.bin'; keyfile.write_bytes(bytes(range(32)))
    pw='synthetic-fixture-only'
    kp=create_database(str(source),password=pw,keyfile=str(keyfile))
    group=kp.add_group(kp.root_group,'Example Group')
    empty=kp.add_group(group,'Empty folder')
    kp.add_group(empty,'Nested empty folder')
    kp.add_group(kp.root_group,'Empty folder')
    e=kp.add_entry(group,'Synthetic account','dummy','old-dummy',url='https://example.invalid',notes='test, quotes " and\nnewlines')
    e.save_history(); e.password='middle-dummy'; e.save_history(); e.password='new-dummy'; e.otp='otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP'; e.set_custom_property('ExampleField','fake custom value'); e.set_custom_property('ProtectedExample','private synthetic Ω & <value>',protect=True)
    a=kp.add_binary(b'synthetic attachment'); e.add_attachment(a,'example.txt')
    e.set_custom_property('HmacOtp-Secret-Base32','JBSWY3DPEHPK3PXP'); e.set_custom_property('HmacOtp-Counter','7')
    removed=kp.add_entry(group,'Recycled example','deleted','not-active'); kp.trash_entry(removed)
    # Force a valid XML order in which history comes before current protected strings.
    history=e._element.find('History'); e._element.remove(history); e._element.insert(0,history)
    kp.save(); before=hashlib.sha256(source.read_bytes()).digest(); kp=PyKeePass(str(source),password=pw,keyfile=str(keyfile))
    for mode,(ext,_) in FORMATS.items():
        ref=root/('reference-'+mode+'.'+ext); actual=root/('actual-'+mode+'.'+ext)
        export(kp,ref,mode); result=run(source,actual,mode,pw,keyfile)
        assert result['active']==1 and result['total']>=4
        if mode=='Groups CSV':
            inventory=rows(actual.read_bytes()); assert inventory==rows(ref.read_bytes())
            assert result['groups']==len(inventory)
            assert sum(r['name']=='Empty folder' for r in inventory)==2
            assert any(r['name']=='Nested empty folder' and r['parent_uuid']==next(g['uuid'] for g in inventory if g['name']=='Empty folder' and json.loads(g['group_path_json'])[-2]=='Example Group') for r in inventory)
        elif mode=='Bitwarden JSON':
            content=json.loads(actual.read_bytes()); assert content==json.loads(ref.read_bytes())
            assert result['groups']==len(content['folders'])
            assert len(content['items'])==1
            assert any(f['name'].endswith('/Empty folder/Nested empty folder') for f in content['folders'])
            assert len(content['folders'])==sum(not g['recycled'] for g in extract(kp)[2])
            assert next(f['name'] for f in content['folders'] if f['id']==content['items'][0]['folderId']).endswith('/Example Group')
        elif ext=='csv':
            compare_csv(ref.read_bytes(),actual.read_bytes(),mode)
            if mode=='KeePassXC CSV':
                content=actual.read_bytes()
                assert content.startswith(b'"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"\n')
                row=rows(content)[0]
                assert row['Group']==kp.root_group.name+'/Example Group'
                assert row['Password']=='new-dummy' and row['Title']=='Synthetic account'
                assert row['Notes']=='test, quotes " and\nnewlines'
            if mode=='CSV only':
                row=rows(actual.read_bytes())[0]
                assert row['password']=='new-dummy' and row['totp']=='otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP', 'Known synthetic protected values mismatch'
                assert {x['key']:x['value'] for x in json.loads(row['custom_fields_json'])}['ProtectedExample']=='private synthetic Ω & <value>', 'Protected custom field mismatch'
        elif ext=='zip':
            with zipfile.ZipFile(ref) as rz,zipfile.ZipFile(actual) as az:
                assert az.testzip() is None
                assert rows(az.read('groups.csv'))==rows(rz.read('groups.csv'))
                assert json.loads(az.read('manifest.json'))['groups']==result['groups']
                assert any(g['path'][-1]=='Nested empty folder' for g in json.loads(az.read('groups.json')))
                compare_csv(rz.read('passwords.csv'),az.read('passwords.csv'),'CSV only')
                compare_csv(rz.read('all-entries.csv'),az.read('all-entries.csv'),'CSV only')
                assert az.read(f'binaries/{a}.bin')==b'synthetic attachment'
                assert b'old-dummy' in az.read('database-payload.xml') and b'middle-dummy' in az.read('database-payload.xml') and b'new-dummy' in az.read('database-payload.xml')
                assert 'counter=7' in rows(az.read('passwords.csv'))[0]['hotp']
                assert any(r['status']=='recycled' for r in rows(az.read('all-entries.csv')))
        elif ext=='json':
            content=json.loads(actual.read_bytes()); assert any(g['path'][-1]=='Nested empty folder' for g in content['groups']); assert content['active_entries'][0]['password']=='new-dummy';assert base64.b64decode(content['binaries_by_id'][str(a)])==b'synthetic attachment'
        else: assert b'old-dummy' in actual.read_bytes() and b'new-dummy' in actual.read_bytes()
    # Database containing groups but no login entries.
    empty_db=root/'groups-only.kdbx'; k=create_database(str(empty_db),password=pw); g=k.add_group(k.root_group,'Empty parent'); k.add_group(g,'Empty child'); k.save()
    for mode,ext in [('Groups CSV','csv'),('Bitwarden JSON','json')]:
        out=root/('groups-only-'+mode+'.'+ext); result=run(empty_db,out,mode,pw); assert result['active']==0 and result['groups']>=3
        if ext=='csv': assert any(r['name']=='Empty child' for r in rows(out.read_bytes()))
        else:
            content=json.loads(out.read_bytes()); assert content['items']==[] and any(f['name'].endswith('/Empty parent/Empty child') for f in content['folders'])
    # Distinct sibling UUIDs and reserved characters must not collapse folders.
    edge_db=root/'edge.kdbx'; k=create_database(str(edge_db),password=pw)
    left=k.add_group(k.root_group,'Same'); right=k.add_group(k.root_group,'Same')
    k.add_group(left,'Child'); k.add_group(right,'Child')
    k.add_group(k.root_group,'A/B'); k.add_group(k.root_group,'A%2FB')
    k.add_entry(left,'Note','','',notes='synthetic note'); k.save()
    k=PyKeePass(str(edge_db),password=pw)
    out=root/'edge.json'; ref=root/'edge-reference.json'; export(k,ref,'Bitwarden JSON');run(edge_db,out,'Bitwarden JSON',pw)
    actual=json.loads(out.read_text()); assert actual==json.loads(ref.read_text())
    names=[f['name'] for f in actual['folders']]; assert len(names)==len(set(names))
    assert any(n.endswith('/A%2FB') for n in names) and any(n.endswith('/A%252FB') for n in names)
    assert actual['items'][0]['type']==2
    assert not list(root.glob('.kdbx-export-*'))
    wrong=root/'wrong.csv';run(source,wrong,'CSV only','wrong',keyfile,ok=False);assert not wrong.exists()
    existing=root/'exists.csv';existing.write_text('do not overwrite');run(source,existing,'CSV only',pw,keyfile,ok=False);assert existing.read_text()=='do not overwrite'
    assert hashlib.sha256(source.read_bytes()).digest()==before
    # Key-file-only database, distinct from the password + key-file fixture.
    key_db=root/'key-only.kdbx'; k=create_database(str(key_db),password=None,keyfile=str(keyfile));k.add_entry(k.root_group,'Key only','dummy','key-only-value');k.save()
    out=root/'key-only.csv';run(key_db,out,'CSV only',None,keyfile);assert rows(out.read_bytes())[0]['password']=='key-only-value'
print('PASS: ten formats, nested and empty groups, synthetic encrypted round-trip, reference parity, OTP, attachment, history, key-only, permissions, overwrite and source integrity')
