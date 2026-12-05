"""CI only: synthetic fixtures and parity with the former Python exporter.
Never use a real database in GitHub Actions. Python is not shipped in the DMG.
"""
import base64, csv, io, json, pathlib, subprocess, sys, tempfile, zipfile, os, hashlib
from pykeepass import create_database, PyKeePass
from reference_exporter import export, FORMATS

exe = str(pathlib.Path(sys.argv[1]).resolve())

def run(source, target, mode, password, keyfile=None, ok=True):
    req = dict(source=str(source),output=str(target),mode=mode,password=password,keyfile=str(keyfile) if keyfile else None)
    p = subprocess.run([exe,'--export-json'],input=json.dumps(req),text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=180)
    result=json.loads(p.stdout)
    assert result['ok'] is ok, 'Unexpected export status: '+mode+' '+str(result)
    if ok: assert target.stat().st_mode & 0o777 == 0o600
    return result

def rows(data): return list(csv.DictReader(io.StringIO(data.decode('utf-8'))))
def compare_csv(a,b,mode):
    a,b=rows(a),rows(b)
    assert len(a)==len(b), 'Row count mismatch'
    if mode=='CSV only':
        keys=['name','url','username','password','notes','totp','hotp','group','uuid','status','history_index','tags']
        for l,r in zip(a,b):
            assert all(l[k]==r[k] for k in keys), 'Universal row mismatch'
            for k in ['custom_fields_json','all_fields_json']:
                assert {x['key']:x['value'] for x in json.loads(l[k])}=={x['key']:x['value'] for x in json.loads(r[k])}, 'Field mismatch'
    else:
        assert a==b, 'Destination format mismatch: '+mode

with tempfile.TemporaryDirectory() as d:
    root=pathlib.Path(d); source=root/'dummy.kdbx'; keyfile=root/'key.bin'; keyfile.write_bytes(bytes(range(32)))
    pw='synthetic-fixture-only'
    kp=create_database(str(source),password=pw,keyfile=str(keyfile))
    group=kp.add_group(kp.root_group,'Example Group')
    e=kp.add_entry(group,'Synthetic account','dummy','old-dummy',url='https://example.invalid',notes='test, quotes " and\nnewlines')
    e.save_history(); e.password='middle-dummy'; e.save_history(); e.password='new-dummy'; e.otp='otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP'; e.set_custom_property('ExampleField','fake custom value')
    a=kp.add_binary(b'synthetic attachment'); e.add_attachment(a,'example.txt')
    e.set_custom_property('HmacOtp-Secret-Base32','JBSWY3DPEHPK3PXP'); e.set_custom_property('HmacOtp-Counter','7')
    removed=kp.add_entry(group,'Recycled example','deleted','not-active'); kp.trash_entry(removed)
    kp.save(); before=hashlib.sha256(source.read_bytes()).digest(); kp=PyKeePass(str(source),password=pw,keyfile=str(keyfile))
    for mode,(ext,_) in FORMATS.items():
        ref=root/('reference-'+mode+'.'+ext); actual=root/('actual-'+mode+'.'+ext)
        export(kp,ref,mode); result=run(source,actual,mode,pw,keyfile)
        assert result['active']==1 and result['total']>=4
        if ext=='csv': compare_csv(ref.read_bytes(),actual.read_bytes(),mode)
        elif ext=='zip':
            with zipfile.ZipFile(ref) as rz,zipfile.ZipFile(actual) as az:
                assert az.testzip() is None
                compare_csv(rz.read('passwords.csv'),az.read('passwords.csv'),'CSV only')
                compare_csv(rz.read('all-entries.csv'),az.read('all-entries.csv'),'CSV only')
                assert az.read(f'binaries/{a}.bin')==b'synthetic attachment'
                assert b'old-dummy' in az.read('database-payload.xml') and b'middle-dummy' in az.read('database-payload.xml') and b'new-dummy' in az.read('database-payload.xml')
                assert 'counter=7' in rows(az.read('passwords.csv'))[0]['hotp']
                assert any(r['status']=='recycled' for r in rows(az.read('all-entries.csv')))
        elif ext=='json':
            content=json.loads(actual.read_bytes()); assert content['active_entries'][0]['password']=='new-dummy';assert base64.b64decode(content['binaries_by_id'][str(a)])==b'synthetic attachment'
        else: assert b'old-dummy' in actual.read_bytes() and b'new-dummy' in actual.read_bytes()
    wrong=root/'wrong.csv';run(source,wrong,'CSV only','wrong',keyfile,ok=False);assert not wrong.exists()
    existing=root/'exists.csv';existing.write_text('do not overwrite');run(source,existing,'CSV only',pw,keyfile,ok=False);assert existing.read_text()=='do not overwrite'
    assert hashlib.sha256(source.read_bytes()).digest()==before
    # Key-file-only database, distinct from the password + key-file fixture.
    key_db=root/'key-only.kdbx'; k=create_database(str(key_db),password=None,keyfile=str(keyfile));k.add_entry(k.root_group,'Key only','dummy','key-only-value');k.save()
    out=root/'key-only.csv';run(key_db,out,'CSV only',None,keyfile);assert rows(out.read_bytes())[0]['password']=='key-only-value'
print('PASS: seven formats, synthetic encrypted round-trip, reference parity, OTP, attachment, history, key-only, permissions, overwrite and source integrity')
