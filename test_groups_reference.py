"""Synthetic XML-only regression checks; no actual database or credentials needed."""
import base64
import csv
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
import uuid
import zipfile
from lxml import etree
from reference_exporter import export


def fixture(with_entry=True):
    root=etree.Element('KeePassFile')
    meta=etree.SubElement(root,'Meta')
    branch=etree.SubElement(root,'Root')
    def group(parent, name, n):
        g=etree.SubElement(parent,'Group')
        etree.SubElement(g,'UUID').text=base64.b64encode(uuid.UUID(int=n).bytes).decode()
        etree.SubElement(g,'Name').text=name
        return g
    main=group(branch,'Database',1)
    occupied=group(main,'Work',2)
    empty=group(occupied,'Empty',3)
    group(empty,'Nested / literal',4)
    group(main,'Empty',5)
    recycle=group(main,'Trash',6)
    group(recycle,'Recycled child',7)
    etree.SubElement(meta,'RecycleBinUUID').text=recycle.findtext('UUID')
    if with_entry:
        for parent, n in ((occupied,8),(recycle,9)):
            e=etree.SubElement(parent,'Entry')
            etree.SubElement(e,'UUID').text=base64.b64encode(uuid.UUID(int=n).bytes).decode()
            for key,val in [('Title','Synthetic'),('Password','dummy')]:
                field=etree.SubElement(e,'String'); etree.SubElement(field,'Key').text=key; etree.SubElement(field,'Value').text=val
    return SimpleNamespace(tree=etree.ElementTree(root),binaries=[],version=(4,0))


class GroupTests(unittest.TestCase):
    def test_exports(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); kp=fixture()
            inventory=root/'groups.csv'; export(kp,inventory,'Groups CSV')
            rows=list(csv.DictReader(io.StringIO(inventory.read_text())))
            self.assertEqual(len(rows),7)
            self.assertEqual(len({r['uuid'] for r in rows}),7)
            self.assertEqual(sum(r['name']=='Empty' for r in rows),2)
            child=next(r for r in rows if r['name']=='Nested / literal')
            self.assertEqual(json.loads(child['group_path_json']),['Database','Work','Empty','Nested / literal'])
            self.assertEqual(next(r for r in rows if r['uuid']==child['parent_uuid'])['name'],'Empty')
            self.assertEqual(sum(r['recycled']=='true' for r in rows),2)
            archive=root/'all.zip'; export(kp,archive,'Complete ZIP')
            with zipfile.ZipFile(archive) as z:
                self.assertEqual(z.read('groups.csv'),inventory.read_bytes())
                self.assertEqual(json.loads(z.read('manifest.json'))['groups'],7)
            bw=root/'bw.json'; export(kp,bw,'Bitwarden JSON'); data=json.loads(bw.read_text())
            self.assertEqual(len(data['folders']),5)
            self.assertEqual(len(data['items']),1)
            self.assertEqual(next(f['name'] for f in data['folders'] if f['id']==data['items'][0]['folderId']),'Database/Work')
            self.assertTrue(any(f['name']=='Database/Work/Empty/Nested %2F literal' for f in data['folders']))
            self.assertFalse(any('Trash' in f['name'] for f in data['folders']))
            self.assertEqual(bw.stat().st_mode & 0o777,0o600)
            csvpath=root/'entries.csv'; export(kp,csvpath,'CSV only'); self.assertEqual(len(list(csv.DictReader(io.StringIO(csvpath.read_text())))),1)
            with self.assertRaises(FileExistsError): export(kp,bw,'Bitwarden JSON')
    def test_ambiguous_paths_and_note(self):
        kp=fixture()
        root=kp.tree.find('Root/Group')
        def add(parent,name,n):
            g=etree.SubElement(parent,'Group')
            etree.SubElement(g,'UUID').text=base64.b64encode(uuid.UUID(int=n).bytes).decode()
            etree.SubElement(g,'Name').text=name
            return g
        a=add(root,'Same',10); b=add(root,'Same',11)
        add(a,'Child',12); add(b,'Child',13)
        add(root,'Work/Empty',14); add(root,'Work%2FEmpty',15); add(root,'',16)
        e=etree.SubElement(a,'Entry'); etree.SubElement(e,'UUID').text=base64.b64encode(uuid.UUID(int=17).bytes).decode()
        for key,val in [('Title','Note'),('Notes','synthetic text')]:
            field=etree.SubElement(e,'String'); etree.SubElement(field,'Key').text=key; etree.SubElement(field,'Value').text=val
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/'x.json'; export(kp,target,'Bitwarden JSON'); data=json.loads(target.read_text())
            names=[f['name'] for f in data['folders']]
            self.assertEqual(len(names),len(set(names)))
            self.assertIn('Database/Work%2FEmpty',names)
            self.assertIn('Database/Work%252FEmpty',names)
            self.assertIn('Database/%00',names)
            self.assertEqual(sum('/Same~' in name and name.endswith('/Child') for name in names),2)
            note=next(i for i in data['items'] if i['name']=='Note')
            self.assertEqual(note['type'],2); self.assertNotIn('login',note)

    def test_keepassxc_csv(self):
        kp=fixture()
        g=kp.tree.find('Root/Group/Group')
        g.find('Name').text='Équipe'
        entry=g.find('Entry')
        nested=g.find('Group'); nested.find('Name').text='Banking'
        g.remove(entry); nested.append(entry)
        for key,val in [('UserName','dummy'),('URL','https://example.invalid'),('Notes','a,"b\nsecond line'),('otp','otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP')]:
            field=etree.SubElement(entry,'String'); etree.SubElement(field,'Key').text=key; etree.SubElement(field,'Value').text=val
        etree.SubElement(entry,'IconID').text='0'
        times=etree.SubElement(entry,'Times')
        etree.SubElement(times,'LastModificationTime').text='2025-01-02T03:04:05Z'
        etree.SubElement(times,'CreationTime').text='2024-01-02T03:04:05Z'
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'compat.csv'; export(kp,out,'KeePassXC CSV')
            header=b'"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"\n'
            self.assertTrue(out.read_bytes().startswith(header))
            rows=list(csv.reader(io.StringIO(out.read_bytes().decode('utf-8'),newline='')))
            self.assertEqual(len(rows),2)
            self.assertEqual(rows[1],['Database/Équipe/Banking','Synthetic','dummy','dummy','https://example.invalid','a,"b\nsecond line','otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP','0','2025-01-02T03:04:05Z','2024-01-02T03:04:05Z'])
            self.assertEqual(out.stat().st_mode & 0o777,0o600)
            empty=Path(d)/'empty.csv'; export(fixture(False),empty,'KeePassXC CSV')
            self.assertEqual(empty.read_bytes(),header)

    def test_no_entries(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/'empty.json'; export(fixture(False),target,'Bitwarden JSON'); data=json.loads(target.read_text())
            self.assertEqual(len(data['folders']),5); self.assertEqual(data['items'],[])

if __name__=='__main__': unittest.main()
