"""CI-only patch of the pinned keepass-rs 0.18.5 XML parser.
Uses Cargo's registry download and verification, never a real database.
No replacement cryptography; uses the original crate's Cipher implementation.
"""
from pathlib import Path
import os, shutil, subprocess, tempfile

ROOT = Path(__file__).resolve().parent
VERSION = '0.18.5'
DEST = ROOT / 'build' / 'patched-keepass'

PATCH = r'''
// KDBX's inner cipher is a single stream. Decode in the XML's physical order
// before serde groups entry strings and history into separate collections.
// Re-encode the decoded bytes as base64 only for the internal serde handoff;
// the normal model then uses PlainCipher and retains the protection flags.
fn decode_in_document_order(
    data: &[u8],
    cipher: &mut dyn Cipher,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ParseXmlError> {
    use quick_xml::{events::{BytesStart, BytesText, Event}, Reader, Writer};
    use zeroize::Zeroizing;
    fn protected(start: &BytesStart<'_>) -> Result<bool, ParseXmlError> {
        let mut result = false;
        for attr in start.attributes() {
            let attr = attr.map_err(|_| ParseXmlError::ProtectedOrder)?;
            if attr.key.as_ref() == b"Protected" {
                let value = attr.value.as_ref();
                if value.eq_ignore_ascii_case(b"true") || value == b"1" {
                    result = true;
                } else if !value.eq_ignore_ascii_case(b"false") && value != b"0" {
                    return Err(ParseXmlError::ProtectedOrder);
                }
            }
        }
        Ok(result)
    }
    fn supported(name: &[u8], parents: &[Vec<u8>]) -> Option<bool> {
        // true = protected string (must be valid UTF-8), false = binary pool.
        if name == b"Value" && parents.len() >= 2
            && parents[parents.len()-1].as_slice() == b"String"
            && parents[parents.len()-2].as_slice() == b"Entry" {
            return Some(true);
        }
        if name == b"Binary" && parents.len() == 3
            && parents[0].as_slice() == b"KeePassFile"
            && parents[1].as_slice() == b"Meta" && parents[2].as_slice() == b"Binaries" {
            return Some(false);
        }
        None
    }
    let mut reader = Reader::from_reader(data);
    let mut output = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut parents: Vec<Vec<u8>> = Vec::new();
    {
        let mut writer = Writer::new(&mut *output);
        loop {
            let event = reader.read_event().map_err(|_| ParseXmlError::ProtectedOrder)?;
            match event {
                Event::Start(start) => {
                    let name = start.name().as_ref().to_vec();
                    if protected(&start)? {
                        let is_string = supported(&name, &parents).ok_or(ParseXmlError::ProtectedOrder)?;
                        let mut encoded = Zeroizing::new(Vec::<u8>::new());
                        let end = loop {
                            match reader.read_event().map_err(|_| ParseXmlError::ProtectedOrder)? {
                                Event::Text(t) => encoded.extend_from_slice(t.as_ref()),
                                Event::CData(t) => encoded.extend_from_slice(t.as_ref()),
                                Event::End(e) if e.name().as_ref() == name.as_slice() => break e,
                                _ => return Err(ParseXmlError::ProtectedOrder),
                            }
                        };
                        encoded.retain(|b| !b.is_ascii_whitespace());
                        let encrypted = base64_engine::STANDARD.decode(encoded.as_slice())
                            .map_err(|_| ParseXmlError::ProtectedOrder)?;
                        let decoded = Zeroizing::new(cipher.decrypt(&encrypted)
                            .map_err(|_| ParseXmlError::ProtectedOrder)?);
                        if is_string && std::str::from_utf8(decoded.as_slice()).is_err() {
                            return Err(ParseXmlError::ProtectedOrder);
                        }
                        let encoded_plain = Zeroizing::new(base64_engine::STANDARD.encode(decoded.as_slice()));
                        writer.write_event(Event::Start(start)).map_err(|_| ParseXmlError::ProtectedOrder)?;
                        writer.write_event(Event::Text(BytesText::new(encoded_plain.as_str())))
                            .map_err(|_| ParseXmlError::ProtectedOrder)?;
                        writer.write_event(Event::End(end)).map_err(|_| ParseXmlError::ProtectedOrder)?;
                    } else {
                        parents.push(name);
                        writer.write_event(Event::Start(start)).map_err(|_| ParseXmlError::ProtectedOrder)?;
                    }
                }
                Event::Empty(start) => {
                    if protected(&start)? && supported(start.name().as_ref(), &parents).is_none() {
                        return Err(ParseXmlError::ProtectedOrder);
                    }
                    writer.write_event(Event::Empty(start)).map_err(|_| ParseXmlError::ProtectedOrder)?;
                }
                Event::End(end) => {
                    if parents.pop().as_deref() != Some(end.name().as_ref()) {
                        return Err(ParseXmlError::ProtectedOrder);
                    }
                    writer.write_event(Event::End(end)).map_err(|_| ParseXmlError::ProtectedOrder)?;
                }
                Event::Eof => {
                    if !parents.is_empty() { return Err(ParseXmlError::ProtectedOrder); }
                    break;
                }
                Event::DocType(_) => return Err(ParseXmlError::ProtectedOrder),
                other => writer.write_event(other).map_err(|_| ParseXmlError::ProtectedOrder)?,
            }
        }
    }
    Ok(output)
}
'''
OLD = "    let kdbx: KeePassFile = quick_xml::de::from_reader(data)?;\n    kdbx.xml_to_db(inner_decryptor, header_attachments)"
NEW = "    let decoded = decode_in_document_order(data, inner_decryptor)?;\n    let kdbx: KeePassFile = quick_xml::de::from_reader(decoded.as_slice())?;\n    kdbx.xml_to_db(&mut crate::crypt::ciphers::PlainCipher, header_attachments)"
ERROR_MARKER = 'pub enum ParseXmlError {'
ERROR_VARIANT = '\n    #[error("Unsupported or invalid protected XML value")]\n    ProtectedOrder,\n'

def patch_source(source):
    if source.count(OLD) != 1 or source.count(ERROR_MARKER) != 1:
        raise RuntimeError('Unexpected keepass source; refusing to apply patch')
    return source.replace(OLD, NEW, 1).replace(ERROR_MARKER, ERROR_MARKER+ERROR_VARIANT, 1) + '\n' + PATCH

def main():
    # cargo info fetches the exact registry crate without resolving our path patch.
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(['cargo','info',f'keepass@{VERSION}','--registry','crates-io'],cwd=tmp,check=True)
    home = Path(os.environ.get('CARGO_HOME', str(Path.home()/'.cargo')))
    matches = sorted((home/'registry'/'src').glob(f'index.crates.io-*/keepass-{VERSION}'))
    if len(matches) != 1:
        raise RuntimeError(f'Expected exactly one registry source for keepass {VERSION}; found {len(matches)}')
    origin = matches[0]
    rel = Path('src/format/xml_db/mod.rs')
    fixed = patch_source((origin/rel).read_text(encoding='utf-8'))
    if DEST.exists(): shutil.rmtree(DEST)
    shutil.copytree(origin, DEST)
    (DEST/rel).write_text(fixed, encoding='utf-8')
    print(f'Prepared patched keepass {VERSION}: protected values decoded in XML order')

if __name__ == '__main__': main()
