//! Local read-only KDBX exporter. The C ABI returns only a status, not secrets.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::{DateTime, Utc};
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use keepass::{db::EntryRef, Database, DatabaseKey};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
const URI_ENCODE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, ffi::{c_char, CString}, fs::{self, File, OpenOptions}, io::{Cursor, Write}, os::unix::fs::{OpenOptionsExt, DirBuilderExt}, path::{Path, PathBuf}, panic::{catch_unwind, AssertUnwindSafe}};
use xmltree::{Element, XMLNode};
use zeroize::{Zeroize, Zeroizing};
use zip::{write::SimpleFileOptions, ZipWriter, CompressionMethod};

type Res<T> = Result<T, Box<dyn std::error::Error>>;
type Row = BTreeMap<String, String>;
const HEADERS: &[&str] = &["name","url","username","password","notes","totp","otp","hotp","group","group_path_json","group_uuid","uuid","status","history_index","tags","created","modified","accessed","expires","expiry_time","usage_count","icon_id","custom_icon_uuid","override_url","foreground_color","background_color","custom_fields_json","all_fields_json","attachments_json","times_raw_json","entry_xml"];
const KEEPASSXC_HEADERS: [&str; 10] = ["Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"];
const KEEPASSXC_FIELDS: [&str; 10] = ["group","name","username","password","url","notes","totp","icon_id","modified","created"];
const STANDARD_FIELDS: &[&str] = &["Title","URL","UserName","Password","Notes"];
#[derive(Deserialize)]
struct Request { source: String, keyfile: Option<String>, password: Option<String>, output: String, mode: String }
fn text(e: &Element, k: &str) -> String { e.get_child(k).and_then(Element::get_text).map(|v|v.into_owned()).unwrap_or_default() }
fn children<'a>(e: &'a Element, k: &'a str) -> impl Iterator<Item=&'a Element> { e.children.iter().filter_map(move |n|match n { XMLNode::Element(x) if x.name == k => Some(x), _ => None }) }
fn xml(e: &Element) -> Res<String> { let mut b=Vec::new(); e.write_with_config(&mut b, xmltree::EmitterConfig::new().write_document_declaration(false))?; Ok(String::from_utf8(b)?) }
fn j(v: &impl serde::Serialize) -> Res<String> { Ok(serde_json::to_string(v)?) }
fn raw_date(s: &str) -> String {
    if let Ok(bytes)=STANDARD.decode(s) { if let Ok(b)=<[u8;8]>::try_from(bytes) { if let Some(sec)=i64::from_le_bytes(b).checked_sub(62135596800) { if let Some(d)=DateTime::<Utc>::from_timestamp(sec,0) { return d.to_rfc3339_opts(chrono::SecondsFormat::Secs,true); } } } } s.into()
}
fn get<'a>(f: &'a Row, k: &str) -> &'a str { f.get(k).map(String::as_str).unwrap_or("") }
fn enc(s: &str) -> String { utf8_percent_encode(s, URI_ENCODE).to_string() }
fn otp_uri(f: &Row, prefix: &str, kind: &str) -> Option<String> {
    let candidates: Vec<_> = ["-Base32","-Hex","-Base64",""].iter().filter_map(|suffix| { let v=get(f,&format!("{prefix}-Secret{suffix}")); if v.is_empty(){None}else{Some((*suffix,v))} }).collect();
    if candidates.len()!=1 {return None} let (suffix,secret)=candidates[0];
    let clean: String=secret.chars().filter(|c|!c.is_whitespace()).collect();
    let raw=match suffix { "-Base32"=>BASE32_NOPAD.decode(clean.trim_end_matches('=').to_ascii_uppercase().as_bytes()).ok()?, "-Hex"=>HEXLOWER.decode(clean.to_ascii_lowercase().as_bytes()).ok()?, "-Base64"=>STANDARD.decode(clean).ok()?, _=>secret.as_bytes().to_vec() };
    if raw.is_empty(){return None}
    let setting=|s:&str,default:&str| {let v=get(f,&format!("{prefix}-{s}")); if v.is_empty(){default.to_string()}else{v.to_string()}};
    let label=[get(f,"Title"),get(f,"UserName"),"Account"].into_iter().find(|v|!v.is_empty())?;
    let mut uri=format!("otpauth://{kind}/{}?secret={}",enc(label),BASE32_NOPAD.encode(&raw));
    if kind=="totp" { let alg=setting("Algorithm","HMAC-SHA-1").to_ascii_uppercase().replace("HMAC-","").replace('-',""); let digits=setting("Length","6").parse::<u32>().ok()?; let period=setting("Period","30").parse::<u32>().ok()?; if !["SHA1","SHA256","SHA512"].contains(&alg.as_str())|| !(1..=8).contains(&digits)||period==0{return None} uri+=&format!("&algorithm={alg}&digits={digits}&period={period}"); } else { let count=setting("Counter","0").parse::<u64>().ok()?; uri+=&format!("&counter={count}"); }
    Some(uri)
}
fn otp_fields(f:&Row)->(String,String,String) {
    let mut otp=[get(f,"otp"),get(f,"OTP")].into_iter().find(|s|!s.is_empty()).unwrap_or("").to_string();
    if otp.is_empty()&&!get(f,"TOTP Seed").is_empty(){let mut alt=f.clone(); let mut parts=get(f,"TOTP Settings").split(';'); alt.insert("TimeOtp-Secret-Base32".into(),get(f,"TOTP Seed").into()); alt.insert("TimeOtp-Period".into(),parts.next().unwrap_or("30").into()); alt.insert("TimeOtp-Length".into(),parts.next().unwrap_or("6").into()); otp=otp_uri(&alt,"TimeOtp","totp").unwrap_or_default();}
    let totp=if otp.to_ascii_lowercase().starts_with("otpauth://totp/"){otp.clone()}else{otp_uri(f,"TimeOtp","totp").unwrap_or_default()};
    let hotp=if otp.to_ascii_lowercase().starts_with("otpauth://hotp/"){otp.clone()}else{otp_uri(f,"HmacOtp","hotp").unwrap_or_default()};
    if otp.is_empty(){otp=if !totp.is_empty(){totp.clone()}else{hotp.clone()}} (totp,otp,hotp)
}
#[derive(Default)]
struct Extract { active:Vec<Row>, all:Vec<Row>, groups:Vec<Value>, binaries:BTreeMap<String,Vec<u8>> }
impl Drop for Extract {
    fn drop(&mut self) {
        for row in self.active.iter_mut().chain(self.all.iter_mut()) {
            for value in row.values_mut() { value.zeroize(); }
        }
        for bytes in self.binaries.values_mut() { bytes.zeroize(); }
    }
}
// Copy only group metadata, never clone the entire descendant tree.
fn group_metadata(g:&Element)->Element {
    let mut meta=Element::new(&g.name);
    meta.prefix=g.prefix.clone(); meta.namespace=g.namespace.clone();
    meta.namespaces=g.namespaces.clone(); meta.attributes=g.attributes.clone();
    meta.children=g.children.iter().filter(|n|!matches!(n,XMLNode::Element(x) if x.name=="Entry"||x.name=="Group")).cloned().collect();
    meta
}
fn inventory(g:&Element,recycle:&str,parent:&[String],parent_id:&str,recycled:bool,out:&mut Extract)->Res<(usize,usize)> {
    let gid=text(g,"UUID"); let recycled=recycled||(!recycle.is_empty()&&gid==recycle);
    let mut path=parent.to_vec(); path.push(text(g,"Name"));
    out.groups.push(json!({"uuid":gid,"parent_uuid":parent_id,"path":path,"recycled":recycled}));
    let (mut active,mut total)=(0,0);
    for e in children(g,"Entry") {
        if !recycled {active+=1;}
        total+=1+e.get_child("History").map(|h|children(h,"Entry").count()).unwrap_or(0);
    }
    for child in children(g,"Group") {let (a,t)=inventory(child,recycle,&path,&gid,recycled,out)?;active+=a;total+=t;}
    Ok((active,total))
}
// Copy plaintext from the library's validated entry model into the raw XML. Do
// not implement inner-stream crypto; reject unmatched protected values below.
fn hydrate_entry(e:&mut Element, model:&EntryRef<'_>, out:&mut Extract)->Res<()> {
    let mut seen=std::collections::BTreeSet::new();
    for n in &mut e.children { if let XMLNode::Element(field)=n { if field.name=="String" {
        let key=text(field,"Key"); if !seen.insert(key.clone()){return Err("Duplicate entry field".into())} let val=field.get_mut_child("Value").ok_or("Missing entry value")?;
        let decoded=model.get(&key).ok_or("Unmatched entry field")?;
        let protected=val.attributes.get("Protected").is_some_and(|v|v.eq_ignore_ascii_case("true")||v=="1");
        if !protected && val.get_text().map(|v|v.into_owned()).unwrap_or_default()!=decoded {return Err("Entry field mismatch".into())}
        val.children=vec![XMLNode::Text(decoded.to_string())]; val.attributes.remove("Protected");
    } else if field.name=="Binary" {
        let name=text(field,"Key"); let val=field.get_mut_child("Value").ok_or("Missing binary value")?;
        let data=model.attachment_by_name(&name).ok_or("Unmatched attachment")?;
        // Preserve original ref IDs where present; inline content stays inline.
        if let Some(id)=val.attributes.get("Ref") { let id=id.parse::<u64>()?.to_string(); let bytes=data.get().to_vec(); if let Some(existing)=out.binaries.get(&id){if existing!=&bytes{return Err("Conflicting binary references".into())}}else{out.binaries.insert(id,bytes);} }
        else { val.children=vec![XMLNode::Text(STANDARD.encode(data.get()))]; val.attributes.remove("Protected"); val.attributes.remove("Compressed"); }
    } } }
    Ok(())
}
fn entry_row(e:&Element,path:&[String],gid:&str,status:&str,index:&str)->Res<Row>{
    let mut f=Row::new(); let mut fields=Vec::new(); let mut custom=Vec::new();
    for s in children(e,"String"){let key=text(s,"Key");let value=text(s,"Value");f.insert(key.clone(),value.clone());let field=json!({"key":key,"value":value,"attributes":s.get_child("Value").map(|v| &v.attributes)});if !STANDARD_FIELDS.contains(&key.as_str()){custom.push(field.clone());}fields.push(field);}
    let (totp,otp,hotp)=otp_fields(&f); let mut r=Row::new();
    for (k,v) in [("name","Title"),("url","URL"),("username","UserName"),("password","Password"),("notes","Notes")]{r.insert(k.into(),get(&f,v).into());}
    for (k,v) in [("totp",totp),("otp",otp),("hotp",hotp),("group",path.join("/")),("group_path_json",j(&path)?),("group_uuid",gid.into()),("uuid",text(e,"UUID")),("status",status.into()),("history_index",index.into()),("custom_fields_json",j(&custom)?),("all_fields_json",j(&fields)?)]{r.insert(k.into(),v);}
    for (k,v) in [("tags","Tags"),("icon_id","IconID"),("custom_icon_uuid","CustomIconUUID"),("override_url","OverrideURL"),("foreground_color","ForegroundColor"),("background_color","BackgroundColor")]{r.insert(k.into(),text(e,v));}
    let mut times=Row::new();if let Some(t)=e.get_child("Times"){for n in &t.children {if let XMLNode::Element(x)=n{times.insert(x.name.clone(),x.get_text().map(|v|v.into_owned()).unwrap_or_default());}}}
    for (k,v) in [("created","CreationTime"),("modified","LastModificationTime"),("accessed","LastAccessTime"),("expiry_time","ExpiryTime")]{r.insert(k.into(),raw_date(get(&times,v)));} r.insert("expires".into(),get(&times,"Expires").into()); r.insert("usage_count".into(),get(&times,"UsageCount").into()); r.insert("times_raw_json".into(),j(&times)?);
    let refs:Vec<_>=children(e,"Binary").map(|b|{let id=b.get_child("Value").and_then(|v|v.attributes.get("Ref"));json!({"name":text(b,"Key"),"ref":id,"archive_path":id.and_then(|x|x.parse::<u64>().ok()).map(|i|format!("binaries/{i}.bin"))})}).collect(); r.insert("attachments_json".into(),j(&refs)?);
    let mut shallow=e.clone(); shallow.children.retain(|n|!matches!(n,XMLNode::Element(x) if x.name=="History"));r.insert("entry_xml".into(),xml(&shallow)?);Ok(r)
}
fn walk(g:&mut Element,index:&BTreeMap<Vec<u8>,EntryRef<'_>>,recycle:&str,parent:&[String],parent_id:&str,recycled:bool,out:&mut Extract)->Res<()> {
    let gid=text(g,"UUID"); let recycled=recycled||(!recycle.is_empty()&&gid==recycle); let mut path=parent.to_vec();path.push(text(g,"Name"));
    let meta=group_metadata(g);out.groups.push(json!({"uuid":gid,"parent_uuid":parent_id,"path":path,"recycled":recycled,"metadata_xml":xml(&meta)?}));
    for n in &mut g.children{if let XMLNode::Element(e)=n{if e.name=="Entry"{
        let uuid=STANDARD.decode(text(e,"UUID"))?; let model=index.get(&uuid).ok_or("Entry UUID not found")?;
        hydrate_entry(e,model,out)?;let row=entry_row(e,&path,&gid,if recycled{"recycled"}else{"active"},"")?;if !recycled{out.active.push(row.clone())}out.all.push(row);
        if let Some(h)=e.get_mut_child("History"){let mut i=0;for n in &mut h.children{if let XMLNode::Element(h)=n{if h.name=="Entry"{let historical=model.historical(i).ok_or("Missing historical entry")?;hydrate_entry(h,&historical,out)?;out.all.push(entry_row(h,&path,&gid,if recycled{"recycled_history"}else{"history"},&(i+1).to_string())?);i+=1;}}}if model.historical(i).is_some(){return Err("History count mismatch".into())}}else if model.historical(0).is_some(){return Err("History missing".into())}
    }else if e.name=="Group"{walk(e,index,recycle,&path,&gid,recycled,out)?;}}} Ok(())
}
fn contains_protected(e:&Element)->bool{e.attributes.get("Protected").is_some_and(|s|s.eq_ignore_ascii_case("true")||s=="1")||e.children.iter().any(|n|matches!(n,XMLNode::Element(x) if contains_protected(x)))}
fn csv_bytes(rows:&[Row],mode:&str)->Res<Vec<u8>>{csv_bytes_with_paths(rows,mode,None)}
fn csv_bytes_with_paths(rows:&[Row],mode:&str,paths:Option<&BTreeMap<String,String>>)->Res<Vec<u8>>{
    let terminator=if mode=="KeePassXC CSV" {csv::Terminator::Any(b'\n')} else {csv::Terminator::CRLF};
    let mut w=csv::WriterBuilder::new().quote_style(csv::QuoteStyle::Always).terminator(terminator).from_writer(Vec::new());
    match mode{
        "KeePassXC CSV"=>{w.write_record(KEEPASSXC_HEADERS)?;for r in rows{w.write_record(KEEPASSXC_FIELDS.map(|k|get(r,k)))?;}}
        "Apple Passwords"|"1Password"=>{if mode=="Apple Passwords"{w.write_record(["Title","URL","Username","Password","Notes","OTPAuth"])?}else{w.write_record(["Title","Website","Username","Password","Notes","One-time password"])?}for r in rows{w.write_record(["name","url","username","password","notes","totp"].map(|k|get(r,k)))?;}}
        "Bitwarden"=>{w.write_record(["folder","favorite","type","name","notes","fields","reprompt","login_uri","login_username","login_password","login_totp"])?;for r in rows{let custom:Vec<Value>=serde_json::from_str(get(r,"custom_fields_json"))?;let pairs=custom.iter().filter_map(|x|{let k=x["key"].as_str()?;if ["otp","OTP"].contains(&k)&&x["value"].as_str()==Some(get(r,"totp")){None}else{Some(format!("{k}: {}",x["value"].as_str().unwrap_or("")))}}).collect::<Vec<_>>().join("\n");w.write_record([paths.and_then(|p|p.get(get(r,"group_uuid"))).map(String::as_str).unwrap_or_else(||get(r,"group")),"","login",get(r,"name"),get(r,"notes"),&pairs,"",get(r,"url"),get(r,"username"),get(r,"password"),get(r,"totp")])?;}}
        _=>{w.write_record(HEADERS)?;for r in rows{w.write_record(HEADERS.iter().map(|k|get(r,k)))?;}}
    } Ok(w.into_inner()?)
}
// Group inventory is independent of entry rows, including empty and recycled groups.
fn groups_csv(groups:&[Value])->Res<Vec<u8>> {
    let mut w=csv::WriterBuilder::new().quote_style(csv::QuoteStyle::Always).terminator(csv::Terminator::CRLF).from_writer(Vec::new());
    w.write_record(["uuid","parent_uuid","name","group","group_path_json","recycled"])?;
    for g in groups {
        let path:Vec<String>=serde_json::from_value(g["path"].clone())?;
        w.write_record([g["uuid"].as_str().unwrap_or(""),g["parent_uuid"].as_str().unwrap_or(""),path.last().map(String::as_str).unwrap_or(""),&path.join("/"),&j(&path)?,if g["recycled"]==true {"true"} else {"false"}])?;
    }
    Ok(w.into_inner()?)
}
// KeePass UUIDs are base64-encoded 16-byte values; Bitwarden uses UUID strings.
fn bitwarden_id(s:&str)->Res<String> {
    let b=STANDARD.decode(s)?;
    if b.len()!=16 {return Err("Invalid group or entry UUID".into())}
    let h=HEXLOWER.encode(&b);
    Ok(format!("{}-{}-{}-{}-{}",&h[..8],&h[8..12],&h[12..16],&h[16..20],&h[20..]))
}
fn folder_segment(name:&str)->String {
    if name.is_empty(){return "%00".into()}
    name.replace('%',"%25").replace('/',"%2F").replace('~',"%7E")
}
fn bitwarden_folders(groups:&[Value])->Res<BTreeMap<String,String>> {
    let mut counts=BTreeMap::new();
    for g in groups.iter().filter(|g|g["recycled"]!=true) {
        let parent=g["parent_uuid"].as_str().ok_or("Missing parent UUID")?;
        let name=g["path"].as_array().and_then(|p|p.last()).and_then(Value::as_str).ok_or("Missing group name")?;
        *counts.entry((parent,name)).or_insert(0usize)+=1;
    }
    let mut paths:BTreeMap<String,String>=BTreeMap::new();
    for g in groups.iter().filter(|g|g["recycled"]!=true) {
        let raw=g["uuid"].as_str().ok_or("Missing group UUID")?;
        let parent=g["parent_uuid"].as_str().ok_or("Missing parent UUID")?;
        let name=g["path"].as_array().and_then(|p|p.last()).and_then(Value::as_str).ok_or("Missing group name")?;
        let mut segment=folder_segment(name);
        if counts.get(&(parent,name)).copied().unwrap_or(0)>1 {segment+=&format!("~{}",bitwarden_id(raw)?);}
        let path=if parent.is_empty(){segment}else{format!("{}/{}",paths.get(parent).ok_or("Missing parent group")?,segment)};
        if paths.insert(raw.into(),path).is_some(){return Err("Duplicate group UUID".into())}
    }
    Ok(paths)
}
fn bitwarden_json(x:&Extract)->Res<Value> {
    let paths=bitwarden_folders(&x.groups)?;
    let mut folders=Vec::new(); let mut ids=BTreeMap::new();
    for g in x.groups.iter().filter(|g|g["recycled"]!=true) {
        let raw=g["uuid"].as_str().ok_or("Missing group UUID")?;
        let id=bitwarden_id(raw)?;
        ids.insert(raw.to_string(),id.clone());
        folders.push(json!({"id":id,"name":paths.get(raw).ok_or("Missing folder path")?}));
    }
    let mut items=Vec::new();
    for r in &x.active {
        let folder=ids.get(get(r,"group_uuid")).ok_or("Missing active group")?;
        let custom:Vec<Value>=serde_json::from_str(get(r,"custom_fields_json"))?;
        // Keep raw OTP fields when they were not represented by login.totp.
        let fields:Vec<_>=custom.iter().filter(|v|!matches!(v["key"].as_str(),Some("otp"|"OTP"))||v["value"].as_str()!=Some(get(r,"totp"))).map(|v|json!({"name":v["key"],"value":v["value"],"type":1})).collect();
        let note_only=!get(r,"notes").is_empty() && ["url","username","password","otp","totp","hotp"].iter().all(|k|get(r,k).is_empty()) && custom.is_empty();
        let mut item=json!({"id":bitwarden_id(get(r,"uuid"))?,"organizationId":null,"folderId":folder,"type":if note_only {2} else {1},"reprompt":0,"name":get(r,"name"),"notes":get(r,"notes"),"favorite":false,"fields":fields,"collectionIds":null});
        if note_only {item["secureNote"]=json!({"type":0});} else {
            let uris=if get(r,"url").is_empty(){vec![]}else{vec![json!({"match":null,"uri":get(r,"url")})]};
            item["login"]=json!({"uris":uris,"username":get(r,"username"),"password":get(r,"password"),"totp":get(r,"totp")});
        }
        items.push(item);
    }
    Ok(json!({"encrypted":false,"folders":folders,"items":items}))
}
// Stage plaintext in a newly created private directory beside the destination.
// hard_link publishes the fully synced inode atomically without replacing a file.
// A filesystem without hard-link support fails closed. Crash leftovers are private.
struct Stage(PathBuf);
impl Drop for Stage {fn drop(&mut self){let _=fs::remove_file(self.0.join("export"));let _=fs::remove_dir(&self.0);}}
fn atomic_export(target:&Path,write:impl FnOnce(File)->Res<()>)->Res<()> {
    let parent=target.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or_else(||Path::new("."));
    static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
    let stage=loop {
        let n=NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed);
        let path=parent.join(format!(".kdbx-export-{}-{n}",std::process::id()));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(())=>break Stage(path),
            Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>continue,
            Err(e)=>return Err(e.into()),
        }
    };
    let temp=stage.0.join("export");
    let file=OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temp)?;
    write(file)?;
    fs::hard_link(&temp,target)?;
    Ok(())
}
fn write_output(file:File,mode:&str,x:&Extract,root:&Element)->Res<()> {
    let mut f=file;
    match mode {
        "Complete ZIP"=>{let mut z=ZipWriter::new(f);let opts=SimpleFileOptions::default().compression_method(CompressionMethod::Deflated).unix_permissions(0o600).large_file(true);let mut put=|name:&str,data:&[u8]|->Res<()> {z.start_file(name,opts)?;z.write_all(data)?;Ok(())};
            put("passwords.csv",&csv_bytes(&x.active,"CSV only")?)?;put("all-entries.csv",&csv_bytes(&x.all,"CSV only")?)?;put("database-payload.xml",xml(root)?.as_bytes())?;put("groups.json",j(&x.groups)?.as_bytes())?;put("groups.csv",&groups_csv(&x.groups)?)?;
            let mut manifest=Vec::new();for(id,bytes)in &x.binaries{let name=format!("binaries/{id}.bin");put(&name,bytes)?;manifest.push(json!({"id":id,"path":name,"bytes":bytes.len(),"sha256":format!("{:x}",Sha256::digest(bytes))}));}
            put("manifest.json",j(&json!({"format":"KDBX Exporter","active_entries":x.active.len(),"all_entry_versions":x.all.len(),"groups":x.groups.len(),"active_groups":x.groups.iter().filter(|g|g["recycled"]!=true).count(),"binaries":manifest}))?.as_bytes())?;put("READ-ME.txt",b"UNENCRYPTED. Keep the original KDBX. passwords.csv contains active entries; all-entries.csv also includes history and recycled entries. groups.json and groups.csv include every group, even empty groups. Binary IDs match XML references; unreferenced binaries are named orphan-*.bin. The XML is decoded, not a guaranteed re-import file. Never open CSV in a spreadsheet.")?;drop(put);z.finish()?.sync_all()?;}
        "Groups CSV"=>{f.write_all(&groups_csv(&x.groups)?)?;f.sync_all()?;}
        "Bitwarden JSON"=>{serde_json::to_writer(&mut f,&bitwarden_json(x)?)?;f.sync_all()?;}
        "JSON"=>{let bins:BTreeMap<_,_>=x.binaries.iter().map(|(k,v)|(k,STANDARD.encode(v))).collect();serde_json::to_writer(&mut f,&json!({"format":"KDBX Exporter","active_entries":x.active,"all_entries":x.all,"groups":x.groups,"database_xml":xml(root)?,"binaries_by_id":bins}))?;f.sync_all()?;}
        "XML"=>{f.write_all(xml(root)?.as_bytes())?;f.sync_all()?;}
        "Bitwarden"=>{let paths=bitwarden_folders(&x.groups)?;f.write_all(&Zeroizing::new(csv_bytes_with_paths(&x.active,mode,Some(&paths))?))?;f.sync_all()?;}
        _=>{f.write_all(&Zeroizing::new(csv_bytes(&x.active,mode)?))?;f.sync_all()?;}
    }Ok(())
}
fn run(req:Request)->Res<(usize,usize,Option<usize>)>{
    let ext=match req.mode.as_str(){"KeePassXC CSV"|"CSV only"|"Apple Passwords"|"Bitwarden"|"1Password"|"Groups CSV"=>"csv","Complete ZIP"=>"zip","JSON"|"Bitwarden JSON"=>"json","XML"=>"xml",_=>return Err("Invalid export format".into())};let target=Path::new(&req.output);if !target.extension().and_then(|v|v.to_str()).is_some_and(|v|v.eq_ignore_ascii_case(ext)){return Err("Wrong output extension".into())}
    let password=req.password.map(Zeroizing::new);let mut key=DatabaseKey::new();if let Some(p)=password.as_ref(){key=key.with_password(p.as_str())}if let Some(path)=req.keyfile{key=key.with_keyfile(&mut File::open(path)?)?;}drop(password);
    let data=fs::read(&req.source)?;if !data.starts_with(&[3,217,162,154,103,251,75,181]){return Err("Unsupported file format".into())}
    let db=Database::parse(&data,key.clone()).map_err(|_|"Cannot unlock or parse KDBX. Check password, key file and database compatibility.")?;let raw=Zeroizing::new(Database::get_xml(&mut Cursor::new(&data),key)?);let mut root=Element::parse(raw.as_slice())?;if root.name!="KeePassFile"{return Err("Unexpected XML root".into())}
    let recycle=root.get_child("Meta").map(|m|text(m,"RecycleBinUUID")).unwrap_or_default();let mut x=Extract::default();let g=root.get_mut_child("Root").and_then(|r|r.get_mut_child("Group")).ok_or("Missing database group")?;if req.mode=="Groups CSV" {
        let (active,total)=inventory(g,&recycle,&[],"",false,&mut x)?;
        atomic_export(target,|file|write_output(file,&req.mode,&x,&root)).map_err(|_|"Cannot publish export. Choose a new filename in a writable local folder supporting hard links.")?;
        return Ok((active,total,Some(x.groups.len())))
    }
    let mut index=BTreeMap::new();
    for model in db.iter_all_entries(){if index.insert(model.id().uuid().as_bytes().to_vec(),model).is_some(){return Err("Duplicate entry UUID".into())}}
    walk(g,&index,&recycle,&[],"",false,&mut x)?;
    if x.all.iter().filter(|r|["active","recycled"].contains(&get(r,"status"))).count()!=db.num_entries(){return Err("Entry count mismatch".into())}
    // Preserve attachment bytes not referenced by an entry (including orphans),
    // using separate generated names; never use user-controlled file names.
    for (i,a) in db.iter_all_attachments().enumerate(){let b=a.get();if !x.binaries.values().any(|v|v==b){x.binaries.insert(format!("orphan-{i}"),b.to_vec());}}
    if contains_protected(&root){return Err("Unsupported protected XML field".into())}
    atomic_export(target,|file|write_output(file,&req.mode,&x,&root)).map_err(|_|"Cannot publish export. Choose a new filename in a writable local folder supporting hard links, or try Complete ZIP for unsupported data.")?;let groups=match req.mode.as_str(){"Groups CSV"|"Complete ZIP"|"JSON"|"XML"=>Some(x.groups.len()),"Bitwarden JSON"=>Some(x.groups.iter().filter(|g|g["recycled"]!=true).count()),_=>None};Ok((x.active.len(),x.all.len(),groups))
}
fn response(input:&[u8])->Value{static PANIC_HOOK:std::sync::Once=std::sync::Once::new();PANIC_HOOK.call_once(||std::panic::set_hook(Box::new(|_|{})));let result=catch_unwind(AssertUnwindSafe(||->Res<_>{let req:Request=serde_json::from_slice(input)?;run(req)}));match result{Ok(Ok((active,total,groups)))=>json!({"ok":true,"active":active,"total":total,"groups":groups}),Ok(Err(e)) if ["Cannot unlock or parse KDBX. Check password, key file and database compatibility.","Cannot publish export. Choose a new filename in a writable local folder supporting hard links.","Cannot publish export. Choose a new filename in a writable local folder supporting hard links, or try Complete ZIP for unsupported data.","Unsupported file format","Wrong output extension","Invalid export format"].contains(&e.to_string().as_str())=>json!({"ok":false,"message":e.to_string()}),_=>json!({"ok":false,"message":"Export could not be completed. Check your password, key file, database format, and destination. Unsupported protected data is rejected rather than silently lost. Existing files are never overwritten."})}}
// SAFETY: caller supplies valid input memory for len bytes; output is Rust-owned.
#[no_mangle] pub unsafe extern "C" fn kdbx_export_json(data:*const u8,len:usize)->*mut c_char {if data.is_null()||len>16*1024*1024{return std::ptr::null_mut()}let input=std::slice::from_raw_parts(data,len);match CString::new(response(input).to_string()){Ok(s)=>s.into_raw(),Err(_)=>std::ptr::null_mut()}}
#[no_mangle] pub unsafe extern "C" fn kdbx_free_response(ptr:*mut c_char){if !ptr.is_null(){drop(CString::from_raw(ptr));}}
#[cfg(test)] mod tests{use super::*;#[test]fn normalize_otp(){let mut f=Row::new();f.insert("Title".into(),"Test / account".into());f.insert("TimeOtp-Secret-Base32".into(),"JBSWY3DPEHPK3PXP".into());assert!(otp_fields(&f).0.contains("secret=JBSWY3DPEHPK3PXP"));}#[test]fn reject_invalid_request(){assert_eq!(response(b"{}")["ok"],false);}#[test]fn csv_quotes(){let mut r=Row::new();r.insert("password".into(),"a,\"b\n".into());let bytes=csv_bytes(&[r],"CSV only").unwrap();let mut reader=csv::Reader::from_reader(bytes.as_slice());let v=reader.records().next().unwrap().unwrap();assert_eq!(&v[3],"a,\"b\n");}}

#[cfg(test)] mod hardening_tests {
    use super::*;
    #[test] fn folder_names_are_distinct(){
        let id=|n:u8| STANDARD.encode([n;16]);
        let g=|n:u8,parent:String,name:&str|json!({"uuid":id(n),"parent_uuid":parent,"path":[name],"recycled":false});
        let groups=vec![g(1,"".into(),"Root"),g(2,id(1),"a/b"),g(3,id(1),"a%2Fb"),g(4,id(1),"same"),g(5,id(1),"same"),g(6,id(4),"child"),g(7,id(5),"child")];
        let paths=bitwarden_folders(&groups).unwrap();
        assert_eq!(paths[&id(2)],"Root/a%2Fb"); assert_eq!(paths[&id(3)],"Root/a%252Fb");
        assert_ne!(paths[&id(6)],paths[&id(7)]);
    }
    #[test] fn atomic_no_overwrite_or_partial(){
        use std::os::unix::fs::PermissionsExt;
        let dir=std::env::temp_dir().join(format!("kdbx-test-{}",std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let dest=dir.join("result.csv");
        assert!(atomic_export(&dest,|mut f|{f.write_all(b"partial")?;Err("test failure".into())}).is_err());
        assert!(!dest.exists());assert_eq!(fs::read_dir(&dir).unwrap().count(),0);
        atomic_export(&dest,|mut f|{f.write_all(b"complete")?;f.sync_all()?;Ok(())}).unwrap();
        assert_eq!(fs::metadata(&dest).unwrap().permissions().mode()&0o777,0o600);
        assert!(atomic_export(&dest,|mut f|{f.write_all(b"overwrite")?;f.sync_all()?;Ok(())}).is_err());
        assert_eq!(fs::read(&dest).unwrap(),b"complete");assert_eq!(fs::read_dir(&dir).unwrap().count(),1);
        fs::remove_file(&dest).unwrap();fs::remove_dir(&dir).unwrap();
    }
}

#[cfg(test)] mod keepassxc_csv_tests {
    use super::*;
    #[test] fn header_and_group_round_trip() {
        let mut row=Row::new();
        for (key,value) in [("group","Database/Work/Équipe"),("name","Example"),("username","dummy"),("password","a,\"b"),("url","https://example.invalid"),("notes","line 1\nline 2"),("totp","otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP"),("icon_id","0"),("modified","2025-01-02T03:04:05Z"),("created","2024-01-02T03:04:05Z")] {row.insert(key.into(),value.into());}
        let bytes=csv_bytes(&[row.clone()],"KeePassXC CSV").unwrap();
        assert!(bytes.starts_with(b"\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n"));
        let mut reader=csv::Reader::from_reader(bytes.as_slice());
        assert!(reader.headers().unwrap().iter().eq(KEEPASSXC_HEADERS));
        let record=reader.records().next().unwrap().unwrap();
        assert!(record.iter().eq(KEEPASSXC_FIELDS.map(|k|get(&row,k))));
        assert!(reader.records().next().is_none());
        let empty=csv_bytes(&[],"KeePassXC CSV").unwrap();
        assert_eq!(empty,bytes[..bytes.iter().position(|&b|b==b'\n').unwrap()+1]);
    }
}
