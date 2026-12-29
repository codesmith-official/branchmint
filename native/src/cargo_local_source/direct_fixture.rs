//! Test-only direct fixed-origin Cargo source proof. No production route.
//! The caller must consume exact signed fixture consent and qualify the actual
//! preinstalled runtime *before* calling fetch_exact_fixture. No captured fallback.
use super::*;
use serde_json::Value;
use std::time::Duration;
use ureq::{Agent,tls::{RootCerts,TlsConfig,TlsProvider}};

const APPROVED: [(&str,&str,&str);3]=[
    ("base64","0.22.1","72b3254f16251a8381aa12e40e3c4d2f0199f8c6508fbecb9d91f575e0fbb8c6"),
    ("base64","0.23.1","ac07cdecf99051d9a5238b80f35af32cdeba5b336e55d957b318b50137e18da5"),
    ("itoa","1.0.19","3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4"),
];
type Records=BTreeMap<(String,String),Value>;
fn approved_pins()->Vec<ArchivePin>{
 APPROVED.map(|(n,v,h)|ArchivePin{name:n.into(),version:v.into(),sha256:h.into()}).to_vec()
}
fn scope()->Scope{APPROVED.map(|(n,v,_)|(n.into(),v.into())).into_iter().collect()}
fn exact_agent()->Agent{
 Agent::config_builder().https_only(true).proxy(None).max_redirects(0).http_status_as_error(false)
 .timeout_global(Some(Duration::from_secs(20))).timeout_resolve(Some(Duration::from_secs(5)))
 .max_response_header_size(64*1024)
 .tls_config(TlsConfig::builder().provider(TlsProvider::NativeTls).root_certs(RootCerts::PlatformVerifier).build())
 .build().new_agent()
}
fn get(agent:&Agent,url:&str,cap:usize)->Result<Vec<u8>>{
 // All callers below construct URL exclusively from compile-time approved names.
 let mut response=agent.get(url).header("accept-encoding","identity").call()
   .map_err(|_|"Direct Cargo source unavailable")?;
 if response.status().as_u16()!=200{return Err("Direct Cargo source refused or redirected".into())}
 let mut b=Vec::new();response.body_mut().as_reader().take((cap+1) as u64).read_to_end(&mut b)?;
 if b.is_empty()||b.len()>cap{return Err("Direct Cargo source size outside bound".into())}
 Ok(b)
}
fn strict_inactive_leaf(row:&Value)->Result<()>{
 if row["yanked"]!=false||row.get("links").is_some_and(|x|!x.is_null()) {
    return Err("Yanked or native-links Cargo release".into());
 }
 let deps=row["deps"].as_array().ok_or("Missing exact Cargo dependency metadata")?;
 if deps.len()>100{return Err("Cargo fixture dependency list too large".into())}
 let mut optional=BTreeSet::new();
 for d in deps {
    let name=d["name"].as_str().ok_or("Invalid dependency name")?;
    if !valid_name(name)||d.get("registry").is_some_and(|x|!x.is_null())||d.get("package").is_some_and(|x|!x.is_null()) {return Err("Unexpected Cargo dependency identity/source".into())}
    match d["kind"].as_str() {
      Some("dev")=>continue, // Dependency crates' own development targets aren't built.
      Some("normal") if d["optional"]==true && optional.insert(name)=>{},
      _=>return Err("Active, build, duplicate or unknown Cargo dependency edge".into())
    }
 }
 for key in ["features","features2"]{
   let Some(f)=row.get(key) else {if key=="features2"{continue}else{return Err("Missing Cargo feature metadata".into())}};
   let f=f.as_object().ok_or("Invalid Cargo feature map")?;
   if f.len()>100{return Err("Too many Cargo features".into())}
   for (name,expanded) in f {
      if optional.contains(name.as_str()) {return Err("Optional dependency feature is explicitly remapped".into())}
      for edge in expanded.as_array().ok_or("Invalid Cargo feature list")? {
        let edge=edge.as_str().ok_or("Invalid Cargo feature edge")?;
        // Strict initial fixture: only internal feature references permitted;
        // optional dependency, dep: syntax, cross-dependency features excluded.
        let known=row["features"].as_object().is_some_and(|m|m.contains_key(edge))
             ||row.get("features2").and_then(Value::as_object).is_some_and(|m|m.contains_key(edge));
        if !known||optional.contains(edge)||edge.contains(['/',':','?']) {return Err("Cargo optional/transitive feature edge unsupported".into())}
      }
   }
 }
 Ok(())
}
fn selected_raw(raw:&[u8],name:&str)->Result<Records>{
 if raw.is_empty()||raw.len()>LIMIT{return Err("Invalid Cargo direct index size".into())}
 let mut seen=BTreeSet::new();let mut output=Records::new();
 let wanted=APPROVED.into_iter().filter(|(n,_,_)|*n==name).map(|(_,v,h)|(v,h)).collect::<BTreeMap<_,_>>();
 if wanted.is_empty(){return Err("Unreviewed Cargo index name".into())}
 for line in raw.split(|b|*b==b'\n').filter(|line|!line.is_empty()){
   if seen.len()>=5000{return Err("Too many Cargo index records".into())}
   let row=strict_json(line)?;
   let version=row["vers"].as_str().ok_or("Missing Cargo release version")?;
   if row["name"].as_str()!=Some(name)||version.is_empty()||version.len()>128||!seen.insert(version.to_owned()){
      return Err("Cargo direct index identity or duplicate record".into());
   }
   if let Some(pin)=wanted.get(version){
      if row["cksum"].as_str()!=Some(*pin){return Err("Cargo direct exact crate checksum differs".into())}
      strict_inactive_leaf(&row)?;
      output.insert((name.into(),version.into()),row);
   }
 }
 if output.len()!=wanted.len(){return Err("Missing exact Cargo direct release".into())}
 Ok(output)
}
fn selected_native(raw:&[u8],name:&str)->Result<Records>{
 let want=APPROVED.into_iter().filter(|(n,_,_)|*n==name)
     .map(|(_,v,h)|(v,h)).collect::<BTreeMap<_,_>>();
 verify_index(raw,name,&want)?;
 let fields=raw[5..raw.len()-1].split(|b|*b==0).collect::<Vec<_>>();
 let mut rows=Records::new();
 for pair in fields[1..].chunks_exact(2){
   let v=std::str::from_utf8(pair[0])?;
   if want.contains_key(v){let row=strict_json(pair[1])?;strict_inactive_leaf(&row)?;rows.insert((name.into(),v.into()),row);}
 }
 Ok(rows)
}
fn safe_read(p:&Path)->Result<Vec<u8>>{
 let m=fs::symlink_metadata(p)?;
 if !p.is_absolute()||!m.is_file()||m.file_type().is_symlink()||dunce::canonicalize(p)?!=p||m.len()>LIMIT as u64{return Err("Unsafe native Cargo cache evidence".into())}
 let mut b=Vec::new();fs::File::open(p)?.take((LIMIT+1) as u64).read_to_end(&mut b)?;
 if b.is_empty()||b.len()>LIMIT{return Err("Native Cargo cache evidence outside bound".into())}Ok(b)
}
/// Unserializable proof; only successful independently fetched HTTPS evidence
/// constructs one. Never derive from the manifest, lock or native cache.
pub(crate) struct DirectEvidence {
 config:Value,
 selected:Records,
 archives:BTreeMap<(String,String),Vec<u8>>,
 raw_index_digests:BTreeMap<String,String>,
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DirectQualification {
 profile:Profile,
 independent_index_digests:BTreeMap<String,String>,
 inventory_sha256:String,
 profile_sha256:String,
 proof_sha256:String,
}
impl DirectQualification {
 pub(crate) fn verify(&self)->Result<()> {
   let (_,inventory)=REVIEWED_CORE_INVENTORY.ok_or("Missing independently reviewed Rust core inventory")?;
   if self.inventory_sha256!=inventory||self.profile.archives!=approved_pins()
      ||self.independent_index_digests.keys().map(String::as_str).collect::<Vec<_>>()!=["base64","itoa"]
      ||self.independent_index_digests.values().any(|h|!sha(h))
      ||self.profile.fingerprint(&scope())?!=self.profile_sha256 {
      return Err("Direct Cargo qualification scope or inventory differs".into());
   }
   let direct=scan::hash(&serde_json::to_vec(&("cargo-direct-fixture-v1",&self.profile_sha256,&self.independent_index_digests))?);
   let proof=scan::hash(&serde_json::to_vec(&("cargo-direct-runtime-source-v1",&self.inventory_sha256,direct,&self.profile_sha256))?);
   if self.proof_sha256!=proof{return Err("Signed direct Cargo qualification proof differs".into())}
   Ok(())
 }
 pub(crate) fn digest(&self)->&str{&self.proof_sha256}
}
pub(crate) fn reviewed_core_digest()->Result<&'static str>{
 REVIEWED_CORE_INVENTORY.map(|(_,pin)|pin).ok_or_else(||"Missing independent Rust core inventory".into())
}
pub(crate) fn exact_source_bytes()->[Vec<u8>;3]{[SEED_BEFORE_M.to_vec(),SEED_BEFORE_L.to_vec(),SEED_LIB.to_vec()]}
pub(crate) fn exact_source_scope()->Scope{scope()}

/// Test-only direct fixed-origin acquisition. Caller must first qualify the
/// exact independent core and consume signed exact fixed public scope consent.
/// No captured/local fallback.
#[allow(dead_code)]
pub(crate) fn fetch_exact_fixture(core:&VerifiedCore,expected:&Scope)->Result<DirectEvidence>{
 if std::env::var("BRANCHMINT_APPROVED_DIRECT_CARGO_TEST").as_deref()!=Ok("1")||expected!=&scope(){return Err("Direct Cargo exact reviewed fixture scope required".into())}
 core.recheck()?;
 let agent=exact_agent();
 let config_raw=get(&agent,"https://index.crates.io/config.json",64*1024)?;
 verify_config(&config_raw)?;
 let mut rows=Records::new();let mut digests=BTreeMap::new();
 for (name,url) in [("base64","https://index.crates.io/ba/se/base64"),("itoa","https://index.crates.io/it/oa/itoa")]{
   let raw=get(&agent,url,LIMIT)?;
   rows.extend(selected_raw(&raw,name)?);
   digests.insert(name.into(),scan::hash(&raw));
 }
 let mut archives=BTreeMap::new();
 let mut total=0usize;
 for pin in approved_pins(){
   let url=format!("https://static.crates.io/crates/{0}/{0}-{1}.crate",pin.name,pin.version);
   let raw=get(&agent,&url,LIMIT)?;
   total=total.checked_add(raw.len()).ok_or("Direct crate total overflow")?;
   if total>TOTAL||scan::hash(&raw)!=pin.sha256{return Err("Independent direct Cargo archive differs".into())}
   verify_archive(&raw,&pin)?;archives.insert((pin.name,pin.version),raw);
 }
 Ok(DirectEvidence{config:strict_json(&config_raw)?,selected:rows,archives,raw_index_digests:digests})
}
impl DirectEvidence {
 /// After *native* cargo fetch --locked populates its own fresh sparse CARGO_HOME,
 /// bind exact selected complete metadata records and archive bytes to direct
 /// independent evidence. No native unverified extracted source is carried
 /// into the subsequent offline build/upgrade CARGO_HOME.
 #[allow(dead_code)]
 fn qualify_native_cache(&self,native:&Path)->Result<(Profile,String)>{
   if !native.is_absolute()||dunce::canonicalize(native)?!=native||!native.is_dir(){return Err("Isolated native Cargo home required".into())}
   let idx=native.join("registry/index").join(CACHE);
   let arc=native.join("registry/cache").join(CACHE);
   let config=safe_read(&idx.join("config.json"))?;
   verify_config(&config)?;if strict_json(&config)?!=self.config{return Err("Direct/native registry config differs".into())}
   let mut pins=Vec::new();let mut actual=Records::new();
   for name in ["base64","itoa"]{
      let b=safe_read(&idx.join(sparse_path(name)?))?;
      actual.extend(selected_native(&b,name)?);
      pins.push(IndexPin{name:name.into(),sha256:scan::hash(&b)});
   }
   if actual!=self.selected{return Err("Direct/native exact selected metadata differs".into())}
   for p in approved_pins(){
      let b=read_pin(&arc.join(format!("{}-{}.crate",p.name,p.version)),&p.sha256)?;
      if self.archives.get(&(p.name.clone(),p.version.clone()))!=Some(&b){return Err("Direct/native compressed crate bytes differ".into())}
      verify_archive(&b,&p)?;
   }
   let p=Profile{registry:REGISTRY.into(),config_sha256:scan::hash(&config),archives:approved_pins(),indexes:pins};
   let profile_digest=p.fingerprint(&scope())?;
   let proof=scan::hash(&serde_json::to_vec(&("cargo-direct-fixture-v1",profile_digest,&self.raw_index_digests))?);
   Ok((p,proof))
 }
}
#[test]
fn direct_selected_complete_record_binding(){
 let pin=APPROVED[0].2;
 let before=json!({"name":"base64","vers":"0.22.1","cksum":pin,"yanked":false,"deps":[],"features":{"default":[]}});
 let mut altered=before.clone();
 altered["deps"]=json!([{"name":"unexpected","kind":"normal","optional":false}]);
 assert!(strict_inactive_leaf(&before).is_ok());assert!(strict_inactive_leaf(&altered).is_err());
 let mut optional=before.clone();optional["deps"]=json!([{"name":"maybe","kind":"normal","optional":true}]);
 assert!(strict_inactive_leaf(&optional).is_ok());optional["features"]["default"]=json!(["maybe"]);
 assert!(strict_inactive_leaf(&optional).is_err());
 let after=json!({"name":"base64","vers":"0.23.1","cksum":APPROVED[1].2,"yanked":false,"deps":[],"features":{}});
 let raw=format!("{before}\n{after}\n");
 let want=selected_raw(raw.as_bytes(),"base64").unwrap();
 let mut changed=after.clone();changed["features"]["extra"]=json!([]);
 let mut native=vec![3,2,0,0,0];native.extend_from_slice(format!("etag: x\0{}\0{}\0{}\0{}\0","0.22.1",before,"0.23.1",changed).as_bytes());
 assert_ne!(selected_native(&native,"base64").unwrap(),want);
 assert!(selected_raw(format!("{before}\n{before}\n{after}\n").as_bytes(),"base64").is_err());
}

#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
struct CorePin { path:String, bytes:u64, sha256:String }
/// Independent core snapshot from the existing, previously signature-verified
/// exact official Rust cargo/rustc/rust-std distribution. The checker
/// hashes the real runtime against a source-pinned independent inventory.
/// Caller may not substitute a runtime hash generated from the runner itself.
#[allow(dead_code)]
pub(crate) struct VerifiedCore { root:PathBuf, pins:Vec<CorePin>, fingerprint:String }
const RUST_TARGET:&str="x86_64-unknown-linux-gnu";
const CARGO_BIN_SHA:&str="f5feea24962b670205ff7e8d9d465e4a2444f8e5b741beb063d3060d09c40f7f";
const RUSTC_BIN_SHA:&str="4b5fa0c9e8728ad557ac46724cfeee63b8e5849dd3c3e93f9f21ff32967730df";
fn runtime_path_allowed(path:&str)->bool{
 let p=Path::new(path);
 if path.is_empty()||path.len()>512||p.is_absolute()||path.contains(['\\','\0'])||path.split('/').any(|x|x.is_empty()||x=="."||x=="..")||p.components().any(|x|!matches!(x,Component::Normal(_))){return false}
 if matches!(path,"bin/cargo"|"bin/rustc"|"bin/rustdoc"){return true}
 if let Some(leaf)=path.strip_prefix("lib/"){
   if !leaf.contains('/')&&leaf.contains(".so"){return true}
 }
 path.starts_with(&format!("lib/rustlib/{RUST_TARGET}/bin/"))
 ||path.starts_with(&format!("lib/rustlib/{RUST_TARGET}/lib/"))
 ||path.starts_with("libexec/")
}
fn hash_regular_stream(path:&Path,expected_len:u64)->Result<String>{
 use sha2::{Digest,Sha256};
 let meta=fs::symlink_metadata(path)?;
 if !meta.is_file()||meta.file_type().is_symlink()||meta.len()!=expected_len||expected_len==0||expected_len>512*1024*1024||dunce::canonicalize(path)?!=path{return Err("Unsafe or changed Rust core file".into())}
 let f=fs::File::open(path)?;
 let mut r=f.take(expected_len+1);
 let mut h=Sha256::new();let mut buf=[0u8;64*1024];let mut total=0u64;
 loop{let got=r.read(&mut buf)?;if got==0{break}total+=got as u64;h.update(&buf[..got]);}
 if total!=expected_len{return Err("Rust core file length changed".into())}
 Ok(format!("{:x}",h.finalize()))
}
fn walk_core(root:&Path,dir:&Path,out:&mut BTreeSet<String>,depth:usize,nodes:&mut usize)->Result<()>{
 if depth>16||dunce::canonicalize(dir)?!=dir||!fs::symlink_metadata(dir)?.is_dir(){return Err("Unsafe Rust core directory".into())}
 for e in fs::read_dir(dir)?{
   let e=e?;let p=e.path();let m=fs::symlink_metadata(&p)?;
   *nodes=nodes.checked_add(1).ok_or("Rust core node count overflow")?;
   if *nodes>1024||out.len()>512||m.file_type().is_symlink(){return Err("Rust core traversal has unexpected member".into())}
   if m.is_dir(){walk_core(root,&p,out,depth+1,nodes)?;}
   else if m.is_file(){let s=p.strip_prefix(root)?.to_str().ok_or("Non-UTF8 Rust core path")?.to_owned();if !runtime_path_allowed(&s)||!out.insert(s){return Err("Unknown Rust core file".into())}}
   else{return Err("Nonregular Rust core member".into())}
 }
 Ok(())
}
impl VerifiedCore{
 /// Verify a pinned core manifest and exact preinstalled runtime, not rustup
 /// shims, in a locally qualified mount. The trusted digest MUST be an
 /// independently archived source constant, not a caller/env-derived pin.
 #[allow(dead_code)]
 pub(crate) fn verify(root:&Path,raw:&[u8],trusted_digest:Option<&str>)->Result<Self>{
   let pin=trusted_digest.ok_or("Independently signed Rust core inventory is not staged; direct qualification blocked")?;
   if !sha(pin)||raw.len()>256*1024||scan::hash(raw)!=pin{return Err("Unreviewed Rust core inventory".into())}
   let pins:Vec<CorePin>=serde_json::from_value(strict_json(raw)?)?;
   if !(20..=512).contains(&pins.len()){return Err("Incomplete Rust core inventory".into())}
   let core=Self{root:root.to_owned(),pins,fingerprint:pin.into()};
   core.recheck()?;Ok(core)
 }
 pub(crate) fn reviewed(root:&Path)->Result<Self>{
   let (inventory,pin)=REVIEWED_CORE_INVENTORY.ok_or("Missing independently reviewed Rust core inventory")?;
   Self::verify(root,inventory,Some(pin))
 }
 pub(crate) fn fingerprint(&self)->&str{&self.fingerprint}
 pub(crate) fn recheck(&self)->Result<()>{
   let mounts=crate::upgrade::local_runtime_linux::LocalMounts::load()?;
   if mounts.resolve_bundle(&self.root)?!=self.root{return Err("Exact local Rust toolchain root required".into())}
   let mut want=BTreeSet::new();let mut total=0u64;
   for p in &self.pins{
     if !runtime_path_allowed(&p.path)||!sha(&p.sha256)||!want.insert(p.path.clone()){return Err("Unsafe or duplicate Rust core inventory pin".into())}
     total=total.checked_add(p.bytes).ok_or("Rust inventory size overflow")?;
     if total>1024*1024*1024||hash_regular_stream(&self.root.join(&p.path),p.bytes)?!=p.sha256{return Err("Installed Rust core differs from independent pin".into())}
   }
   for (file,h) in [("bin/cargo",CARGO_BIN_SHA),("bin/rustc",RUSTC_BIN_SHA)]{
      if !self.pins.iter().any(|p|p.path==file&&p.sha256==h){return Err("Exact reviewed Rust manager/compiler identity missing".into())}
   }
   let mut actual=BTreeSet::from(["bin/cargo".into(),"bin/rustc".into(),"bin/rustdoc".into()]);
   for e in fs::read_dir(self.root.join("lib"))?{
     let e=e?;let n=e.file_name();let n=n.to_str().ok_or("Invalid Rust library filename")?;
     if n.contains(".so"){if !e.file_type()?.is_file(){return Err("Unreviewed dynamic Rust library".into())}actual.insert(format!("lib/{n}"));}
   }
   let mut nodes=0usize;
   for d in [format!("lib/rustlib/{RUST_TARGET}/bin"),format!("lib/rustlib/{RUST_TARGET}/lib"),"libexec".into()]{
      walk_core(&self.root,&self.root.join(d),&mut actual,0,&mut nodes)?;
   }
   if actual!=want{return Err("Rust core file set differs".into())}
   Ok(())
 }
}
const SEED_BEFORE_M:&[u8]=include_bytes!("../../tests/fixtures/cargo-native-2026-12-29/before-Cargo.toml");
const SEED_BEFORE_L:&[u8]=include_bytes!("../../tests/fixtures/cargo-native-2026-12-29/before-Cargo.lock");
const SEED_AFTER_M:&[u8]=include_bytes!("../../tests/fixtures/cargo-native-2026-12-29/after-Cargo.toml");
const SEED_AFTER_L:&[u8]=include_bytes!("../../tests/fixtures/cargo-native-2026-12-29/after-Cargo.lock");
const SEED_LIB:&[u8]=include_bytes!("../../tests/fixtures/cargo-native-2026-12-29/fixture-lib.rs");
pub(crate) fn require_no_ancestor_config(work:&Path)->Result<()>{
 for p in work.ancestors(){
   for config in [".cargo/config",".cargo/config.toml"]{
     match fs::symlink_metadata(p.join(config)){
       Ok(_)=>return Err("Unreviewed ambient Cargo ancestor config".into()),
       Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
       Err(e)=>return Err(e.into()),
     }
   }
 }
 Ok(())
}
fn native_fetch(core:&VerifiedCore,work:&Path,job:&Path)->Result<()>{
 use std::process::{Command,Stdio};
 use wait_timeout::ChildExt;
 require_no_ancestor_config(work)?;
 let path=std::env::join_paths([core.root.join("bin"),PathBuf::from("/usr/bin"),PathBuf::from("/bin")])?;
 let mut child=Command::new(core.root.join("bin/cargo"))
 .current_dir(work).env_clear()
 .env("PATH",path).env("HOME",job.join("empty-home")).env("CARGO_HOME",job.join("native-home"))
 .env("CARGO_TARGET_DIR",job.join("native-target"))
 .env("RUSTC",core.root.join("bin/rustc")).env("RUSTDOC",core.root.join("bin/rustdoc"))
 .env("CARGO_REGISTRIES_CRATES_IO_PROTOCOL","sparse").env("CARGO_NET_RETRY","0")
 .env("CARGO_NET_OFFLINE","false").env("CARGO_HTTP_TIMEOUT","20")
 .args(["fetch","--locked","--target",RUST_TARGET])
 .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
 let status=match child.wait_timeout(Duration::from_secs(90))?{
   Some(s)=>s,None=>{let _=child.kill();let _=child.wait();return Err("Direct native Cargo fetch timed out".into())}
 };
 if !status.success(){return Err("Direct native Cargo fetch failed".into())}
 Ok(())
}
impl DirectEvidence{
 /// Test-only seed for actual normal Cargo. Uses known committed synthetic
 /// baseline/candidate locks solely to populate Cargo's fresh sparse cache.
 /// Native Cargo still performs the actual selected update in the subsequent
 /// HTTP preparation. No captured registry material or custom resolver.
 /// Direct native fetch uses Cargo's normal TLS boundary; this is not a network
 /// sandbox. Only the reviewed fixed public synthetic fixture is permitted.
 #[allow(dead_code)]
 pub(crate) fn seed_native_cache(&self,core:&VerifiedCore,job:&Path,offline_destination:&Path)->Result<DirectQualification>{
   core.recheck()?;
   if !job.is_absolute()||dunce::canonicalize(job)?!=job||!job.is_dir()||fs::read_dir(job)?.next().is_some(){return Err("Fresh empty direct Cargo job required".into())}
   fs::create_dir(job.join("empty-home"))?;fs::create_dir(job.join("native-home"))?;
   for (label,m,l) in [("baseline",SEED_BEFORE_M,SEED_BEFORE_L),("candidate",SEED_AFTER_M,SEED_AFTER_L)]{
     let work=job.join(label);fs::create_dir_all(work.join("src"))?;
     fs::write(work.join("Cargo.toml"),m)?;fs::write(work.join("Cargo.lock"),l)?;fs::write(work.join("src/lib.rs"),SEED_LIB)?;
     native_fetch(core,&work,job)?;
     if fs::read(work.join("Cargo.toml"))?!=m||fs::read(work.join("Cargo.lock"))?!=l||fs::read(work.join("src/lib.rs"))?!=SEED_LIB{return Err("Native seed changed exact fixture source".into())}
   }
   core.recheck()?;
   let source=job.join("native-home");
   let (profile,direct)=self.qualify_native_cache(&source)?;
   let copied=acquire(&profile,&scope(),&source,offline_destination)?;
   if copied!=profile.fingerprint(&scope())?{return Err("Direct native cache copy proof mismatch".into())}
   let proof=scan::hash(&serde_json::to_vec(&("cargo-direct-runtime-source-v1",&core.fingerprint,direct,&copied))?);
   let q=DirectQualification{
     profile,independent_index_digests:self.raw_index_digests.clone(),inventory_sha256:core.fingerprint.clone(),
     profile_sha256:copied,proof_sha256:proof
   };
   q.verify()?;Ok(q)
 }
}

/// Exact inventory independently derived from GPG-verified official
/// Rust1.100.1 signed channel manifest and its pinned cargo/rustc/rust-std
/// Linux x64 archives, not from the runtime under review. The full inventory
/// and immutable digest are source-controlled; no environment substitution.
const REVIEWED_CORE_INVENTORY: Option<(&[u8],&str)>=Some((
    include_bytes!("../../tests/fixtures/cargo-native-2026-12-29/rust-1.100.1-linux-x64-core.json"),
    "302bc369f652662906c1ebd24559196de0a3a095a77770332c8c05c6bc56c740"
));

#[test]
fn direct_missing_runtime_inventory_is_a_hard_block() {
 assert!(VerifiedCore::verify(Path::new("/unreviewed"),b"[]",None).is_err());
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct DirectConsent {
 domain:String, runtime_inventory:String, source_before:[String;2], source_after:[String;2],
 approved:Vec<ArchivePin>, registry:String,
}
#[test]
#[ignore="explicit public synthetic direct-only CI; reviewed independent Rust core inventory required"]
fn direct_cargo_public_source_seed() {
 assert_eq!(std::env::var("BRANCHMINT_APPROVED_DIRECT_CARGO_TEST").as_deref(),Ok("1"));
 // Missing inventory fails BEFORE runtime execution, filesystem seed or network.
 let (inventory,pin)=REVIEWED_CORE_INVENTORY.expect("Independent signed Rust core inventory has not been recovered/reviewed");
 let root=PathBuf::from(std::env::var_os("BRANCHMINT_CARGO_DIRECT_TOOLCHAIN").expect("Approved preinstalled toolchain root"));
 let core=VerifiedCore::verify(&root,inventory,Some(pin)).unwrap();
 let dir=tempfile::tempdir().unwrap();
 let store=crate::state::Store::new(&dir.path().join("state")).unwrap();
 let signed=DirectConsent{domain:"cargo-direct-test-only-v1".into(),runtime_inventory:core.fingerprint.clone(),
 source_before:[scan::hash(SEED_BEFORE_M),scan::hash(SEED_BEFORE_L)],
 source_after:[scan::hash(SEED_AFTER_M),scan::hash(SEED_AFTER_L)],
 approved:approved_pins(),registry:REGISTRY.into()};
 let id=store.put(crate::state::UPGRADE_PREPARE_RECEIPTS,&signed).unwrap();
 assert_eq!(store.get::<DirectConsent>(crate::state::UPGRADE_PREPARE_RECEIPTS,&id).unwrap(),signed);
 store.consume_upgrade_prepare(&id).unwrap();
 assert!(store.consume_upgrade_prepare(&id).is_err());
 let direct=fetch_exact_fixture(&core,&scope()).unwrap();
 let seed=dir.path().join("native-seed");fs::create_dir(&seed).unwrap();
 let proof=direct.seed_native_cache(&core,&seed,&dir.path().join("verified-offline-home")).unwrap();
 proof.verify().unwrap();
 println!("DIRECT_CARGO_RAW_AND_NATIVE_CACHE_PROOF_OK {}",proof.digest());
 // This optional seed-only test is separate from the actual typed direct
 // HTTP lifecycle; do not equate a seed proof with a validated update or
 // product gate. The dedicated CI job requires both direct HTTP outcomes.
}
