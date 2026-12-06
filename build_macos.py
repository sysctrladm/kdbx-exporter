"""CI-only builder. The DMG contains a single Swift/Rust executable, not Python."""
import json, os, pathlib, plistlib, shutil, subprocess, sys, re, time
P=pathlib.Path

def run(*args): subprocess.run([str(a) for a in args],check=True)

# DiskImages may briefly hold a newly created image on hosted macOS runners.
# Never publish an image that has not passed hdiutil verify.
def verify_dmg(dmg):
    dmg = P(dmg).resolve(strict=True)
    if not dmg.is_file() or dmg.stat().st_size == 0:
        raise RuntimeError(f'Missing or empty disk image: {dmg}')
    delays = (2, 4, 8, 16)
    for attempt in range(len(delays) + 1):
        try:
            run('hdiutil', 'verify', dmg)
            return
        except subprocess.CalledProcessError:
            if attempt == len(delays):
                raise
            print(f'::warning::DMG verification attempt {attempt + 1} failed; retrying in {delays[attempt]} seconds', flush=True)
            time.sleep(delays[attempt])

arch, version=sys.argv[1:3]
assert arch in ('arm64','x86_64') and re.fullmatch(r'\d+\.\d+\.\d+',version)
assert subprocess.check_output(['uname','-m'],text=True).strip()==arch
app=P('dist/KDBX Exporter.app'); resources=app/'Contents/Resources'; executable=app/'Contents/MacOS/KDBX Exporter';resources.mkdir(parents=True,exist_ok=True); executable.parent.mkdir(parents=True,exist_ok=True)
# Both architectures are built on matching runners. Cargo lockfile is required.
run('cargo','build','--release','--locked')
lib=P('target/release/libkdbx_exporter_engine.a')
run('xcrun','swiftc','-swift-version','5','-target',f'{arch}-apple-macos15.0','-O','-whole-module-optimization','-import-objc-header','bridge.h','main.swift',lib,'-framework','Security','-framework','CoreFoundation','-liconv','-lresolv','-o',executable)
run('strip','-S',executable)
shutil.copy('Exporter.icns',resources/'Exporter.icns')
plist=dict(CFBundleIdentifier='sysctrladm.kdbx.exporter',CFBundleName='KDBX Exporter',CFBundleDisplayName='KDBX Exporter',CFBundleExecutable='KDBX Exporter',CFBundlePackageType='APPL',CFBundleInfoDictionaryVersion='6.0',CFBundleShortVersionString=version,CFBundleVersion=version,CFBundleIconFile='Exporter.icns',LSApplicationCategoryType='public.app-category.utilities',LSMinimumSystemVersion='15.0',NSHighResolutionCapable=True,NSHumanReadableCopyright='Copyright © 2026 sysctrladm')
# Conventional ICNS is retained if Xcode cannot compile a full-bleed asset.
# Do not pre-round the foreground for the system-provided outer mask.
icon=P('build/icon/AppIcon.icon'); (icon/'Assets').mkdir(parents=True,exist_ok=True)
shutil.copy('IconForeground.png',icon/'Assets/Foreground.png')
(icon/'icon.json').write_text(json.dumps({'fill-specializations':[{'value':{'solid':'srgb:0.15686,0.46667,0.85098,1.0'}}], 'groups':[{'name':'Lock and arrow','layers':[{'name':'Lock and arrow','image-name':'Foreground.png','fill':'none','glass':False}], 'shadow':{'kind':'neutral','opacity':0.0},'specular':False,'translucency':{'enabled':False,'value':0.05}}], 'supported-platforms':{'squares':'shared'}},indent=2))
compiled=P('build/icon/compiled'); compiled.mkdir(parents=True,exist_ok=True)
try:
    run('xcrun','actool',icon,'--compile',compiled,'--platform','macosx','--minimum-deployment-target','15.0','--app-icon','AppIcon','--output-partial-info-plist',compiled/'partial.plist')
    if not (compiled/'Assets.car').is_file(): raise RuntimeError('Missing asset catalog')
    shutil.copy(compiled/'Assets.car',resources/'Assets.car'); plist['CFBundleIconName']='AppIcon'
except (subprocess.CalledProcessError,RuntimeError):
    print('::warning::Layered icon unavailable; using original blue ICNS',flush=True)
with (app/'Contents/Info.plist').open('wb') as f: plistlib.dump(plist,f)
# Retain third-party notices from downloaded Rust crates (no Python packages in bundle).
meta=json.loads(subprocess.check_output(['cargo','metadata','--locked','--format-version','1'],text=True)); notices=resources/'Third-party notices';notices.mkdir(exist_ok=True)
for pkg in meta['packages']:
    if pkg['source'] is None and pkg['name'] != 'keepass': continue
    folder=notices/(pkg['name']+'-'+pkg['version']);folder.mkdir(exist_ok=True)
    (folder/'metadata.txt').write_text(f"{pkg['name']} {pkg['version']}\nLicense: {pkg['license']}\nRepository: {pkg['repository']}\n",encoding='utf-8')
    for candidate in P(pkg['manifest_path']).parent.iterdir():
        if candidate.is_file() and candidate.name.lower().startswith(('license','licence','copying','notice','copyright','unlicense')):shutil.copy(candidate,folder/candidate.name)
shutil.copy('LICENSE',resources/'LICENSE.txt');shutil.copy('SECURITY.md',resources/'Security.txt')
run('codesign','--force','--sign','-','--identifier','sysctrladm.kdbx.exporter',app);run('codesign','--verify','--deep','--strict',app)
run('file',executable);run('otool','-L',executable)
# No external Python or Rust runtime is required. Test through the final linked binary.
run(sys.executable,'test_parity.py',executable)
output=P('output');output.mkdir(exist_ok=True);stage=P('build/dmg-stage');stage.mkdir(parents=True,exist_ok=True)
run('ditto',app,stage/app.name);(stage/'Applications').symlink_to('/Applications');shutil.copy('SECURITY.md',stage/'Read before exporting.txt')
dmg=output/f'KDBX-Exporter-{version}-{arch}.dmg';run('hdiutil','create','-volname','KDBX Exporter','-srcfolder',stage,'-format','UDZO','-imagekey','zlib-level=9','-ov',dmg);verify_dmg(dmg)
shutil.copy('Cargo.lock',output/f'Cargo-{arch}.lock');(output/f'dependencies-{arch}.txt').write_text(subprocess.check_output(['cargo','tree','--locked'],text=True))
print(f'App binary: {executable.stat().st_size:,} bytes; compressed DMG: {dmg.stat().st_size:,} bytes')
