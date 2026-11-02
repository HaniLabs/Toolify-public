#!/usr/bin/env python3
"""Build a local Android verification APK using existing workspace SDK tools."""
import hashlib,json,os,pathlib,subprocess,zipfile,xml.etree.ElementTree as ET
ROOT=pathlib.Path(__file__).resolve().parents[1]
WORK=ROOT/'work/android';JAVA=WORK/'java/jdk-21.0.12.1+1/Contents/Home'
BUILD=WORK/'sdk/build-tools/34.0.0';ANDROID=WORK/'sdk/platforms/android-34/android.jar'
SOURCE=ROOT/'examples/android-input-fixture';OUT=WORK/'input-fixture'

def main():
 os.umask(0o077);OUT.mkdir(exist_ok=True)
 if not (BUILD/'aapt2').exists() or not ANDROID.exists():
  raise RuntimeError('Install workspace SDK build-tools;34.0.0 and platforms;android-34 first')
 env=dict(os.environ,JAVA_HOME=str(JAVA))
 def run(*args):subprocess.run([str(a) for a in args],env=env,check=True,stdout=subprocess.DEVNULL)
 classes=OUT/'classes';classes.mkdir(exist_ok=True)
 # Pinned D8 needs names for JDK 21 synthetic constructor parameters.
 run(JAVA/'bin/javac','--release','8','-parameters','-classpath',ANDROID,'-d',classes,SOURCE/'MainActivity.java')
 jar=OUT/'classes.jar'
 with zipfile.ZipFile(jar,'w') as z:
  for path in sorted(classes.rglob('*.class')):z.write(path,path.relative_to(classes))
 run(BUILD/'d8','--min-api','26','--lib',ANDROID,'--output',OUT,jar)
 unsigned=OUT/'unsigned.apk'
 run(BUILD/'aapt2','link','--manifest',SOURCE/'AndroidManifest.xml','-I',ANDROID,'-o',unsigned)
 with zipfile.ZipFile(unsigned,'a') as z:z.write(OUT/'classes.dex','classes.dex')
 aligned=OUT/'aligned.apk';run(BUILD/'zipalign','-f','4',unsigned,aligned)
 key=OUT/'fixture.p12'
 # Public development-only password; the generated test key remains ignored.
 if not key.exists():run(JAVA/'bin/keytool','-genkeypair','-keystore',key,'-storetype','PKCS12','-storepass','fixture-only','-keypass','fixture-only','-alias','fixture','-keyalg','RSA','-keysize','2048','-validity','3650','-dname','CN=Workflow Local Test Fixture')
 apk=OUT/'input-fixture.apk'
 run(BUILD/'apksigner','sign','--ks',key,'--ks-pass','pass:fixture-only','--out',apk,aligned)
 run(BUILD/'apksigner','verify',apk)
 report={'apk':str(apk),'sha256':hashlib.sha256(apk.read_bytes()).hexdigest(),'build_tools':'34.0.0','platform':'android-34','purpose':'local controlled Android verification fixture','permissions':[n.get('{http://schemas.android.com/apk/res/android}name') for n in ET.parse(SOURCE/'AndroidManifest.xml').getroot().findall('uses-permission')]}
 (OUT/'build.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))
if __name__=='__main__':main()
