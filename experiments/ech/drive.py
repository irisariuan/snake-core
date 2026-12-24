# drive.py BROWSER DNS DIR: opens the mock sites one after the other over WebDriver.
import json,os,subprocess,sys,time,urllib.request
B,D,R=sys.argv[1:4]
home=R+'/home'; os.makedirs(home+'/.pki/nssdb'); prof=R+'/prof'; os.makedirs(prof)
def trust(db):
    subprocess.run(['certutil','-N','-d','sql:'+db,'--empty-password'],check=True)
    for n in('public','snake'): subprocess.run(['certutil','-A','-d','sql:'+db,'-n',n,'-t','C,,','-i',f'{R}/{n}.pem'],check=True)
PORT=4444
log=open(R+'/driver.log','w')
if B in('chrome','edge'):
    trust(home+'/.pki/nssdb')
    st={'dns_over_https':{'mode':{'system':'off','auto':'automatic','secure':'secure'}[D],'templates':'https://doh.example/dns-query' if D!='system' else ''}}
    json.dump(st,open(prof+'/Local State','w'))
    p=subprocess.Popen([os.environ.get(B.upper()+'DRIVER',{'chrome':'chromedriver','edge':'msedgedriver'}[B]),f'--port={PORT}'],stdout=log,stderr=log)
    caps={'browserName':{'chrome':'chrome','edge':'MicrosoftEdge'}[B],{'chrome':'goog:chromeOptions','edge':'ms:edgeOptions'}[B]:{'args':['--headless=new','--no-sandbox','--user-data-dir='+prof,'--no-proxy-server','--no-first-run','--disable-background-networking']}}
else:
    trust(prof)
    prefs={'network.trr.mode':{'system':5,'auto':2,'secure':3}[D],'network.trr.uri':'https://doh.example/dns-query','network.trr.custom_uri':'https://doh.example/dns-query','network.trr.bootstrapAddr':'203.0.113.54','network.trr.confirmationNS':'skip','network.captive-portal-service.enabled':False,'network.connectivity-service.enabled':False,'network.proxy.type':0,'browser.safebrowsing.downloads.remote.enabled':False,'datareporting.policy.dataSubmissionEnabled':False,'app.normandy.enabled':False}
    env=dict(os.environ,MOZ_HEADLESS='1')
    p=subprocess.Popen([os.environ.get('GECKODRIVER','geckodriver'),'--port',str(PORT)],stdout=log,stderr=log,env=env)
    caps={'browserName':'firefox','moz:firefoxOptions':{**({'binary':os.environ['FIREFOX']} if 'FIREFOX' in os.environ else {}),'args':['-headless','-profile',prof],'prefs':prefs}}
def rq(m,path,b=None,t=25):
    r=urllib.request.Request(f'http://127.0.0.1:{PORT}{path}',method=m,data=None if b is None else json.dumps(b).encode(),headers={'Content-Type':'application/json'})
    try: return json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r,timeout=t))['value']
    except urllib.error.HTTPError as e: return {'error':json.load(e)['value']['message'][:200]}
for _ in range(50):
    try: rq('GET','/status'); break
    except Exception: time.sleep(.2)
s=rq('POST','/session',{'capabilities':{'alwaysMatch':{**caps,'timeouts':{'pageLoad':12000}}}},60)
if 'error' in s: print(json.dumps(s)); sys.exit(1)
S='/session/'+s['sessionId']; out={'version':s['capabilities'].get('browserVersion'),'pages':{}}
for h in ['listed','unlisted','hrr','stale','plain','front','listed2']:
    t=time.time(); e=rq('POST',S+'/url',{'url':f'https://{h}.example/'})
    x=rq('POST',S+'/execute/sync',{'script':'return document.body?document.body.innerText.slice(0,160):""','args':[]})
    out['pages'][h]={'ms':round((time.time()-t)*1000),'text':x if not (e and 'error' in e) else e['error']}
print(json.dumps(out))
try: rq('DELETE',S)
except Exception: pass
p.terminate()
