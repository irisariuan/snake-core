# notices.py RESULTS: the short form of each run, as notices of the workflow run.
import collections,glob,json,os,sys
by=collections.defaultdict(list)
for f in sorted(glob.glob(sys.argv[1]+'/*/')):
    n=os.path.basename(f[:-1]); way=n.split('-')[2]
    try: o=json.load(open(f+'out.json'))
    except Exception as e: by[way].append(f'{n} NO RESULT {open(f+"drive.err").read()[-300:]!r}'); continue
    ev=[json.loads(l) for l in open(f+'events.jsonl')]
    p=[]
    for k,v in o.get('pages',{}).items():
        t=v['text'] or ''
        p.append(k+':'+('opened' if 'SNAKE-OPENED' in t else 'ech' if 'ech=true' in t else 'noech' if 'ech=false' in t else 'FAIL '+t[:70].replace('\n',' '))+f"/{v['ms']}")
    seen=collections.Counter(e['sees']+('' if e['ech_ext'] else '(no ext)')+'/'+e['why'].split()[-1] for e in ev if e['ev']=='wire' and 'example' in e['sees'] and e['sees']!='doh.example')
    x=collections.Counter(e['ev']+(' '+str(e['client_said'])[-60:] if 'client_said' in e else '')+(' '+e['sni']+(' done ' if e.get('done') else ' ')+e.get('err','') if e['ev'].startswith('core_') else '')+(' '+e['inner']+' '+str(e['accepted']) if 'accepted' in e else '')+(' '+e.get('site','')+' '+e['err'][:80] if e['ev'].endswith('_err') or e['ev'] in ('doh_refused_cert','distrusting_program') else '') for e in ev if e['ev'] in ('refused_ech','forwarded','open_err','forward_err','doh_blocked','doh_opened','doh_refused_cert','not_the_fronts_key','second_try_let_through','distrusting_program','core_hidden','core_plain','core_exposes'))
    via=sorted({e['via'] for e in ev if e['ev']=='dns' and 'listed.example' in e['name']})
    by[way].append(f"{n} v{o.get('version')} {o.get('error','')} {' '.join(p)} || dns {via} || net {dict(seen)} || {dict(x)}")
for w,l in by.items(): print('::notice title='+w+'::'+'%0A'.join(s.replace('%','%25') for s in l))
