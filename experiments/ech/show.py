# show.py RESULTS: what each run showed.
import json,glob,sys,collections
for f in sorted(glob.glob(sys.argv[1]+'/*/')):
    n=f.split('/')[-2]
    try:o=json.load(open(f+'out.json'))
    except Exception as e: print(n,'NO OUT',e);continue
    ev=[json.loads(l) for l in open(f+'events.jsonl')]
    ev=[e for e in ev if 'mozilla' not in str(e) and 'google' not in str(e)]
    print('==',n); 
    for k,v in o.get('pages',{}).items(): print('  %-9s %5d ms  %s'%(k,v['ms'],v['text'][:110].replace('\n',' | ')))
    if 'error' in o: print(o)
    w=[(e['sees'],e['ech_ext'],e['why']) for e in ev if e['ev']=='wire' and e['sees']!='doh.example']
    print('  network sees:',dict(collections.Counter(w)))
    print('  dns names in clear:',sorted({e['name'] for e in ev if e['ev']=='dns' and e['via']=='system'}))
    print('  other:',dict(collections.Counter((e['ev'],str({k:v for k,v in e.items() if k in('client_said','app_data','accepted','hrr','inner','err','sni','front')})) for e in ev if e['ev'] in('refused_ech','forwarded','open_err','forward_err','doh_blocked','doh_opened','doh_refused_cert','not_the_fronts_key','probe'))))
