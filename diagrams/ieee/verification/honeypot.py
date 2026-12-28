import sys; sys.path.insert(0,'.')
import pandas as pd, collections
from src.detection.engine import DetectionEngine
for f in ['data/processed/CTU-Honeypot-Capture-5-1.observations.csv','data/processed/bundles/CTU-Honeypot-Capture-5-1.observations.csv','data/processed/bundles/CTU-IoT-Malware-Capture-34-1.observations.csv']:
    df = pd.read_csv(f)
    r = DetectionEngine().detect_frame(df)
    s = r.summary()
    print(f, df['source_dataset'].iloc[0], 'windows', len(df), 'devices', df['device_id'].nunique(), 'alerting', s['n_alerting'])
    print('  ', {k:v for k,v in s['by_category'].items() if v})
    hits = collections.Counter(h.feature for v in r.verdicts for h in v.hits)
    print('   hits', dict(hits))
    print('   at-cap relay hits', sum(1 for v in r.verdicts for h in v.hits if h.at_cap))
