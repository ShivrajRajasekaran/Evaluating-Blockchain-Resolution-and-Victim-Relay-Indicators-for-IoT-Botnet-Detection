import sys; sys.path.insert(0,'.')
from pathlib import Path
from src.api.pipeline import ingest_observations
from src.detection.engine import DetectionEngine
obs, rep = ingest_observations(Path('data/zeek/CTU-IoT-Malware-Capture-34-1/conn.log'), source='op_zeek', scenario_id='demo34')
print('rows_read', rep.get('read',{}).get('rows_read'), 'windows', len(obs), 'devices', obs['device_id'].nunique())
r = DetectionEngine().detect_frame(obs); s=r.summary()
print({k:v for k,v in s['by_category'].items() if v}, 'alerting', s['n_alerting'], 'sev', s['by_severity'])
