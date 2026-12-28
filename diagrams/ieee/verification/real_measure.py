import sys, glob; sys.path.insert(0,'.')
import pandas as pd
from src.schema import columns as K
fs = sorted(glob.glob('data/processed/bundles/*.observations.csv'))
df = pd.concat([pd.read_csv(f) for f in fs], ignore_index=True)
print('captures', len(fs), 'windows', len(df), 'devices', df[K.DEVICE_ID].nunique())
print('devices (scenario,device) pairs', df.groupby([K.SCENARIO_ID, K.DEVICE_ID]).ngroups)
print(df[K.SOURCE_DATASET].value_counts().to_dict())
vc = df[K.RESEARCH_CLASS].value_counts(normalize=True).round(4).to_dict(); print(vc)
print(df[K.RESEARCH_CLASS].value_counts().to_dict())
for f in K.FEATURE_COLS:
    s = pd.to_numeric(df[f], errors='coerce')
    print(f"{f:22s} measured={s.notna().sum():6d} nonzero={(s.fillna(0)!=0).sum():6d}")
s = pd.to_numeric(df['updownlink_ratio'], errors='coerce')
print('updownlink at cap 5.0:', (s>=5.0).sum(), 'of measured', s.notna().sum())
